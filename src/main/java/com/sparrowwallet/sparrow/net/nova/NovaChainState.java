package com.sparrowwallet.sparrow.net.nova;

import com.sparrowwallet.drongo.protocol.BlockHeader;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.drongo.protocol.VerificationException;
import com.sparrowwallet.sparrow.net.HeaderValidator;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.function.LongSupplier;

/**
 * The 17-element state of the Nova header-chain circuit and a native mirror of its step rules, ported from nova-header-chain's
 * native::State::apply_on. The state is height, the tip hash (as two 128-bit halves of its little-endian integer), cumulative chain work, the
 * nBits and timestamp of the current difficulty period's first block, and the last 11 timestamps, oldest first.
 * <p>
 * Every header added must link to the tip, satisfy the version minimums (BIP34/66/65), be timestamped after the median of the last 11, carry a
 * valid compact target at or below powLimit, use the period's nBits off a boundary (or, on testnet4, powLimit when more than 20 minutes after its
 * predecessor), retarget exactly at a boundary (on testnet4 from the period's first block, and no more than 600 s before its predecessor, BIP94),
 * and hash at or below its target. Chain work is exact: floor(2^256 / (target + 1)) per header.
 * <p>
 * The circuit leaves out the rule that a header be no more than two hours ahead of the local clock, since a proof has no clock. This port enforces it
 * when given one, which is how headers above a proven tip are validated live.
 * <p>
 * The state hash (getStateSha256) is SHA-256 over the 17 elements, each as a 32 byte little-endian field representation, which is what a receipt
 * reports as checkpoint_state_sha256 and end_state_sha256. A state rebuilt here from headers that link to a proven tip, and hashing to the receipt's
 * end_state_sha256, is the proven end state: the proof's timestamp window and period data then carry on into live validation.
 */
public final class NovaChainState implements HeaderValidator {
    public static final int ARITY = 17;
    public static final int INTERVAL = 2016;
    public static final long TIMESPAN = 1_209_600;
    public static final long POW_LIMIT_BITS = 0x1d00ffffL;
    public static final long MIN_DIFF_GAP = 1200;
    public static final long MAX_TIMEWARP = 600;
    public static final long MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60;
    public static final BigInteger POW_LIMIT = BigInteger.ONE.shiftLeft(224).subtract(BigInteger.ONE);
    private static final long U32_MAX = 0xffffffffL;
    private static final BigInteger TWO_256 = BigInteger.ONE.shiftLeft(256);

    private final NovaCircuit circuit;
    private final LongSupplier clockSeconds;    //null where no future time bound is applied, as inside the proof
    private int height;
    private Sha256Hash hash;
    private BigInteger chainWork;
    private long epochBits;
    private long epochStart;
    private final long[] timestamps;

    private NovaChainState(NovaCircuit circuit, int height, Sha256Hash hash, BigInteger chainWork, long epochBits, long epochStart, long[] timestamps, LongSupplier clockSeconds) {
        if(timestamps.length != 11) {
            throw new IllegalArgumentException("The state holds 11 timestamps, not " + timestamps.length);
        }

        this.circuit = circuit;
        this.height = height;
        this.hash = hash;
        this.chainWork = chainWork;
        this.epochBits = epochBits;
        this.epochStart = epochStart;
        this.timestamps = timestamps.clone();
        this.clockSeconds = clockSeconds;
    }

    /**
     * The state after the genesis block, derived from the consensus genesis header alone, as native::State::genesis does. Core's median time past
     * over n < 11 blocks is sorted[n / 2], so the 11-slot window is padded with alternating 0 and u32::MAX slots whose median equals that.
     */
    public static NovaChainState genesis(NovaCircuit circuit, BlockHeader genesisHeader) {
        long[] timestamps = new long[11];
        for(int i = 0; i < 10; i++) {
            timestamps[i] = genesisPadding(i);
        }
        timestamps[10] = genesisHeader.getTime();
        long bits = genesisHeader.getDifficultyTarget();

        return new NovaChainState(circuit, 0, genesisHeader.getHash(), getWork(decodeCompact(bits)), bits, genesisHeader.getTime(), timestamps, null);
    }

    private static long genesisPadding(int slot) {
        return slot % 2 == 0 ? 0 : U32_MAX;
    }

    /**
     * Rebuilds the state at the given height from the headers it depends on: the headers at heights max(0, height - 10) to height, oldest first,
     * and the first header of the height's difficulty period. The chain work is not derivable from headers and is taken as given (from a receipt).
     * Nothing here checks the headers against each other; callers establish that they link to the proven tip and compare getStateSha256 with it.
     */
    public static NovaChainState fromHeaders(NovaCircuit circuit, int height, BigInteger chainWork, List<BlockHeader> window, BlockHeader periodFirst) {
        int expected = Math.min(height, 10) + 1;
        if(window.size() != expected) {
            throw new IllegalArgumentException("Need the " + expected + " headers ending at height " + height + ", got " + window.size());
        }

        long[] timestamps = new long[11];
        int padded = 11 - expected;
        for(int i = 0; i < padded; i++) {
            //After genesis the padding slots leave oldest first, so at height h < 10 the window still holds padding slots h to 9
            timestamps[i] = genesisPadding(i + height);
        }
        for(int i = 0; i < expected; i++) {
            timestamps[padded + i] = window.get(i).getTime();
        }

        return new NovaChainState(circuit, height, window.getLast().getHash(), chainWork, periodFirst.getDifficultyTarget(), periodFirst.getTime(), timestamps, null);
    }

    /** A copy of this state that also refuses headers timestamped more than two hours ahead of the given clock, as Core does on receipt. */
    public NovaChainState withClock(LongSupplier clockSeconds) {
        return new NovaChainState(circuit, height, hash, chainWork, epochBits, epochStart, timestamps, clockSeconds);
    }

    public NovaChainState copy() {
        return new NovaChainState(circuit, height, hash, chainWork, epochBits, epochStart, timestamps, clockSeconds);
    }

    @Override
    public synchronized void add(BlockHeader header) throws VerificationException {
        String failure = check(header);
        if(failure != null) {
            throw new VerificationException("Header at height " + (height + 1) + " fails the " + failure + " rule");
        }

        long time = header.getTime();
        long bits = header.getDifficultyTarget();
        boolean boundary = (height + 1) % INTERVAL == 0;
        height++;
        hash = header.getHash();
        chainWork = chainWork.add(getWork(decodeCompact(bits)));
        if(boundary) {
            epochBits = bits;
            epochStart = time;
        }
        System.arraycopy(timestamps, 1, timestamps, 0, 10);
        timestamps[10] = time;
    }

    /**
     * The name of the first rule the header fails on top of this state, as the Rust native mirror names it, or null where it extends the chain.
     */
    public synchronized String check(BlockHeader header) {
        int next = height + 1;
        if(!header.getPrevBlockHash().equals(hash)) {
            return "prev_link";
        }

        int required = 1 + (next >= circuit.getBip34Height() ? 1 : 0) + (next >= circuit.getBip66Height() ? 1 : 0) + (next >= circuit.getBip65Height() ? 1 : 0);
        if(next >= circuit.getBip34Height() && (int)header.getVersion() < required) {
            return "version";
        }

        long time = header.getTime();
        if(time <= getMedianTimePast()) {
            return "mtp";
        }
        if(clockSeconds != null && time > clockSeconds.getAsLong() + MAX_FUTURE_BLOCK_TIME) {
            return "time-too-new";
        }

        long bits = header.getDifficultyTarget();
        BigInteger target = decodeCompact(bits);
        if(target == null) {
            return "nbits";
        }
        if(target.compareTo(POW_LIMIT) > 0) {
            return "target_le_powlimit";
        }

        boolean boundary = next % INTERVAL == 0;
        if(!boundary) {
            boolean minDifficulty = circuit.isTestnet4Rules() && time > timestamps[10] + MIN_DIFF_GAP;
            long expected = minDifficulty ? POW_LIMIT_BITS : epochBits;
            if(bits != expected) {
                return "bits_continuity";
            }
        } else {
            if(circuit.isTestnet4Rules() && time + MAX_TIMEWARP < timestamps[10]) {
                return "timewarp";
            }
            if(bits != nextBits(epochBits, timestamps[10], epochStart)) {
                return "retarget";
            }
        }

        if(getWork(target).bitLength() > 128) {
            return "work_range";
        }
        if(header.getHash().toBigInteger().compareTo(target) > 0) {
            return "pow";
        }

        return null;
    }

    /** Core's CalculateNextWorkRequired from the period's nBits, its first block's timestamp and the closing block's timestamp. */
    public static long nextBits(long periodBits, long lastTime, long firstTime) {
        long span = Math.max(TIMESPAN / 4, Math.min(TIMESPAN * 4, lastTime - firstTime));
        BigInteger target = decodeCompact(periodBits);
        if(target == null) {
            throw new IllegalStateException("Invalid period nBits " + Long.toHexString(periodBits));
        }
        BigInteger next = target.multiply(BigInteger.valueOf(span)).divide(BigInteger.valueOf(TIMESPAN));
        if(next.compareTo(POW_LIMIT) > 0) {
            next = POW_LIMIT;
        }

        return getCompact(next);
    }

    /** Core's SetCompact, restricted to what the circuit accepts: no sign bit, a nonzero mantissa and an exponent of 3 to 32. */
    public static BigInteger decodeCompact(long bits) {
        long exponent = (bits >> 24) & 0xff;
        long mantissa = bits & 0x007fffffL;
        if((bits & 0x00800000L) != 0 || mantissa == 0 || exponent < 3 || exponent > 32 || (bits >>> 32) != 0) {
            return null;
        }

        return BigInteger.valueOf(mantissa).shiftLeft((int)(8 * (exponent - 3)));
    }

    /** Core's GetCompact. */
    public static long getCompact(BigInteger value) {
        int size = (value.bitLength() + 7) / 8;
        long compact = size <= 3 ? value.longValueExact() << (8 * (3 - size)) : value.shiftRight(8 * (size - 3)).longValueExact();
        if((compact & 0x00800000L) != 0) {
            compact >>= 8;
            size++;
        }

        return compact | ((long)size << 24);
    }

    /** floor(2^256 / (target + 1)), Core's GetBlockProof. */
    public static BigInteger getWork(BigInteger target) {
        return TWO_256.divide(target.add(BigInteger.ONE));
    }

    public synchronized long getMedianTimePast() {
        long[] sorted = timestamps.clone();
        Arrays.sort(sorted);
        return sorted[5];
    }

    /** The 17 state elements in circuit order. */
    public synchronized BigInteger[] getElements() {
        byte[] internal = hash.getReversedBytes();
        BigInteger[] z = new BigInteger[ARITY];
        z[0] = BigInteger.valueOf(height);
        z[1] = littleEndian(internal, 0, 16);
        z[2] = littleEndian(internal, 16, 16);
        z[3] = chainWork;
        z[4] = BigInteger.valueOf(epochBits);
        z[5] = BigInteger.valueOf(epochStart);
        for(int i = 0; i < 11; i++) {
            z[6 + i] = BigInteger.valueOf(timestamps[i]);
        }

        return z;
    }

    /** SHA-256 over the 17 elements as 32 byte little-endian field representations, matching sha(z_bytes(z)) in the Rust tools. */
    public synchronized String getStateSha256() {
        return hex(sha256(getStateBytes()));
    }

    public synchronized byte[] getStateBytes() {
        byte[] out = new byte[ARITY * 32];
        BigInteger[] z = getElements();
        for(int i = 0; i < ARITY; i++) {
            byte[] le = toLittleEndian(z[i], 32);
            System.arraycopy(le, 0, out, i * 32, 32);
        }

        return out;
    }

    static BigInteger littleEndian(byte[] bytes, int offset, int length) {
        byte[] be = new byte[length];
        for(int i = 0; i < length; i++) {
            be[i] = bytes[offset + length - 1 - i];
        }

        return new BigInteger(1, be);
    }

    static byte[] toLittleEndian(BigInteger value, int length) {
        if(value.signum() < 0 || value.bitLength() > length * 8) {
            throw new IllegalArgumentException("Value does not fit in " + length + " bytes");
        }

        byte[] be = value.toByteArray();
        byte[] le = new byte[length];
        for(int i = 0; i < be.length && i < length; i++) {
            le[i] = be[be.length - 1 - i];
        }

        return le;
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch(NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] bytes) {
        StringBuilder builder = new StringBuilder(bytes.length * 2);
        for(byte b : bytes) {
            builder.append(String.format("%02x", b & 0xff));
        }

        return builder.toString();
    }

    public NovaCircuit getCircuit() {
        return circuit;
    }

    @Override
    public synchronized int getHeight() {
        return height;
    }

    @Override
    public synchronized Sha256Hash getHash() {
        return hash;
    }

    /** The cumulative chain work from genesis (or from the proof's checkpoint where the proof started at one), not merely the work above an anchor. */
    @Override
    public synchronized BigInteger getChainWork() {
        return chainWork;
    }

    public synchronized long getEpochBits() {
        return epochBits;
    }

    public synchronized long getEpochStart() {
        return epochStart;
    }

    public synchronized long[] getTimestamps() {
        return timestamps.clone();
    }
}

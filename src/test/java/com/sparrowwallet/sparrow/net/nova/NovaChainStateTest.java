package com.sparrowwallet.sparrow.net.nova;

import com.sparrowwallet.drongo.protocol.BlockHeader;
import com.sparrowwallet.drongo.protocol.VerificationException;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The Java port of the circuit's native rules against Bitcoin Core and against the Rust tools: state hashes must equal the ones the Rust verifier put
 * in its receipts, and every height must match Core. Mutations assert the name of the first failing rule, as the Rust circuit tests do.
 */
public class NovaChainStateTest {
    /** native::State::genesis(Testnet4), the checkpoint_state_sha256 of every genesis-anchored testnet4 receipt. */
    private static final String TESTNET4_GENESIS_STATE = "9c82dffe8b6005378775c8f2028b7644039defadb0fcc1d77820b7aaced6de9c";

    @Test
    public void testnet4GenesisStateMatchesTheRustAnchor() {
        List<BlockHeader> headers = NovaFixtures.testnet4Headers();
        assertEquals("00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043", headers.getFirst().getHash().toString());
        assertEquals(TESTNET4_GENESIS_STATE, NovaChainState.genesis(NovaCircuit.TESTNET4, headers.getFirst()).getStateSha256());
        assertEquals(TESTNET4_GENESIS_STATE, NovaFixtures.receipt("tn4_genesis_0_158970_k5.receipt.json").checkpointStateSha256);
        assertEquals(TESTNET4_GENESIS_STATE, NovaFixtures.receipt("tn4_genesis_0_2020_k5.receipt.json").checkpointStateSha256);
    }

    @Test
    public void testnet4RulesMatchCoreAtEveryHeight() {
        List<BlockHeader> headers = NovaFixtures.testnet4Headers();
        List<NovaFixtures.CoreRef> core = NovaFixtures.testnet4CoreRef();
        assertEquals(4101, headers.size());
        assertEquals(4101, core.size());

        NovaChainState state = NovaChainState.genesis(NovaCircuit.TESTNET4, headers.getFirst());
        checkAgainstCore(state, core.getFirst());
        int minDifficulty = 0;
        for(int height = 1; height <= 4100; height++) {
            state.add(headers.get(height));
            checkAgainstCore(state, core.get(height));
            if(headers.get(height).getDifficultyTarget() == NovaChainState.POW_LIMIT_BITS && height % 2016 != 0) {
                minDifficulty++;
            }
        }
        assertTrue(minDifficulty > 0, "the range exercises min-difficulty blocks");
    }

    private static void checkAgainstCore(NovaChainState state, NovaFixtures.CoreRef core) {
        assertEquals(core.height(), state.getHeight());
        assertEquals(core.hash(), state.getHash().toString(), "hash at " + core.height());
        assertEquals(new BigInteger(core.chainwork(), 16), state.getChainWork(), "chain work at " + core.height());
        assertEquals(core.time(), state.getTimestamps()[10], "time at " + core.height());
        assertEquals(core.medianTime(), state.getMedianTimePast(), "median time past at " + core.height());
    }

    @Test
    public void genesisProofEndStateRebuildsFromHeaders() {
        List<BlockHeader> headers = NovaFixtures.testnet4Headers();
        NovaReceipt receipt = NovaFixtures.receipt("tn4_genesis_0_2020_k5.receipt.json");
        assertEquals(2020, receipt.end.height);

        NovaChainState rebuilt = NovaChainState.fromHeaders(NovaCircuit.TESTNET4, 2020, receipt.end.getChainWork(), headers.subList(2010, 2021), headers.get(2016));
        assertEquals(receipt.endStateSha256, rebuilt.getStateSha256());

        NovaChainState walked = NovaChainState.genesis(NovaCircuit.TESTNET4, headers.getFirst());
        for(int height = 1; height <= 2020; height++) {
            walked.add(headers.get(height));
        }
        assertEquals(receipt.endStateSha256, walked.getStateSha256());
        assertEquals(receipt.end.getChainWork(), walked.getChainWork());
        assertEquals(receipt.end.getTipHash(), walked.getHash());
    }

    @Test
    public void earlyHeightsRebuildTheGenesisPadding() {
        List<BlockHeader> headers = NovaFixtures.testnet4Headers();
        NovaChainState walked = NovaChainState.genesis(NovaCircuit.TESTNET4, headers.getFirst());
        for(int height = 1; height <= 12; height++) {
            walked.add(headers.get(height));
            NovaChainState rebuilt = NovaChainState.fromHeaders(NovaCircuit.TESTNET4, height, walked.getChainWork(),
                    headers.subList(Math.max(0, height - 10), height + 1), headers.getFirst());
            assertEquals(walked.getStateSha256(), rebuilt.getStateSha256(), "state at height " + height);
        }
    }

    @Test
    public void minDifficultyRangeMatchesTheAuthenticatedProof() {
        TreeMap<Integer, BlockHeader> headers = NovaFixtures.heightHeaders("tn4_headers_100690_100900.txt");
        NovaReceipt receipt = NovaFixtures.receipt("tn4_auth_100700_100900_k5.receipt.json");
        assertEquals(100700, receipt.checkpoint.height);

        NovaChainState state = NovaChainState.fromHeaders(NovaCircuit.TESTNET4, 100700, receipt.checkpoint.getChainWork(),
                window(headers, 100700), headers.get(100700 - 100700 % 2016));
        assertEquals(receipt.checkpointStateSha256, state.getStateSha256());

        for(int height = 100701; height <= 100900; height++) {
            state.add(headers.get(height));
        }
        assertEquals(receipt.endStateSha256, state.getStateSha256());
        assertEquals(receipt.end.getChainWork(), state.getChainWork());

        NovaChainState rebuilt = NovaChainState.fromHeaders(NovaCircuit.TESTNET4, 100900, receipt.end.getChainWork(), window(headers, 100900), headers.get(100800));
        assertEquals(receipt.endStateSha256, rebuilt.getStateSha256());
    }

    @Test
    public void mainnetRulesFromGenesisAndTheNova100Checkpoint() {
        List<BlockHeader> headers = NovaFixtures.mainnetHeaders();
        NovaChainState state = NovaChainState.genesis(NovaCircuit.MAINNET, headers.getFirst());
        for(int height = 1; height <= 2100; height++) {
            state.add(headers.get(height));
            assertEquals(BigInteger.valueOf(height + 1).multiply(new BigInteger("100010001", 16)), state.getChainWork());
        }

        NovaReceipt receipt = NovaFixtures.receipt("main_nova100.receipt.json");
        NovaChainState checkpoint = NovaChainState.fromHeaders(NovaCircuit.MAINNET, 1000, receipt.checkpoint.getChainWork(), headers.subList(990, 1001), headers.getFirst());
        assertEquals(receipt.checkpointStateSha256, checkpoint.getStateSha256());
        assertEquals(receipt.checkpointStateSha256, NovaBundle.parse(NovaFixtures.bytes("main_nova100.nhc1")).getZ0Sha256());
        for(int height = 1001; height <= 1100; height++) {
            checkpoint.add(headers.get(height));
        }
        assertEquals(receipt.end.getTipHash(), checkpoint.getHash());
        assertEquals(receipt.end.getChainWork(), checkpoint.getChainWork());
    }

    @Test
    public void mainnetFirstRealRetarget() {
        TreeMap<Integer, BlockHeader> headers = NovaFixtures.heightHeaders("main_retarget.txt");
        NovaChainState state = NovaChainState.fromHeaders(NovaCircuit.MAINNET, 32255, BigInteger.ZERO, window(headers, 32255), headers.get(30240));
        NovaChainState keepOld = state.copy();

        for(int height = 32256; height <= 32300; height++) {
            state.add(headers.get(height));
        }
        assertEquals(0x1d00d86aL, headers.get(32256).getDifficultyTarget());

        BlockHeader stale = with(headers.get(32256), h -> new BlockHeader(h.getVersion(), h.getPrevBlockHash(), h.getMerkleRoot(), null, h.getTime(), 0x1d00ffffL, h.getNonce()));
        assertEquals("retarget", keepOld.check(stale));
    }

    @Test
    public void mutatedTestnet4HeadersFailTheNamedRule() {
        List<BlockHeader> headers = NovaFixtures.testnet4Headers();
        NovaChainState state = NovaChainState.genesis(NovaCircuit.TESTNET4, headers.getFirst());
        for(int height = 1; height <= 4031; height++) {
            state.add(headers.get(height));
        }

        BlockHeader boundary = headers.get(4032);
        assertNull(state.check(boundary));
        assertEquals("prev_link", state.check(with(boundary, h -> new BlockHeader(h.getVersion(), headers.get(4030).getHash(), h.getMerkleRoot(), null, h.getTime(), h.getDifficultyTarget(), h.getNonce()))));
        assertEquals("version", state.check(with(boundary, h -> new BlockHeader(3, h.getPrevBlockHash(), h.getMerkleRoot(), null, h.getTime(), h.getDifficultyTarget(), h.getNonce()))));
        assertEquals("mtp", state.check(with(boundary, h -> new BlockHeader(h.getVersion(), h.getPrevBlockHash(), h.getMerkleRoot(), null, state.getMedianTimePast(), h.getDifficultyTarget(), h.getNonce()))));
        long wrongRetarget = boundary.getDifficultyTarget() == 0x1c3fffc0L ? NovaChainState.POW_LIMIT_BITS : 0x1c3fffc0L;
        assertEquals("retarget", state.check(with(boundary, h -> new BlockHeader(h.getVersion(), h.getPrevBlockHash(), h.getMerkleRoot(), null, h.getTime(), wrongRetarget, h.getNonce()))));
        long previousTime = state.getTimestamps()[10];
        if(previousTime - 601 > state.getMedianTimePast()) {
            assertEquals("timewarp", state.check(with(boundary, h -> new BlockHeader(h.getVersion(), h.getPrevBlockHash(), h.getMerkleRoot(), null, previousTime - 601, h.getDifficultyTarget(), h.getNonce()))));
        }
        assertEquals("pow", state.check(with(boundary, h -> new BlockHeader(h.getVersion(), h.getPrevBlockHash(), h.getMerkleRoot(), null, h.getTime(), h.getDifficultyTarget(), h.getNonce() ^ 1))));
        assertEquals("nbits", state.check(with(boundary, h -> new BlockHeader(h.getVersion(), h.getPrevBlockHash(), h.getMerkleRoot(), null, h.getTime(), 0x1d80ffffL, h.getNonce()))));

        state.add(boundary);
        BlockHeader next = headers.get(4033);
        long gap = next.getTime() - boundary.getTime();
        long otherBits = next.getDifficultyTarget() == NovaChainState.POW_LIMIT_BITS ? state.getEpochBits() : NovaChainState.POW_LIMIT_BITS;
        assertNotEquals(otherBits, next.getDifficultyTarget(), "period 2 does not sit at the minimum difficulty");
        assertEquals("bits_continuity", state.check(with(next, h -> new BlockHeader(h.getVersion(), h.getPrevBlockHash(), h.getMerkleRoot(), null, h.getTime(), otherBits, h.getNonce()))),
                "a header " + gap + " s after its predecessor must use " + Long.toHexString(next.getDifficultyTarget()));

        NovaChainState clocked = state.withClock(() -> next.getTime() - NovaChainState.MAX_FUTURE_BLOCK_TIME - 1);
        assertEquals("time-too-new", clocked.check(next));
        assertNull(state.withClock(() -> next.getTime() - NovaChainState.MAX_FUTURE_BLOCK_TIME).check(next));

        VerificationException e = assertThrows(VerificationException.class, () -> state.add(headers.get(4034)));
        assertTrue(e.getMessage().contains("prev_link"));
        assertEquals(4032, state.getHeight(), "a rejected header leaves the state untouched");
    }

    @Test
    public void compactEncodingMatchesCore() {
        for(long bits : new long[] {0x1d00ffffL, 0x1c3fffc0L, 0x1d00d86aL, 0x1b0404cbL, 0x17034219L}) {
            assertEquals(bits, NovaChainState.getCompact(NovaChainState.decodeCompact(bits)));
        }
        assertNull(NovaChainState.decodeCompact(0x1d80ffffL), "sign bit");
        assertNull(NovaChainState.decodeCompact(0x1d000000L), "zero mantissa");
        assertNull(NovaChainState.decodeCompact(0x0200ffffL), "exponent below 3");
        assertNull(NovaChainState.decodeCompact(0x2100ffffL), "exponent above 32");
        //Clamped to powLimit: a slow period on the minimum difficulty stays there
        assertEquals(0x1d00ffffL, NovaChainState.nextBits(0x1d00ffffL, 10 * NovaChainState.TIMESPAN, 0));
    }

    private static List<BlockHeader> window(TreeMap<Integer, BlockHeader> headers, int height) {
        List<BlockHeader> window = new ArrayList<>();
        for(int h = height - 10; h <= height; h++) {
            window.add(headers.get(h));
        }
        return window;
    }

    private static BlockHeader with(BlockHeader header, java.util.function.UnaryOperator<BlockHeader> change) {
        return change.apply(header);
    }
}

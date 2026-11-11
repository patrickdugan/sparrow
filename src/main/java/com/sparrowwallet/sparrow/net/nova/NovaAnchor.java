package com.sparrowwallet.sparrow.net.nova;

import com.sparrowwallet.drongo.protocol.BlockHeader;

import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.drongo.protocol.VerificationException;
import com.sparrowwallet.sparrow.net.ChainAnchor;
import com.sparrowwallet.sparrow.net.HeaderValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.NavigableMap;
import java.util.TreeMap;
import java.util.function.LongSupplier;

/**
 * A chain anchor standing on a verified Nova proof of the header chain rather than on compiled-in checkpoints alone.
 * <p>
 * The receipt of a verified proof gives the proven tip (height, hash and chain work) and the hash of the full 17-element end state. Establishing the
 * anchor fetches from the connected server the headers that state is made of (the last 11 and the first of the tip's difficulty period), checks that
 * they hash-link to the proven tip, and rebuilds the state from them: it must hash to the receipt's end_state_sha256. The rebuilt state then seeds
 * NovaChainState, which validates every header above the anchor under the full rules the circuit enforces (testnet4's min-difficulty and BIP94 rules
 * included, exact chain work, median time past from the first header) plus the two hour future bound against the local clock.
 * <p>
 * The compiled checkpoints are cross-referenced rather than discarded. Where the proven tip is above the last compiled checkpoint, the headers fetched
 * from that checkpoint up to the tip must descend from its pinned hash; where it is below, the headers from the tip up to the last checkpoint are
 * validated natively from the proven state and must end at its pinned hash. Either way the last compiled checkpoint is audited against the proof, and
 * the anchor sits at whichever of the two is higher. Lower checkpoints stay as linkage anchors for historical headers, as in upstream Sparrow.
 * <p>
 * A proof that starts from the consensus genesis state needs no checkpoint at all. One that starts from a later checkpoint state is only accepted where
 * that checkpoint hash-links to the compiled checkpoints, so it is no weaker than upstream's trust in them.
 */
public final class NovaAnchor implements ChainAnchor {
    private static final Logger log = LoggerFactory.getLogger(NovaAnchor.class);
    public static final int MAX_CHUNK = NovaChainState.INTERVAL;

    /** Headers by height from the connected server, exactly count of them from startHeight, or an exception. */
    @FunctionalInterface
    public interface HeaderSource {
        List<BlockHeader> getHeaders(int startHeight, int count) throws Exception;
    }

    private final List<NovaVerifier.VerifiedProof> proofs;
    private final int anchorHeight;
    private final NovaChainState anchorState;
    private final NavigableMap<Integer, Sha256Hash> anchoredHashes;
    private final boolean genesisAnchored;
    private final int auditedCheckpoints;
    private final List<String> findings;
    private final LongSupplier clockSeconds;

    private NovaAnchor(List<NovaVerifier.VerifiedProof> proofs, int anchorHeight, NovaChainState anchorState, NavigableMap<Integer, Sha256Hash> anchoredHashes,
                       boolean genesisAnchored, int auditedCheckpoints, List<String> findings, LongSupplier clockSeconds) {
        this.proofs = List.copyOf(proofs);
        this.anchorHeight = anchorHeight;
        this.anchorState = anchorState;
        this.anchoredHashes = Collections.unmodifiableNavigableMap(anchoredHashes);
        this.genesisAnchored = genesisAnchored;
        this.auditedCheckpoints = auditedCheckpoints;
        this.findings = List.copyOf(findings);
        this.clockSeconds = clockSeconds;
    }

    public static NovaAnchor establish(NovaVerifier.VerifiedProof proof, ChainAnchor checkpoints, BlockHeader genesisHeader, HeaderSource source,
                                       LongSupplier clockSeconds) throws NovaVerificationException {
        return establish(List.of(proof), checkpoints, genesisHeader, source, clockSeconds);
    }

    /**
     * Establishes the anchor on a chain of verified proofs, each starting from the state the one before it ended in (checkpoint to B, then B to the
     * tip), as the NSP1 payment bundles chain them. A later proof can then extend an earlier one without re-proving it.
     */
    public static NovaAnchor establish(List<NovaVerifier.VerifiedProof> proofs, ChainAnchor checkpoints, BlockHeader genesisHeader, HeaderSource source,
                                       LongSupplier clockSeconds) throws NovaVerificationException {
        if(proofs.isEmpty()) {
            throw new NovaVerificationException("No Nova proof to anchor on");
        }
        NovaCircuit circuit = proofs.getFirst().getCircuit();
        for(int i = 1; i < proofs.size(); i++) {
            NovaReceipt previous = proofs.get(i - 1).receipt();
            NovaReceipt next = proofs.get(i).receipt();
            if(proofs.get(i).getCircuit() != circuit) {
                throw new NovaVerificationException("Chained Nova proofs are for different networks");
            }
            if(!next.checkpointStateSha256.equals(previous.endStateSha256) || next.checkpoint.height != previous.end.height) {
                throw new NovaVerificationException("Nova proof " + (i + 1) + " does not start from the state proof " + i + " ended in (height " + previous.end.height + ")");
            }
        }
        NovaReceipt first = proofs.getFirst().receipt();
        NovaReceipt receipt = proofs.getLast().receipt();
        int startHeight = first.checkpoint.height;
        Sha256Hash startHash = first.checkpoint.getTipHash();
        int provenHeight = receipt.end.height;
        Sha256Hash provenHash = receipt.end.getTipHash();
        BigInteger provenWork = receipt.end.getChainWork();
        int lastPin = checkpoints.getMaxHeight();
        List<String> findings = new ArrayList<>();
        int audited = 0;

        //The start of the proof
        boolean genesisAnchored = startHeight == 0;
        if(genesisAnchored) {
            String genesisState = NovaChainState.genesis(circuit, genesisHeader).getStateSha256();
            if(!genesisState.equals(first.checkpointStateSha256)) {
                throw new NovaVerificationException("The proof starts at height 0 from state " + first.checkpointStateSha256 + ", not the consensus genesis state " + genesisState);
            }
            findings.add("Proof starts from the consensus genesis state: no checkpoint is trusted below height " + provenHeight);
        } else {
            if(startHeight <= lastPin) {
                int pin = checkpoints.getPinnedHeightAtOrAbove(startHeight);
                link(source, startHeight, startHash, pin, checkpoints.getHash(pin), "the proof's checkpoint", "compiled checkpoint " + pin);
                findings.add("Proof starts at checkpoint height " + startHeight + ", which descends to compiled checkpoint " + pin);
            } else {
                link(source, lastPin, checkpoints.getHash(lastPin), startHeight, startHash, "compiled checkpoint " + lastPin, "the proof's checkpoint");
                findings.add("Proof starts at checkpoint height " + startHeight + ", which descends from compiled checkpoint " + lastPin);
            }
        }

        //The headers the end state is built from, together with those that tie the proven tip to the last compiled checkpoint
        int windowLow = Math.max(0, provenHeight - 10);
        int periodStart = provenHeight - provenHeight % NovaChainState.INTERVAL;
        int low = Math.min(windowLow, periodStart);
        if(provenHeight >= lastPin) {
            low = Math.min(low, lastPin + 1);
        }
        int high = Math.max(provenHeight, lastPin);
        List<BlockHeader> headers = fetch(source, low, high - low + 1);

        for(int i = 1; i < headers.size(); i++) {
            if(!headers.get(i).getPrevBlockHash().equals(headers.get(i - 1).getHash())) {
                throw new NovaVerificationException("Server headers do not link at height " + (low + i));
            }
        }
        if(!header(headers, low, provenHeight).getHash().equals(provenHash)) {
            throw new NovaVerificationException("Server header at the proven height " + provenHeight + " is " + header(headers, low, provenHeight).getHash()
                    + ", not the proven tip " + provenHash);
        }
        if(startHeight >= low && startHeight <= high && !header(headers, low, startHeight).getHash().equals(startHash)) {
            throw new NovaVerificationException("Server header at the proof's checkpoint height " + startHeight + " is not the proof's checkpoint");
        }

        //Every compiled checkpoint the fetched range covers must agree with it
        for(int pin = lastPin; pin >= low && pin > 0; pin -= NovaChainState.INTERVAL) {
            if(!header(headers, low, pin).getHash().equals(checkpoints.getHash(pin))) {
                throw new NovaVerificationException("Compiled checkpoint at height " + pin + " (" + checkpoints.getHash(pin) + ") contradicts the chain the Nova proof covers");
            }
            audited++;
        }
        if(low == lastPin + 1 && lastPin > 0) {
            if(!headers.getFirst().getPrevBlockHash().equals(checkpoints.getHash(lastPin))) {
                throw new NovaVerificationException("Compiled checkpoint at height " + lastPin + " is not the parent of the headers leading to the proven tip");
            }
            audited++;
        }

        //The proven end state, rebuilt from those headers and bound to the receipt by its hash
        List<BlockHeader> window = headers.subList(windowLow - low, provenHeight - low + 1);
        NovaChainState state = NovaChainState.fromHeaders(circuit, provenHeight, provenWork, window, header(headers, low, periodStart));
        if(!state.getStateSha256().equals(receipt.endStateSha256)) {
            throw new NovaVerificationException("The state rebuilt from server headers at height " + provenHeight + " hashes to " + state.getStateSha256()
                    + ", not the proven end state " + receipt.endStateSha256);
        }
        findings.add("Proven end state at height " + provenHeight + " rebuilt from server headers and matched to the receipt (" + receipt.endStateSha256.substring(0, 16) + "...)");

        //A proven tip below the last compiled checkpoint is carried up to it under the full rules
        int anchorHeight = provenHeight;
        if(lastPin > provenHeight) {
            try {
                for(int height = provenHeight + 1; height <= lastPin; height++) {
                    state.add(header(headers, low, height));
                }
            } catch(VerificationException e) {
                throw new NovaVerificationException("Headers from the proven tip to compiled checkpoint " + lastPin + " fail validation: " + e.getMessage(), e);
            }
            anchorHeight = lastPin;
            findings.add("Headers " + (provenHeight + 1) + " to " + lastPin + " validated under the full rules from the proven state");
        }

        TreeMap<Integer, Sha256Hash> anchoredHashes = new TreeMap<>();
        for(int pin = Math.min(lastPin, anchorHeight); pin > 0; pin -= NovaChainState.INTERVAL) {
            anchoredHashes.put(pin, checkpoints.getHash(pin));
        }
        for(int height = lastPin + NovaChainState.INTERVAL; height < anchorHeight; height += NovaChainState.INTERVAL) {
            anchoredHashes.put(height, header(headers, low, height).getHash());     //period ends between the last checkpoint and the proven tip
        }
        anchoredHashes.put(anchorHeight, state.getHash());
        findings.add(audited + " compiled checkpoint" + (audited == 1 ? "" : "s") + " audited against the proven chain");

        NovaAnchor anchor = new NovaAnchor(proofs, anchorHeight, state, anchoredHashes, genesisAnchored, audited, findings, clockSeconds);
        log.info("Nova anchor established: " + anchor.describe());
        for(String finding : findings) {
            log.info("Nova anchor: " + finding);
        }

        return anchor;
    }

    private static BlockHeader header(List<BlockHeader> headers, int low, int height) {
        return headers.get(height - low);
    }

    /**
     * Checks the server's headers from lowHeight + 1 to highHeight descend from lowHash and end at highHash.
     */
    private static void link(HeaderSource source, int lowHeight, Sha256Hash lowHash, int highHeight, Sha256Hash highHash, String lowName, String highName) throws NovaVerificationException {
        if(lowHeight == highHeight) {
            if(!lowHash.equals(highHash)) {
                throw new NovaVerificationException(lowName + " and " + highName + " are different blocks at height " + lowHeight);
            }
            return;
        }

        List<BlockHeader> headers = fetch(source, lowHeight + 1, highHeight - lowHeight);
        Sha256Hash previous = lowHash;
        for(BlockHeader header : headers) {
            if(!header.getPrevBlockHash().equals(previous)) {
                throw new NovaVerificationException("Server headers from " + lowName + " to " + highName + " do not link");
            }
            previous = header.getHash();
        }
        if(!previous.equals(highHash)) {
            throw new NovaVerificationException(highName + " does not descend from " + lowName);
        }
    }

    private static List<BlockHeader> fetch(HeaderSource source, int startHeight, int count) throws NovaVerificationException {
        List<BlockHeader> headers = new ArrayList<>(count);
        for(int offset = 0; offset < count; offset += MAX_CHUNK) {
            int chunk = Math.min(MAX_CHUNK, count - offset);
            List<BlockHeader> part;
            try {
                part = source.getHeaders(startHeight + offset, chunk);
            } catch(Exception e) {
                throw new NovaVerificationException("Could not fetch headers " + (startHeight + offset) + " to " + (startHeight + offset + chunk - 1) + ": " + e.getMessage(), e);
            }
            if(part == null || part.size() != chunk) {
                throw new NovaVerificationException("Server returned " + (part == null ? 0 : part.size()) + " of " + chunk + " headers from height " + (startHeight + offset));
            }
            headers.addAll(part);
        }

        return headers;
    }

    @Override
    public int getMaxHeight() {
        return anchorHeight;
    }

    @Override
    public Sha256Hash getHash(int anchoredHeight) {
        Sha256Hash hash = anchoredHashes.get(anchoredHeight);
        if(hash == null) {
            throw new IllegalArgumentException("Height " + anchoredHeight + " is not an anchored height");
        }

        return hash;
    }

    @Override
    public int getPinnedHeightAtOrAbove(int height) {
        if(height < 0 || height > anchorHeight) {
            throw new IllegalArgumentException("Height " + height + " has no anchored height at or above it");
        }

        return anchoredHashes.ceilingKey(height);
    }

    @Override
    public HeaderValidator newChainState() {
        return anchorState.withClock(clockSeconds);
    }

    @Override
    public File getStoreDir(File headersDir) {
        return new File(headersDir, "nova");
    }

    @Override
    public String describe() {
        NovaReceipt receipt = getReceipt();
        return "Nova proof" + (proofs.size() > 1 ? " chain of " + proofs.size() : "") + " " + (genesisAnchored ? "from genesis" : "from checkpoint "
                + proofs.getFirst().receipt().checkpoint.height) + " to height " + receipt.end.height
                + " (" + receipt.end.tipHash + "), anchored at height " + anchorHeight + ", " + auditedCheckpoints + " compiled checkpoint"
                + (auditedCheckpoints == 1 ? "" : "s") + " audited";
    }

    public List<NovaVerifier.VerifiedProof> getProofs() {
        return proofs;
    }

    /** The receipt of the last proof in the chain, which names the proven tip. */
    public NovaReceipt getReceipt() {
        return proofs.getLast().receipt();
    }

    public NovaCircuit getCircuit() {
        return proofs.getFirst().getCircuit();
    }

    public int getProvenHeight() {
        return getReceipt().end.height;
    }

    public Sha256Hash getProvenHash() {
        return getReceipt().end.getTipHash();
    }

    public BigInteger getProvenChainWork() {
        return getReceipt().end.getChainWork();
    }

    public boolean isGenesisAnchored() {
        return genesisAnchored;
    }

    public int getAuditedCheckpoints() {
        return auditedCheckpoints;
    }

    public List<String> getFindings() {
        return findings;
    }

    /** The full state at the anchor height, without a clock. */
    public NovaChainState getAnchorState() {
        return anchorState.copy();
    }
}

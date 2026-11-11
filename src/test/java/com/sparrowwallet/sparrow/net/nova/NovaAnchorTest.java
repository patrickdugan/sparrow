package com.sparrowwallet.sparrow.net.nova;

import com.google.gson.Gson;
import com.sparrowwallet.drongo.protocol.BlockHeader;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.drongo.protocol.VerificationException;
import com.sparrowwallet.sparrow.net.ChainAnchor;
import com.sparrowwallet.sparrow.net.HeaderValidator;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.function.LongSupplier;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Establishing an anchor on the genesis to 2,020 testnet4 proof, against fixture headers served as the connected server would serve them, with stand-in
 * compiled checkpoints at the period ends. The verifier itself is not run here (see NovaVerifierTest); its receipt is the one it printed for this bundle.
 */
public class NovaAnchorTest {
    private static final List<BlockHeader> CHAIN = NovaFixtures.testnet4Headers();
    private static final LongSupplier CLOCK = () -> CHAIN.getLast().getTime() + 3600;

    private static NovaVerifier.VerifiedProof genesisProof() {
        return NovaFixtures.proof("tn4_genesis_0_2020_k5.nht4", "tn4_genesis_0_2020_k5.receipt.json");
    }

    @Test
    public void fixtureReceiptsBindTheirBundles() throws Exception {
        NovaVerifier.VerifiedProof proof = genesisProof();
        assertEquals(NovaCircuit.TESTNET4, proof.getCircuit());
        assertEquals(404, proof.bundle().getSteps());
        assertEquals(5, proof.bundle().getK());
        NovaVerifier.checkReceipt(proof.bundle(), proof.receipt(), NovaCircuit.TESTNET4.getPinnedVerifierKey(5));

        NovaVerifier.VerifiedProof auth = NovaFixtures.proof("tn4_auth_100700_100900_k5.nht4", "tn4_auth_100700_100900_k5.receipt.json");
        NovaVerifier.checkReceipt(auth.bundle(), auth.receipt(), NovaCircuit.TESTNET4.getPinnedVerifierKey(5));
    }

    @Test
    public void receiptsThatDisagreeWithTheirBundleAreRejected() {
        NovaVerifier.VerifiedProof proof = genesisProof();
        String pin = NovaCircuit.TESTNET4.getPinnedVerifierKey(5);

        NovaReceipt otherBundle = NovaFixtures.receipt("tn4_auth_100700_100900_k5.receipt.json");
        assertThrows(NovaVerificationException.class, () -> NovaVerifier.checkReceipt(proof.bundle(), otherBundle, pin));

        NovaReceipt relabelled = copy(proof.receipt());
        relabelled.statement = NovaCircuit.MAINNET.getStatement();
        relabelled.network = null;
        assertThrows(NovaVerificationException.class, () -> NovaVerifier.checkReceipt(proof.bundle(), relabelled, pin));

        NovaReceipt otherKey = copy(proof.receipt());
        otherKey.vkSha256 = NovaCircuit.TESTNET4.getPinnedVerifierKey(10);
        assertThrows(NovaVerificationException.class, () -> NovaVerifier.checkReceipt(proof.bundle(), otherKey, pin));

        NovaReceipt longer = copy(proof.receipt());
        longer.end.height += 1;
        assertThrows(NovaVerificationException.class, () -> NovaVerifier.checkReceipt(proof.bundle(), longer, pin));

        NovaReceipt rejected = copy(proof.receipt());
        rejected.verified = false;
        assertThrows(NovaVerificationException.class, () -> NovaVerifier.checkReceipt(proof.bundle(), rejected, pin));

        byte[] relabelledBundle = proof.bundle().getBytes();
        System.arraycopy(NovaCircuit.MAINNET.getMagic(), 0, relabelledBundle, 0, 4);
        NovaBundle asMainnet = NovaBundle.parse(relabelledBundle);
        assertEquals(NovaCircuit.MAINNET, asMainnet.getCircuit());
        assertNull(NovaCircuit.MAINNET.getPinnedVerifierKey(asMainnet.getK()), "no mainnet key is pinned at k=5, so a relabelled bundle has no key to verify with");
    }

    @Test
    public void provenTipBelowTheLastCheckpointIsCarriedUpToIt() throws Exception {
        ChainAnchor pins = NovaFixtures.pins(CHAIN, 4031);
        NovaAnchor anchor = NovaAnchor.establish(genesisProof(), pins, CHAIN.getFirst(), NovaFixtures.source(CHAIN), CLOCK);

        assertTrue(anchor.isGenesisAnchored());
        assertEquals(2020, anchor.getProvenHeight());
        assertEquals(4031, anchor.getMaxHeight(), "the anchor sits at the higher of the proven tip and the last checkpoint");
        assertEquals(CHAIN.get(4031).getHash(), anchor.getHash(4031));
        assertEquals(CHAIN.get(2015).getHash(), anchor.getHash(2015));
        assertEquals(2, anchor.getAuditedCheckpoints(), "both pins lie in the fetched range from the tip's period start to the last pin");
        assertEquals(2015, anchor.getPinnedHeightAtOrAbove(100));
        assertEquals(4031, anchor.getPinnedHeightAtOrAbove(2016));

        HeaderValidator validator = anchor.newChainState();
        for(int height = 4032; height <= 4100; height++) {
            validator.add(CHAIN.get(height));
        }
        assertEquals(CHAIN.get(4100).getHash(), validator.getHash());
        assertEquals(new BigInteger(NovaFixtures.testnet4CoreRef().get(4100).chainwork(), 16), validator.getChainWork(), "exact chain work, as Core computes it");
    }

    @Test
    public void provenTipAboveTheLastCheckpointBecomesTheAnchor() throws Exception {
        ChainAnchor pins = NovaFixtures.pins(CHAIN, 2015);
        NovaAnchor anchor = NovaAnchor.establish(genesisProof(), pins, CHAIN.getFirst(), NovaFixtures.source(CHAIN), CLOCK);

        assertEquals(2020, anchor.getMaxHeight());
        assertEquals(CHAIN.get(2020).getHash(), anchor.getHash(2020));
        assertEquals(1, anchor.getAuditedCheckpoints());
        assertEquals(2020, anchor.getPinnedHeightAtOrAbove(2016), "heights between the last checkpoint and the proven tip link to the tip");
        assertEquals(2015, anchor.getPinnedHeightAtOrAbove(2015));

        HeaderValidator validator = anchor.newChainState();
        for(int height = 2021; height <= 4100; height++) {
            validator.add(CHAIN.get(height));
        }
        assertEquals(CHAIN.get(4100).getHash(), validator.getHash());

        HeaderValidator early = anchor.newChainState();
        BlockHeader next = CHAIN.get(2021);
        BlockHeader backdated = new BlockHeader(next.getVersion(), next.getPrevBlockHash(), next.getMerkleRoot(), null, ((NovaChainState)early).getMedianTimePast(),
                next.getDifficultyTarget(), next.getNonce());
        VerificationException e = assertThrows(VerificationException.class, () -> early.add(backdated));
        assertTrue(e.getMessage().contains("mtp"), "median time past is enforced from the first header above the anchor: " + e.getMessage());
    }

    @Test
    public void aServerOffTheProvenChainIsRejected() {
        List<BlockHeader> forked = new ArrayList<>(CHAIN);
        forked.set(2020, CHAIN.get(2019));
        NovaVerificationException e = assertThrows(NovaVerificationException.class,
                () -> NovaAnchor.establish(genesisProof(), NovaFixtures.pins(CHAIN, 2015), CHAIN.getFirst(), NovaFixtures.source(forked), CLOCK));
        assertTrue(e.getMessage().contains("link") || e.getMessage().contains("proven tip"), e.getMessage());

        List<BlockHeader> shortChain = CHAIN.subList(0, 2019);
        assertThrows(NovaVerificationException.class, () -> NovaAnchor.establish(genesisProof(), NovaFixtures.pins(CHAIN, 2015), CHAIN.getFirst(), NovaFixtures.source(shortChain), CLOCK));
    }

    @Test
    public void aCompiledCheckpointContradictingTheProofIsReported() {
        TreeMap<Integer, Sha256Hash> wrong = new TreeMap<>();
        wrong.put(2015, CHAIN.get(2014).getHash());
        NovaVerificationException e = assertThrows(NovaVerificationException.class,
                () -> NovaAnchor.establish(genesisProof(), NovaFixtures.pins(wrong), CHAIN.getFirst(), NovaFixtures.source(CHAIN), CLOCK));
        assertTrue(e.getMessage().contains("Compiled checkpoint at height 2015"), e.getMessage());
    }

    @Test
    public void anEndStateTheHeadersDoNotRebuildIsRejected() {
        NovaVerifier.VerifiedProof proof = genesisProof();
        NovaReceipt receipt = copy(proof.receipt());
        receipt.end.chainwork = "0x" + receipt.end.getChainWork().add(BigInteger.ONE).toString(16);
        NovaVerifier.VerifiedProof altered = new NovaVerifier.VerifiedProof(proof.bundle(), receipt, true);
        NovaVerificationException e = assertThrows(NovaVerificationException.class,
                () -> NovaAnchor.establish(altered, NovaFixtures.pins(CHAIN, 2015), CHAIN.getFirst(), NovaFixtures.source(CHAIN), CLOCK));
        assertTrue(e.getMessage().contains("not the proven end state"), e.getMessage());
    }

    @Test
    public void aProofClaimingGenesisFromAnotherStateIsRejected() {
        NovaVerifier.VerifiedProof proof = genesisProof();
        NovaReceipt receipt = copy(proof.receipt());
        receipt.checkpointStateSha256 = receipt.endStateSha256;
        NovaVerifier.VerifiedProof altered = new NovaVerifier.VerifiedProof(proof.bundle(), receipt, true);
        NovaVerificationException e = assertThrows(NovaVerificationException.class,
                () -> NovaAnchor.establish(altered, NovaFixtures.pins(CHAIN, 2015), CHAIN.getFirst(), NovaFixtures.source(CHAIN), CLOCK));
        assertTrue(e.getMessage().contains("not the consensus genesis state"), e.getMessage());
    }

    @Test
    public void chainedProofsMustContinueEachOther() {
        NovaVerifier.VerifiedProof genesis = genesisProof();
        NovaVerifier.VerifiedProof unrelated = NovaFixtures.proof("tn4_auth_100700_100900_k5.nht4", "tn4_auth_100700_100900_k5.receipt.json");
        NovaVerificationException e = assertThrows(NovaVerificationException.class,
                () -> NovaAnchor.establish(List.of(genesis, unrelated), NovaFixtures.pins(CHAIN, 2015), CHAIN.getFirst(), NovaFixtures.source(CHAIN), CLOCK));
        assertTrue(e.getMessage().contains("does not start from the state"), e.getMessage());
    }

    private static NovaReceipt copy(NovaReceipt receipt) {
        Gson gson = new Gson();
        return gson.fromJson(gson.toJson(receipt), NovaReceipt.class);
    }
}

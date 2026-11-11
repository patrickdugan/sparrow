package com.sparrowwallet.sparrow.net.nova;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Proof vectors are the {@code proof_tests} section of rustreexo's test_values/test_cases.json
 * (https://raw.githubusercontent.com/mit-dci/rustreexo/main/test_values/test_cases.json, repository
 * state b73cbac1f425f0e849faa279982ef4f5ec9f3754, MIT OR Apache-2.0), mirroring rustreexo's
 * {@code test_proof_verify}: target hashes are SHA-256 of the single byte {@code target_preimage},
 * {@code targets} are fixed 63-row positions, roots and proof hashes are plain hex (no byte reversal).
 *
 * <p>The leaf-hash inputs come from utreexod bip182/leafdata_test.go {@code TestLeafHash}
 * (github.com/utreexo/utreexod, f9704b580bd120ec2f2c28ab920660af3ae04dfb). utreexod pins no expected
 * leaf-hash digest there; the test recomputes the preimage independently, as utreexod's own test does,
 * and pins the version tag bytes from bip182/leafhash.go.
 */
class UtreexoProofTest {
    private static final HexFormat HEX = HexFormat.of();

    private static JsonArray cases() throws Exception {
        try (InputStream in = UtreexoProofTest.class.getResourceAsStream("utreexo_test_cases.json")) {
            assertNotNull(in, "utreexo_test_cases.json missing");
            try (Reader r = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                return JsonParser.parseReader(r).getAsJsonObject().getAsJsonArray("proof_tests");
            }
        }
    }

    private static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    private static List<byte[]> hexList(JsonArray a) {
        List<byte[]> out = new ArrayList<>();
        for (JsonElement e : a) out.add(HEX.parseHex(e.getAsString()));
        return out;
    }

    private static List<Long> longList(JsonArray a) {
        List<Long> out = new ArrayList<>();
        for (JsonElement e : a) out.add(e.getAsLong());
        return out;
    }

    private static List<byte[]> leafHashes(JsonObject c) throws Exception {
        List<byte[]> out = new ArrayList<>();
        for (JsonElement e : c.getAsJsonArray("target_preimages")) {
            out.add(sha256(new byte[]{(byte) e.getAsInt()}));
        }
        return out;
    }

    @Test
    void rustreexoProofVectors() throws Exception {
        JsonArray cases = cases();
        assertEquals(13, cases.size());
        int i = 0;
        for (JsonElement el : cases) {
            JsonObject c = el.getAsJsonObject();
            boolean actual = UtreexoProof.verify(leafHashes(c), longList(c.getAsJsonArray("targets")),
                    hexList(c.getAsJsonArray("proofhashes")), hexList(c.getAsJsonArray("roots")),
                    c.get("numleaves").getAsLong());
            assertEquals(c.get("expected").getAsBoolean(), actual, "proof_tests[" + i + "]");
            i++;
        }
    }

    @Test
    void mutatedProofHashIsRejected() throws Exception {
        int mutated = 0;
        for (JsonElement el : cases()) {
            JsonObject c = el.getAsJsonObject();
            if (!c.get("expected").getAsBoolean() || c.getAsJsonArray("proofhashes").isEmpty()) continue;
            List<byte[]> proof = hexList(c.getAsJsonArray("proofhashes"));
            for (int k = 0; k < proof.size(); k++) {
                List<byte[]> bad = new ArrayList<>(proof);
                byte[] flipped = proof.get(k).clone();
                flipped[7] ^= 0x01;
                bad.set(k, flipped);
                assertFalse(UtreexoProof.verify(leafHashes(c), longList(c.getAsJsonArray("targets")), bad,
                        hexList(c.getAsJsonArray("roots")), c.get("numleaves").getAsLong()));
                mutated++;
            }
            // wrong target leaf
            List<byte[]> badLeaves = leafHashes(c);
            badLeaves.get(0)[0] ^= 0x01;
            assertFalse(UtreexoProof.verify(badLeaves, longList(c.getAsJsonArray("targets")), proof,
                    hexList(c.getAsJsonArray("roots")), c.get("numleaves").getAsLong()));
            // truncated and padded proofs
            assertFalse(UtreexoProof.verify(leafHashes(c), longList(c.getAsJsonArray("targets")),
                    proof.subList(0, proof.size() - 1), hexList(c.getAsJsonArray("roots")),
                    c.get("numleaves").getAsLong()));
            List<byte[]> padded = new ArrayList<>(proof);
            padded.add(new byte[32]);
            assertFalse(UtreexoProof.verify(leafHashes(c), longList(c.getAsJsonArray("targets")), padded,
                    hexList(c.getAsJsonArray("roots")), c.get("numleaves").getAsLong()));
        }
        assertTrue(mutated > 0);
    }

    @Test
    void emptyAndGarbageInputReturnFalseWithoutThrowing() {
        byte[] h = new byte[32];
        List<byte[]> roots = List.of(h);
        assertFalse(UtreexoProof.verify(null, null, null, null, 0));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(), List.of(), roots, 8));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(0L), List.of(), List.of(), 8));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(0L), List.of(), roots, 0));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(0L), List.of(), roots, -1));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(0L), List.of(), roots, Long.MAX_VALUE));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(0L, 1L), List.of(), roots, 8));
        assertFalse(UtreexoProof.verify(List.of(new byte[5]), List.of(0L), List.of(h, h, h), roots, 8));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(0L), List.of(h, h, h), List.of(new byte[3]), 8));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(-1L), List.of(h, h, h), roots, 8));
        assertFalse(UtreexoProof.verify(List.of(h), List.of(1000L), List.of(h, h, h), roots, 8));
        assertFalse(UtreexoProof.verify(List.of(h, h), List.of(0L, 0L), List.of(h, h), roots, 8));
        assertFalse(UtreexoProof.verify(Arrays.asList(h, null), Arrays.asList(0L, null), List.of(), roots, 8));
        // no targets and no hashes: valid by rustreexo's rule
        assertTrue(UtreexoProof.verify(List.of(), List.of(), List.of(), roots, 8));
    }

    @Test
    void parentHashIsUntaggedSha512_256() throws Exception {
        // parent hash is SHA-512/256(left || right) over the leaf hashes of preimages 0 and 1
        byte[] left = sha256(new byte[]{0});
        byte[] right = sha256(new byte[]{1});
        MessageDigest md = MessageDigest.getInstance("SHA-512/256");
        md.update(left);
        md.update(right);
        assertArrayEquals(md.digest(), UtreexoProof.parentHash(left, right));
        assertThrows(IllegalArgumentException.class, () -> UtreexoProof.parentHash(new byte[31], right));
    }

    private static byte[] reversed(String displayHex) {
        byte[] b = HEX.parseHex(displayHex);
        for (int i = 0; i < b.length / 2; i++) {
            byte t = b[i];
            b[i] = b[b.length - 1 - i];
            b[b.length - 1 - i] = t;
        }
        return b;
    }

    private static byte[] referenceLeafHash(byte[] block, byte[] txid, int vout, int height, boolean cb,
                                            long amount, byte[] script) throws Exception {
        byte[] tag = MessageDigest.getInstance("SHA-512").digest("UtreexoV1".getBytes(StandardCharsets.US_ASCII));
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        o.write(tag);
        o.write(block);
        o.write(txid);
        o.write(java.nio.ByteBuffer.allocate(4).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(vout).array());
        o.write(java.nio.ByteBuffer.allocate(4).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                .putInt((height << 1) | (cb ? 1 : 0)).array());
        o.write(java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(amount).array());
        assertTrue(script.length < 0xfd);
        o.write(script.length);
        o.write(script);
        return MessageDigest.getInstance("SHA-512/256").digest(o.toByteArray());
    }

    @Test
    void leafHashMatchesBip182Construction() throws Exception {
        // bip182/leafhash.go UTREEXO_TAG_V1 = sha512("UtreexoV1"), first and last bytes
        byte[] tag = MessageDigest.getInstance("SHA-512").digest("UtreexoV1".getBytes(StandardCharsets.US_ASCII));
        assertEquals("5b832db8ca26c25be1c542d6cceddda8c145615cff5c35727fb3462610807e20"
                + "ae534dc3f64299199931772e03787d18156eb3151e0ed1b3098bdc8445861885", HEX.formatHex(tag));

        // utreexod TestLeafHash case 1: testnet3 tx 061bb0bf..., block 1600000
        byte[] block1 = reversed("00000000000172ff8a4e14441512072bacaf8d38b995a3fcd2f8435efc61717d");
        byte[] tx1 = reversed("061bb0bf3a1b9df13773da06bf92920394887a9c2b8b8772ac06be4e077df5eb");
        byte[] spk1 = HEX.parseHex("a914e8d74935cfa223f9750a32b18d609cba17a5c3fe87");
        assertArrayEquals(referenceLeafHash(block1, tx1, 10, 1599255, false, 200000L, spk1),
                UtreexoProof.leafHash(block1, tx1, 10, 1599255, false, 200000L, spk1));

        // case 2: mainnet coinbase fa201b65..., block 573123
        byte[] block2 = reversed("000000000000000000278eb9386b4e70b850a4ec21907af3a27f50330b7325aa");
        byte[] tx2 = reversed("fa201b650eef761f5701afbb610e4a211b86985da4745aec3ac0f4b7a8e2c8d2");
        byte[] spk2 = HEX.parseHex("76a9142cc2b87a28c8a097f48fcc1d468ced6e7d39958d88ac");
        assertArrayEquals(referenceLeafHash(block2, tx2, 0, 573123, true, 1315080370L, spk2),
                UtreexoProof.leafHash(block2, tx2, 0, 573123, true, 1315080370L, spk2));

        // coinbase flag and height shifts matter
        assertFalse(Arrays.equals(UtreexoProof.leafHash(block2, tx2, 0, 573123, true, 1315080370L, spk2),
                UtreexoProof.leafHash(block2, tx2, 0, 573123, false, 1315080370L, spk2)));

        // compact-size script prefix for a 300-byte script
        byte[] big = new byte[300];
        Arrays.fill(big, (byte) 0x51);
        byte[] tag2 = tag;
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag2);
        o.write(tag2);
        o.write(block1);
        o.write(tx1);
        o.write(new byte[]{1, 0, 0, 0, 2, 0, 0, 0});
        o.write(new byte[]{5, 0, 0, 0, 0, 0, 0, 0});
        o.write(new byte[]{(byte) 0xfd, 0x2c, 0x01});
        o.write(big);
        assertArrayEquals(MessageDigest.getInstance("SHA-512/256").digest(o.toByteArray()),
                UtreexoProof.leafHash(block1, tx1, 1, 1, false, 5L, big));
    }

    @Test
    void leafHashFeedsVerify() throws Exception {
        // Two-leaf accumulator built from real leaf hashes: root = parent(leaf0, leaf1)
        byte[] block = new byte[32];
        byte[] txA = new byte[32];
        byte[] txB = new byte[32];
        txA[0] = 1;
        txB[0] = 2;
        byte[] spk = HEX.parseHex("0014" + "11".repeat(20));
        byte[] l0 = UtreexoProof.leafHash(block, txA, 0, 100, false, 1000L, spk);
        byte[] l1 = UtreexoProof.leafHash(block, txB, 0, 100, false, 2000L, spk);
        byte[] root = UtreexoProof.parentHash(l0, l1);
        assertTrue(UtreexoProof.verify(List.of(l0), List.of(0L), List.of(l1), List.of(root), 2));
        assertTrue(UtreexoProof.verify(List.of(l1), List.of(1L), List.of(l0), List.of(root), 2));
        assertFalse(UtreexoProof.verify(List.of(l1), List.of(0L), List.of(l0), List.of(root), 2));
    }
}

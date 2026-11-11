package com.sparrowwallet.sparrow.net.nova;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeSet;

/**
 * Utreexo accumulator inclusion-proof verification, a port of rustreexo's {@code Proof::verify}
 * (mit-dci/rustreexo, src/proof/mod.rs and src/util/mod.rs; MIT OR Apache-2.0) plus the BIP-182
 * leaf hash from utreexod (bip182/leafhash.go, leafdata.go).
 *
 * <p>Position scheme: the forest is laid out row by row (row 0 = leaves, positions 0..2^rows-1; each
 * higher row follows). The parent of position {@code p} in a forest of {@code rows} rows is
 * {@code (p >> 1) | (1 << rows)} and the sibling is {@code p ^ 1}. Proof targets are given in
 * "fixed" coordinates, i.e. positions inside a 63-row forest, so they never change as the
 * accumulator grows; they are translated to the local forest of {@code treeRows(numLeaves)} rows
 * before use. Roots are listed tallest tree first (the order of {@code roots}), so computed roots,
 * which come out in ascending position order, are matched against {@code roots} back to front.
 *
 * <p>Node hash: SHA-512/256(left || right), untagged. Leaf hashes are supplied by the caller.
 */
public final class UtreexoProof {
    private static final int MAX_FOREST_ROWS = 63;
    private static final int HASH_LEN = 32;
    private static final String HASH_ALGORITHM = "SHA-512/256";

    // sha512("UtreexoV1"), BIP-182 UTREEXO_TAG_V1
    private static final byte[] TAG_V1 = sha512("UtreexoV1".getBytes(java.nio.charset.StandardCharsets.US_ASCII));

    private UtreexoProof() {
    }

    /**
     * Verifies an inclusion proof. Returns true iff every root computed from the targets and proof
     * hashes equals one of the given roots (matched in rustreexo's order). Malformed input returns
     * false and never throws. As in rustreexo, a proof with no targets, or an accumulator with no
     * roots or leaves, is valid only when there are no target hashes.
     *
     * @param targetHashes 32-byte leaf hashes of the proven elements, in the order of {@code targets}
     * @param targets      positions of the elements in fixed 63-row coordinates
     * @param proofHashes  sibling hashes in ascending position order
     * @param roots        accumulator roots, tallest tree first
     * @param numLeaves    number of leaves ever added to the accumulator
     */
    public static boolean verify(List<byte[]> targetHashes, List<Long> targets, List<byte[]> proofHashes,
                                 List<byte[]> roots, long numLeaves) {
        try {
            return verifyInternal(targetHashes, targets, proofHashes, roots, numLeaves);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean verifyInternal(List<byte[]> targetHashes, List<Long> targets, List<byte[]> proofHashes,
                                          List<byte[]> roots, long numLeaves) {
        if (targetHashes == null || targets == null || proofHashes == null || roots == null) {
            return false;
        }
        // Leaf counts of 2^62 and above are rejected so every local position fits a positive long.
        if (numLeaves < 0 || numLeaves > (1L << 62)) {
            return false;
        }
        if (targets.isEmpty() || roots.isEmpty() || numLeaves == 0) {
            return targetHashes.isEmpty();
        }
        if (targets.size() != targetHashes.size()) {
            return false;
        }
        for (byte[] h : targetHashes) {
            if (!isHash(h)) return false;
        }
        for (byte[] h : proofHashes) {
            if (!isHash(h)) return false;
        }
        for (byte[] h : roots) {
            if (!isHash(h)) return false;
        }

        List<byte[]> calculatedRoots = calculateRoots(targetHashes, targets, proofHashes, numLeaves);
        if (calculatedRoots == null) {
            return false;
        }

        int matched = 0;
        int next = 0;
        for (int i = roots.size() - 1; i >= 0; i--) {
            if (next < calculatedRoots.size() && Arrays.equals(calculatedRoots.get(next), roots.get(i))) {
                matched++;
                next++;
            }
        }
        return calculatedRoots.size() == matched;
    }

    /** rustreexo Proof::calculate_hashes, returning only the computed roots or null on error. */
    private static List<byte[]> calculateRoots(List<byte[]> targetHashes, List<Long> targets,
                                               List<byte[]> proofHashes, long numLeaves) {
        int totalRows = treeRows(numLeaves);
        long[] translated = translateToLocal(targets, totalRows);
        if (translated == null) {
            return null;
        }

        List<Long> proofPositions = getProofPositions(translated, numLeaves, totalRows);
        if (proofPositions.size() != proofHashes.size()) {
            return null;
        }

        List<Node> nodes = new ArrayList<>(translated.length + proofPositions.size());
        for (int i = 0; i < translated.length; i++) {
            nodes.add(new Node(translated[i], targetHashes.get(i)));
        }
        for (int i = 0; i < proofPositions.size(); i++) {
            nodes.add(new Node(proofPositions.get(i), proofHashes.get(i)));
        }
        nodes.sort((a, b) -> {
            int c = Long.compare(a.pos, b.pos);
            return c != 0 ? c : Arrays.compareUnsigned(a.hash, b.hash);
        });

        List<byte[]> calculatedRoots = new ArrayList<>();
        List<Node> computed = new ArrayList<>(nodes.size() * 2);
        int[] idx = new int[]{0, 0}; // computed index, provided index

        Node n;
        while ((n = getNext(computed, nodes, idx)) != null) {
            if (isRootPosition(n.pos, numLeaves, totalRows)) {
                calculatedRoots.add(n.hash);
                continue;
            }
            long sibling = n.pos | 1;
            Node sib = getNext(computed, nodes, idx);
            if (sib == null || sib.pos != sibling) {
                return null;
            }
            computed.add(new Node(parent(n.pos, totalRows), parentHash(n.hash, sib.hash)));
        }
        return calculatedRoots;
    }

    private static Node getNext(List<Node> computed, List<Node> provided, int[] idx) {
        Node c = idx[0] < computed.size() ? computed.get(idx[0]) : null;
        Node p = idx[1] < provided.size() ? provided.get(idx[1]) : null;
        if (c != null && p != null) {
            if (c.pos < p.pos) {
                idx[0]++;
                return c;
            }
            idx[1]++;
            return p;
        }
        if (c != null) {
            idx[0]++;
            return c;
        }
        if (p != null) {
            idx[1]++;
            return p;
        }
        return null;
    }

    /** rustreexo get_proof_positions: positions whose hashes the proof must carry, ascending. */
    private static List<Long> getProofPositions(long[] targets, long numLeaves, int forestRows) {
        TreeSet<Long> proofPositions = new TreeSet<>();
        java.util.HashSet<Long> seen = new java.util.HashSet<>();
        List<Long> computedPositions = new ArrayList<>();
        for (long t : targets) {
            computedPositions.add(t);
            seen.add(t);
        }
        for (int i = 0; i < computedPositions.size(); i++) {
            long pos = computedPositions.get(i);
            if (isRootPosition(pos, numLeaves, forestRows)) {
                continue;
            }
            long sibling = pos ^ 1;
            if (!seen.contains(sibling)) {
                proofPositions.add(sibling);
            } else {
                proofPositions.remove(pos);
            }
            long parent = parent(pos, forestRows);
            if (seen.add(parent)) {
                computedPositions.add(parent);
            }
        }
        return new ArrayList<>(proofPositions);
    }

    /**
     * rustreexo translate_to_local: rejects rows above the forest height. Row-0 positions pass through
     * unchanged, so a row-0 target past the last leaf is read as a local interior position (the
     * rustreexo vectors rely on this, e.g. targets [0, 9, 11] with 8 leaves).
     */
    private static long[] translateToLocal(List<Long> positions, int forestRows) {
        long[] out = new long[positions.size()];
        for (int i = 0; i < out.length; i++) {
            Long boxed = positions.get(i);
            if (boxed == null) return null;
            long pos = boxed;
            int row = detectRow(pos, MAX_FOREST_ROWS);
            if (row > forestRows) {
                return null;
            }
            long local;
            if (row == 0) {
                local = pos;
            } else {
                long offset = pos - startPositionAtRow(row, MAX_FOREST_ROWS);
                local = offset + startPositionAtRow(row, forestRows);
            }
            out[i] = local;
        }
        return out;
    }

    private static long startPositionAtRow(int row, int forestRows) {
        // (2 << forestRows) - (2 << (forestRows - row)), exact modulo 2^64 for forestRows up to 63
        return (2L << forestRows) - (2L << (forestRows - row));
    }

    private static int detectRow(long pos, int forestRows) {
        long marker = 1L << forestRows;
        int h = 0;
        while ((pos & marker) != 0) {
            marker >>>= 1;
            h++;
        }
        return h;
    }

    private static long parent(long pos, int forestRows) {
        return (pos >>> 1) | (1L << forestRows);
    }

    static int treeRows(long n) {
        if (n == 0) return 0;
        return 64 - Long.numberOfLeadingZeros(n - 1);
    }

    private static long rootPosition(long numLeaves, int row, int forestRows) {
        long mask = (2L << forestRows) - 1;
        long before = numLeaves & (mask << (row + 1));
        long shifted = (before >>> row) | (mask << (forestRows + 1 - row));
        return shifted & mask;
    }

    private static boolean isRootPosition(long position, long numLeaves, int forestRows) {
        int row = detectRow(position, forestRows);
        boolean rootPresent = (numLeaves & (1L << row)) != 0;
        return rootPresent && rootPosition(numLeaves, row, forestRows) == position;
    }

    private static boolean isHash(byte[] h) {
        return h != null && h.length == HASH_LEN;
    }

    private record Node(long pos, byte[] hash) {
    }

    /** SHA-512/256(left || right), the untagged utreexo node hash. */
    public static byte[] parentHash(byte[] left, byte[] right) {
        if (!isHash(left) || !isHash(right)) {
            throw new IllegalArgumentException("Utreexo node hashes must be 32 bytes");
        }
        MessageDigest md = digest();
        md.update(left);
        md.update(right);
        return md.digest();
    }

    /**
     * BIP-182 / utreexod leaf hash: SHA-512/256(SHA512("UtreexoV1") || SHA512("UtreexoV1") || LeafData),
     * LeafData = blockhash(32) | txid(32) | vout(4 LE) | ((height << 1) | coinbase)(4 LE) | amount(8 LE)
     * | compact-size length | scriptPubKey. {@code blockHash} and {@code txid} are the raw 32 bytes in
     * Bitcoin's internal (wire) order, i.e. the reverse of the usual displayed hex.
     */
    public static byte[] leafHash(byte[] blockHash, byte[] txid, int vout, int height, boolean coinbase,
                                  long amount, byte[] scriptPubKey) {
        if (!isHash(blockHash) || !isHash(txid)) {
            throw new IllegalArgumentException("Block hash and txid must be 32 bytes");
        }
        if (scriptPubKey == null) {
            throw new IllegalArgumentException("scriptPubKey required");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(128 + 85 + scriptPubKey.length);
        out.writeBytes(TAG_V1);
        out.writeBytes(TAG_V1);
        out.writeBytes(blockHash);
        out.writeBytes(txid);
        writeLE(out, vout & 0xffffffffL, 4);
        writeLE(out, ((height << 1) | (coinbase ? 1 : 0)) & 0xffffffffL, 4);
        writeLE(out, amount, 8);
        writeCompactSize(out, scriptPubKey.length);
        out.writeBytes(scriptPubKey);
        return digest().digest(out.toByteArray());
    }

    private static void writeLE(ByteArrayOutputStream out, long value, int bytes) {
        for (int i = 0; i < bytes; i++) {
            out.write((int) (value >>> (8 * i)) & 0xff);
        }
    }

    private static void writeCompactSize(ByteArrayOutputStream out, long v) {
        if (v < 0xfd) {
            out.write((int) v);
        } else if (v <= 0xffff) {
            out.write(0xfd);
            writeLE(out, v, 2);
        } else {
            out.write(0xfe);
            writeLE(out, v, 4);
        }
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance(HASH_ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(HASH_ALGORITHM + " unavailable", e);
        }
    }

    private static byte[] sha512(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 unavailable", e);
        }
    }
}

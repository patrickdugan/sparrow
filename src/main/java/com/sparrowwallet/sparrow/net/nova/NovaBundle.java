package com.sparrowwallet.sparrow.net.nova;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * An NHC1 (mainnet) or NHT4 (testnet4) header-chain proof bundle, as written by btc-header-fold pack:
 * magic | steps u32 LE | k u32 LE | z0 (17 x 32 byte field representations) | Spartan-compressed Nova proof.
 * The bounds mirror the Rust unpack, so a bundle this class accepts is one the verifier will at least decode.
 */
public final class NovaBundle {
    public static final int MAX_BUNDLE_BYTES = 1 << 20;
    public static final int MAX_K = 64;
    private static final int HEADER_BYTES = 12;
    private static final int Z0_BYTES = NovaChainState.ARITY * 32;

    private final byte[] bytes;
    private final NovaCircuit circuit;
    private final int steps;
    private final int k;

    private NovaBundle(byte[] bytes, NovaCircuit circuit, int steps, int k) {
        this.bytes = bytes;
        this.circuit = circuit;
        this.steps = steps;
        this.k = k;
    }

    public static NovaBundle read(Path path) throws IOException {
        if(Files.size(path) > MAX_BUNDLE_BYTES) {
            throw new IllegalArgumentException("Not an NHC1/NHT4 bundle: " + path + " is larger than " + MAX_BUNDLE_BYTES + " bytes");
        }

        return parse(Files.readAllBytes(path));
    }

    public static NovaBundle parse(byte[] bytes) {
        if(bytes.length > MAX_BUNDLE_BYTES || bytes.length < HEADER_BYTES + Z0_BYTES) {
            throw new IllegalArgumentException("Not an NHC1/NHT4 bundle: " + bytes.length + " bytes");
        }

        NovaCircuit circuit = NovaCircuit.forMagic(Arrays.copyOfRange(bytes, 0, 4));
        if(circuit == null) {
            throw new IllegalArgumentException("Not an NHC1/NHT4 bundle: unknown magic");
        }

        long steps = u32(bytes, 4);
        long k = u32(bytes, 8);
        if(steps == 0 || k == 0 || k > MAX_K || steps > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Bundle step count or fold width out of range: steps " + steps + ", k " + k);
        }

        return new NovaBundle(bytes.clone(), circuit, (int)steps, (int)k);
    }

    private static long u32(byte[] bytes, int offset) {
        return (bytes[offset] & 0xffL) | (bytes[offset + 1] & 0xffL) << 8 | (bytes[offset + 2] & 0xffL) << 16 | (bytes[offset + 3] & 0xffL) << 24;
    }

    public NovaCircuit getCircuit() {
        return circuit;
    }

    public int getSteps() {
        return steps;
    }

    public int getK() {
        return k;
    }

    /** The number of headers the proof folds: steps x k. */
    public long getHeaderCount() {
        return (long)steps * k;
    }

    public byte[] getZ0() {
        return Arrays.copyOfRange(bytes, HEADER_BYTES, HEADER_BYTES + Z0_BYTES);
    }

    public byte[] getProof() {
        return Arrays.copyOfRange(bytes, HEADER_BYTES + Z0_BYTES, bytes.length);
    }

    public byte[] getBytes() {
        return bytes.clone();
    }

    /** SHA-256 of the starting state, which a receipt reports as checkpoint_state_sha256. */
    public String getZ0Sha256() {
        return NovaChainState.hex(NovaChainState.sha256(getZ0()));
    }

    /** SHA-256 of the compressed proof, which a receipt reports as proof_sha256. */
    public String getProofSha256() {
        return NovaChainState.hex(NovaChainState.sha256(getProof()));
    }

    public String getBundleSha256() {
        return NovaChainState.hex(NovaChainState.sha256(bytes));
    }
}

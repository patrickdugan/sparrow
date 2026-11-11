package com.sparrowwallet.sparrow.net.nova;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
import com.google.gson.annotations.SerializedName;
import com.sparrowwallet.drongo.protocol.Sha256Hash;

import java.math.BigInteger;

/**
 * The typed receipt btc-header-fold verify-bundle prints for an accepted proof (statement btc_header_chain_v1 or btc_header_chain_testnet4_v1).
 * Its checkpoint and end blocks are decoded from the proof's public inputs and outputs; the hashes bind it to the bundle, the verifier key and the
 * full 17-element start and end states.
 */
public class NovaReceipt {
    public String statement;
    public String network;          //absent on mainnet receipts
    public String verifier;
    @SerializedName("vk_sha256")
    public String vkSha256;
    @SerializedName("proof_sha256")
    public String proofSha256;
    @SerializedName("checkpoint_state_sha256")
    public String checkpointStateSha256;
    @SerializedName("end_state_sha256")
    public String endStateSha256;
    public Point checkpoint;
    public Point end;
    public long headers;
    @SerializedName("verify_seconds")
    public double verifySeconds;
    public boolean verified;
    public String error;

    public static class Point {
        public int height;
        @SerializedName("tip_hash")
        public String tipHash;
        public String chainwork;

        public Sha256Hash getTipHash() {
            return Sha256Hash.wrap(tipHash);
        }

        public BigInteger getChainWork() {
            if(chainwork == null || !chainwork.startsWith("0x")) {
                throw new IllegalArgumentException("Receipt chain work is not 0x-prefixed hex: " + chainwork);
            }

            return new BigInteger(chainwork.substring(2), 16);
        }
    }

    /** Parses the last line of the verifier's output that is a JSON object. */
    public static NovaReceipt parse(String output) {
        String json = null;
        for(String line : output.split("\\R")) {
            String trimmed = line.trim();
            if(trimmed.startsWith("{") && trimmed.endsWith("}")) {
                json = trimmed;
            }
        }

        if(json == null) {
            throw new IllegalArgumentException("Verifier printed no receipt");
        }

        try {
            NovaReceipt receipt = new Gson().fromJson(json, NovaReceipt.class);
            if(receipt == null || receipt.statement == null) {
                throw new IllegalArgumentException("Verifier receipt has no statement");
            }

            return receipt;
        } catch(JsonParseException e) {
            throw new IllegalArgumentException("Verifier receipt is not valid JSON: " + e.getMessage(), e);
        }
    }

    @Override
    public String toString() {
        return statement + " " + (checkpoint == null ? "?" : checkpoint.height) + " -> " + (end == null ? "?" : end.height + " " + end.tipHash)
                + (verified ? " verified" : " rejected" + (error == null ? "" : ": " + error));
    }
}

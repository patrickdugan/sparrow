package com.sparrowwallet.sparrow.net.nova;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.protocol.Sha256Hash;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.function.IntFunction;

/**
 * Cross-references a Nova-verified header chain with a Utreexo node - Floresta or utreexod, both of which answer Bitcoin Core's chain RPCs - as a
 * third view of the chain beside the proof and the Electrum server: the proof says which chain carries the proven work, the Electrum server serves
 * the wallet's history and inclusion proofs against it, and a Utreexo node validates every block's transactions against its UTXO accumulator.
 * <p>
 * What is compared: the node's block hash at the proven tip, and at the highest height both the node and the verified header store have reached.
 * The node's accumulator roots are read where it reports them (utreexod's getutreexoroots for a given block, with the leaf count; Floresta's getroots
 * for its current tip), and a root count that is not the number of set bits in the leaf count is a malformed accumulator. Where the node can prove
 * wallet outputs unspent (utreexod's proveutxochaintipinclusion), verifyInclusion checks the proof against those roots, with the leaf hashes computed
 * here from the wallet's own view of each output, including the Nova-verified hash of the block that created it.
 * <p>
 * The roots themselves are not committed to by any header, so a Utreexo node is a witness rather than a proof: a disagreement is reported, an
 * agreement raises what it would cost to deceive the wallet without removing the trust in the node's accumulator.
 */
public final class UtreexoCrossCheck {
    /** One JSON-RPC call: the result element, or an exception carrying the node's error. */
    @FunctionalInterface
    public interface Rpc {
        JsonElement call(String method, JsonArray params) throws Exception;
    }

    public static class RpcException extends Exception {
        private final int code;

        public RpcException(int code, String message) {
            super(message);
            this.code = code;
        }

        public boolean isMethodNotFound() {
            return code == -32601;
        }
    }

    public record Roots(String blockHash, Long numLeaves, List<String> roots, String method) {
        public boolean isWellFormed() {
            return numLeaves == null || Long.bitCount(numLeaves) == roots.size();
        }
    }

    public static final class Result {
        public int nodeHeight;
        public String nodeBestHash;
        public Boolean provenTipAgrees;     //null where the node has not reached the proven tip
        public Integer comparedHeight;
        public Boolean verifiedTipAgrees;   //null where there was no common height above the proven tip to compare
        public Roots roots;
        public final List<String> notes = new ArrayList<>();

        public boolean isConsistent() {
            return !Boolean.FALSE.equals(provenTipAgrees) && !Boolean.FALSE.equals(verifiedTipAgrees) && (roots == null || roots.isWellFormed());
        }

        @Override
        public String toString() {
            return "node at height " + nodeHeight + " (" + nodeBestHash + "); proven tip " + describe(provenTipAgrees) + "; verified tip"
                    + (comparedHeight == null ? " not compared" : " at " + comparedHeight + " " + describe(verifiedTipAgrees))
                    + (roots == null ? "; no accumulator roots" : "; " + roots.roots().size() + " accumulator roots via " + roots.method()
                    + (roots.numLeaves() == null ? "" : " over " + roots.numLeaves() + " leaves") + (roots.isWellFormed() ? "" : " (MALFORMED)"))
                    + (notes.isEmpty() ? "" : "; " + String.join("; ", notes));
        }

        private static String describe(Boolean agrees) {
            return agrees == null ? "not reached by the node" : agrees ? "agrees" : "DISAGREES";
        }
    }

    /** The wallet's view of one unspent output, from which its BIP-182 leaf hash is computed. */
    public record UtxoLeaf(Sha256Hash blockHash, Sha256Hash txid, int vout, int height, boolean coinbase, long amount, byte[] scriptPubKey) {
        public byte[] leafHash() {
            return UtreexoProof.leafHash(blockHash.getReversedBytes(), txid.getReversedBytes(), vout, height, coinbase, amount, scriptPubKey);
        }
    }

    private final Rpc rpc;

    public UtreexoCrossCheck(Rpc rpc) {
        this.rpc = rpc;
    }

    /**
     * A client for the node's JSON-RPC endpoint, as http://[user:password@]host:port; Floresta needs no credentials, utreexod takes its rpcuser.
     */
    public static UtreexoCrossCheck forUrl(String url) {
        URI uri = URI.create(url);
        String auth = uri.getUserInfo();
        URI endpoint = URI.create(uri.getScheme() + "://" + uri.getHost() + (uri.getPort() > 0 ? ":" + uri.getPort() : "") + (uri.getPath() == null || uri.getPath().isEmpty() ? "/" : uri.getPath()));
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

        return new UtreexoCrossCheck((method, params) -> {
            JsonObject request = new JsonObject();
            request.addProperty("jsonrpc", "1.0");
            request.addProperty("id", "sparrow-nova");
            request.addProperty("method", method);
            request.add("params", params);
            HttpRequest.Builder builder = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(30)).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(request.toString(), StandardCharsets.UTF_8));
            if(auth != null) {
                builder.header("Authorization", "Basic " + Base64.getEncoder().encodeToString(auth.getBytes(StandardCharsets.UTF_8)));
            }

            HttpResponse<String> response = client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            JsonObject body;
            try {
                body = JsonParser.parseString(response.body()).getAsJsonObject();
            } catch(RuntimeException e) {
                throw new RpcException(response.statusCode(), "HTTP " + response.statusCode() + " from the Utreexo node");
            }
            JsonElement error = body.get("error");
            if(error != null && !error.isJsonNull()) {
                JsonObject errorObject = error.isJsonObject() ? error.getAsJsonObject() : new JsonObject();
                int code = errorObject.has("code") ? errorObject.get("code").getAsInt() : response.statusCode();
                String message = errorObject.has("message") ? errorObject.get("message").getAsString() : error.toString();
                throw new RpcException(code, message);
            }

            return body.get("result");
        });
    }

    /**
     * Compares the node's chain with the proven tip and with the verified store, whose hash at a height verifiedHashAt gives (null where it holds none).
     */
    public Result crossCheck(int provenHeight, Sha256Hash provenHash, int verifiedTipHeight, IntFunction<Sha256Hash> verifiedHashAt) throws Exception {
        Result result = new Result();
        result.nodeHeight = rpc.call("getblockcount", new JsonArray()).getAsInt();
        result.nodeBestHash = rpc.call("getbestblockhash", new JsonArray()).getAsString();

        if(result.nodeHeight >= provenHeight) {
            result.provenTipAgrees = provenHash.equals(getBlockHash(provenHeight));
        } else {
            result.notes.add("node is at height " + result.nodeHeight + ", below the proven tip at " + provenHeight);
        }

        int common = Math.min(result.nodeHeight, verifiedTipHeight);
        Sha256Hash verifiedHash = common > provenHeight ? verifiedHashAt.apply(common) : null;
        String rootsBlock = result.nodeBestHash;
        if(verifiedHash != null) {
            result.comparedHeight = common;
            Sha256Hash nodeHash = getBlockHash(common);
            result.verifiedTipAgrees = verifiedHash.equals(nodeHash);
            rootsBlock = nodeHash.toString();
        }

        result.roots = getRoots(rootsBlock);
        if(result.roots == null) {
            result.notes.add("node reports no accumulator roots");
        }

        return result;
    }

    private Sha256Hash getBlockHash(int height) throws Exception {
        JsonArray params = new JsonArray();
        params.add(height);
        return Sha256Hash.wrap(rpc.call("getblockhash", params).getAsString());
    }

    /**
     * The accumulator roots at the given block from utreexod, or at the node's current tip from Floresta, or null where the node reports neither.
     */
    public Roots getRoots(String blockHash) throws Exception {
        try {
            JsonArray params = new JsonArray();
            params.add(blockHash);
            JsonObject roots = rpc.call("getutreexoroots", params).getAsJsonObject();
            return new Roots(blockHash, roots.get("numleaves").getAsLong(), strings(roots.getAsJsonArray("roots")), "getutreexoroots");
        } catch(RpcException e) {
            if(!e.isMethodNotFound()) {
                throw e;
            }
        }

        try {
            JsonElement roots = rpc.call("getroots", new JsonArray());
            return new Roots(null, null, strings(roots.getAsJsonArray()), "getroots");
        } catch(RpcException e) {
            if(e.isMethodNotFound()) {
                return null;
            }
            throw e;
        }
    }

    /**
     * Asks the node to prove the given outputs unspent at its tip (utreexod's proveutxochaintipinclusion) and verifies the proof here: the block it was
     * proven at must be one the wallet verified (verifiedHashAt, by the height the node reports for it), the proven leaf hashes must be the ones
     * computed from the wallet's own view of the outputs, and the proof must reconstruct the node's roots at that block.
     */
    public boolean verifyInclusion(List<UtxoLeaf> leaves, IntFunction<Sha256Hash> verifiedHashAt) throws Exception {
        JsonArray txids = new JsonArray();
        JsonArray vouts = new JsonArray();
        for(UtxoLeaf leaf : leaves) {
            txids.add(leaf.txid().toString());
            vouts.add(leaf.vout());
        }
        JsonArray params = new JsonArray();
        params.add(txids);
        params.add(vouts);
        params.add(1);
        JsonObject proof = rpc.call("proveutxochaintipinclusion", params).getAsJsonObject();

        String provedAt = proof.get("provedathash").getAsString();
        JsonArray headerParams = new JsonArray();
        headerParams.add(provedAt);
        int provedAtHeight = rpc.call("getblockheader", headerParams).getAsJsonObject().get("height").getAsInt();
        Sha256Hash verified = verifiedHashAt.apply(provedAtHeight);
        if(verified == null || !verified.toString().equals(provedAt)) {
            return false;
        }

        List<byte[]> expectedLeaves = leaves.stream().map(UtxoLeaf::leafHash).toList();
        List<byte[]> provenLeaves = bytes(proof.getAsJsonArray("hashesproven"));
        if(provenLeaves.size() != expectedLeaves.size()) {
            return false;
        }
        for(int i = 0; i < expectedLeaves.size(); i++) {
            if(!java.util.Arrays.equals(expectedLeaves.get(i), provenLeaves.get(i))) {
                return false;
            }
        }

        Roots roots = getRoots(provedAt);
        if(roots == null || roots.numLeaves() == null || !roots.isWellFormed()) {
            return false;
        }
        List<Long> targets = new ArrayList<>();
        for(JsonElement target : proof.getAsJsonArray("prooftargets")) {
            targets.add(target.getAsLong());
        }

        return UtreexoProof.verify(expectedLeaves, targets, bytes(proof.getAsJsonArray("proofhashes")), roots.roots().stream().map(Utils::hexToBytes).toList(), roots.numLeaves());
    }

    private static List<String> strings(JsonArray array) {
        List<String> strings = new ArrayList<>();
        for(JsonElement element : array) {
            strings.add(element.getAsString());
        }
        return strings;
    }

    private static List<byte[]> bytes(JsonArray array) {
        return strings(array).stream().map(Utils::hexToBytes).toList();
    }
}

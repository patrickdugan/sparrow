package com.sparrowwallet.sparrow.net.nova;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.protocol.BlockHeader;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The cross-check against a Utreexo node answering as Floresta and utreexod do, with the node simulated over the fixture chain. The inclusion proof
 * case serves one of rustreexo's proof vectors as the node's accumulator, which exercises the plumbing; it does not establish that a live utreexod
 * encodes its hashes this way.
 */
public class UtreexoCrossCheckTest {
    private static final List<BlockHeader> CHAIN = NovaFixtures.testnet4Headers();

    private static UtreexoCrossCheck node(int height, Map<String, Function<JsonArray, JsonElement>> extra, List<BlockHeader> chain) {
        return new UtreexoCrossCheck((method, params) -> {
            switch(method) {
                case "getblockcount" -> {
                    return new JsonPrimitive(height);
                }
                case "getbestblockhash" -> {
                    return new JsonPrimitive(chain.get(height).getHash().toString());
                }
                case "getblockhash" -> {
                    return new JsonPrimitive(chain.get(params.get(0).getAsInt()).getHash().toString());
                }
                default -> {
                    Function<JsonArray, JsonElement> handler = extra.get(method);
                    if(handler == null) {
                        throw new UtreexoCrossCheck.RpcException(-32601, "Method not found");
                    }
                    return handler.apply(params);
                }
            }
        });
    }

    private static Sha256Hash verifiedHashAt(int height) {
        return height <= 4100 ? CHAIN.get(height).getHash() : null;
    }

    @Test
    public void florestaStyleNodeAgreeing() throws Exception {
        Map<String, Function<JsonArray, JsonElement>> floresta = Map.of("getroots", params -> {
            JsonArray roots = new JsonArray();
            roots.add("aa".repeat(32));
            roots.add("bb".repeat(32));
            return roots;
        });
        UtreexoCrossCheck.Result result = node(4100, floresta, CHAIN).crossCheck(2020, CHAIN.get(2020).getHash(), 4050, UtreexoCrossCheckTest::verifiedHashAt);

        assertEquals(Boolean.TRUE, result.provenTipAgrees);
        assertEquals(4050, result.comparedHeight);
        assertEquals(Boolean.TRUE, result.verifiedTipAgrees);
        assertEquals("getroots", result.roots.method());
        assertEquals(2, result.roots.roots().size());
        assertTrue(result.isConsistent(), result.toString());
    }

    @Test
    public void aNodeOnAnotherChainDisagrees() throws Exception {
        List<BlockHeader> other = new ArrayList<>(CHAIN);
        other.set(4050, CHAIN.get(4049));
        UtreexoCrossCheck.Result result = node(4100, Map.of(), other).crossCheck(2020, CHAIN.get(2020).getHash(), 4050, UtreexoCrossCheckTest::verifiedHashAt);
        assertEquals(Boolean.TRUE, result.provenTipAgrees);
        assertEquals(Boolean.FALSE, result.verifiedTipAgrees);
        assertFalse(result.isConsistent());
        assertNull(result.roots);

        UtreexoCrossCheck.Result offProof = node(4100, Map.of(), other).crossCheck(4050, CHAIN.get(4050).getHash(), 4050, UtreexoCrossCheckTest::verifiedHashAt);
        assertEquals(Boolean.FALSE, offProof.provenTipAgrees);
    }

    @Test
    public void aNodeBehindTheProofIsNotADisagreement() throws Exception {
        UtreexoCrossCheck.Result result = node(1000, Map.of(), CHAIN).crossCheck(2020, CHAIN.get(2020).getHash(), 4050, UtreexoCrossCheckTest::verifiedHashAt);
        assertNull(result.provenTipAgrees);
        assertNull(result.comparedHeight);
        assertTrue(result.isConsistent());
    }

    @Test
    public void malformedUtreexodRootsAreFlagged() throws Exception {
        Map<String, Function<JsonArray, JsonElement>> utreexod = Map.of("getutreexoroots", params -> {
            JsonObject roots = new JsonObject();
            JsonArray hashes = new JsonArray();
            hashes.add("cc".repeat(32));
            roots.add("roots", hashes);
            roots.addProperty("numleaves", 3);      //3 leaves make two trees, so two roots
            return roots;
        });
        UtreexoCrossCheck.Result result = node(4100, utreexod, CHAIN).crossCheck(2020, CHAIN.get(2020).getHash(), 4100, UtreexoCrossCheckTest::verifiedHashAt);
        assertEquals("getutreexoroots", result.roots.method());
        assertEquals(CHAIN.get(4100).getHash().toString(), result.roots.blockHash(), "roots are read at the compared block");
        assertFalse(result.roots.isWellFormed());
        assertFalse(result.isConsistent());
    }

    @Test
    public void inclusionProofIsVerifiedAgainstTheNodeRootsAndLocalLeafHashes() throws Exception {
        //A one-leaf accumulator whose single root is the leaf itself: the proof has no sibling hashes
        UtreexoCrossCheck.UtxoLeaf leaf = new UtreexoCrossCheck.UtxoLeaf(CHAIN.get(4000).getHash(), Sha256Hash.wrap("11".repeat(32)), 0, 4000, false, 5000, Utils.hexToBytes("0014" + "22".repeat(20)));
        String leafHex = HexFormat.of().formatHex(leaf.leafHash());
        String provedAt = CHAIN.get(4100).getHash().toString();

        Map<String, Function<JsonArray, JsonElement>> utreexod = Map.of(
                "proveutxochaintipinclusion", params -> JsonParser.parseString("{\"provedathash\":\"" + provedAt + "\",\"proofhashes\":[],\"prooftargets\":[0],\"hashesproven\":[\"" + leafHex + "\"]}"),
                "getblockheader", params -> JsonParser.parseString("{\"height\":4100}"),
                "getutreexoroots", params -> JsonParser.parseString("{\"roots\":[\"" + leafHex + "\"],\"numleaves\":1}"));
        assertTrue(node(4100, utreexod, CHAIN).verifyInclusion(List.of(leaf), UtreexoCrossCheckTest::verifiedHashAt));

        //The node proving a different output than the wallet holds
        UtreexoCrossCheck.UtxoLeaf otherAmount = new UtreexoCrossCheck.UtxoLeaf(leaf.blockHash(), leaf.txid(), 0, 4000, false, 5001, leaf.scriptPubKey());
        assertFalse(node(4100, utreexod, CHAIN).verifyInclusion(List.of(otherAmount), UtreexoCrossCheckTest::verifiedHashAt));

        //Proven at a block the wallet has not verified
        assertFalse(node(4100, utreexod, CHAIN).verifyInclusion(List.of(leaf), height -> null));
    }
}

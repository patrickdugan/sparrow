package com.sparrowwallet.sparrow.net.nova;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.protocol.BlockHeader;
import com.sparrowwallet.drongo.protocol.MerkleBranch;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.sparrow.net.ChainAnchor;
import com.sparrowwallet.sparrow.net.HeaderValidator;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Nova light mode end to end against real components: the btc-header-fold verifier binary (-PnovaVerifier=PATH, from nova-header-chain in
 * patrickdugan/zk-rusto-no-bitcoino) and a live testnet4 Electrum server (-PnovaServer=host:port, TLS; mempool.space:40002 by default).
 * Run with ./gradlew verifyNova -PnovaVerifier=...; the verifier key is exported once into build/nova-cache.
 */
@Tag("nova-live")
public class NovaLiveTest {
    private static final Path CACHE = Path.of(System.getProperty("user.dir"), "build", "nova-cache");

    private static NovaVerifier verifier() {
        String binary = System.getProperty(NovaLightMode.VERIFIER_PROPERTY);
        assumeTrue(binary != null && Files.isRegularFile(Path.of(binary)), "needs -PnovaVerifier=PATH to btc-header-fold");
        return new NovaVerifier(Path.of(binary), CACHE);
    }

    @Test
    public void verifierAcceptsTheFixtureAndRejectsTampering() throws Exception {
        NovaVerifier verifier = verifier();
        NovaBundle bundle = NovaBundle.parse(NovaFixtures.bytes("tn4_genesis_0_2020_k5.nht4"));
        clearReceipts();

        NovaVerifier.VerifiedProof proof = verifier.verify(bundle);
        assertFalse(proof.fromCache());
        NovaReceipt expected = NovaFixtures.receipt("tn4_genesis_0_2020_k5.receipt.json");
        assertEquals(expected.endStateSha256, proof.receipt().endStateSha256);
        assertEquals(expected.end.tipHash, proof.receipt().end.tipHash);
        assertEquals(expected.proofSha256, proof.receipt().proofSha256);
        System.out.println("Verified " + proof.receipt() + " in " + proof.receipt().verifySeconds + " s (verifier time, excluding key load)");

        assertTrue(verifier.verify(bundle).fromCache(), "the second verification of the same bundle is served from the receipt cache");

        byte[] tampered = bundle.getBytes();
        tampered[tampered.length - 100] ^= 1;
        NovaVerificationException e = assertThrows(NovaVerificationException.class, () -> verifier.verify(NovaBundle.parse(tampered)));
        System.out.println("Tampered proof: " + e.getMessage());

        byte[] otherStart = bundle.getBytes();
        otherStart[12] ^= 1;    //the height element of z0
        e = assertThrows(NovaVerificationException.class, () -> verifier.verify(NovaBundle.parse(otherStart)));
        System.out.println("Altered starting state: " + e.getMessage());
    }

    @Test
    public void bundledProofAnchorsALiveTestnet4Server() throws Exception {
        NovaVerifier verifier = verifier();
        byte[] bundled;
        try(InputStream inputStream = NovaLightMode.class.getResourceAsStream("testnet4.nht4")) {
            assertNotNull(inputStream, "the testnet4 proof is bundled");
            bundled = inputStream.readAllBytes();
        }

        long start = System.currentTimeMillis();
        NovaVerifier.VerifiedProof proof = verifier.verify(NovaBundle.parse(bundled));
        System.out.println("Bundled proof " + (proof.fromCache() ? "from the receipt cache" : "verified") + " in " + (System.currentTimeMillis() - start) / 1000 + " s: " + proof.receipt());
        assertEquals(158970, proof.receipt().end.height);

        String server = System.getProperty("sparrow.nova.server", "mempool.space:40002");
        try(ElectrumClient electrum = new ElectrumClient(server)) {
            NovaAnchor.HeaderSource source = electrum::headers;
            ChainAnchor compiled = ChainAnchor.of(Network.TESTNET4.getHeaderCheckpoints());
            start = System.currentTimeMillis();
            NovaAnchor anchor = NovaAnchor.establish(proof, compiled, Network.TESTNET4.getGenesisHeader(), source, () -> System.currentTimeMillis() / 1000);
            System.out.println("Anchor established in " + (System.currentTimeMillis() - start) + " ms: " + anchor.describe());
            anchor.getFindings().forEach(finding -> System.out.println("  " + finding));
            assertTrue(anchor.isGenesisAnchored());
            assertEquals(Math.max(158970, compiled.getMaxHeight()), anchor.getMaxHeight());
            assertTrue(anchor.getAuditedCheckpoints() >= 1, "the last compiled testnet4 checkpoint is audited against the proof");

            //Everything above the anchor under the full testnet4 rules, to the server's tip
            JsonObject tip = electrum.call("blockchain.headers.subscribe", new JsonArray()).getAsJsonObject();
            int tipHeight = tip.get("height").getAsInt();
            HeaderValidator validator = anchor.newChainState();
            start = System.currentTimeMillis();
            int minDifficulty = 0;
            for(int height = anchor.getMaxHeight() + 1; height <= tipHeight; height += NovaAnchor.MAX_CHUNK) {
                int count = Math.min(NovaAnchor.MAX_CHUNK, tipHeight - height + 1);
                for(BlockHeader header : electrum.headers(height, count)) {
                    validator.add(header);
                    if(header.getDifficultyTarget() == NovaChainState.POW_LIMIT_BITS) {
                        minDifficulty++;
                    }
                }
            }
            BlockHeader tipHeader = new BlockHeader(Utils.hexToBytes(tip.get("hex").getAsString()));
            assertEquals(tipHeight, validator.getHeight());
            assertEquals(tipHeader.getHash(), validator.getHash());
            System.out.println("Validated " + (tipHeight - anchor.getMaxHeight()) + " headers above the anchor under full testnet4 rules in "
                    + (System.currentTimeMillis() - start) + " ms (" + minDifficulty + " min-difficulty), tip " + tipHeight + " " + validator.getHash()
                    + ", chain work 0x" + validator.getChainWork().toString(16));

            //A transaction in the tip block proven against the Nova-verified header, as Sparrow verifies a wallet transaction
            JsonArray params = new JsonArray();
            params.add(tipHeight);
            params.add(0);
            params.add(true);
            JsonObject position = electrum.call("blockchain.transaction.id_from_pos", params).getAsJsonObject();
            Sha256Hash txid = Sha256Hash.wrap(position.get("tx_hash").getAsString());
            List<Sha256Hash> branch = new ArrayList<>();
            for(JsonElement element : position.getAsJsonArray("merkle")) {
                branch.add(Sha256Hash.wrap(element.getAsString()));
            }
            assertEquals(tipHeader.getMerkleRoot(), new MerkleBranch(0, branch).computeRoot(txid));
            System.out.println("Coinbase " + txid + " of block " + tipHeight + " proven against the verified header (" + branch.size() + " branch hashes)");
        }
    }

    private static void clearReceipts() throws Exception {
        if(Files.isDirectory(CACHE)) {
            try(var files = Files.list(CACHE)) {
                for(Path file : files.toList()) {
                    if(file.getFileName().toString().startsWith("receipt-")) {
                        Files.delete(file);
                    }
                }
            }
        }
    }

    /** A minimal Electrum protocol client over TLS, one request at a time. */
    static final class ElectrumClient implements AutoCloseable {
        private final SSLSocket socket;
        private final BufferedReader reader;
        private final OutputStream writer;
        private int id;

        ElectrumClient(String hostAndPort) throws Exception {
            String host = hostAndPort.substring(0, hostAndPort.lastIndexOf(':'));
            int port = Integer.parseInt(hostAndPort.substring(hostAndPort.lastIndexOf(':') + 1));
            socket = (SSLSocket)SSLSocketFactory.getDefault().createSocket(host, port);
            socket.setSoTimeout(60_000);
            reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            writer = socket.getOutputStream();
            JsonArray version = new JsonArray();
            version.add("SparrowNovaLiveTest");
            version.add("1.4");
            call("server.version", version);
        }

        JsonElement call(String method, JsonArray params) throws Exception {
            JsonObject request = new JsonObject();
            request.addProperty("jsonrpc", "2.0");
            request.addProperty("id", ++id);
            request.addProperty("method", method);
            request.add("params", params);
            writer.write((new Gson().toJson(request) + "\n").getBytes(StandardCharsets.UTF_8));
            writer.flush();
            while(true) {
                JsonObject response = JsonParser.parseString(reader.readLine()).getAsJsonObject();
                if(!response.has("id") || response.get("id").isJsonNull() || response.get("id").getAsInt() != id) {
                    continue;   //a subscription notification
                }
                if(response.has("error") && !response.get("error").isJsonNull()) {
                    throw new IllegalStateException(method + ": " + response.get("error"));
                }
                return response.get("result");
            }
        }

        List<BlockHeader> headers(int startHeight, int count) throws Exception {
            JsonArray params = new JsonArray();
            params.add(startHeight);
            params.add(count);
            JsonObject result = call("blockchain.block.headers", params).getAsJsonObject();
            byte[] bytes = Utils.hexToBytes(result.get("hex").getAsString());
            List<BlockHeader> headers = new ArrayList<>();
            for(int offset = 0; offset + 80 <= bytes.length; offset += 80) {
                headers.add(new BlockHeader(bytes, offset));
            }
            return headers;
        }

        @Override
        public void close() throws Exception {
            socket.close();
        }
    }
}

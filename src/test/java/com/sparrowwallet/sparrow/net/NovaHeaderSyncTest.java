package com.sparrowwallet.sparrow.net;

import com.github.arteam.simplejsonrpc.client.Transport;
import com.google.common.net.HostAndPort;
import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.protocol.BlockHeader;
import com.sparrowwallet.drongo.protocol.VerificationException;
import com.sparrowwallet.sparrow.ChainTip;
import com.sparrowwallet.sparrow.SparrowWallet;
import com.sparrowwallet.sparrow.io.Config;
import com.sparrowwallet.sparrow.net.nova.NovaAnchor;
import com.sparrowwallet.sparrow.net.nova.NovaFixtures;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The header sync, historical header linkage and reorg handling standing on a Nova anchor in place of the compiled checkpoints, on testnet4 fixture
 * headers 0 to 4,100 served by a fake server. The anchor is established from the genesis to 2,020 proof with stand-in checkpoints pinned at 2,015, so
 * it sits at the proven tip and every header above it is validated under the full testnet4 rules.
 */
public class NovaHeaderSyncTest {
    private static final List<BlockHeader> CHAIN = NovaFixtures.testnet4Headers();

    @TempDir
    private static Path tempHome;

    private ElectrumServerRpc previousElectrumServerRpc;
    private CloseableTransport previousTransport;
    private boolean previousNovaLightMode;
    private ServerType previousServerType;

    @BeforeAll
    public static void setUpAll() {
        System.setProperty(SparrowWallet.APP_HOME_PROPERTY, tempHome.toString());
    }

    @AfterAll
    public static void tearDownAll() {
        System.clearProperty(SparrowWallet.APP_HOME_PROPERTY);
    }

    @BeforeEach
    public void setUp() throws Exception {
        Network.set(Network.TESTNET4);
        previousNovaLightMode = Config.get().isNovaLightMode();
        previousServerType = Config.get().getServerType();
        Config.get().setServerType(ServerType.ELECTRUM_SERVER);
        Config.get().setNovaLightMode(true);
        previousElectrumServerRpc = ElectrumServer.electrumServerRpc;
        previousTransport = ElectrumServer.transport;
        ElectrumServer.transport = new UnusedTransport();
        ElectrumServer.verifiedHistoricalHeaders.clear();
        ElectrumServer.retrievedBlockHeaders.clear();
        ElectrumServer.lastReorgForkHeight = Integer.MAX_VALUE;

        NovaAnchor anchor = NovaAnchor.establish(NovaFixtures.proof("tn4_genesis_0_2020_k5.nht4", "tn4_genesis_0_2020_k5.receipt.json"),
                NovaFixtures.pins(CHAIN, 2015), CHAIN.getFirst(), NovaFixtures.source(CHAIN), () -> CHAIN.getLast().getTime() + 3600);
        ElectrumServer.installChainAnchor(anchor);
        HeaderStore store = ElectrumServer.getHeaderStore();
        store.truncate(store.getStartHeight() - 1);
    }

    @AfterEach
    public void tearDown() {
        ElectrumServer.installChainAnchor(null);
        ElectrumServer.electrumServerRpc = previousElectrumServerRpc;
        ElectrumServer.transport = previousTransport;
        ElectrumServer.verifiedHistoricalHeaders.clear();
        ElectrumServer.retrievedBlockHeaders.clear();
        ElectrumServer.lastReorgForkHeight = Integer.MAX_VALUE;
        Config.get().setNovaLightMode(previousNovaLightMode);
        Config.get().setServerType(previousServerType);
    }

    @Test
    public void storeStandsOnTheNovaAnchorAndSyncsUnderFullRules() throws Exception {
        assertInstanceOf(NovaAnchor.class, ElectrumServer.getChainAnchor());
        HeaderStore store = ElectrumServer.getHeaderStore();
        assertSame(ElectrumServer.getChainAnchor(), store.getAnchor());
        assertEquals(2021, store.getStartHeight());

        ElectrumServer.electrumServerRpc = new FakeElectrumServerRpc(CHAIN);
        new ElectrumServer().syncHeaders(new ChainTip(4100, CHAIN.get(4100)));

        assertEquals(4100, store.getTipHeight());
        assertEquals(CHAIN.get(4100).getHash(), store.getTipHash());
        assertEquals(new BigInteger(NovaFixtures.testnet4CoreRef().get(4100).chainwork(), 16), store.getChainWork());

        //A reload re-walks the file from the anchor under the same rules
        Config.get().setNovaLightMode(false);
        assertNotSame(store, ElectrumServer.getHeaderStore(), "the compiled checkpoints anchor their own store");
        Config.get().setNovaLightMode(true);
        assertEquals(4100, ElectrumServer.getHeaderStore().getTipHeight());
    }

    @Test
    public void historicalHeadersLinkToTheProvenTipAndThePins() throws Exception {
        ElectrumServer.electrumServerRpc = new FakeElectrumServerRpc(CHAIN);
        ElectrumServer server = new ElectrumServer();
        assertEquals(CHAIN.get(2018).getHash(), server.getVerifiedHeader(2018).getHash(), "above the last pin, linked to the proven tip");
        assertEquals(CHAIN.get(150).getHash(), server.getVerifiedHeader(150).getHash(), "below the last pin, linked to it");
        assertEquals(CHAIN.get(3000).getHash(), server.getVerifiedHeader(3000).getHash(), "above the anchor, from the store");
    }

    @Test
    public void aServerChainBreakingTestnet4RulesIsRefused() throws Exception {
        //A header claiming the minimum difficulty without the 20 minute gap that allows it: the relaxed testnet4 rules of the compiled checkpoint
        //path take a header's own target as required, and would only have rejected it for its proof of work
        BlockHeader real = CHAIN.get(2021);
        assertNotEquals(0x1d00ffffL, CHAIN.get(2016).getDifficultyTarget(), "period 1 is above the minimum difficulty");
        List<BlockHeader> forged = new ArrayList<>(CHAIN.subList(0, 2021));
        forged.add(new BlockHeader(real.getVersion(), real.getPrevBlockHash(), real.getMerkleRoot(), null, CHAIN.get(2020).getTime() + 60, 0x1d00ffffL, real.getNonce()));
        ElectrumServer.electrumServerRpc = new FakeElectrumServerRpc(forged);

        VerificationException e = assertThrows(VerificationException.class, () -> new ElectrumServer().syncHeaders(new ChainTip(2021, forged.getLast())));
        assertTrue(e.getMessage().contains("bits_continuity"), e.getMessage());
        assertEquals(2020, ElectrumServer.getHeaderStore().getTipHeight());
    }

    @Test
    public void aReorgBelowTheProvenTipIsRefused() throws Exception {
        //A server whose tip is 2,030: a sync appends whole chunks, so a longer chain would carry the store past it
        ElectrumServer.electrumServerRpc = new FakeElectrumServerRpc(CHAIN.subList(0, 2031));
        new ElectrumServer().syncHeaders(new ChainTip(2030, CHAIN.get(2030)));
        assertEquals(2030, ElectrumServer.getHeaderStore().getTipHeight());

        //A server whose chain leaves the verified one below the anchor offers no fork point the store holds, and the store keeps its chain
        List<BlockHeader> other = new ArrayList<>(CHAIN.subList(0, 2019));
        for(int height = 2019; height <= 2031; height++) {
            other.add(CHAIN.get(height - 1));
        }
        ElectrumServer.electrumServerRpc = new FakeElectrumServerRpc(other);
        assertThrows(VerificationException.class, () -> new ElectrumServer().syncHeaders(new ChainTip(2031, other.getLast())));
        assertEquals(CHAIN.get(2030).getHash(), ElectrumServer.getHeaderStore().getTipHash());
    }

    private static class FakeElectrumServerRpc extends SimpleElectrumServerRpc {
        private final List<BlockHeader> chain;

        FakeElectrumServerRpc(List<BlockHeader> chain) {
            this.chain = List.copyOf(chain);
        }

        @Override
        public BlockHeaders getBlockHeadersChunk(Transport transport, int startHeight, int count) {
            int available = Math.max(0, Math.min(count, chain.size() - startHeight));
            BlockHeaders blockHeaders = new BlockHeaders();
            blockHeaders.count = available;
            blockHeaders.max = 2016;
            blockHeaders.hex = chain.subList(startHeight, startHeight + available).stream().map(header -> Utils.bytesToHex(header.bitcoinSerialize())).collect(Collectors.joining());
            return ElectrumServerRpc.checkBlockHeaders(blockHeaders, startHeight, count, chain.size() - 1);
        }
    }

    private static class UnusedTransport extends TcpTransport {
        UnusedTransport() {
            super(HostAndPort.fromParts("localhost", 1));
        }

        @Override
        public String pass(String request) throws IOException {
            throw new UnsupportedOperationException("The fake server answers without the transport");
        }

        @Override
        public boolean isConnected() {
            return true;
        }
    }
}

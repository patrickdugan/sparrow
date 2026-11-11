package com.sparrowwallet.sparrow.net.nova;

import com.sparrowwallet.drongo.Network;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * The Nova header-chain circuits (nova-header-chain in patrickdugan/zk-rusto-no-bitcoino) a bundle can be proven under. Each network is a separate
 * circuit with its own verifier keys, bundle magic and receipt statement. Only mainnet and testnet4 have circuits: testnet3's 20-minute rule walks
 * back through min-difficulty blocks, and signet's block signatures are not header rules, so neither is modelled.
 */
public enum NovaCircuit {
    MAINNET(Network.MAINNET, "NHC1", "btc_header_chain_v1", 227_931, 363_725, 388_381,
            Map.of(10, "e46bb06929d701f1986d320e004e8ed744b0e5f74eb9f5e9c9bd0e2fe6ad1698")),
    TESTNET4(Network.TESTNET4, "NHT4", "btc_header_chain_testnet4_v1", 1, 1, 1,
            Map.of(5, "1ae88a7bcfdc5f14d030d0baafa06ec17fe904a5ebed42f9bd6fa6105fdc8c24",
                    10, "2495da9bf5965030e45fa2cef1a43ade78e099ca844b5d3a9abf56400447eabe"));

    private final Network network;
    private final byte[] magic;
    private final String statement;
    private final int bip34Height;
    private final int bip66Height;
    private final int bip65Height;
    private final Map<Integer, String> pinnedVerifierKeys;    //fold width k -> SHA-256 of the bincode verifier key, as pinned in native::PINNED_VERIFIER_KEYS

    NovaCircuit(Network network, String magic, String statement, int bip34Height, int bip66Height, int bip65Height, Map<Integer, String> pinnedVerifierKeys) {
        this.network = network;
        this.magic = magic.getBytes(StandardCharsets.US_ASCII);
        this.statement = statement;
        this.bip34Height = bip34Height;
        this.bip66Height = bip66Height;
        this.bip65Height = bip65Height;
        this.pinnedVerifierKeys = pinnedVerifierKeys;
    }

    public static NovaCircuit forNetwork(Network network) {
        for(NovaCircuit circuit : values()) {
            if(circuit.network == network) {
                return circuit;
            }
        }

        return null;
    }

    public static NovaCircuit forMagic(byte[] magic) {
        for(NovaCircuit circuit : values()) {
            if(java.util.Arrays.equals(circuit.magic, magic)) {
                return circuit;
            }
        }

        return null;
    }

    public Network getNetwork() {
        return network;
    }

    public byte[] getMagic() {
        return magic.clone();
    }

    public String getStatement() {
        return statement;
    }

    /** The name the Rust tools use for this circuit's network (--network, receipts). */
    public String getProverNetworkName() {
        return this == MAINNET ? "mainnet" : "testnet4";
    }

    public int getBip34Height() {
        return bip34Height;
    }

    public int getBip66Height() {
        return bip66Height;
    }

    public int getBip65Height() {
        return bip65Height;
    }

    /** The pinned verifier key hash for the given fold width, or null where no key is pinned for it. */
    public String getPinnedVerifierKey(int k) {
        return pinnedVerifierKeys.get(k);
    }

    /** Whether the hash is a verifier key pinned to any circuit and width, which a bundle of another circuit or width must not be verified with. */
    public static boolean isPinnedVerifierKey(String vkSha256) {
        for(NovaCircuit circuit : values()) {
            if(circuit.pinnedVerifierKeys.containsValue(vkSha256)) {
                return true;
            }
        }

        return false;
    }

    /** Whether testnet4's min-difficulty and BIP94 rules apply. */
    public boolean isTestnet4Rules() {
        return this == TESTNET4;
    }
}

package com.sparrowwallet.sparrow.net.nova;

import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.protocol.BlockHeader;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.sparrow.net.ChainAnchor;
import com.sparrowwallet.sparrow.net.HeaderValidator;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.zip.GZIPInputStream;

/**
 * Fixtures from nova-header-chain (patrickdugan/zk-rusto-no-bitcoino, branch feat/testnet4-recursive-chain at de607d3):
 * <ul>
 * <li>tn4_headers_0_4100.bin.gz and tn4_core_ref_0_4100.tsv.gz: testnet4 headers 0 to 4,100 with Bitcoin Core 31.1's hash, chain work, bits, time
 * and median time for each height (scripts/dump-core-headers.py);</li>
 * <li>tn4_headers_100690_100900.txt: testnet4 headers 100,690 to 100,900 and 98,784, the first of their period, 186 of them min-difficulty blocks;</li>
 * <li>tn4_genesis_0_2020_k5.nht4 and tn4_auth_100700_100900_k5.nht4, with the receipts btc-header-fold verify-bundle printed for them, and the
 * receipt of the genesis to 158,970 proof bundled as the default testnet4 proof;</li>
 * <li>main_headers_0_2100.bin.gz and main_retarget.txt (mainnet headers 0 to 2,100, 30,240 and 32,240 to 32,300), and the nova100 bundle (mainnet
 * 1,000 to 1,100) with its receipt.</li>
 * </ul>
 */
public final class NovaFixtures {
    private NovaFixtures() {}

    public static InputStream open(String name) {
        InputStream inputStream = NovaFixtures.class.getResourceAsStream(name);
        if(inputStream == null) {
            throw new IllegalStateException("Missing test resource " + name);
        }
        try {
            return name.endsWith(".gz") ? new GZIPInputStream(inputStream) : inputStream;
        } catch(IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static byte[] bytes(String name) {
        try(InputStream inputStream = open(name)) {
            return inputStream.readAllBytes();
        } catch(IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static String text(String name) {
        return new String(bytes(name), StandardCharsets.UTF_8);
    }

    /** Raw consecutive 80 byte headers from height 0. */
    public static List<BlockHeader> rawHeaders(String name) {
        byte[] raw = bytes(name);
        List<BlockHeader> headers = new ArrayList<>(raw.length / 80);
        for(int offset = 0; offset < raw.length; offset += 80) {
            headers.add(new BlockHeader(raw, offset));
        }
        return headers;
    }

    public static List<BlockHeader> testnet4Headers() {
        return rawHeaders("tn4_headers_0_4100.bin.gz");
    }

    public static List<BlockHeader> mainnetHeaders() {
        return rawHeaders("main_headers_0_2100.bin.gz");
    }

    /** "height hex" lines. */
    public static TreeMap<Integer, BlockHeader> heightHeaders(String name) {
        TreeMap<Integer, BlockHeader> headers = new TreeMap<>();
        for(String line : text(name).split("\\R")) {
            if(line.isBlank()) {
                continue;
            }
            String[] parts = line.trim().split("\\s+");
            headers.put(Integer.parseInt(parts[0]), new BlockHeader(Utils.hexToBytes(parts[1])));
        }
        return headers;
    }

    public record CoreRef(int height, String hash, String chainwork, String bits, long time, long medianTime) {}

    public static List<CoreRef> testnet4CoreRef() {
        List<CoreRef> rows = new ArrayList<>();
        try(BufferedReader reader = new BufferedReader(new InputStreamReader(open("tn4_core_ref_0_4100.tsv.gz"), StandardCharsets.UTF_8))) {
            String line = reader.readLine();    //header row
            while((line = reader.readLine()) != null) {
                if(line.isBlank()) {
                    continue;
                }
                String[] f = line.split("\t");
                rows.add(new CoreRef(Integer.parseInt(f[0]), f[1], f[2], f[3], Long.parseLong(f[4]), Long.parseLong(f[5])));
            }
        } catch(IOException e) {
            throw new UncheckedIOException(e);
        }
        return rows;
    }

    public static NovaReceipt receipt(String name) {
        return NovaReceipt.parse(text(name));
    }

    public static NovaVerifier.VerifiedProof proof(String bundle, String receipt) {
        return new NovaVerifier.VerifiedProof(NovaBundle.parse(bytes(bundle)), receipt(receipt), true);
    }

    /** A source serving consecutive headers from height 0. */
    public static NovaAnchor.HeaderSource source(List<BlockHeader> chain) {
        return (startHeight, count) -> {
            if(startHeight < 0 || startHeight + count > chain.size()) {
                throw new IllegalArgumentException("No headers " + startHeight + " to " + (startHeight + count - 1));
            }
            return new ArrayList<>(chain.subList(startHeight, startHeight + count));
        };
    }

    /**
     * Compiled-checkpoint stand-ins pinned at the period ends of a fixture chain up to lastPin, which the anchor audits as it would the real ones.
     */
    public static ChainAnchor pins(List<BlockHeader> chain, int lastPin) {
        TreeMap<Integer, Sha256Hash> hashes = new TreeMap<>();
        for(int pin = 2015; pin <= lastPin; pin += 2016) {
            hashes.put(pin, chain.get(pin).getHash());
        }
        return pins(hashes);
    }

    public static ChainAnchor pins(TreeMap<Integer, Sha256Hash> hashes) {
        return new ChainAnchor() {
            @Override
            public int getMaxHeight() {
                return hashes.lastKey();
            }

            @Override
            public Sha256Hash getHash(int anchoredHeight) {
                Sha256Hash hash = hashes.get(anchoredHeight);
                if(hash == null) {
                    throw new IllegalArgumentException("Height " + anchoredHeight + " is not a pinned height");
                }
                return hash;
            }

            @Override
            public int getPinnedHeightAtOrAbove(int height) {
                return hashes.ceilingKey(height);
            }

            @Override
            public HeaderValidator newChainState() {
                throw new UnsupportedOperationException();
            }

            @Override
            public File getStoreDir(File headersDir) {
                return headersDir;
            }

            @Override
            public String describe() {
                return "test pins to " + hashes.lastKey();
            }
        };
    }
}

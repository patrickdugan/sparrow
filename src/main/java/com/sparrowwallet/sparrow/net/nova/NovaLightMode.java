package com.sparrowwallet.sparrow.net.nova;

import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.OsType;
import com.sparrowwallet.sparrow.io.Config;
import com.sparrowwallet.sparrow.io.Storage;
import com.sparrowwallet.sparrow.net.ChainAnchor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Resolves what a Nova anchor is built from - the proof bundles, the verifier binary and its cache - and keeps the proofs verified this session, so
 * that reconnecting to a server costs the header fetch that ties the proof to that server rather than another verification.
 * <p>
 * Proof bundles come from the configured files (several, separated by the path separator, chain in order) or, where none are configured, from the
 * proof bundled with this release for the network. The bundled testnet4 proof is the genesis-anchored proof of heights 0 to 158,970 from
 * patrickdugan/zk-rusto-no-bitcoino (fixtures/testnet4/genesis_0_158970_k5.nht4). A proof is self-verifying, so where it comes from is not trusted.
 */
public final class NovaLightMode {
    private static final Logger log = LoggerFactory.getLogger(NovaLightMode.class);

    public static final String VERIFIER_PROPERTY = "sparrow.nova.verifier";
    public static final String VERIFIER_ENV = "SPARROW_NOVA_VERIFIER";
    private static final Map<String, NovaVerifier.VerifiedProof> sessionProofs = new ConcurrentHashMap<>();

    private NovaLightMode() {}

    public static boolean isSupported(Network network) {
        return NovaCircuit.forNetwork(network) != null;
    }

    public static NovaAnchor establish(Network network, NovaAnchor.HeaderSource source) throws NovaVerificationException {
        NovaCircuit circuit = NovaCircuit.forNetwork(network);
        if(circuit == null) {
            throw new NovaVerificationException("There is no Nova header-chain circuit for " + network.getName());
        }

        List<NovaVerifier.VerifiedProof> proofs = verifyProofs(circuit);
        return NovaAnchor.establish(proofs, ChainAnchor.of(network.getHeaderCheckpoints()), network.getGenesisHeader(), source, () -> System.currentTimeMillis() / 1000);
    }

    public static List<NovaVerifier.VerifiedProof> verifyProofs(NovaCircuit circuit) throws NovaVerificationException {
        NovaVerifier verifier = new NovaVerifier(getVerifierBinary(), getCacheDir());
        List<NovaVerifier.VerifiedProof> proofs = new ArrayList<>();
        for(Path file : getProofFiles(circuit)) {
            NovaBundle bundle;
            try {
                bundle = NovaBundle.read(file);
            } catch(IOException | IllegalArgumentException e) {
                throw new NovaVerificationException("Could not read the Nova proof at " + file + ": " + e.getMessage(), e);
            }
            if(bundle.getCircuit() != circuit) {
                throw new NovaVerificationException("The Nova proof at " + file + " is for " + bundle.getCircuit().getProverNetworkName() + ", not " + circuit.getProverNetworkName());
            }

            NovaVerifier.VerifiedProof proof = sessionProofs.get(bundle.getBundleSha256());
            if(proof == null) {
                long start = System.currentTimeMillis();
                proof = verifier.verify(bundle);
                log.info("Nova proof " + file.getFileName() + " " + (proof.fromCache() ? "accepted from the receipt cache" : "verified in " + (System.currentTimeMillis() - start) / 1000 + " s")
                        + ": " + proof.receipt());
                sessionProofs.put(bundle.getBundleSha256(), proof);
            }
            proofs.add(proof);
        }

        return proofs;
    }

    public static List<Path> getProofFiles(NovaCircuit circuit) throws NovaVerificationException {
        String configured = Config.get().getNovaProofFiles();
        List<Path> files = new ArrayList<>();
        if(configured != null && !configured.isBlank()) {
            for(String part : configured.split(File.pathSeparator)) {
                if(!part.isBlank()) {
                    files.add(Path.of(part.trim()));
                }
            }
            return files;
        }

        files.add(getBundledProof(circuit));
        return files;
    }

    /** The proof bundled with this release for the circuit, copied out of the jar into the cache directory. */
    static Path getBundledProof(NovaCircuit circuit) throws NovaVerificationException {
        String resource = circuit.getProverNetworkName() + (circuit == NovaCircuit.MAINNET ? ".nhc1" : ".nht4");
        try(InputStream inputStream = NovaLightMode.class.getResourceAsStream(resource)) {
            if(inputStream == null) {
                throw new NovaVerificationException("No Nova proof is bundled for " + circuit.getProverNetworkName() + "; configure a proof file");
            }

            Path cacheDir = getCacheDir();
            Files.createDirectories(cacheDir);
            Path file = cacheDir.resolve("bundled-" + resource);
            Files.write(file, inputStream.readAllBytes());
            return file;
        } catch(IOException e) {
            throw new NovaVerificationException("Could not extract the bundled Nova proof: " + e.getMessage(), e);
        }
    }

    public static Path getVerifierBinary() {
        String configured = Config.get().getNovaVerifierFile();
        if(configured != null && !configured.isBlank()) {
            return Path.of(configured);
        }
        String property = System.getProperty(VERIFIER_PROPERTY);
        if(property != null && !property.isBlank()) {
            return Path.of(property);
        }
        String env = System.getenv(VERIFIER_ENV);
        if(env != null && !env.isBlank()) {
            return Path.of(env);
        }

        return getCacheDir().resolve(OsType.getCurrent() == OsType.WINDOWS ? "btc-header-fold.exe" : "btc-header-fold");
    }

    public static Path getCacheDir() {
        return NovaVerifier.defaultCacheDir(Storage.getCacheDir());
    }

    /** Forgets the proofs verified this session, so that the next anchor verifies them again. */
    public static void clearSession() {
        sessionProofs.clear();
    }
}

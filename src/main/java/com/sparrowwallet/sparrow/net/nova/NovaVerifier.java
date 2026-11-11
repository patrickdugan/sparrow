package com.sparrowwallet.sparrow.net.nova;

import com.google.gson.Gson;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Verifies a Nova header-chain bundle with the btc-header-fold verifier (nova-header-chain in patrickdugan/zk-rusto-no-bitcoino), which is run as a
 * separate process: there is no Java implementation of Nova's Pallas/Vesta IPA verifier, and the Rust one is the code the proofs were measured with.
 * <p>
 * What this class does not take on trust from that process: the verifier key must hash to the key pinned for the bundle's circuit and fold width
 * (the key is a deterministic function of the circuit shape, exported once and cached), and the receipt must name the bundle's own circuit,
 * statement, proof hash, starting state hash and header count. A receipt that disagrees with the bytes it was asked about is a rejection.
 * <p>
 * A receipt is cached against the bundle, verifier key and verifier binary hashes, because loading the 250 MB key dominates the cost of a verification
 * (about two minutes on a laptop, against 2-12 s for the verification itself). The cached receipt is checked against the bundle exactly as a fresh one.
 */
public class NovaVerifier {
    private static final Logger log = LoggerFactory.getLogger(NovaVerifier.class);

    public static final long VK_EXPORT_TIMEOUT_MINUTES = 20;
    public static final long VERIFY_TIMEOUT_MINUTES = 20;

    private final Path verifierBinary;
    private final Path cacheDir;

    public NovaVerifier(Path verifierBinary, Path cacheDir) {
        this.verifierBinary = verifierBinary;
        this.cacheDir = cacheDir;
    }

    public record VerifiedProof(NovaBundle bundle, NovaReceipt receipt, boolean fromCache) {
        public NovaCircuit getCircuit() {
            return bundle.getCircuit();
        }
    }

    public VerifiedProof verify(NovaBundle bundle) throws NovaVerificationException {
        if(!Files.isRegularFile(verifierBinary)) {
            throw new NovaVerificationException("Nova verifier binary not found at " + verifierBinary);
        }

        String pinnedVk = bundle.getCircuit().getPinnedVerifierKey(bundle.getK());
        if(pinnedVk == null) {
            throw new NovaVerificationException("No verifier key is pinned for the " + bundle.getCircuit().getProverNetworkName() + " circuit at fold width " + bundle.getK());
        }

        try {
            Files.createDirectories(cacheDir);
            Path vk = getVerifierKey(bundle.getCircuit(), bundle.getK(), pinnedVk);
            String binarySha256 = sha256(verifierBinary);
            Path receiptCache = cacheDir.resolve("receipt-" + bundle.getBundleSha256().substring(0, 32) + "-" + pinnedVk.substring(0, 16) + "-" + binarySha256.substring(0, 16) + ".json");

            if(Files.isRegularFile(receiptCache)) {
                try {
                    NovaReceipt cached = NovaReceipt.parse(Files.readString(receiptCache, StandardCharsets.UTF_8));
                    checkReceipt(bundle, cached, pinnedVk);
                    return new VerifiedProof(bundle, cached, true);
                } catch(IllegalArgumentException | NovaVerificationException e) {
                    log.warn("Discarding cached Nova receipt " + receiptCache.getFileName() + ": " + e.getMessage());
                    Files.deleteIfExists(receiptCache);
                }
            }

            Path bundleFile = Files.createTempFile(cacheDir, "bundle-", ".nhc");
            try {
                Files.write(bundleFile, bundle.getBytes());
                ProcessResult result = run(List.of(verifierBinary.toString(), "verify-bundle", bundleFile.toString(), "--vk", vk.toString()), VERIFY_TIMEOUT_MINUTES);
                NovaReceipt receipt;
                try {
                    receipt = NovaReceipt.parse(result.output());
                } catch(IllegalArgumentException e) {
                    throw new NovaVerificationException("Nova verifier exited " + result.exitCode() + " without a receipt: " + abbreviate(result.output()));
                }

                if(result.exitCode() != 0 || !receipt.verified) {
                    throw new NovaVerificationException("Nova proof rejected: " + (receipt.error == null ? "exit code " + result.exitCode() : receipt.error));
                }

                checkReceipt(bundle, receipt, pinnedVk);
                Files.writeString(receiptCache, new Gson().toJson(receipt), StandardCharsets.UTF_8);
                return new VerifiedProof(bundle, receipt, false);
            } finally {
                Files.deleteIfExists(bundleFile);
            }
        } catch(IOException e) {
            throw new NovaVerificationException("Could not run the Nova verifier: " + e.getMessage(), e);
        } catch(InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new NovaVerificationException("Interrupted while verifying the Nova proof", e);
        }
    }

    /**
     * The receipt's claims checked against the bundle bytes and the pins, independently of the process that produced it.
     */
    static void checkReceipt(NovaBundle bundle, NovaReceipt receipt, String pinnedVk) throws NovaVerificationException {
        NovaCircuit circuit = bundle.getCircuit();
        List<String> problems = new ArrayList<>();
        if(!receipt.verified) {
            problems.add("receipt is not a verification");
        }
        if(!circuit.getStatement().equals(receipt.statement)) {
            problems.add("statement " + receipt.statement + " is not " + circuit.getStatement());
        }
        String expectedNetwork = circuit == NovaCircuit.MAINNET ? null : circuit.getProverNetworkName();
        if(expectedNetwork == null ? receipt.network != null : !expectedNetwork.equals(receipt.network)) {
            problems.add("network " + receipt.network + " does not match the bundle's " + circuit.getProverNetworkName() + " circuit");
        }
        if(!pinnedVk.equals(receipt.vkSha256)) {
            problems.add("verifier key " + receipt.vkSha256 + " is not the pinned " + pinnedVk);
        }
        if(!bundle.getProofSha256().equals(receipt.proofSha256)) {
            problems.add("proof hash does not match the bundle");
        }
        if(!bundle.getZ0Sha256().equals(receipt.checkpointStateSha256)) {
            problems.add("starting state hash does not match the bundle");
        }
        if(receipt.headers != bundle.getHeaderCount()) {
            problems.add("header count " + receipt.headers + " is not the bundle's " + bundle.getHeaderCount());
        }
        if(receipt.checkpoint == null || receipt.end == null || receipt.endStateSha256 == null) {
            problems.add("receipt lacks its checkpoint or end state");
        } else if((long)receipt.end.height != receipt.checkpoint.height + receipt.headers) {
            problems.add("end height " + receipt.end.height + " is not checkpoint height " + receipt.checkpoint.height + " plus " + receipt.headers + " headers");
        }

        if(!problems.isEmpty()) {
            throw new NovaVerificationException("Nova receipt does not match the bundle: " + String.join("; ", problems));
        }
    }

    /**
     * The verifier key for the circuit and width, exported by the verifier on first use and kept only if it hashes to the pin.
     */
    private Path getVerifierKey(NovaCircuit circuit, int k, String pinnedVk) throws IOException, InterruptedException, NovaVerificationException {
        Path vk = cacheDir.resolve("vk-" + circuit.getProverNetworkName() + "-k" + k + ".bin");
        if(Files.isRegularFile(vk)) {
            if(pinnedVk.equals(sha256(vk))) {
                return vk;
            }

            log.warn("Discarding cached Nova verifier key " + vk.getFileName() + ": it does not hash to the pinned key");
            Files.delete(vk);
        }

        Path exported = Files.createTempFile(cacheDir, "vk-", ".tmp");
        try {
            log.info("Exporting the Nova verifier key for the " + circuit.getProverNetworkName() + " circuit at k=" + k + " (a one time cost of about a minute)");
            ProcessResult result = run(List.of(verifierBinary.toString(), "vk-export", Integer.toString(k), exported.toString(), "--network", circuit.getProverNetworkName()), VK_EXPORT_TIMEOUT_MINUTES);
            if(result.exitCode() != 0) {
                throw new NovaVerificationException("Nova verifier key export failed: " + abbreviate(result.output()));
            }

            String exportedSha256 = sha256(exported);
            if(!pinnedVk.equals(exportedSha256)) {
                throw new NovaVerificationException("Exported Nova verifier key " + exportedSha256 + " is not the pinned " + pinnedVk);
            }

            Files.move(exported, vk, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            return vk;
        } finally {
            Files.deleteIfExists(exported);
        }
    }

    record ProcessResult(int exitCode, String output) {}

    private static ProcessResult run(List<String> command, long timeoutMinutes) throws IOException, InterruptedException, NovaVerificationException {
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        Thread reader = new Thread(() -> {
            try(InputStream inputStream = process.getInputStream()) {
                inputStream.transferTo(output);
            } catch(IOException e) {
                //the exit code and what was read so far are reported
            }
        }, "NovaVerifierOutput");
        reader.setDaemon(true);
        reader.start();

        if(!process.waitFor(timeoutMinutes, TimeUnit.MINUTES)) {
            process.destroyForcibly();
            throw new NovaVerificationException("Nova verifier did not finish within " + timeoutMinutes + " minutes");
        }
        reader.join(10_000);

        return new ProcessResult(process.exitValue(), output.toString(StandardCharsets.UTF_8));
    }

    static String sha256(Path path) throws IOException {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            try(InputStream inputStream = Files.newInputStream(path)) {
                byte[] buffer = new byte[1 << 16];
                int read;
                while((read = inputStream.read(buffer)) > 0) {
                    digest.update(buffer, 0, read);
                }
            }

            return NovaChainState.hex(digest.digest());
        } catch(java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String abbreviate(String output) {
        String trimmed = output.trim();
        return trimmed.length() > 500 ? trimmed.substring(trimmed.length() - 500) : trimmed;
    }

    public Path getVerifierBinary() {
        return verifierBinary;
    }

    public static Path defaultCacheDir(File sparrowCacheDir) {
        return sparrowCacheDir.toPath().resolve("nova");
    }
}

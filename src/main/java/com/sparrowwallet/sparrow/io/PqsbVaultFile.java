package com.sparrowwallet.sparrow.io;

import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.pqsb.PqsbException;
import com.sparrowwallet.drongo.pqsb.PqsbLock;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.Set;

/**
 * Atomic file persistence for Espresso SegWit PQSB vaults supporting both Sparrow encrypted
 * {@code .pqsb} files (Argon2id + AES-256-GCM) and Espresso CLI-compatible {@code lock.json} files.
 */
public final class PqsbVaultFile {
    private static final Set<PosixFilePermission> OWNER_READ_WRITE =
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    private PqsbVaultFile() {}

    public static void save(Path target, PqsbLock lock, Network network, CharSequence passphrase)
            throws IOException, PqsbException {
        String content = (passphrase != null && !passphrase.isEmpty())
                ? lock.toEncryptedJson(passphrase, network)
                : lock.toJson(network);
        writeAtomically(target, content);
    }

    public static boolean isEncrypted(Path source) throws IOException {
        String content = Files.readString(source, StandardCharsets.UTF_8);
        return PqsbLock.isEncryptedVault(content);
    }

    public static PqsbLock load(Path source, CharSequence passphrase) throws IOException, PqsbException {
        String content = Files.readString(source, StandardCharsets.UTF_8);
        if(PqsbLock.isEncryptedVault(content)) {
            return PqsbLock.fromEncryptedJson(content, passphrase);
        }
        return PqsbLock.fromJson(content);
    }

    private static void writeAtomically(Path target, String content) throws IOException {
        Path absTarget = target.toAbsolutePath();
        Path parent = absTarget.getParent();
        if(parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = Files.createTempFile(parent != null ? parent : Path.of("."), ".pqsb-", ".tmp");
        try {
            applyOwnerOnlyPermissions(tmp);
            Files.writeString(tmp, content, StandardCharsets.UTF_8, StandardOpenOption.TRUNCATE_EXISTING);
            try {
                Files.move(tmp, absTarget, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch(AtomicMoveNotSupportedException e) {
                Files.move(tmp, absTarget, StandardCopyOption.REPLACE_EXISTING);
            }
            applyOwnerOnlyPermissions(absTarget);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void applyOwnerOnlyPermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, OWNER_READ_WRITE);
        } catch(UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystem (e.g., Windows NTFS)
        }
    }
}

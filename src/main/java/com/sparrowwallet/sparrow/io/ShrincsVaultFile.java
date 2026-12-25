package com.sparrowwallet.sparrow.io;

import com.sparrowwallet.drongo.shrincs.ShrincsException;
import com.sparrowwallet.drongo.shrincs.ShrincsVault;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.Set;

/**
 * Atomic file persistence for Sparrow Stateful SHRINCS vaults supporting both encrypted
 * {@code .shrincs} (Argon2id + AES-256-GCM) and plain {@code .shrincs.json} formats,
 * with monotonic anti-rollback verification when updating an existing vault file.
 */
public final class ShrincsVaultFile {
    private static final Set<PosixFilePermission> OWNER_READ_WRITE =
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    private ShrincsVaultFile() {}

    public static void save(Path target, ShrincsVault vault, CharSequence passphrase)
            throws IOException, ShrincsException {
        String content = (passphrase != null && !passphrase.isEmpty())
                ? vault.toEncryptedJson(passphrase)
                : vault.toJson();
        writeAtomically(target, content);
    }

    /**
     * Save updated vault state only after confirming the new state does NOT regress behind
     * the currently persisted file's monotonic {@code seq}.
     */
    public static void saveMonotonic(Path target, ShrincsVault updatedVault, CharSequence passphrase)
            throws IOException, ShrincsException {
        if(Files.exists(target)) {
            ShrincsVault existing = load(target, passphrase);
            existing.verifyNotRolledBackAgainst(updatedVault);
        }
        save(target, updatedVault, passphrase);
    }

    public static boolean isEncrypted(Path source) throws IOException {
        String content = Files.readString(source, StandardCharsets.UTF_8);
        return ShrincsVault.isEncryptedVault(content);
    }

    public static ShrincsVault load(Path source, CharSequence passphrase) throws IOException, ShrincsException {
        String content = Files.readString(source, StandardCharsets.UTF_8);
        if(ShrincsVault.isEncryptedVault(content)) {
            return ShrincsVault.fromEncryptedJson(content, passphrase);
        }
        return ShrincsVault.fromJson(content);
    }

    private static void writeAtomically(Path target, String content) throws IOException {
        Path absTarget = target.toAbsolutePath();
        Path parent = absTarget.getParent();
        if(parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = Files.createTempFile(parent != null ? parent : Path.of("."), ".shrincs-", ".tmp");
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

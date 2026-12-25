package com.sparrowwallet.sparrow.io;

import com.sparrowwallet.drongo.SecureString;
import com.sparrowwallet.drongo.shrincs.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

public class ShrincsVaultFileTest {
    @Test
    public void testPlainEncryptedAndMonotonicAntiRollbackPersistence(@TempDir Path tempDir) throws Exception {
        ShrincsVault v0 = new ShrincsVault(
                "sparrow-file-test-01",
                "regtest",
                ShrincsProfile.CONTRACT_BITVM_600,
                ShrincsStateMode.HYBRID_ESCALATING,
                500_000L,
                false,
                "12".repeat(48),
                "m/360'/1'/0'/0'/0'/0'/0'",
                "5120" + "34".repeat(32),
                "tr(nums,{take_d1,shrincs})",
                0,
                "GENESIS",
                ShrincsVault.sha256Hex("genesis-0"),
                "00".repeat(32),
                null
        );

        Path plainFile = tempDir.resolve("vault.shrincs.json");
        ShrincsVaultFile.save(plainFile, v0, null);
        assertFalse(ShrincsVaultFile.isEncrypted(plainFile));

        ShrincsVault loadedPlain = ShrincsVaultFile.load(plainFile, null);
        assertEquals(v0.getVaultId(), loadedPlain.getVaultId());
        assertEquals(ShrincsStateMode.HYBRID_ESCALATING, loadedPlain.getStateMode());
        assertEquals(0, loadedPlain.getSeq());

        // Advance vault seq 0 -> 1 and persist encrypted with Argon2id + AES-256-GCM
        loadedPlain.recordTransition(
                1, "FUNDED", ShrincsVault.sha256Hex("funded-1"), "00".repeat(32),
                "sparrow_wallet", false, 200_000L, ShrincsVault.sha256Hex("edge-1"),
                "", 0, "primary", 564
        );
        Path encFile = tempDir.resolve("vault.shrincs");
        SecureString pass = new SecureString("stateful-shrincs-sparrow-pass");
        try {
            ShrincsVaultFile.saveMonotonic(encFile, loadedPlain, pass);
            assertTrue(ShrincsVaultFile.isEncrypted(encFile));

            ShrincsVault reloadedEnc = ShrincsVaultFile.load(encFile, pass);
            assertEquals(1, reloadedEnc.getSeq());
            assertEquals("FUNDED", reloadedEnc.getFsmState());

            // Wrong passphrase must fail closed
            assertThrows(ShrincsException.class, () -> ShrincsVaultFile.load(encFile, new SecureString("wrong-pass")));

            // Attempting to overwrite durable seq=1 vault with stale seq=0 snapshot MUST fail closed!
            ShrincsException rb = assertThrows(ShrincsException.class, () ->
                    ShrincsVaultFile.saveMonotonic(encFile, v0, pass));
            assertEquals("SPARROW_VAULT_BACKUP_ROLLBACK_REJECTED", rb.getErrorCode());
        } finally {
            pass.clear();
        }
    }
}

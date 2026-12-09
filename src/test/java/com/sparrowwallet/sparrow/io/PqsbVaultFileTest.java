package com.sparrowwallet.sparrow.io;

import com.sparrowwallet.drongo.Network;
import com.sparrowwallet.drongo.SecureString;
import com.sparrowwallet.drongo.Utils;
import com.sparrowwallet.drongo.address.P2WPKHAddress;
import com.sparrowwallet.drongo.pqsb.PqsbException;
import com.sparrowwallet.drongo.pqsb.PqsbLevel;
import com.sparrowwallet.drongo.pqsb.PqsbLock;
import com.sparrowwallet.drongo.pqsb.PqsbSolver;
import com.sparrowwallet.drongo.protocol.Script;
import com.sparrowwallet.drongo.protocol.Sha256Hash;
import com.sparrowwallet.drongo.protocol.Transaction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

public class PqsbVaultFileTest {
    @Test
    public void testPlainAndEncryptedVaultFilePersistence(@TempDir Path tempDir) throws Exception {
        PqsbLock lock = PqsbLock.generate(PqsbLevel.LEVEL_64);
        Path plainFile = tempDir.resolve("lock.json");
        PqsbVaultFile.save(plainFile, lock, Network.REGTEST, null);
        assertFalse(PqsbVaultFile.isEncrypted(plainFile));

        PqsbLock loadedPlain = PqsbVaultFile.load(plainFile, null);
        assertArrayEquals(lock.getWitnessScriptBytes(), loadedPlain.getWitnessScriptBytes());
        assertFalse(loadedPlain.isSpent());

        // Sign once and persist spent_by + spend_hex atomically in encrypted .pqsb file
        Sha256Hash dummyTxid = Sha256Hash.wrap("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
        Script dest = new P2WPKHAddress(new byte[20]).getOutputScript();
        Transaction template = PqsbLock.createSpendTemplate(dummyTxid, 0, 40_000L, dest);
        PqsbSolver.SolveResult solved = PqsbSolver.solve(loadedPlain, template, 0, 50_000L, 0, () -> false, null);

        String txid = solved.transaction().getTxId().toString();
        String rawHex = Utils.bytesToHex(solved.transaction().bitcoinSerialize());
        loadedPlain.markSpent(txid, rawHex);

        Path encFile = tempDir.resolve("vault.pqsb");
        SecureString pass = new SecureString("quantum-safe-vault-passphrase");
        try {
            PqsbVaultFile.save(encFile, loadedPlain, Network.REGTEST, pass);
            assertTrue(PqsbVaultFile.isEncrypted(encFile));

            PqsbLock reloadedEnc = PqsbVaultFile.load(encFile, pass);
            assertTrue(reloadedEnc.isSpent());
            assertEquals(txid, reloadedEnc.getSpentByTxid());
            assertEquals(rawHex, reloadedEnc.getSpendHex());

            assertThrows(PqsbException.class, () -> PqsbVaultFile.load(encFile, new SecureString("wrong-pass")));
        } finally {
            pass.clear();
        }
    }
}

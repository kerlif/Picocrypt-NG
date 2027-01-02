package io.github.picocrypt_ng.picocrypt_ng

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultStoreBackupTest {
    @Test
    fun backupKeptUntilVerifiedThenDeleted() {
        val dir = Files.createTempDirectory("vault-backup").toFile()
        try {
            val backup = File(dir, "vault.bin.bak").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val atomicTemp = File(dir, "vault.bin.bak.bak").apply { writeBytes(byteArrayOf(4)) }

            // Unverified replacement: backup stays for recovery.
            assertFalse(deleteVaultBackupAfterVerifiedRead(backup, verified = false))
            assertTrue(backup.exists())
            assertTrue(atomicTemp.exists())

            // Verified re-read of the new vault file: backup is deleted.
            assertTrue(deleteVaultBackupAfterVerifiedRead(backup, verified = true))
            assertFalse(backup.exists())
            assertFalse(atomicTemp.exists())

            // Already gone (e.g. AtomicFile removed it): still success.
            assertTrue(deleteVaultBackupAfterVerifiedRead(backup, verified = true))
        } finally {
            dir.deleteRecursively()
        }
    }
}

package io.github.picocrypt_ng.picocrypt_ng

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import mobile.Mobile

/**
 * Bridge to the Go PCTX1 text encryption. Argon2id runs on
 * [Dispatchers.Default], one operation at a time, so two derivations never
 * compete for memory. The password bytes are wiped after every call; the
 * Kotlin [String] the user typed cannot be wiped and is dropped by the
 * caller as soon as the operation finishes.
 */
object TextVaultBridge {
    private val mutex = Mutex()

    /** Arms the one-shot in-memory vault file key; wipes [key]. */
    fun setVaultKeyfile(key: ByteArray): Boolean = try {
        Mobile.setVaultKeyfile(key)
    } finally {
        key.fill(0)
    }

    fun clearVaultKeyfile() {
        Mobile.clearVaultKeyfile()
    }

    suspend fun sealText(password: String, plaintext: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val passwordBytes = password.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.sealText(passwordBytes, plaintext)
                } finally {
                    passwordBytes.fill(0)
                }
            }
        }

    suspend fun openText(password: String, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val passwordBytes = password.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.openText(passwordBytes, message)
                } finally {
                    passwordBytes.fill(0)
                }
            }
        }

    suspend fun createVault(password: String, content: String): ByteArray =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val passwordBytes = password.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.createVault(passwordBytes, content)
                } finally {
                    passwordBytes.fill(0)
                }
            }
        }

    suspend fun createVaultDual(
        passwordA: String,
        contentA: String,
        passwordB: String,
        contentB: String,
    ): ByteArray =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val bytesA = passwordA.toByteArray(Charsets.UTF_8)
                val bytesB = passwordB.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.createVaultDual(bytesA, contentA, bytesB, contentB)
                } finally {
                    bytesA.fill(0)
                    bytesB.fill(0)
                }
            }
        }

    suspend fun openVault(password: String, file: ByteArray): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val passwordBytes = password.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.openVault(passwordBytes, file)
                } finally {
                    passwordBytes.fill(0)
                }
            }
        }

    /** OpenVault plus the opened slot position, as JSON {content, slot}. */
    suspend fun openVaultWithSlot(password: String, file: ByteArray): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val passwordBytes = password.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.openVaultWithSlot(passwordBytes, file)
                } finally {
                    passwordBytes.fill(0)
                }
            }
        }

    suspend fun saveVault(password: String, file: ByteArray, content: String): ByteArray =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val passwordBytes = password.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.saveVault(passwordBytes, file, content)
                } finally {
                    passwordBytes.fill(0)
                }
            }
        }

    suspend fun generateIdentity(name: String): String =
        mutex.withLock { withContext(Dispatchers.Default) { Mobile.generatePortableIdentity(name) } }

    suspend fun identityFingerprint(publicIdentity: String): String =
        mutex.withLock { withContext(Dispatchers.Default) { Mobile.identityFingerprint(publicIdentity) } }

    suspend fun identityInfo(publicIdentity: String): String =
        mutex.withLock { withContext(Dispatchers.Default) { Mobile.identityInfo(publicIdentity) } }

    suspend fun publicIdentityFor(identity: VaultIdentity): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                Mobile.publicIdentityFor(identity.name, identity.agreementPrivate, identity.signingSeed)
            }
        }

    suspend fun sealRecipient(
        sender: VaultIdentity,
        recipientPublic: String,
        plaintext: String,
    ): String = mutex.withLock {
        withContext(Dispatchers.Default) {
            Mobile.sealRecipientText(
                sender.agreementPrivate, sender.signingSeed, recipientPublic, plaintext,
            )
        }
    }

    suspend fun openRecipient(identity: VaultIdentity, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                Mobile.openRecipientText(identity.agreementPrivate, identity.signingSeed, message)
            }
        }

    suspend fun sealSymmetric(keyBase64: String, plaintext: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) { Mobile.sealSymmetricText(keyBase64, plaintext) }
        }

    suspend fun openSymmetric(keyBase64: String, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) { Mobile.openSymmetricText(keyBase64, message) }
        }

    suspend fun exportVault(password: String, file: ByteArray, exportPassword: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val passwordBytes = password.toByteArray(Charsets.UTF_8)
                val exportBytes = exportPassword.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.exportVault(passwordBytes, file, exportBytes)
                } finally {
                    passwordBytes.fill(0)
                    exportBytes.fill(0)
                }
            }
        }

    suspend fun sealExportPassword(password: String, payload: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val bytes = password.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.sealExportWithPassword(bytes, payload)
                } finally {
                    bytes.fill(0)
                }
            }
        }

    suspend fun openExportPassword(password: String, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                val bytes = password.toByteArray(Charsets.UTF_8)
                try {
                    Mobile.openExportWithPassword(bytes, message)
                } finally {
                    bytes.fill(0)
                }
            }
        }

    suspend fun sealExportRecipient(
        sender: VaultIdentity,
        recipientPublic: String,
        payload: String,
    ): String = mutex.withLock {
        withContext(Dispatchers.Default) {
            Mobile.sealExportToRecipient(
                sender.agreementPrivate, sender.signingSeed, recipientPublic, payload,
            )
        }
    }

    suspend fun openExportRecipient(identity: VaultIdentity, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                Mobile.openExportFromRecipient(
                    identity.agreementPrivate, identity.signingSeed, message,
                )
            }
        }

    suspend fun devicePublicIdentity(device: DeviceIdentity): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                Mobile.devicePublicIdentity("", device.agreementPublic, device.signingPublic)
            }
        }

    suspend fun sealRecipientFromDevice(
        device: DeviceIdentity,
        recipientPublic: String,
        plaintext: String,
    ): String = mutex.withLock {
        withContext(Dispatchers.Default) {
            Mobile.sealRecipientFromDevice(
                device.agreementPublic, device.signingPublic, device.signer(),
                recipientPublic, plaintext,
            )
        }
    }

    suspend fun openRecipientWithDevice(device: DeviceIdentity, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                Mobile.openRecipientWithDevice(
                    device.agreementPublic, device.signingPublic, device.exchanger(), message,
                )
            }
        }

    suspend fun sealExportFromDevice(
        device: DeviceIdentity,
        recipientPublic: String,
        payload: String,
    ): String = mutex.withLock {
        withContext(Dispatchers.Default) {
            Mobile.sealExportFromDevice(
                device.agreementPublic, device.signingPublic, device.signer(),
                recipientPublic, payload,
            )
        }
    }

    suspend fun openExportWithDevice(device: DeviceIdentity, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                Mobile.openExportWithDevice(
                    device.agreementPublic, device.signingPublic, device.exchanger(), message,
                )
            }
        }

    suspend fun signFileHash(
        sender: VaultIdentity,
        hash: ByteArray,
        size: Long,
    ): String = mutex.withLock {
        withContext(Dispatchers.Default) {
            Mobile.signFileHash(sender.agreementPrivate, sender.signingSeed, hash, size)
        }
    }

    suspend fun signFileHashFromDevice(
        device: DeviceIdentity,
        hash: ByteArray,
        size: Long,
    ): String = mutex.withLock {
        withContext(Dispatchers.Default) {
            Mobile.signFileHashFromDevice(
                device.agreementPublic, device.signingPublic, device.signer(), hash, size,
            )
        }
    }

    /** JSON {fingerprint} on a valid 3DNS1; throws when invalid. */
    suspend fun verifyFileHash(message: String, hash: ByteArray, size: Long): String =
        mutex.withLock {
            withContext(Dispatchers.Default) { Mobile.verifyFileHash(message, hash, size) }
        }

    /** Wraps a per-file key in 3DNE1; wipes [key]. */
    suspend fun sealFileKey(
        sender: VaultIdentity,
        recipientPublic: String,
        key: ByteArray,
        pcvHash: ByteArray,
        pcvSize: Long,
    ): String = mutex.withLock {
        withContext(Dispatchers.Default) {
            try {
                Mobile.sealFileKeyToRecipient(
                    sender.agreementPrivate, sender.signingSeed, recipientPublic,
                    key, pcvHash, pcvSize,
                )
            } finally {
                key.fill(0)
            }
        }
    }

    /** Wraps a per-file key signed by the device identity; wipes [key]. */
    suspend fun sealFileKeyFromDevice(
        device: DeviceIdentity,
        recipientPublic: String,
        key: ByteArray,
        pcvHash: ByteArray,
        pcvSize: Long,
    ): String = mutex.withLock {
        withContext(Dispatchers.Default) {
            try {
                Mobile.sealFileKeyFromDevice(
                    device.agreementPublic, device.signingPublic, device.signer(),
                    recipientPublic, key, pcvHash, pcvSize,
                )
            } finally {
                key.fill(0)
            }
        }
    }

    suspend fun openFileKey(identity: VaultIdentity, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                Mobile.openFileKeyWithIdentity(
                    identity.agreementPrivate, identity.signingSeed, message,
                )
            }
        }

    suspend fun openFileKeyWithDevice(device: DeviceIdentity, message: String): String =
        mutex.withLock {
            withContext(Dispatchers.Default) {
                Mobile.openFileKeyWithDevice(
                    device.agreementPublic, device.signingPublic, device.exchanger(), message,
                )
            }
        }

    suspend fun exportMode(message: String): Long =
        mutex.withLock { withContext(Dispatchers.Default) { Mobile.exportModeOf(message) } }
}

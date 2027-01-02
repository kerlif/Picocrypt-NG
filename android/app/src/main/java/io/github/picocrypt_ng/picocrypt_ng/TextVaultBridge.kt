package io.github.picocrypt_ng.picocrypt_ng

import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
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

    // P1-7: an armed vault file key expires on its own. The tracker
    // decides due/stale; this scheduler only fires the clear. The
    // state flow lets the keyfile UI drop its sentinel entry when
    // the key expires or is cleared, instead of showing a phantom.
    private val armTracker = VaultKeyfileArmTracker()
    private val armScheduler = Executors.newSingleThreadScheduledExecutor { runnable ->
        Thread(runnable, "vault-keyfile-arm").apply { isDaemon = true }
    }
    @Volatile private var armExpiry: ScheduledFuture<*>? = null
    private val _vaultKeyfileArmed = MutableStateFlow(false)
    val vaultKeyfileArmed: StateFlow<Boolean> = _vaultKeyfileArmed.asStateFlow()

    /**
     * Arms the one-shot in-memory vault file key; wipes [key]. A
     * successful arm expires after
     * [VaultKeyfileArmTracker.ARM_TIMEOUT_MS] unless cleared first
     * (vault lock and manual keyfile clear both clear it).
     */
    fun setVaultKeyfile(key: ByteArray): Boolean = try {
        val armed = Mobile.setVaultKeyfile(key)
        if (armed) {
            val generation = armTracker.arm(System.currentTimeMillis())
            _vaultKeyfileArmed.value = true
            armExpiry?.cancel(false)
            armExpiry = armScheduler.schedule(
                {
                    if (armTracker.expireIfDue(System.currentTimeMillis(), generation)) {
                        _vaultKeyfileArmed.value = false
                        Mobile.clearVaultKeyfile()
                    }
                },
                VaultKeyfileArmTracker.ARM_TIMEOUT_MS,
                TimeUnit.MILLISECONDS,
            )
        }
        armed
    } finally {
        key.fill(0)
    }

    fun clearVaultKeyfile() {
        armTracker.clear()
        armExpiry?.cancel(false)
        armExpiry = null
        _vaultKeyfileArmed.value = false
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

    suspend fun exportMode(message: String): Long =
        mutex.withLock { withContext(Dispatchers.Default) { Mobile.exportModeOf(message) } }
}

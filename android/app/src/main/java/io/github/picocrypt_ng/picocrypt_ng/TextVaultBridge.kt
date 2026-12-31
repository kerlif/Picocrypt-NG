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
}

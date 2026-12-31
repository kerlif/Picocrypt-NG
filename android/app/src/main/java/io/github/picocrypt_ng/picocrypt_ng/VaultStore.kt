package io.github.picocrypt_ng.picocrypt_ng

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Outer wrapper for the vault file: AES-GCM under an Android Keystore key,
 * stored in private storage with atomic writes. The wrapper renews on
 * every save. A corrupt or undecryptable file raises and is never deleted
 * here, so a bad read cannot destroy the vault.
 */
class VaultStore(context: Context) {
    private val file = File(context.filesDir, "vault.bin")
    private val atomic = AtomicFile(file)

    fun exists(): Boolean = file.exists()

    /** Returns the unwrapped two-slot vault bytes, or null if absent. */
    fun read(): ByteArray? {
        if (!file.exists()) return null
        val wrapped = atomic.readFully()
        require(wrapped.size > IV_LEN + TAG_LEN) { "vault file too short" }
        val iv = wrapped.copyOfRange(0, IV_LEN)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, iv))
        return cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
    }

    fun write(vaultBytes: ByteArray) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val wrapped = cipher.iv + cipher.doFinal(vaultBytes)
        val stream = atomic.startWrite()
        try {
            stream.write(wrapped)
            atomic.finishWrite(stream)
        } catch (e: Exception) {
            atomic.failWrite(stream)
            throw e
        }
    }

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val ALIAS = "picocrypt_text_vault"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LEN = 12
        const val TAG_BITS = 128
        const val TAG_LEN = 16
    }
}

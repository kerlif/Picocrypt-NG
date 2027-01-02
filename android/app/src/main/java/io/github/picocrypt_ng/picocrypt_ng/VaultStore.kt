package io.github.picocrypt_ng.picocrypt_ng

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.AtomicFile
import androidx.annotation.RequiresApi
import java.io.File
import java.io.FileOutputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

/**
 * Outer wrapper for the vault file: AES-GCM under an Android Keystore
 * key, stored in private storage with atomic writes.
 *
 * Wrapper v2 layout: magic "3DNV" | version(1) | headerLen(2, BE) |
 * header JSON | IV(12) | ciphertext. The header JSON carries the
 * random Keystore alias names of the device-bound key sets, linked to
 * slot position 0 and 1, and is authenticated as GCM AAD. On API 31+
 * both sets (ECDH agreement + ECDSA signing, P-256) are always
 * generated together, even for an unused slot, so their existence
 * reveals nothing. Below API 31 the alias list is empty.
 *
 * A legacy v1 file (IV | ciphertext, no header) is upgraded on first
 * read: the original bytes are kept as vault.bin.bak while both key
 * sets are generated and the v2 file is written and synced in place.
 * The backup is deleted only after the new file has been re-read and
 * decrypted back to the same vault bytes; until then it is the
 * AtomicFile recovery copy, so an interrupted or unverified upgrade
 * restores the legacy file on the next read instead of leaving a torn
 * or wrong one. A corrupt file raises and is never deleted here.
 */
class VaultStore(context: Context) {
    private val file = File(context.filesDir, "vault.bin")
    private val backup = File(context.filesDir, "vault.bin.bak")
    private val atomic = AtomicFile(file)

    fun exists(): Boolean = file.exists()

    /** Aliases recorded in the wrapper header, per slot position. */
    fun slotAliases(): List<List<String>> {
        if (!file.exists()) return emptyList()
        val wrapped = atomic.readFully()
        return parseHeader(wrapped)?.second ?: emptyList()
    }

    /** Returns the unwrapped two-slot vault bytes, or null if absent. */
    fun read(): ByteArray? {
        if (!file.exists()) return null
        val wrapped = atomic.readFully()
        val parsed = parseHeader(wrapped)
        if (parsed == null) {
            // Legacy v1: unwrap, then upgrade in place with backup.
            val plain = unwrapLegacy(wrapped)
            upgrade(wrapped, plain)
            return plain
        }
        return decryptV2(wrapped, parsed.first)
    }

    /** Writes preserving the existing header aliases when present. */
    fun write(vaultBytes: ByteArray) {
        writeWithAliases(vaultBytes, slotAliases())
    }

    /**
     * First write of a fresh vault: orphaned device-bound keys from an
     * interrupted creation are deleted, then both slot key sets are
     * generated together (API 31+) before the file lands.
     */
    fun writeNew(vaultBytes: ByteArray) {
        deleteDeviceKeysExcept(emptySet())
        val aliases = generateSlotKeySets()
        writeWithAliases(vaultBytes, aliases)
    }

    /** Deletes the vault, its backup, and every device-bound key. */
    fun deleteVault() {
        deleteDeviceKeysExcept(emptySet())
        if (backup.exists()) backup.delete()
        if (file.exists()) file.delete()
        AtomicFile(file).delete()
    }

    private fun upgrade(legacyWrapped: ByteArray, plain: ByteArray) {
        // Always refresh the backup from the file just read, so the
        // recovery copy is the current legacy vault, never a stale one.
        val backupStream = AtomicFile(backup).startWrite()
        try {
            backupStream.write(legacyWrapped)
            AtomicFile(backup).finishWrite(backupStream)
        } catch (e: Exception) {
            AtomicFile(backup).failWrite(backupStream)
            throw e
        }
        deleteDeviceKeysExcept(emptySet())
        val aliases = generateSlotKeySets()
        // Write in place instead of through AtomicFile(file): AtomicFile
        // would delete vault.bin.bak in finishWrite, before the new file
        // is verified. Keeping the backup during this write preserves
        // AtomicFile recovery -- if the process dies here, the next
        // readFully() restores the legacy file from the backup.
        val wrapped = wrap(plain, aliases)
        FileOutputStream(file).use { stream ->
            stream.write(wrapped)
            stream.flush()
            stream.fd.sync()
        }
        // Verified read of the new file, bypassing AtomicFile.readFully
        // (which would restore the backup over the new file). Only a
        // byte-identical decrypt allows the backup to be deleted; on
        // any failure it stays for recovery and the read raises.
        val reread = file.readBytes()
        val parsed = parseHeader(reread)
            ?: throw IllegalStateException("vault upgrade verification failed")
        val verified = decryptV2(reread, parsed.first)
        val matches = verified.contentEquals(plain)
        verified.fill(0)
        check(matches) { "vault upgrade verification failed" }
        deleteVaultBackupAfterVerifiedRead(backup, verified = true)
    }

    private fun decryptV2(wrapped: ByteArray, headerLen: Int): ByteArray {
        val header = wrapped.copyOfRange(0, headerLen)
        val iv = wrapped.copyOfRange(headerLen, headerLen + IV_LEN)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(header)
        return cipher.doFinal(wrapped, headerLen + IV_LEN, wrapped.size - headerLen - IV_LEN)
    }

    private fun writeWithAliases(vaultBytes: ByteArray, aliases: List<List<String>>) {
        val wrapped = wrap(vaultBytes, aliases)
        val stream = atomic.startWrite()
        try {
            stream.write(wrapped)
            atomic.finishWrite(stream)
        } catch (e: Exception) {
            atomic.failWrite(stream)
            throw e
        }
    }

    private fun wrap(vaultBytes: ByteArray, aliases: List<List<String>>): ByteArray {
        val headerJson = JSONObject().put("schema", 2).put(
            "slots",
            JSONArray().apply {
                for (slot in aliases) put(JSONArray(slot))
            },
        ).toString().toByteArray(Charsets.UTF_8)
        val header = MAGIC + byteArrayOf(2) +
            byteArrayOf((headerJson.size shr 8).toByte(), headerJson.size.toByte()) + headerJson
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(header)
        return header + cipher.iv + cipher.doFinal(vaultBytes)
    }

    private fun unwrapLegacy(wrapped: ByteArray): ByteArray {
        require(wrapped.size > IV_LEN + TAG_LEN) { "vault file too short" }
        val iv = wrapped.copyOfRange(0, IV_LEN)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, iv))
        return cipher.doFinal(wrapped, IV_LEN, wrapped.size - IV_LEN)
    }

    /** Returns header length and slot aliases, or null for legacy v1. */
    private fun parseHeader(wrapped: ByteArray): Pair<Int, List<List<String>>>? {
        if (wrapped.size < MAGIC.size + 3) return null
        if (!wrapped.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) return null
        require(wrapped[MAGIC.size].toInt() == 2) { "unknown vault wrapper version" }
        val jsonLen = ((wrapped[MAGIC.size + 1].toInt() and 0xff) shl 8) or
            (wrapped[MAGIC.size + 2].toInt() and 0xff)
        val headerLen = MAGIC.size + 3 + jsonLen
        require(wrapped.size > headerLen + IV_LEN + TAG_LEN) { "vault file too short" }
        val root = JSONObject(String(wrapped, MAGIC.size + 3, jsonLen, Charsets.UTF_8))
        val slots = root.optJSONArray("slots") ?: JSONArray()
        val aliases = List(slots.length()) { i ->
            val slot = slots.getJSONArray(i)
            List(slot.length()) { j -> slot.getString(j) }
        }
        return headerLen to aliases
    }

    /**
     * Generates one ECDH + one ECDSA P-256 key per slot position 0 and
     * 1 with random alias names. Empty below API 31, where PURPOSE_AGREE_KEY
     * does not exist.
     */
    private fun generateSlotKeySets(): List<List<String>> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return emptyList()
        val random = SecureRandom()
        return List(2) { slot ->
            val suffix = ByteArray(9).also { random.nextBytes(it) }
            val base = ALIAS_PREFIX + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(suffix) + "_slot" + slot
            val agree = base + "_ecdh"
            val sign = base + "_ecdsa"
            generateEcKey(agree, KeyProperties.PURPOSE_AGREE_KEY)
            generateEcKey(
                sign,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            )
            listOf(agree, sign)
        }
    }

    // Only called on API 31+ (see generateDeviceKeySets); the
    // annotation lets lint see StrongBox APIs (28+) are safe here.
    @RequiresApi(Build.VERSION_CODES.S)
    private fun generateEcKey(alias: String, purposes: Int) {
        fun spec(strongBox: Boolean): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(alias, purposes)
                .setAlgorithmParameterSpec(
                    java.security.spec.ECGenParameterSpec("secp256r1"),
                )
                .setDigests(KeyProperties.DIGEST_SHA256)
            // setIsStrongBoxBacked requires API 28; minSdk is 26.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(strongBox)
            }
            return builder.build()
        }
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                .apply { initialize(spec(true)) }.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                .apply { initialize(spec(false)) }.generateKeyPair()
        }
    }

    /** Deletes every app-prefix device-bound key not in [keep]. */
    private fun deleteDeviceKeysExcept(keep: Set<String>) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val aliases = keyStore.aliases().toList()
        for (alias in aliases) {
            if (alias.startsWith(ALIAS_PREFIX) && alias !in keep) {
                keyStore.deleteEntry(alias)
            }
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
        const val ALIAS_PREFIX = "3dn_vault_"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_LEN = 12
        const val TAG_BITS = 128
        const val TAG_LEN = 16
        val MAGIC = byteArrayOf('3'.code.toByte(), 'D'.code.toByte(), 'N'.code.toByte(), 'V'.code.toByte())
    }
}

/**
 * Deletes the legacy-vault backup (and AtomicFile's own temp copy of
 * it, vault.bin.bak.bak) only when the replacement vault file has
 * been verified by a successful re-read. Unverified, the backup is
 * left untouched for recovery. Best-effort: returns whether the
 * backup is gone, but a failed delete does not fail the vault read --
 * the next upgrade attempt retries it.
 */
internal fun deleteVaultBackupAfterVerifiedRead(backup: File, verified: Boolean): Boolean {
    if (!verified) return false
    if (backup.exists()) backup.delete()
    val atomicTemp = File(backup.path + ".bak")
    if (atomicTemp.exists()) atomicTemp.delete()
    return !backup.exists() && !atomicTemp.exists()
}

package io.github.picocrypt_ng.picocrypt_ng

import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import mobile.DeviceSigner
import mobile.ECDHExchanger
import mobile.Mobile

/**
 * The device-bound identity of one vault slot (phase 5): P-256 ECDH
 * agreement + P-256 ECDSA signing keys generated inside Android
 * Keystore at vault creation/upgrade (both slot sets together, even
 * for an unused slot). Private keys never leave Keystore and cannot
 * be exported; Go HPKE and signing reach them only through the
 * gomobile callbacks below. Available on API 31+ only, where
 * PURPOSE_AGREE_KEY exists; hidden below that.
 *
 * Clearing app data or uninstalling removes these Keystore keys with
 * the app, so a device-bound identity does not survive either; the
 * vault password and encrypted exports remain the recovery path.
 */
class DeviceIdentity private constructor(
    val agreementPublic: ByteArray,
    val signingPublic: ByteArray,
    val level: Level,
    private val agreePrivate: PrivateKey,
    private val signPrivate: PrivateKey,
    private val agreePublicKey: ECPublicKey,
) {
    /** Where the keys actually live, strongest first. */
    enum class Level { STRONGBOX, TEE, SOFTWARE, UNKNOWN }

    fun exchanger(): ECDHExchanger = object : ECDHExchanger {
        override fun ecdh(remotePublicKey: ByteArray): ByteArray {
            val remote = decodePoint(remotePublicKey)
            val remoteKey = KeyFactory.getInstance("EC").generatePublic(
                ECPublicKeySpec(remote, agreePublicKey.params),
            )
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(agreePrivate)
            agreement.doPhase(remoteKey, true)
            return agreement.generateSecret()
        }
    }

    fun signer(): DeviceSigner = object : DeviceSigner {
        override fun sign(data: ByteArray): ByteArray {
            val signature = Signature.getInstance("SHA256withECDSA")
            signature.initSign(signPrivate)
            signature.update(data)
            return signature.sign()
        }
    }

    /**
     * Protection test on this slot's real agreement key: HPKE seal,
     * open through Keystore, and tamper rejection in Go; the UI shows
     * only the actual protection level and light advice.
     */
    suspend fun protectionTest(): Level = withContext(Dispatchers.Default) {
        Mobile.hpkeSpike(agreementPublic, exchanger())
        level
    }

    companion object {
        fun isSupported(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S

        /**
         * Loads the key set recorded for [slot] in the wrapper header
         * ([aliases] is [ecdhAlias, ecdsaAlias]), or null below
         * API 31 or when the set is absent.
         */
        @RequiresApi(Build.VERSION_CODES.S)
        fun load(aliases: List<String>): DeviceIdentity? {
            if (aliases.size != 2) return null
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val agreeEntry = keyStore.getEntry(aliases[0], null) as? KeyStore.PrivateKeyEntry
                ?: return null
            val signEntry = keyStore.getEntry(aliases[1], null) as? KeyStore.PrivateKeyEntry
                ?: return null
            val agreePublic = agreeEntry.certificate.publicKey as ECPublicKey
            val signPublic = signEntry.certificate.publicKey as ECPublicKey
            // The weaker of the two keys is the honest level.
            val level = weaker(
                protectionLevel(agreeEntry.privateKey),
                protectionLevel(signEntry.privateKey),
            )
            return DeviceIdentity(
                agreementPublic = pointBytes(agreePublic),
                signingPublic = pointBytes(signPublic),
                level = level,
                agreePrivate = agreeEntry.privateKey,
                signPrivate = signEntry.privateKey,
                agreePublicKey = agreePublic,
            )
        }

        private fun weaker(a: Level, b: Level): Level =
            if (a.ordinal >= b.ordinal) a else b

        @RequiresApi(Build.VERSION_CODES.S)
        private fun protectionLevel(privateKey: PrivateKey): Level {
            val factory = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
            return when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> Level.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> Level.TEE
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> Level.SOFTWARE
                else -> Level.UNKNOWN
            }
        }

        private fun pointBytes(key: ECPublicKey): ByteArray =
            byteArrayOf(0x04) + fixed32(key.w.affineX) + fixed32(key.w.affineY)

        private fun fixed32(value: BigInteger): ByteArray {
            val raw = value.toByteArray()
            val out = ByteArray(32)
            val src = if (raw.size > 32) raw.copyOfRange(raw.size - 32, raw.size) else raw
            src.copyInto(out, 32 - src.size)
            return out
        }

        private fun decodePoint(bytes: ByteArray): ECPoint {
            require(bytes.size == 65 && bytes[0] == 0x04.toByte()) { "bad EC point" }
            val x = BigInteger(1, bytes.copyOfRange(1, 33))
            val y = BigInteger(1, bytes.copyOfRange(33, 65))
            return ECPoint(x, y)
        }
    }
}

/** Public half of a slot device identity, for display and sharing. */
data class DeviceIdentityInfo(
    val publicIdentity: String,
    val fingerprint: String,
    val level: DeviceIdentity.Level,
)

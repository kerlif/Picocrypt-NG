package io.github.picocrypt_ng.picocrypt_ng

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.KeyAgreement
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import mobile.ECDHExchanger
import mobile.Mobile

/**
 * Phase 0 prototype for the device-bound identity: a P-256 ECDH key
 * generated inside Android Keystore (StrongBox when available), with
 * the ECDH operation passed to Go HPKE through a gomobile callback.
 * The private key never leaves Keystore.
 */
object DeviceKeySpike {
    private const val ALIAS = "picocrypt_spike_ecdh_v1"

    /** Where the device-bound key actually lives, strongest first. */
    enum class Level { STRONGBOX, TEE, SOFTWARE, UNKNOWN }

    @RequiresApi(Build.VERSION_CODES.S)
    suspend fun run(): Level = withContext(Dispatchers.Default) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!keyStore.containsAlias(ALIAS)) {
            generate(keyStore, strongBox = true)
        }
        val entry = keyStore.getEntry(ALIAS, null) as KeyStore.PrivateKeyEntry
        val privateKey: PrivateKey = entry.privateKey
        val publicKey = entry.certificate.publicKey as ECPublicKey
        val point = publicKey.w
        val publicBytes = byteArrayOf(0x04) +
            fixed32(point.affineX) + fixed32(point.affineY)

        val exchanger = object : ECDHExchanger {
            override fun ecdh(remotePublicKey: ByteArray): ByteArray {
                val remote = decodePoint(remotePublicKey)
                val keyFactory = KeyFactory.getInstance("EC")
                val remoteKey = keyFactory.generatePublic(
                    ECPublicKeySpec(remote, publicKey.params),
                )
                val agreement = KeyAgreement.getInstance("ECDH")
                agreement.init(privateKey)
                agreement.doPhase(remoteKey, true)
                return agreement.generateSecret()
            }
        }

        // Throws unless sealing, opening through Keystore, and
        // tamper rejection all pass; the UI shows only the level.
        Mobile.hpkeSpike(publicBytes, exchanger)
        protectionLevel(privateKey)
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private fun generate(keyStore: KeyStore, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_AGREE_KEY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                .apply { initialize(spec) }
                .generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            if (!strongBox) throw e
            if (keyStore.containsAlias(ALIAS)) keyStore.deleteEntry(ALIAS)
            generate(keyStore, strongBox = false)
        }
    }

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

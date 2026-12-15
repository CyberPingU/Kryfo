// SPDX-License-Identifier: GPL-3.0-or-later
package app.kryfo

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

// CTAP2 crypto helpers: P-256 ECDH key agreement and AES-CBC / HMAC-SHA256
// for PIN/UV auth protocol 1.
internal object Ctap2 {
    data class ParsedAuthData(
        val credentialId: ByteArray?,
        val cosePublicKeyBytes: ByteArray?,
        val extensions: Map<*, *>,
    )

    data class EphemeralAgreement(
        val sharedSecret: ByteArray,
        val platformCose: Map<Long, Any>,
    )

    fun parseAuthData(authData: ByteArray, hasAttested: Boolean = true): ParsedAuthData {
        if (authData.size < 37) throw NfcFido.CtapException(-1, "short authData")
        val flags = authData[32].toInt() and 0xFF
        val attested = hasAttested && (flags and 0x40) != 0
        val hasExt = (flags and 0x80) != 0
        var off = 37
        var credId: ByteArray? = null
        var pubBytes: ByteArray? = null
        if (attested) {
            if (authData.size < off + 18) throw NfcFido.CtapException(-1, "short attested data")
            off += 16 // aaguid
            val len = ((authData[off].toInt() and 0xFF) shl 8) or (authData[off + 1].toInt() and 0xFF)
            off += 2
            if (authData.size < off + len) throw NfcFido.CtapException(-1, "short credId")
            credId = authData.copyOfRange(off, off + len)
            off += len
            val (decodedPub, nextOff) = Cbor.decodeWithEnd(authData, off)
            if (decodedPub !is Map<*, *>) throw NfcFido.CtapException(-1, "invalid cose key")
            pubBytes = authData.copyOfRange(off, nextOff)
            off = nextOff
        }
        val exts = if (hasExt && off < authData.size) {
            (Cbor.decode(authData, off) as? Map<*, *>) ?: emptyMap<Any, Any>()
        } else {
            emptyMap<Any, Any>()
        }
        return ParsedAuthData(credId, pubBytes, exts)
    }

    fun ecdhSharedSecret(peerCose: Map<*, *>): EphemeralAgreement {
        val x = peerCose[-2L] as? ByteArray ?: throw NfcFido.CtapException(-1, "missing cose x")
        val y = peerCose[-3L] as? ByteArray ?: throw NfcFido.CtapException(-1, "missing cose y")
        val params = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }
        val ecSpec = params.getParameterSpec(ECParameterSpec::class.java)
        val peerPoint = ECPoint(BigInteger(1, x), BigInteger(1, y))
        val peerPub = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(peerPoint, ecSpec))

        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ecSpec) }
        val kp = kpg.generateKeyPair()
        val ka = KeyAgreement.getInstance("ECDH").apply {
            init(kp.private)
            doPhase(peerPub, true)
        }
        val shared = NfcFido.sha256(ka.generateSecret())
        val myPub = kp.public as ECPublicKey
        val platformCose = linkedMapOf<Long, Any>(
            1L to 2L,
            3L to -25L,
            -1L to 1L,
            -2L to fixed32(myPub.w.affineX),
            -3L to fixed32(myPub.w.affineY),
        )
        return EphemeralAgreement(shared, platformCose)
    }

    fun aesCbcEncrypt(key: ByteArray, data: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/CBC/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(ByteArray(16)))
        return c.doFinal(data)
    }

    fun aesCbcDecrypt(key: ByteArray, data: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/CBC/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(ByteArray(16)))
        return c.doFinal(data)
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(key, "HmacSHA256"))
        return m.doFinal(data)
    }

    fun pinHash(pin: String): ByteArray =
        NfcFido.sha256(pin.toByteArray(Charsets.UTF_8)).copyOf(16)

    fun pinUvAuthParam(pinToken: ByteArray, data: ByteArray): ByteArray =
        hmacSha256(pinToken, data).copyOf(16)

    fun fixed32(n: BigInteger): ByteArray {
        val raw = n.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> ByteArray(32 - raw.size) + raw
        }
    }
}

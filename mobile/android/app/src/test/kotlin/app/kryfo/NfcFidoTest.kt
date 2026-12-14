// SPDX-License-Identifier: GPL-3.0-or-later
package app.kryfo

import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcFidoTest {
    @Test
    fun cborRoundtripAndCanonicalOrder() {
        val input = linkedMapOf<Any, Any>(
            "z" to true,
            10L to "ten",
            -7L to byteArrayOf(1, 2, 3),
            1L to listOf(1L, -25L, false),
        )
        val encoded = Cbor.encode(input)
        val decoded = Cbor.decode(encoded) as Map<*, *>
        assertEquals(true, decoded["z"])
        assertEquals("ten", decoded[10L])
        assertArrayEquals(byteArrayOf(1, 2, 3), decoded[-7L] as ByteArray)
        assertEquals(listOf(1L, -25L, false), decoded[1L])

        // canonical order puts 1-byte ints before 1-byte text strings
        val keys = decoded.keys.toList()
        assertEquals(1L, keys[0])
        assertEquals(10L, keys[1])
        assertEquals(-7L, keys[2])
        assertEquals("z", keys[3])
    }

    @Test
    fun parseAuthDataExtractsCredentialAndExtensions() {
        val coseKey = linkedMapOf<Long, Any>(
            1L to 2L,
            3L to -7L,
            -1L to 1L,
            -2L to ByteArray(32) { 0x11 },
            -3L to ByteArray(32) { 0x22 },
        )
        val credId = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte())
        val ext = mapOf("hmac-secret" to true)

        val buf = ByteArrayOutputStream()
        buf.write(ByteArray(32) { 0x01 }) // rpIdHash
        buf.write(0x01 or 0x40 or 0x80) // UP | AT | ED
        buf.write(byteArrayOf(0, 0, 0, 1)) // signCount
        buf.write(ByteArray(16) { 0x05 }) // aaguid
        buf.write(0x00)
        buf.write(credId.size)
        buf.write(credId)
        buf.write(Cbor.encode(coseKey))
        buf.write(Cbor.encode(ext))

        val parsed = Ctap2.parseAuthData(buf.toByteArray(), hasAttested = true)
        assertArrayEquals(credId, parsed.credentialId)
        assertNotNull(parsed.cosePublicKeyBytes)
        assertEquals(true, parsed.extensions["hmac-secret"])
    }

    @Test
    fun ecdhAndAesCbcHmacSecretRoundtrip() {
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }
        val tokenKp = kpg.generateKeyPair()
        val tokenPub = tokenKp.public as ECPublicKey
        val tokenCose = linkedMapOf<Long, Any>(
            1L to 2L,
            3L to -25L,
            -1L to 1L,
            -2L to Ctap2.fixed32(tokenPub.w.affineX),
            -3L to Ctap2.fixed32(tokenPub.w.affineY),
        )

        val agreement = Ctap2.ecdhSharedSecret(tokenCose)
        assertEquals(32, agreement.sharedSecret.size)

        val salt = ByteArray(32) { it.toByte() }
        val enc = Ctap2.aesCbcEncrypt(agreement.sharedSecret, salt)
        val mac = Ctap2.hmacSha256(agreement.sharedSecret, enc)
        assertEquals(32, enc.size)
        assertEquals(32, mac.size)

        val dec = Ctap2.aesCbcDecrypt(agreement.sharedSecret, enc)
        assertArrayEquals(salt, dec)
        assertTrue(NfcFido.toHex(dec).length == 64)
    }

    @Test
    fun clientPinHashAndAuthParamRoundtrip() {
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }
        val tokenKp = kpg.generateKeyPair()
        val tokenPub = tokenKp.public as ECPublicKey
        val tokenCose = linkedMapOf<Long, Any>(
            1L to 2L,
            3L to -25L,
            -1L to 1L,
            -2L to Ctap2.fixed32(tokenPub.w.affineX),
            -3L to Ctap2.fixed32(tokenPub.w.affineY),
        )
        val agreement = Ctap2.ecdhSharedSecret(tokenCose)

        val pinHash = Ctap2.pinHash("123456")
        assertEquals(16, pinHash.size)
        val pinHashEnc = Ctap2.aesCbcEncrypt(agreement.sharedSecret, pinHash)
        assertArrayEquals(pinHash, Ctap2.aesCbcDecrypt(agreement.sharedSecret, pinHashEnc))

        val pinToken = ByteArray(16) { (it + 1).toByte() }
        val pinTokenEnc = Ctap2.aesCbcEncrypt(agreement.sharedSecret, pinToken)
        val unwrappedToken = Ctap2.aesCbcDecrypt(agreement.sharedSecret, pinTokenEnc)
        assertArrayEquals(pinToken, unwrappedToken)

        val clientDataHash = ByteArray(32) { 0x42 }
        val authParam = Ctap2.pinUvAuthParam(unwrappedToken, clientDataHash)
        assertEquals(16, authParam.size)
        assertArrayEquals(
            Ctap2.hmacSha256(pinToken, clientDataHash).copyOf(16),
            authParam,
        )
    }
}

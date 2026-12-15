// SPDX-License-Identifier: GPL-3.0-or-later
package app.kryfo

import android.app.Activity
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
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

// fido2 / ctap2 over nfc (IsoDep): enrolls a non-resident credential with
// hmac-secret when supported, and asserts silently on the lock screen.
class NfcFido(
    private val activity: Activity,
    private val channel: MethodChannel,
) : NfcAdapter.ReaderCallback {

    private val main = Handler(Looper.getMainLooper())
    private val rng = SecureRandom()

    private sealed class Mode {
        data class Enroll(
            val rpId: String,
            val userId: ByteArray,
            val userName: String,
            val salt: ByteArray,
            val fidoPin: String? = null,
        ) : Mode()

        object EnrollNdef : Mode()

        data class Unlock(
            val rpId: String,
            val credentialIds: List<ByteArray>,
            val challenge: ByteArray,
            val salt: ByteArray?,
            val allowNdef: Boolean = false,
        ) : Mode()
    }

    @Volatile
    private var mode: Mode? = null

    @Volatile
    private var lastTagHandledAt: Long = 0L

    private var pendingDisable: Runnable? = null

    fun handle(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "isAvailable" -> {
                val adapter = NfcAdapter.getDefaultAdapter(activity)
                result.success(
                    mapOf(
                        "supported" to (adapter != null),
                        "enabled" to (adapter?.isEnabled == true),
                    )
                )
            }
            "startEnroll" -> {
                val rpId = call.argument<String>("rpId")
                val userIdHex = call.argument<String>("userIdHex")
                val userName = call.argument<String>("userName") ?: "H-Kryfo"
                val saltHex = call.argument<String>("saltHex")
                if (rpId.isNullOrEmpty() || userIdHex.isNullOrEmpty() || saltHex.isNullOrEmpty()) {
                    result.error("bad_args", "missing enroll arguments", null)
                    return
                }
                val userId = fromHex(userIdHex)
                val salt = fromHex(saltHex)
                val fidoPin = call.argument<String?>("fidoPin")
                if (userId == null || salt == null || salt.size != 32) {
                    result.error("bad_args", "invalid hex or salt length", null)
                    return
                }
                mode = Mode.Enroll(rpId, userId, userName, salt, fidoPin)
                result.success(startReader(skipNdefCheck = true))
            }
            "startNdefEnroll" -> {
                mode = Mode.EnrollNdef
                result.success(startReader(skipNdefCheck = false))
            }
            "startUnlock" -> {
                val rpId = call.argument<String>("rpId")
                val idsHex = call.argument<List<String>>("credentialIdsHex") ?: emptyList()
                val challengeHex = call.argument<String?>("challengeHex")
                val saltHex = call.argument<String?>("saltHex")
                val allowNdef = call.argument<Boolean>("allowNdef") ?: false
                if (rpId.isNullOrEmpty() || (idsHex.isEmpty() && !allowNdef)) {
                    result.error("bad_args", "missing unlock arguments", null)
                    return
                }
                if (idsHex.isNotEmpty() && challengeHex.isNullOrEmpty()) {
                    result.error("bad_args", "missing challenge", null)
                    return
                }
                val ids = idsHex.mapNotNull { fromHex(it) }
                val challenge = if (challengeHex != null) fromHex(challengeHex) else ByteArray(0)
                val salt = if (saltHex != null) fromHex(saltHex) else null
                if (ids.size != idsHex.size || challenge == null || (salt != null && salt.size != 32)) {
                    result.error("bad_args", "invalid unlock hex", null)
                    return
                }
                mode = Mode.Unlock(rpId, ids, challenge, salt, allowNdef)
                result.success(startReader(skipNdefCheck = !allowNdef))
            }
            "stop" -> {
                stop()
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    private fun startReader(skipNdefCheck: Boolean = true): Boolean {
        val adapter = NfcAdapter.getDefaultAdapter(activity) ?: return false
        if (!adapter.isEnabled) return false
        pendingDisable?.let { main.removeCallbacks(it) }
        pendingDisable = null
        var flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS
        if (skipNdefCheck) {
            flags = flags or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
        }
        adapter.enableReaderMode(activity, this, flags, null)
        return true
    }

    fun stop(immediate: Boolean = false) {
        mode = null
        pendingDisable?.let { main.removeCallbacks(it) }
        pendingDisable = null
        if (!immediate) {
            val elapsed = SystemClock.elapsedRealtime() - lastTagHandledAt
            if (elapsed in 0 until TAG_SUPPRESS_MS) {
                val r = Runnable {
                    pendingDisable = null
                    if (mode == null) {
                        disableReaderNow()
                    }
                }
                pendingDisable = r
                main.postDelayed(r, TAG_SUPPRESS_MS - elapsed)
                return
            }
        }
        disableReaderNow()
    }

    private fun disableReaderNow() {
        try {
            NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity)
        } catch (_: Exception) {
        }
    }

    private fun markTagHandled(tag: Tag) {
        lastTagHandledAt = SystemClock.elapsedRealtime()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                NfcAdapter.getDefaultAdapter(activity)?.ignore(tag, TAG_SUPPRESS_MS.toInt(), null, null)
            } catch (_: Exception) {
            }
        }
    }

    override fun onTagDiscovered(tag: Tag) {
        val current = mode ?: return
        try {
            handleTag(tag, current)
        } finally {
            markTagHandled(tag)
        }
    }

    private fun handleTag(tag: Tag, current: Mode) {
        if (current is Mode.EnrollNdef) {
            try {
                emit(runEnrollNdef(tag))
            } catch (e: Exception) {
                emit(mapOf("ok" to false, "kind" to "enroll_ndef", "error" to "io_error", "message" to (e.message ?: "")))
            }
            return
        }
        if (current is Mode.Unlock) {
            val iso = if (current.credentialIds.isNotEmpty()) IsoDep.get(tag) else null
            if (iso == null) {
                if (current.allowNdef) {
                    try {
                        emit(runUnlockNdef(tag))
                    } catch (e: Exception) {
                        emit(mapOf("ok" to false, "kind" to "unlock_ndef", "error" to "io_error", "message" to (e.message ?: "")))
                    }
                } else {
                    emit(mapOf("ok" to false, "error" to "not_isodep"))
                }
                return
            }
            try {
                iso.connect()
                iso.timeout = 5000
                emit(runUnlock(iso, current))
            } catch (e: CtapException) {
                emit(mapOf("ok" to false, "error" to "ctap_${e.code}", "message" to (e.message ?: "")))
            } catch (e: Exception) {
                emit(mapOf("ok" to false, "error" to "io_error", "message" to (e.message ?: "")))
            } finally {
                try {
                    iso.close()
                } catch (_: Exception) {
                }
            }
            return
        }
        val iso = IsoDep.get(tag)
        if (iso == null) {
            emit(mapOf("ok" to false, "error" to "not_isodep"))
            return
        }
        try {
            iso.connect()
            iso.timeout = 5000
            emit(runEnroll(iso, current as Mode.Enroll))
        } catch (e: CtapException) {
            emit(mapOf("ok" to false, "error" to "ctap_${e.code}", "message" to (e.message ?: "")))
        } catch (e: Exception) {
            emit(mapOf("ok" to false, "error" to "io_error", "message" to (e.message ?: "")))
        } finally {
            try {
                iso.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun runEnrollNdef(tag: Tag): Map<String, Any?> {
        val keyId = ByteArray(16).also { rng.nextBytes(it) }
        val secret = ByteArray(32).also { rng.nextBytes(it) }
        val payload = keyId + secret
        val record = NdefRecord.createMime(NDEF_MIME_TYPE, payload)
        val msg = NdefMessage(arrayOf(record))
        val msgSize = msg.toByteArray().size

        val ndef = Ndef.get(tag)
        if (ndef != null) {
            try {
                ndef.connect()
                if (!ndef.isWritable) {
                    return mapOf("ok" to false, "kind" to "enroll_ndef", "error" to "ndef_readonly")
                }
                if (msgSize > ndef.maxSize) {
                    return mapOf("ok" to false, "kind" to "enroll_ndef", "error" to "ndef_too_small")
                }
                ndef.writeNdefMessage(msg)
            } finally {
                try {
                    ndef.close()
                } catch (_: Exception) {
                }
            }
        } else {
            val fmt = NdefFormatable.get(tag)
                ?: return mapOf("ok" to false, "kind" to "enroll_ndef", "error" to "not_ndef")
            try {
                fmt.connect()
                fmt.format(msg)
            } finally {
                try {
                    fmt.close()
                } catch (_: Exception) {
                }
            }
        }
        return mapOf(
            "ok" to true,
            "kind" to "enroll_ndef",
            "credentialId" to toHex(keyId),
            "secret" to toHex(secret),
        )
    }

    private fun runUnlockNdef(tag: Tag): Map<String, Any?> {
        val ndef = Ndef.get(tag)
            ?: return mapOf("ok" to false, "kind" to "unlock_ndef", "error" to "not_ndef")
        try {
            ndef.connect()
            val msg = ndef.ndefMessage ?: ndef.cachedNdefMessage
                ?: return mapOf("ok" to false, "kind" to "unlock_ndef", "error" to "ndef_empty")
            for (rec in msg.records) {
                if (rec.tnf == NdefRecord.TNF_MIME_MEDIA &&
                    String(rec.type, Charsets.US_ASCII) == NDEF_MIME_TYPE &&
                    rec.payload.size == 48
                ) {
                    val keyId = rec.payload.copyOfRange(0, 16)
                    val secret = rec.payload.copyOfRange(16, 48)
                    return mapOf(
                        "ok" to true,
                        "kind" to "unlock_ndef",
                        "credentialId" to toHex(keyId),
                        "secret" to toHex(secret),
                    )
                }
            }
            return mapOf("ok" to false, "kind" to "unlock_ndef", "error" to "ndef_no_match")
        } finally {
            try {
                ndef.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun emit(payload: Map<String, Any?>) {
        main.post { channel.invokeMethod("onResult", payload) }
    }

    private fun runEnroll(iso: IsoDep, m: Mode.Enroll): Map<String, Any?> {
        selectFido2(iso)
        val info = getInfo(iso)
        val exts = (info[2L] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()
        val options = info[4L] as? Map<*, *> ?: emptyMap<Any, Any>()
        val pinProtos = (info[6L] as? List<*>)?.mapNotNull { (it as? Number)?.toInt() } ?: emptyList()
        val useHmac = exts.contains("hmac-secret") && pinProtos.contains(1)

        var pinToken: ByteArray? = null
        if (options["clientPin"] == true) {
            val pin = m.fidoPin
            if (pin.isNullOrEmpty()) {
                return mapOf(
                    "ok" to false,
                    "kind" to "enroll",
                    "error" to "pin_required",
                )
            }
            if (!pinProtos.contains(1)) {
                throw CtapException(-1, "pin protocol 1 unsupported")
            }
            val kaRsp = ctapCommand(iso, 0x06, Cbor.encode(mapOf(1L to 1L, 2L to 2L)))
            val peerCose = kaRsp[1L] as? Map<*, *> ?: throw CtapException(-1, "missing keyAgreement")
            val ephem = Ctap2.ecdhSharedSecret(peerCose)
            val pinHashEnc = Ctap2.aesCbcEncrypt(ephem.sharedSecret, Ctap2.pinHash(pin))
            val pinReq = linkedMapOf<Any, Any>(
                1L to 1L,
                2L to 5L,
                3L to ephem.platformCose,
                6L to pinHashEnc,
            )
            val pinRsp = ctapCommand(iso, 0x06, Cbor.encode(pinReq))
            val pinTokenEnc = pinRsp[2L] as? ByteArray ?: throw CtapException(-1, "missing pinToken")
            pinToken = Ctap2.aesCbcDecrypt(ephem.sharedSecret, pinTokenEnc)
        }

        val clientDataHash = ByteArray(32).also { rng.nextBytes(it) }
        val req = linkedMapOf<Any, Any>(
            1L to clientDataHash,
            2L to mapOf("id" to m.rpId, "name" to "H-Kryfo"),
            3L to mapOf("id" to m.userId, "name" to m.userName, "displayName" to m.userName),
            4L to listOf(mapOf("type" to "public-key", "alg" to -7L)),
            7L to mapOf("rk" to false),
        )
        if (useHmac) {
            req[6L] = mapOf("hmac-secret" to true)
        }
        if (pinToken != null) {
            req[8L] = Ctap2.pinUvAuthParam(pinToken, clientDataHash)
            req[9L] = 1L
        }
        val rsp = ctapCommand(iso, 0x01, Cbor.encode(req))
        val authData = rsp[2L] as? ByteArray ?: throw CtapException(-1, "missing authData")
        val parsed = Ctap2.parseAuthData(authData)
        val credId = parsed.credentialId ?: throw CtapException(-1, "missing credentialId")
        val pubKey = parsed.cosePublicKeyBytes ?: throw CtapException(-1, "missing publicKey")
        val hmacEnabled = useHmac && (parsed.extensions["hmac-secret"] == true)

        var secretHex: String? = null
        if (hmacEnabled) {
            val challenge = ByteArray(32).also { rng.nextBytes(it) }
            val assertMap = runGetAssertion(
                iso = iso,
                rpId = m.rpId,
                credIds = listOf(credId),
                challenge = challenge,
                salt = m.salt,
            )
            secretHex = assertMap["secret"] as? String
        }
        return mapOf(
            "ok" to true,
            "kind" to "enroll",
            "credentialId" to toHex(credId),
            "publicKey" to toHex(pubKey),
            "hmacSecret" to (secretHex != null),
            "secret" to secretHex,
        )
    }

    private fun runUnlock(iso: IsoDep, m: Mode.Unlock): Map<String, Any?> {
        selectFido2(iso)
        val res = runGetAssertion(
            iso = iso,
            rpId = m.rpId,
            credIds = m.credentialIds,
            challenge = m.challenge,
            salt = m.salt,
        )
        return res + ("kind" to "unlock")
    }

    private fun runGetAssertion(
        iso: IsoDep,
        rpId: String,
        credIds: List<ByteArray>,
        challenge: ByteArray,
        salt: ByteArray?,
    ): Map<String, Any?> {
        val clientDataHash = sha256(challenge)
        val allowList = credIds.map { mapOf("type" to "public-key", "id" to it) }
        val req = linkedMapOf<Any, Any>(
            1L to rpId,
            2L to clientDataHash,
            3L to allowList,
            5L to mapOf("up" to true),
        )
        var agreement: Ctap2.EphemeralAgreement? = null
        if (salt != null) {
            val kaRsp = ctapCommand(
                iso,
                0x06,
                Cbor.encode(mapOf(1L to 1L, 2L to 2L)),
            )
            val peerCose = kaRsp[1L] as? Map<*, *> ?: throw CtapException(-1, "missing keyAgreement")
            val ephem = Ctap2.ecdhSharedSecret(peerCose)
            agreement = ephem
            val saltEnc = Ctap2.aesCbcEncrypt(ephem.sharedSecret, salt)
            val saltAuth = Ctap2.hmacSha256(ephem.sharedSecret, saltEnc).copyOf(16)
            req[4L] = mapOf(
                "hmac-secret" to mapOf(
                    1L to ephem.platformCose,
                    2L to saltEnc,
                    3L to saltAuth,
                )
            )
        }
        val rsp = ctapCommand(iso, 0x02, Cbor.encode(req))
        val credMap = rsp[1L] as? Map<*, *>
        val usedId = (credMap?.get("id") as? ByteArray) ?: credIds.first()
        val authData = rsp[2L] as? ByteArray ?: throw CtapException(-1, "missing authData")
        val sig = rsp[3L] as? ByteArray ?: throw CtapException(-1, "missing signature")

        var secretHex: String? = null
        if (agreement != null) {
            val parsed = Ctap2.parseAuthData(authData, hasAttested = false)
            val encSecret = parsed.extensions["hmac-secret"] as? ByteArray
            if (encSecret != null && encSecret.size >= 32) {
                val raw = Ctap2.aesCbcDecrypt(agreement.sharedSecret, encSecret)
                secretHex = toHex(raw.copyOf(32))
            }
        }
        return mapOf(
            "ok" to true,
            "credentialId" to toHex(usedId),
            "authData" to toHex(authData),
            "signature" to toHex(sig),
            "secret" to secretHex,
        )
    }

    private fun selectFido2(iso: IsoDep) {
        val aid = byteArrayOf(
            0xA0.toByte(), 0x00, 0x00, 0x06,
            0x47, 0x2F, 0x00, 0x01,
        )
        val apdu = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid + byteArrayOf(0x00)
        val rsp = transceiveFull(iso, apdu)
        if (rsp.size < 2) throw CtapException(-1, "select failed")
    }

    private fun getInfo(iso: IsoDep): Map<*, *> = ctapCommand(iso, 0x04, ByteArray(0))

    private fun ctapCommand(iso: IsoDep, cmd: Int, payload: ByteArray): Map<*, *> {
        val body = byteArrayOf(cmd.toByte()) + payload
        val apdu = if (body.size <= 255) {
            byteArrayOf(0x80.toByte(), 0x10, 0x00, 0x00, body.size.toByte()) + body + byteArrayOf(0x00)
        } else {
            byteArrayOf(
                0x80.toByte(),
                0x10,
                0x00,
                0x00,
                0x00,
                ((body.size shr 8) and 0xFF).toByte(),
                (body.size and 0xFF).toByte(),
            ) + body + byteArrayOf(0x00, 0x00)
        }
        val raw = transceiveFull(iso, apdu)
        if (raw.isEmpty()) throw CtapException(-1, "empty ctap response")
        val status = raw[0].toInt() and 0xFF
        if (status != 0x00) throw CtapException(status, "ctap error 0x${status.toString(16)}")
        if (raw.size == 1) return emptyMap<Any, Any>()
        return Cbor.decode(raw, 1) as? Map<*, *> ?: throw CtapException(-1, "expected cbor map")
    }

    private fun transceiveFull(iso: IsoDep, apdu: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var rsp = iso.transceive(apdu)
        while (true) {
            if (rsp.size < 2) throw CtapException(-1, "short apdu response")
            val sw1 = rsp[rsp.size - 2].toInt() and 0xFF
            val sw2 = rsp[rsp.size - 1].toInt() and 0xFF
            out.write(rsp, 0, rsp.size - 2)
            if (sw1 == 0x90 && sw2 == 0x00) break
            if (sw1 == 0x61) {
                val getMore = byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, sw2.toByte())
                rsp = iso.transceive(getMore)
                continue
            }
            throw CtapException((sw1 shl 8) or sw2, "apdu sw=${sw1.toString(16)}${sw2.toString(16)}")
        }
        return out.toByteArray()
    }

    class CtapException(val code: Int, message: String) : Exception(message)

    companion object {
        private const val NDEF_MIME_TYPE = "application/x-kryfo-v"
        private const val TAG_SUPPRESS_MS = 2500L

        fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

        fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

        fun fromHex(s: String): ByteArray? {
            if (s.length % 2 != 0) return null
            return try {
                ByteArray(s.length / 2) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            } catch (_: NumberFormatException) {
                null
            }
        }
    }
}

// ctap2 crypto helpers: p-256 ecdh key agreement and aes-cbc / hmac-sha256
// for pin/uv auth protocol 1.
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

// minimal deterministic cbor codec covering the subset ctap2 uses.
internal object Cbor {
    fun encode(v: Any?): ByteArray {
        val out = ByteArrayOutputStream()
        write(out, v)
        return out.toByteArray()
    }

    private fun write(out: ByteArrayOutputStream, v: Any?) {
        when (v) {
            null -> out.write(0xF6)
            is Boolean -> out.write(if (v) 0xF5 else 0xF4)
            is Int -> writeInt(out, v.toLong())
            is Long -> writeInt(out, v)
            is ByteArray -> {
                writeHead(out, 2, v.size.toLong())
                out.write(v)
            }
            is String -> {
                val b = v.toByteArray(Charsets.UTF_8)
                writeHead(out, 3, b.size.toLong())
                out.write(b)
            }
            is List<*> -> {
                writeHead(out, 4, v.size.toLong())
                for (item in v) write(out, item)
            }
            is Map<*, *> -> {
                writeHead(out, 5, v.size.toLong())
                // ctap2 canonical ordering: sort encoded keys by length, then bytewise
                val entries = v.entries.map { encode(it.key) to it.value }.sortedWith { a, b ->
                    if (a.first.size != b.first.size) a.first.size - b.first.size
                    else compareBytes(a.first, b.first)
                }
                for ((kBytes, value) in entries) {
                    out.write(kBytes)
                    write(out, value)
                }
            }
            else -> throw IllegalArgumentException("unsupported cbor type: ${v::class.java}")
        }
    }

    private fun writeInt(out: ByteArrayOutputStream, n: Long) {
        if (n >= 0) writeHead(out, 0, n) else writeHead(out, 1, -1L - n)
    }

    private fun writeHead(out: ByteArrayOutputStream, major: Int, n: Long) {
        val m = major shl 5
        when {
            n < 24 -> out.write(m or n.toInt())
            n <= 0xFF -> {
                out.write(m or 24)
                out.write(n.toInt())
            }
            n <= 0xFFFF -> {
                out.write(m or 25)
                out.write(((n shr 8) and 0xFF).toInt())
                out.write((n and 0xFF).toInt())
            }
            n <= 0xFFFFFFFFL -> {
                out.write(m or 26)
                out.write(((n shr 24) and 0xFF).toInt())
                out.write(((n shr 16) and 0xFF).toInt())
                out.write(((n shr 8) and 0xFF).toInt())
                out.write((n and 0xFF).toInt())
            }
            else -> {
                out.write(m or 27)
                for (shift in 56 downTo 0 step 8) {
                    out.write(((n shr shift) and 0xFF).toInt())
                }
            }
        }
    }

    private fun compareBytes(a: ByteArray, b: ByteArray): Int {
        for (i in a.indices) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d != 0) return d
        }
        return 0
    }

    fun decode(b: ByteArray, offset: Int = 0): Any? = decodeWithEnd(b, offset).first

    fun decodeWithEnd(b: ByteArray, offset: Int): Pair<Any?, Int> {
        val r = Reader(b, offset)
        val v = r.read()
        return v to r.pos
    }

    private class Reader(private val b: ByteArray, var pos: Int) {
        fun read(): Any? {
            if (pos >= b.size) throw NfcFido.CtapException(-1, "cbor eof")
            val initial = b[pos++].toInt() and 0xFF
            val major = initial ushr 5
            val add = initial and 0x1F
            return when (major) {
                0 -> readLen(add)
                1 -> -1L - readLen(add)
                2 -> {
                    val len = readLen(add).toInt()
                    val end = pos + len
                    if (end > b.size) throw NfcFido.CtapException(-1, "cbor bytes eof")
                    b.copyOfRange(pos, end).also { pos = end }
                }
                3 -> {
                    val len = readLen(add).toInt()
                    val end = pos + len
                    if (end > b.size) throw NfcFido.CtapException(-1, "cbor str eof")
                    String(b, pos, len, Charsets.UTF_8).also { pos = end }
                }
                4 -> {
                    val len = readLen(add).toInt()
                    List(len) { read() }
                }
                5 -> {
                    val len = readLen(add).toInt()
                    val map = linkedMapOf<Any?, Any?>()
                    repeat(len) {
                        val k = read()
                        map[k] = read()
                    }
                    map
                }
                7 -> when (add) {
                    20 -> false
                    21 -> true
                    22, 23 -> null
                    else -> throw NfcFido.CtapException(-1, "unsupported cbor simple $add")
                }
                else -> throw NfcFido.CtapException(-1, "unsupported cbor major $major")
            }
        }

        private fun readLen(add: Int): Long = when {
            add < 24 -> add.toLong()
            add == 24 -> (b[pos++].toInt() and 0xFF).toLong()
            add == 25 -> {
                val v = ((b[pos].toInt() and 0xFF) shl 8) or (b[pos + 1].toInt() and 0xFF)
                pos += 2
                v.toLong()
            }
            add == 26 -> {
                var v = 0L
                repeat(4) { v = (v shl 8) or (b[pos++].toInt() and 0xFF).toLong() }
                v
            }
            add == 27 -> {
                var v = 0L
                repeat(8) { v = (v shl 8) or (b[pos++].toInt() and 0xFF).toLong() }
                v
            }
            else -> throw NfcFido.CtapException(-1, "unsupported cbor add $add")
        }
    }
}

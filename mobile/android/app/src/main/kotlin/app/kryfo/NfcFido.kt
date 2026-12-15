// SPDX-License-Identifier: GPL-3.0-or-later
package app.kryfo

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.MessageDigest
import java.security.SecureRandom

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
                emit(NfcNdef.enroll(tag, rng))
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
                        emit(NfcNdef.unlock(tag))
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

// SPDX-License-Identifier: GPL-3.0-or-later
package app.kryfo

import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.Tag
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import java.security.SecureRandom

// Writable NDEF tag enrollment and reading for vault unlock slots.
internal object NfcNdef {
    private const val MIME_TYPE = "application/x-9f4e"

    fun enroll(tag: Tag, rng: SecureRandom): Map<String, Any?> {
        val keyId = ByteArray(16).also { rng.nextBytes(it) }
        val secret = ByteArray(32).also { rng.nextBytes(it) }
        val payload = keyId + secret
        val record = NdefRecord.createMime(MIME_TYPE, payload)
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
            "credentialId" to NfcFido.toHex(keyId),
            "secret" to NfcFido.toHex(secret),
        )
    }

    fun unlock(tag: Tag): Map<String, Any?> {
        val ndef = Ndef.get(tag)
            ?: return mapOf("ok" to false, "kind" to "unlock_ndef", "error" to "not_ndef")
        try {
            ndef.connect()
            val msg = ndef.ndefMessage ?: ndef.cachedNdefMessage
                ?: return mapOf("ok" to false, "kind" to "unlock_ndef", "error" to "ndef_empty")
            for (rec in msg.records) {
                if (rec.tnf == NdefRecord.TNF_MIME_MEDIA &&
                    String(rec.type, Charsets.US_ASCII) == MIME_TYPE &&
                    rec.payload.size == 48
                ) {
                    val keyId = rec.payload.copyOfRange(0, 16)
                    val secret = rec.payload.copyOfRange(16, 48)
                    return mapOf(
                        "ok" to true,
                        "kind" to "unlock_ndef",
                        "credentialId" to NfcFido.toHex(keyId),
                        "secret" to NfcFido.toHex(secret),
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
}

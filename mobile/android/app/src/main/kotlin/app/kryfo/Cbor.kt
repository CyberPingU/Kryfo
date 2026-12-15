// SPDX-License-Identifier: GPL-3.0-or-later
package app.kryfo

import java.io.ByteArrayOutputStream

// Minimal deterministic CBOR codec covering the subset CTAP2 uses.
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
                // CTAP2 canonical ordering: sort encoded keys by length, then bytewise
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

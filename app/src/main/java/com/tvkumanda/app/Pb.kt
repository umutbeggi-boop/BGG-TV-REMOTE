package com.tvkumanda.app

import java.io.ByteArrayOutputStream
import java.io.InputStream

/** Küçük, bağımsız protobuf yardımcıları (kütüphane gerektirmez). */
object Pb {
    fun varint(v: Long): ByteArray {
        val o = ByteArrayOutputStream()
        var x = v
        while ((x and 0x7FL.inv()) != 0L) {
            o.write(((x and 0x7FL) or 0x80L).toInt())
            x = x ushr 7
        }
        o.write(x.toInt())
        return o.toByteArray()
    }

    private fun readVarint(b: ByteArray, start: Int): Pair<Long, Int> {
        var r = 0L
        var sh = 0
        var i = start
        while (true) {
            if (i >= b.size) throw IllegalArgumentException("kesik mesaj")
            val c = b[i++].toInt() and 0xFF
            r = r or ((c and 0x7F).toLong() shl sh)
            if ((c and 0x80) == 0) break
            sh += 7
        }
        return Pair(r, i)
    }

    /** Üst düzey alanları ayrıştırır: alan no -> değerler (Long veya ByteArray). */
    fun parse(b: ByteArray): Map<Int, List<Any>> {
        val res = HashMap<Int, MutableList<Any>>()
        var i = 0
        while (i < b.size) {
            val (tag, n) = readVarint(b, i)
            i = n
            val field = (tag ushr 3).toInt()
            when ((tag and 7L).toInt()) {
                0 -> {
                    val (v, n2) = readVarint(b, i); i = n2
                    res.getOrPut(field) { mutableListOf() }.add(v)
                }
                2 -> {
                    val (len, n2) = readVarint(b, i); i = n2
                    val l = len.toInt()
                    if (i + l > b.size) throw IllegalArgumentException("kesik mesaj")
                    res.getOrPut(field) { mutableListOf() }.add(b.copyOfRange(i, i + l)); i += l
                }
                1 -> i += 8
                5 -> i += 4
                else -> throw IllegalArgumentException("bilinmeyen tür")
            }
        }
        return res
    }

    fun frame(m: ByteArray): ByteArray = varint(m.size.toLong()) + m

    fun readFrame(i: InputStream): ByteArray? {
        var len = 0
        var sh = 0
        while (true) {
            val b = i.read()
            if (b < 0) return null
            len = len or ((b and 0x7F) shl sh)
            if ((b and 0x80) == 0) break
            sh += 7
            if (sh > 28) throw IllegalArgumentException("uzunluk hatalı")
        }
        if (len < 0 || len > 1_000_000) throw IllegalArgumentException("uzunluk hatalı")
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val n = i.read(buf, off, len - off)
            if (n < 0) return null
            off += n
        }
        return buf
    }
}

/** Mesaj kurucu. */
class Msg {
    private val o = ByteArrayOutputStream()
    fun int(f: Int, v: Long): Msg { o.write(Pb.varint((f shl 3).toLong())); o.write(Pb.varint(v)); return this }
    fun int(f: Int, v: Int): Msg = int(f, v.toLong())
    fun bytes(f: Int, b: ByteArray): Msg {
        o.write(Pb.varint(((f shl 3) or 2).toLong())); o.write(Pb.varint(b.size.toLong())); o.write(b); return this
    }
    fun str(f: Int, s: String): Msg = bytes(f, s.toByteArray(Charsets.UTF_8))
    fun msg(f: Int, m: Msg): Msg = bytes(f, m.build())
    fun build(): ByteArray = o.toByteArray()
}

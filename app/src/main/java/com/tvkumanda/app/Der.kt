package com.tvkumanda.app

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** Android'de X.509 üretmek için ek kütüphane gerektirmeyen küçük DER kurucusu. */
object Der {
    private fun len(n: Int): ByteArray = when {
        n < 128 -> byteArrayOf(n.toByte())
        n < 256 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), (n and 0xFF).toByte())
    }

    private fun tlv(tag: Int, body: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + len(body.size) + body

    private fun cat(vararg p: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        for (x in p) o.write(x)
        return o.toByteArray()
    }

    private fun seq(vararg p: ByteArray) = tlv(0x30, cat(*p))
    private fun dset(vararg p: ByteArray) = tlv(0x31, cat(*p))
    private fun int(v: BigInteger) = tlv(0x02, v.toByteArray())
    private fun oid(b: ByteArray) = tlv(0x06, b)
    private fun utf8(s: String) = tlv(0x0C, s.toByteArray(Charsets.UTF_8))
    private fun bitStr(b: ByteArray) = tlv(0x03, byteArrayOf(0) + b)

    private fun utc(d: Date): ByteArray {
        val f = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US)
        f.timeZone = TimeZone.getTimeZone("UTC")
        return tlv(0x17, f.format(d).toByteArray())
    }

    private val OID_SHA256_RSA = byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B)
    private val OID_CN = byteArrayOf(0x55, 0x04, 0x03)
    private val OID_SAN = byteArrayOf(0x55, 0x1D, 0x11)

    /** CN=atvremote, SAN=atvremote, 20 yıl geçerli, SHA256withRSA imzalı, DER çıktı. */
    fun selfSigned(kp: KeyPair, name: String = "atvremote"): ByteArray {
        val alg = seq(oid(OID_SHA256_RSA), tlv(0x05, ByteArray(0)))
        val dn = seq(dset(seq(oid(OID_CN), utf8(name))))
        val now = System.currentTimeMillis()
        val validity = seq(utc(Date(now - 24L * 3600 * 1000)), utc(Date(now + 20L * 365 * 24 * 3600 * 1000)))
        val serial = BigInteger(63, SecureRandom()).add(BigInteger.ONE)
        val san = seq(tlv(0x82, name.toByteArray(Charsets.UTF_8)))
        val ext = tlv(0xA3, seq(seq(oid(OID_SAN), tlv(0x04, san))))
        val tbs = seq(
            tlv(0xA0, int(BigInteger.valueOf(2))),
            int(serial), alg, dn, validity, dn,
            kp.public.encoded,
            ext
        )
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(kp.private)
        sig.update(tbs)
        return seq(tbs, alg, bitStr(sig.sign()))
    }
}

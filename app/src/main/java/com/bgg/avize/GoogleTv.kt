package com.bgg.avize

import android.content.Context
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/** Android TV / Google TV Remote v2 (eşleşme 6467, kumanda 6466). */
class GoogleTv(private val ctx: Context, private val say: (String) -> Unit) {
    private val pass = "avize".toCharArray()
    private var ks: KeyStore? = null
    private var pairSock: SSLSocket? = null
    private var serverCert: X509Certificate? = null
    private var remoteSock: SSLSocket? = null
    private val lock = Any()
    @Volatile private var rout: OutputStream? = null
    @Volatile private var ready = false

    // ---- protobuf yardımcıları ----
    private fun varint(n0: Int): ByteArray {
        var n = n0
        val o = ByteArrayOutputStream()
        while (n > 0x7F) { o.write((n and 0x7F) or 0x80); n = n ushr 7 }
        o.write(n)
        return o.toByteArray()
    }
    private fun v(f: Int, x: Int) = varint(f shl 3) + varint(x)
    private fun b(f: Int, d: ByteArray) = varint((f shl 3) or 2) + varint(d.size) + d
    private fun s(f: Int, x: String) = b(f, x.toByteArray())
    private fun frame(m: ByteArray) = varint(m.size) + m

    private fun readVarint(i: InputStream): Int {
        var r = 0
        var sh = 0
        while (true) {
            val c = i.read()
            if (c < 0) throw IOException("bağlantı kapandı")
            r = r or ((c and 0x7F) shl sh)
            if ((c and 0x80) == 0) return r
            sh += 7
        }
    }
    private fun readMsg(i: InputStream): ByteArray {
        val n = readVarint(i)
        val buf = ByteArray(n)
        var o = 0
        while (o < n) {
            val k = i.read(buf, o, n - o)
            if (k < 0) throw IOException("bağlantı kapandı")
            o += k
        }
        return buf
    }
    private fun parse(d: ByteArray): List<Pair<Int, Any>> {
        val r = ArrayList<Pair<Int, Any>>()
        var p = 0
        fun rv(): Long {
            var x = 0L
            var sh = 0
            while (p < d.size) {
                val c = d[p++].toInt() and 0xFF
                x = x or ((c and 0x7F).toLong() shl sh)
                if ((c and 0x80) == 0) break
                sh += 7
            }
            return x
        }
        while (p < d.size) {
            val t = rv().toInt()
            val f = t ushr 3
            when (t and 7) {
                0 -> r.add(f to rv())
                2 -> { val n = rv().toInt(); r.add(f to d.copyOfRange(p, p + n)); p += n }
                1 -> p += 8
                5 -> p += 4
                else -> return r
            }
        }
        return r
    }

    // ---- sertifika ve TLS ----
    private fun keys(): KeyStore {
        ks?.let { return it }
        val f = File(ctx.filesDir, "gtv.p12")
        val k = KeyStore.getInstance("PKCS12")
        if (f.exists()) {
            f.inputStream().use { k.load(it, pass) }
        } else {
            k.load(null, null)
            val g = KeyPairGenerator.getInstance("RSA")
            g.initialize(2048)
            val kp = g.generateKeyPair()
            val n = X500Name("CN=avizekumanda")
            val now = System.currentTimeMillis()
            val cb = JcaX509v3CertificateBuilder(
                n, BigInteger.valueOf(now), Date(now - 86400000L),
                Date(now + 20L * 365 * 86400000L), n, kp.public
            )
            val cert = JcaX509CertificateConverter().getCertificate(
                cb.build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private))
            )
            k.setKeyEntry("k", kp.private, pass, arrayOf(cert))
            f.outputStream().use { k.store(it, pass) }
        }
        ks = k
        return k
    }
    private fun factory(): SSLSocketFactory {
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(keys(), pass)
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<X509Certificate>?, a: String?) {}
            override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
        }
        val ctxt = SSLContext.getInstance("TLS")
        ctxt.init(kmf.keyManagers, arrayOf<TrustManager>(tm), null)
        return ctxt.socketFactory
    }
    private fun open(ip: String, port: Int): SSLSocket {
        val sk = factory().createSocket() as SSLSocket
        sk.connect(InetSocketAddress(ip, port), 6000)
        sk.startHandshake()
        return sk
    }

    // ---- eşleşme ----
    fun pair(ip: String) {
        Thread {
            try {
                try { pairSock?.close() } catch (_: Exception) {}
                val sk = open(ip, 6467)
                sk.soTimeout = 10000
                pairSock = sk
                serverCert = sk.session.peerCertificates[0] as X509Certificate
                val o = sk.outputStream
                val i = sk.inputStream
                fun send(x: ByteArray) { o.write(frame(v(1, 2) + v(2, 200) + x)); o.flush() }
                send(b(10, s(1, "androidtvremote2") + s(2, "Avize Kumanda"))); readMsg(i)
                send(b(20, b(1, v(1, 3) + v(2, 6)) + v(3, 1))); readMsg(i)
                send(b(30, b(1, v(1, 3) + v(2, 6)) + v(2, 1))); readMsg(i)
                say("TV ekranındaki 6 karakterlik kodu yazın")
            } catch (e: Exception) {
                say("Eşleşme başlamadı: " + (e.message ?: "hata"))
            }
        }.start()
    }

    fun code(c: String) {
        Thread {
            try {
                val sk = pairSock
                if (sk == null) { say("Önce eşleştirmeyi başlatın"); return@Thread }
                val code = c.trim().uppercase()
                if (!Regex("[0-9A-F]{6}").matches(code)) { say("Kod 6 karakter olmalı (0-9, A-F)"); return@Thread }
                val cp = (keys().getCertificate("k") as X509Certificate).publicKey as RSAPublicKey
                val sp = serverCert!!.publicKey as RSAPublicKey
                val md = MessageDigest.getInstance("SHA-256")
                for (x in listOf(cp.modulus, cp.publicExponent, sp.modulus, sp.publicExponent)) {
                    var a = x.toByteArray()
                    if (a.size > 1 && a[0] == 0.toByte()) a = a.copyOfRange(1, a.size)
                    md.update(a)
                }
                md.update(ByteArray(2) { code.substring(2 + it * 2, 4 + it * 2).toInt(16).toByte() })
                val h = md.digest()
                if ((h[0].toInt() and 0xFF) != code.substring(0, 2).toInt(16)) {
                    say("Kod yanlış, tekrar deneyin"); return@Thread
                }
                sk.outputStream.write(frame(v(1, 2) + v(2, 200) + b(40, b(1, h))))
                sk.outputStream.flush()
                readMsg(sk.inputStream)
                sk.close(); pairSock = null
                say("Eşleşti, şimdi Bağlan'a basın")
            } catch (e: Exception) {
                say("Kod gönderilemedi: " + (e.message ?: "hata"))
            }
        }.start()
    }

    // ---- kumanda ----
    private fun rsend(x: ByteArray) {
        val o = rout ?: return
        synchronized(lock) { o.write(frame(x)); o.flush() }
    }

    fun connect(ip: String) {
        Thread {
            try {
                try { remoteSock?.close() } catch (_: Exception) {}
                ready = false
                say("Bağlanıyor…")
                val sk = open(ip, 6466)
                remoteSock = sk
                rout = sk.outputStream
                val i = sk.inputStream
                while (true) {
                    for ((f, body) in parse(readMsg(i))) {
                        when (f) {
                            1 -> rsend(b(1, v(1, 622) + b(2,
                                s(1, "avize") + s(2, "google") + v(3, 1) + s(4, "1") +
                                s(5, "androidtv-remote") + s(6, "1.0.0"))))
                            2 -> { rsend(b(2, v(1, 622))); ready = true; say("Bağlandı") }
                            8 -> {
                                val inner = parse(body as ByteArray)
                                val x = (inner.firstOrNull { it.first == 1 }?.second as? Long)?.toInt() ?: 0
                                rsend(b(9, v(1, x)))
                            }
                            3 -> say("TV hata bildirdi")
                        }
                    }
                }
            } catch (e: Exception) {
                ready = false; rout = null
                say(if (pairSock == null && ks != null) "Bağlantı koptu ya da eşleşme gerekli" else "Bağlanamadı")
            }
        }.start()
    }

    fun key(code: Int) {
        if (!ready) { say("Bağlı değil"); return }
        Thread { try { rsend(b(10, v(1, code) + v(2, 3))) } catch (_: Exception) { say("Gönderilemedi") } }.start()
    }

    fun launch(url: String) {
        if (!ready) { say("Bağlı değil"); return }
        Thread { try { rsend(b(90, s(1, url))) } catch (_: Exception) { say("Gönderilemedi") } }.start()
    }
}

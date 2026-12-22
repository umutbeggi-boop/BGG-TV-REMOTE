package com.tvkumanda.app

import java.io.IOException
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import javax.net.ssl.SSLSocket

/** Android TV Remote v2 protokolü: eşleştirme (6467) ve kumanda oturumu (6466). */
object Proto {
    const val PAIR_PORT = 6467
    const val REMOTE_PORT = 6466

    fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    /** TV'nin gösterdiği 6 karakterlik koddan gönderilecek gizli özeti üretir; ilk bayt uyuşmazsa null. */
    fun secret(client: RSAPublicKey, server: RSAPublicKey, code: String): ByteArray? {
        val cb = hex(code)
        val md = MessageDigest.getInstance("SHA-256")
        md.update(Tls.mag(client.modulus))
        md.update(Tls.mag(client.publicExponent))
        md.update(Tls.mag(server.modulus))
        md.update(Tls.mag(server.publicExponent))
        md.update(cb, 1, 2)
        val h = md.digest()
        return if (h[0] == cb[0]) h else null
    }

    /**
     * Eşleştirme. [getPin] kullanıcıdan PIN bekler (null = vazgeçti).
     * [stage]: connecting | pin(mesaj) | verifying | ok
     */
    fun pair(id: Tls.Identity, host: String, port: Int, clientName: String,
             getPin: () -> String?, stage: (String, String) -> Unit) {
        stage("connecting", "")
        val s = Tls.socket(id, host, port)
        try {
            val inp = s.inputStream
            val out = s.outputStream
            fun send(m: Msg) { out.write(Pb.frame(m.build())); out.flush() }
            fun recv(expect: Int) {
                val f = Pb.readFrame(inp) ?: throw IOException("TV bağlantıyı kapattı")
                val m = Pb.parse(f)
                val st = (m[2]?.firstOrNull() as? Long) ?: 0L
                if (st != 200L) throw IOException("TV eşleştirmeyi reddetti (durum $st)")
                if (!m.containsKey(expect)) throw IOException("TV beklenmeyen yanıt verdi")
            }
            fun base() = Msg().int(1, 2).int(2, 200)

            send(base().msg(10, Msg().str(1, "atvremote").str(2, clientName)))
            recv(11)
            send(base().msg(20, Msg().msg(1, Msg().int(1, 3).int(2, 6)).int(3, 1)))
            recv(20)
            send(base().msg(30, Msg().msg(1, Msg().int(1, 3).int(2, 6)).int(2, 1)))
            recv(31)

            val clientPub = id.cert.publicKey as RSAPublicKey
            val serverPub = (s.session.peerCertificates[0] as X509Certificate).publicKey as RSAPublicKey
            var note = ""
            while (true) {
                stage("pin", note)
                val code = (getPin() ?: throw IOException("PIN girilmedi")).trim().uppercase()
                if (!Regex("[0-9A-F]{6}").matches(code)) { note = "PIN 6 karakter olmalı (0-9, A-F)"; continue }
                val h = secret(clientPub, serverPub, code)
                if (h == null) { note = "PIN yanlış, tekrar dene"; continue }
                stage("verifying", "")
                send(base().msg(40, Msg().bytes(1, h)))
                recv(41)
                stage("ok", "")
                return
            }
        } finally {
            try { s.close() } catch (e: Exception) { }
        }
    }

    class Session(private val s: SSLSocket) {
        private val lock = Any()
        @Volatile var ready = false

        fun send(m: Msg) {
            synchronized(lock) {
                s.outputStream.write(Pb.frame(m.build()))
                s.outputStream.flush()
            }
        }

        fun key(code: Int, dir: Int = 3) = send(Msg().msg(10, Msg().int(1, code).int(2, dir)))
        fun launch(link: String) = send(Msg().msg(90, Msg().str(1, link)))
        fun close() { try { s.close() } catch (e: Exception) { } }

        /** Bağlantı kapanana dek okur; hazır olunca [onReady] çağrılır. */
        fun run(onReady: () -> Unit) {
            val inp = s.inputStream
            while (true) {
                val f = Pb.readFrame(inp) ?: return
                val m = Pb.parse(f)
                when {
                    m.containsKey(1) -> send(Msg().msg(1, Msg().int(1, 622).msg(2,
                        Msg().str(1, "Android").str(2, "Google").int(3, 1).str(4, "1")
                            .str(5, "com.tvkumanda.app").str(6, "1.0.0"))))
                    m.containsKey(2) -> {
                        send(Msg().msg(2, Msg().int(1, 622)))
                        if (!ready) { ready = true; onReady() }
                    }
                    m.containsKey(8) -> {
                        val inner = (m[8]?.firstOrNull() as? ByteArray)?.let { Pb.parse(it) }
                        val v = (inner?.get(1)?.firstOrNull() as? Long) ?: 0L
                        send(Msg().msg(9, Msg().int(1, v)))
                    }
                    m.containsKey(40) -> { if (!ready) { ready = true; onReady() } }
                }
            }
        }
    }

    fun connect(id: Tls.Identity, host: String, port: Int): Session = Session(Tls.socket(id, host, port))
}

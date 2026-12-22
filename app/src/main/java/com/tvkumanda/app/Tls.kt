package com.tvkumanda.app

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/** İstemci kimliği (kendinden imzalı sertifika) ve TLS yardımcıları. */
object Tls {
    class Identity(val priv: PrivateKey, val cert: X509Certificate)

    private val PW = "tv".toCharArray()

    /** Yeni kimlik üretir: (PKCS8 özel anahtar, DER sertifika). */
    fun create(): Pair<ByteArray, ByteArray> {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        return Pair(kp.private.encoded, Der.selfSigned(kp))
    }

    fun identity(pkcs8: ByteArray, der: ByteArray): Identity {
        val priv = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        return Identity(priv, cert)
    }

    // TV'ler kendinden imzalı sertifika kullanır; güvenlik PIN'e bağlı sertifika özetiyle sağlanır.
    private val trustAll: Array<TrustManager> = arrayOf(object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    })

    fun context(id: Identity): SSLContext {
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry("c", id.priv, PW, arrayOf<Certificate>(id.cert))
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, PW)
        val c = SSLContext.getInstance("TLS")
        c.init(kmf.keyManagers, trustAll, SecureRandom())
        return c
    }

    fun socket(id: Identity, host: String, port: Int, timeoutMs: Int = 8000): SSLSocket {
        val s = context(id).socketFactory.createSocket() as SSLSocket
        try {
            s.connect(InetSocketAddress(host, port), timeoutMs)
            s.soTimeout = 25000
            s.startHandshake()
        } catch (e: Exception) {
            try { s.close() } catch (x: Exception) { }
            throw e
        }
        return s
    }

    /** Büyük tamsayıyı baştaki sıfır baytlar olmadan (en küçük büyük-endian) döndürür. */
    fun mag(b: BigInteger): ByteArray {
        val a = b.toByteArray()
        var i = 0
        while (i < a.size - 1 && a[i] == 0.toByte()) i++
        return a.copyOfRange(i, a.size)
    }
}

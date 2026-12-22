package com.tvkumanda.app

import android.content.Context
import android.net.wifi.WifiManager
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/** LG webOS TV: SSDP ile bulma, PIN ile eşleştirme, WebSocket (SSAP) ile kumanda. */
class Lg(private val ctx: Context, private val emit: (String, JSONObject) -> Unit) {
    companion object {
        private const val CLOSED = "\u0000CLOSED"
    }

    private val keys = ctx.getSharedPreferences("lg", Context.MODE_PRIVATE)
    private val tv = ctx.getSharedPreferences("tv", Context.MODE_PRIVATE)
    private val io = Executors.newSingleThreadExecutor()
    private val pinQ = LinkedBlockingQueue<String>()
    @Volatile private var pairing = false
    @Volatile private var scanning = false
    @Volatile private var session: Session? = null
    private var playing = false

    private val manifest: JSONObject by lazy {
        JSONObject(ctx.assets.open("lg_manifest.json").bufferedReader().use { it.readText() })
    }

    // TV'ler kendinden imzalı sertifika kullanır (wss:3001); yerel ağ cihazı olduğu için doğrulama atlanır.
    private val client: OkHttpClient by lazy {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        val ssl = SSLContext.getInstance("TLS")
        ssl.init(null, arrayOf<TrustManager>(tm), SecureRandom())
        OkHttpClient.Builder()
            .sslSocketFactory(ssl.socketFactory, tm)
            .hostnameVerifier { _, _ -> true }
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.SECONDS)
            .pingInterval(20, TimeUnit.SECONDS)
            .build()
    }

    private fun ev(name: String, o: JSONObject) { emit(name, o.put("kind", "lg")) }

    fun paired(): String {
        val names = keys.all.keys.filter { it.startsWith("key_") }.map { it.removePrefix("key_") }
        return org.json.JSONArray(names).toString()
    }

    fun forget(name: String) { keys.edit().remove("key_$name").apply() }

    // ---------- bulma (SSDP) ----------
    fun scan() {
        if (scanning) return
        scanning = true
        Thread {
            var lock: WifiManager.MulticastLock? = null
            try {
                val wifi = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                lock = wifi.createMulticastLock("lgscan")
                lock.setReferenceCounted(false)
                lock.acquire()
                val s = DatagramSocket()
                try {
                    s.soTimeout = 1000
                    val msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n" +
                        "MAN: \"ssdp:discover\"\r\nMX: 2\r\n" +
                        "ST: urn:lge-com:service:webos-second-screen:1\r\n\r\n").toByteArray()
                    val addr = InetAddress.getByName("239.255.255.250")
                    s.send(DatagramPacket(msg, msg.size, addr, 1900))
                    s.send(DatagramPacket(msg, msg.size, addr, 1900))
                    val seen = HashSet<String>()
                    val buf = ByteArray(2048)
                    val end = System.currentTimeMillis() + 5000
                    while (System.currentTimeMillis() < end) {
                        try {
                            val p = DatagramPacket(buf, buf.size)
                            s.receive(p)
                            val text = String(p.data, 0, p.length)
                            val host = p.address.hostAddress ?: continue
                            if (!seen.add(host)) continue
                            val loc = Regex("(?im)^location:\\s*(\\S+)").find(text)?.groupValues?.get(1)
                            val name = (if (loc != null) friendly(loc) else null) ?: "LG webOS TV"
                            ev("device", JSONObject().put("name", name).put("host", host).put("port", 3001))
                        } catch (e: SocketTimeoutException) {
                            // sonraki tur
                        }
                    }
                } finally {
                    s.close()
                }
            } catch (e: Exception) {
                ev("scan", JSONObject().put("state", "error").put("msg", "LG arama hatası: " + (e.message ?: "")))
            } finally {
                try { lock?.release() } catch (e: Exception) { }
                scanning = false
            }
        }.start()
    }

    private fun friendly(location: String): String? {
        return try {
            val c = URL(location).openConnection() as HttpURLConnection
            c.connectTimeout = 1500
            c.readTimeout = 1500
            val t = c.inputStream.bufferedReader().use { it.readText() }
            Regex("<friendlyName>(.*?)</friendlyName>", RegexOption.DOT_MATCHES_ALL).find(t)?.groupValues?.get(1)?.trim()
        } catch (e: Exception) {
            null
        }
    }

    // ---------- bağlantı yardımcıları ----------
    private class Conn(val ws: WebSocket, val q: LinkedBlockingQueue<String>)

    private fun open(host: String): Conn {
        var lastErr = "TV'ye bağlanılamadı"
        for (u in listOf("wss://$host:3001", "ws://$host:3000")) {
            val q = LinkedBlockingQueue<String>()
            val opened = CountDownLatch(1)
            val err = AtomicReference<Throwable?>(null)
            val ws = client.newWebSocket(Request.Builder().url(u).build(), object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) { opened.countDown() }
                override fun onMessage(webSocket: WebSocket, text: String) { q.add(text) }
                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    webSocket.close(1000, null)
                    q.add(CLOSED)
                }
                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { q.add(CLOSED) }
                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    err.set(t)
                    q.add(CLOSED)
                    opened.countDown()
                }
            })
            if (opened.await(7, TimeUnit.SECONDS) && err.get() == null) return Conn(ws, q)
            ws.cancel()
            lastErr = err.get()?.message ?: lastErr
        }
        throw IOException(lastErr)
    }

    private fun registerMsg(key: String?, type: String): String {
        val p = JSONObject().put("forcePairing", false).put("pairingType", type).put("manifest", manifest)
        if (key != null) p.put("client-key", key)
        return JSONObject().put("type", "register").put("id", "register_0").put("payload", p).toString()
    }

    private fun next(c: Conn, secs: Long): JSONObject {
        val t = c.q.poll(if (secs < 1) 1 else secs, TimeUnit.SECONDS) ?: throw IOException("TV yanıt vermedi")
        if (t == CLOSED) throw IOException("TV bağlantıyı kapattı")
        return JSONObject(t)
    }

    private fun keyOf(m: JSONObject): String? = m.optJSONObject("payload")?.optString("client-key", "")

    // ---------- eşleştirme ----------
    fun pair(host: String, name: String) {
        if (pairing) return
        pairing = true
        pinQ.clear()
        Thread {
            var conn: Conn? = null
            try {
                ev("pair", JSONObject().put("stage", "connecting").put("msg", ""))
                val c = open(host)
                conn = c
                c.ws.send(registerMsg(null, "PIN"))
                val r = next(c, 10)
                val ptype = r.optJSONObject("payload")?.optString("pairingType", "") ?: ""
                var key: String? = null
                if (r.optString("type") == "registered") {
                    key = keyOf(r)
                } else if (ptype == "PIN" || ptype == "LGSWITCH-PIN") {
                    var note = ""
                    while (key.isNullOrEmpty()) {
                        ev("pair", JSONObject().put("stage", "pin").put("msg", note))
                        val pin = pinQ.poll(180, TimeUnit.SECONDS) ?: throw IOException("PIN girilmedi")
                        if (pin == "CANCEL") throw IOException("İptal edildi")
                        ev("pair", JSONObject().put("stage", "verifying").put("msg", ""))
                        c.ws.send(JSONObject().put("type", "request").put("id", "register_1")
                            .put("uri", "ssap://pairing/setPin")
                            .put("payload", JSONObject().put("pin", pin.trim())).toString())
                        val m = next(c, 12)
                        if (m.optString("type") == "registered") key = keyOf(m) else note = "PIN yanlış, tekrar dene"
                    }
                } else {
                    ev("pair", JSONObject().put("stage", "prompt")
                        .put("msg", "TV ekranında çıkan izin penceresini onayla (TV'nin üzerindeki düğmeyi kullanabilirsin)."))
                    while (key.isNullOrEmpty()) {
                        val m = next(c, 60)
                        val t = m.optString("type")
                        if (t == "registered") key = keyOf(m)
                        else if (t == "error") throw IOException("TV eşleştirmeyi reddetti")
                    }
                }
                if (key.isNullOrEmpty()) throw IOException("Eşleştirme başarısız")
                keys.edit().putString("key_$name", key).apply()
                ev("pair", JSONObject().put("stage", "ok").put("msg", ""))
            } catch (e: Exception) {
                ev("pair", JSONObject().put("stage", "error").put("msg", e.message ?: "Eşleştirme başarısız"))
            } finally {
                pairing = false
                try { conn?.ws?.close(1000, null) } catch (e: Exception) { }
            }
        }.start()
    }

    fun submitPin(code: String) { pinQ.offer(code) }
    fun cancelPair() { pinQ.offer("CANCEL") }

    // ---------- kumanda oturumu ----------
    private inner class Session(val c: Conn) {
        private val waiters = ConcurrentHashMap<String, LinkedBlockingQueue<JSONObject>>()
        private val seq = AtomicInteger(1)
        @Volatile private var ptr: WebSocket? = null

        /** Bağlantı kapanana dek gelen iletileri dağıtır. */
        fun pump() {
            while (true) {
                val t = c.q.poll(60, TimeUnit.SECONDS) ?: continue
                if (t == CLOSED) break
                try {
                    val m = JSONObject(t)
                    waiters[m.optString("id")]?.offer(m)
                } catch (e: Exception) { }
            }
        }

        fun request(uri: String, payload: JSONObject?, wait: Boolean): JSONObject? {
            val id = "r" + seq.getAndIncrement()
            val w: LinkedBlockingQueue<JSONObject>? = if (wait) LinkedBlockingQueue<JSONObject>() else null
            if (w != null) waiters[id] = w
            val m = JSONObject().put("type", "request").put("id", id).put("uri", uri)
            if (payload != null) m.put("payload", payload)
            if (!c.ws.send(m.toString())) { waiters.remove(id); throw IOException("Gönderilemedi") }
            if (w == null) return null
            try {
                return w.poll(8, TimeUnit.SECONDS)
            } finally {
                waiters.remove(id)
            }
        }

        private fun openPointer(): WebSocket {
            val r = request("ssap://com.webos.service.networkinput/getPointerInputSocket", null, true)
                ?: throw IOException("TV yanıt vermedi")
            val path = r.optJSONObject("payload")?.optString("socketPath", "") ?: ""
            if (path.isEmpty()) throw IOException("Tuş kanalı açılamadı")
            val opened = CountDownLatch(1)
            val bad = AtomicReference<Throwable?>(null)
            val sock = client.newWebSocket(Request.Builder().url(path).build(), object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) { opened.countDown() }
                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { ptr = null }
                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    bad.set(t)
                    ptr = null
                    opened.countDown()
                }
            })
            if (!opened.await(5, TimeUnit.SECONDS) || bad.get() != null) {
                sock.cancel()
                throw IOException("Tuş kanalı açılamadı")
            }
            ptr = sock
            return sock
        }

        fun button(name: String) {
            val sock = ptr ?: openPointer()
            if (!sock.send("type:button\nname:$name\n\n")) {
                ptr = null
                throw IOException("Gönderilemedi")
            }
        }

        fun close() {
            try { ptr?.cancel() } catch (e: Exception) { }
            try { c.ws.close(1000, null) } catch (e: Exception) { }
        }
    }

    fun connect(host: String, name: String) {
        disconnect()
        Thread {
            var s: Session? = null
            try {
                ev("conn", JSONObject().put("state", "connecting"))
                val key = keys.getString("key_$name", null) ?: throw IOException("Bu TV henüz eşleştirilmemiş")
                val c = open(host)
                val ns = Session(c)
                s = ns
                c.ws.send(registerMsg(key, "PROMPT"))
                val end = System.currentTimeMillis() + 15000
                var ok = false
                while (!ok) {
                    val m = next(c, (end - System.currentTimeMillis()) / 1000 + 1)
                    val t = m.optString("type")
                    if (t == "registered") ok = true
                    else if (t == "response" || t == "error") throw IOException("Eşleşme geçersiz")
                }
                session = ns
                tv.edit().putString("last", name).apply()
                ev("conn", JSONObject().put("state", "ready").put("name", name))
                ns.pump()
                if (session === ns) ev("conn", JSONObject().put("state", "closed").put("ready", true))
            } catch (e: Exception) {
                if (s == null || session === s || session == null) {
                    ev("conn", JSONObject().put("state", "error").put("msg", e.message ?: "Bağlanılamadı").put("ready", false))
                }
            } finally {
                s?.close()
                if (session === s) session = null
            }
        }.start()
    }

    fun disconnect() {
        val s = session
        session = null
        s?.close()
    }

    /** Android TV tuş kodlarını LG düğmelerine çevirir. */
    fun key(code: Int) {
        val s = session ?: return
        io.execute {
            try {
                when (code) {
                    19 -> s.button("UP")
                    20 -> s.button("DOWN")
                    21 -> s.button("LEFT")
                    22 -> s.button("RIGHT")
                    23 -> s.button("ENTER")
                    4 -> s.button("BACK")
                    3 -> s.button("HOME")
                    82 -> s.button("MENU")
                    24 -> s.button("VOLUMEUP")
                    25 -> s.button("VOLUMEDOWN")
                    164 -> s.button("MUTE")
                    166 -> s.button("CHANNELUP")
                    167 -> s.button("CHANNELDOWN")
                    89 -> s.button("REWIND")
                    90 -> s.button("FASTFORWARD")
                    85 -> {
                        s.button(if (playing) "PAUSE" else "PLAY")
                        playing = !playing
                    }
                    26 -> s.request("ssap://system/turnOff", null, false)
                    176 -> s.request("ssap://system.launcher/launch", JSONObject().put("id", "com.palm.app.settings"), false)
                    else -> { }
                }
            } catch (e: Exception) {
                ev("conn", JSONObject().put("state", "error").put("msg", "Gönderilemedi: " + (e.message ?: "")).put("ready", true))
            }
        }
    }

    fun launch(appId: String) {
        val s = session ?: return
        io.execute {
            try {
                s.request("ssap://system.launcher/launch", JSONObject().put("id", appId), false)
            } catch (e: Exception) { }
        }
    }
}

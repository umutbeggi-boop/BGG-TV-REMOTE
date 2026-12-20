package com.bgg.avize

import android.content.Context
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/** LG webOS (SSAP): önce ws://IP:3000, olmazsa wss://IP:3001. Sertifika kontrolü kapalı. */
class LgTv(ctx: Context, private val say: (String) -> Unit) {
    private val prefs = ctx.getSharedPreferences("lg", Context.MODE_PRIVATE)
    private var main: WebSocket? = null
    private var ptr: WebSocket? = null
    @Volatile private var ready = false
    private var seq = 0

    private val client: OkHttpClient by lazy {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<X509Certificate>?, a: String?) {}
            override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
        }
        val sc = SSLContext.getInstance("TLS")
        sc.init(null, arrayOf<TrustManager>(tm), null)
        OkHttpClient.Builder()
            .sslSocketFactory(sc.socketFactory, tm)
            .hostnameVerifier { _, _ -> true }
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .pingInterval(20, TimeUnit.SECONDS)
            .build()
    }

    private fun register(): String {
        val perms = JSONArray(listOf(
            "LAUNCH", "LAUNCH_WEBAPP", "CONTROL_AUDIO", "CONTROL_POWER", "CONTROL_INPUT_TV",
            "CONTROL_MOUSE_AND_KEYBOARD", "CONTROL_INPUT_MEDIA_PLAYBACK"
        ))
        val payload = JSONObject()
            .put("forcePairing", false)
            .put("pairingType", "PROMPT")
            .put("manifest", JSONObject().put("manifestVersion", 1).put("permissions", perms))
        prefs.getString("key", null)?.let { payload.put("client-key", it) }
        return JSONObject().put("type", "register").put("id", "reg").put("payload", payload).toString()
    }

    fun connect(ip: String) {
        ready = false
        main?.cancel(); ptr?.cancel()
        say("Bağlanıyor…")
        attempt(ip, listOf("ws://$ip:3000", "wss://$ip:3001"), 0)
    }

    private fun attempt(ip: String, urls: List<String>, i: Int) {
        if (i >= urls.size) { say("Bağlanamadı"); return }
        main = client.newWebSocket(Request.Builder().url(urls[i]).build(), object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                webSocket.send(register())
                say("TV'de izin sorusu çıkarsa onaylayın")
            }
            override fun onMessage(webSocket: WebSocket, text: String) {
                try {
                    val m = JSONObject(text)
                    if (m.optString("type") == "registered") {
                        prefs.edit().putString("key", m.getJSONObject("payload").getString("client-key")).apply()
                        ready = true
                        say("Bağlandı")
                        webSocket.send(JSONObject().put("type", "request").put("id", "ptr")
                            .put("uri", "ssap://com.webos.service.networkinput/getPointerInputSocket").toString())
                        webSocket.send(JSONObject().put("type", "request").put("id", "apps")
                            .put("uri", "ssap://com.webos.applicationManager/listLaunchPoints").toString())
                    } else if (m.optString("id") == "apps") {
                        val arr = JSONArray()
                        val lp = m.optJSONObject("payload")?.optJSONArray("launchPoints")
                        if (lp != null) for (n in 0 until lp.length()) {
                            val o = lp.getJSONObject(n)
                            arr.put(JSONObject().put("id", o.optString("id")).put("t", o.optString("title")))
                        }
                        say("@apps:" + JSONObject().put("apps", arr).toString())
                    } else if (m.optString("id") == "fg") {
                        say("@fg:" + (m.optJSONObject("payload")?.toString() ?: "{}"))
                    } else if (m.optString("id") == "ptr") {
                        val u = m.optJSONObject("payload")?.optString("socketPath")
                        if (!u.isNullOrEmpty()) {
                            ptr = client.newWebSocket(Request.Builder().url(u).build(), object : WebSocketListener() {})
                        }
                    } else if (m.optString("type") == "error") {
                        say("TV hata: " + m.optString("error"))
                    }
                } catch (_: Exception) {}
            }
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (!ready) {
                    if (i + 1 < urls.size) attempt(ip, urls, i + 1)
                    else say("Bağlanamadı: " + (t.message ?: "hata"))
                } else { ready = false; say("Bağlantı koptu") }
            }
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { ready = false }
        })
    }

    fun req(uri: String, payload: String) {
        if (!ready) { say("Bağlı değil"); return }
        val p = try { JSONObject(payload) } catch (_: Exception) { JSONObject() }
        main?.send(JSONObject().put("type", "request").put("id", "r" + (++seq))
            .put("uri", "ssap://$uri").put("payload", p).toString())
    }

    fun fg() {
        if (!ready) { say("Bağlı değil"); return }
        main?.send(JSONObject().put("type", "request").put("id", "fg")
            .put("uri", "ssap://com.webos.applicationManager/getForegroundAppInfo").toString())
    }

    fun btn(name: String) {
        val w = ptr
        if (w == null) { say("Tuş kanalı hazır değil, bağlandıktan sonra deneyin"); return }
        w.send("type:button\nname:$name\n\n")
    }
}

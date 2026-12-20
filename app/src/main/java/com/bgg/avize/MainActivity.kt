package com.bgg.avize

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.hardware.ConsumerIrManager
import android.graphics.Color
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

class MainActivity : Activity() {
    private lateinit var web: WebView

    class Bridge(private val ctx: Context, private val say: (String) -> Unit) {
        private val gtv by lazy { GoogleTv(ctx, say) }
        private val lg by lazy { LgTv(ctx, say) }

        @JavascriptInterface fun lgConnect(ip: String) = lg.connect(ip)
        @JavascriptInterface fun lgReq(uri: String, payload: String) = lg.req(uri, payload)
        @JavascriptInterface fun lgBtn(name: String) = lg.btn(name)
        @JavascriptInterface fun lgFg() = lg.fg()

        @JavascriptInterface fun gtvPair(ip: String) = gtv.pair(ip)
        @JavascriptInterface fun gtvCode(c: String) = gtv.code(c)
        @JavascriptInterface fun gtvConnect(ip: String) = gtv.connect(ip)
        @JavascriptInterface fun gtvKey(code: Int) = gtv.key(code)
        @JavascriptInterface fun gtvLaunch(url: String) = gtv.launch(url)

        private fun irm() = ctx.getSystemService(Context.CONSUMER_IR_SERVICE) as? ConsumerIrManager

        @JavascriptInterface
        fun hasIr(): Boolean = irm()?.hasIrEmitter() == true

        // IR gönder: freq (Hz), pattern = "9000,4500,560,..." (mikrosaniye)
        @JavascriptInterface
        fun ir(freq: Int, pattern: String) {
            try {
                val p = pattern.split(",").map { it.trim().toInt() }.toIntArray()
                irm()?.transmit(freq, p)
            } catch (_: Exception) {}
        }

        // Wake-on-LAN: TV'yi ağdan açar (mac: AA:BB:CC:DD:EE:FF)
        @JavascriptInterface
        fun wol(mac: String) {
            Thread {
                try {
                    val m = mac.split(":", "-").map { it.toInt(16).toByte() }.toByteArray()
                    if (m.size != 6) return@Thread
                    val data = ByteArray(6) { 0xFF.toByte() } + (1..16).flatMap { m.toList() }.toByteArray()
                    DatagramSocket().use { s ->
                        s.broadcast = true
                        s.send(DatagramPacket(data, data.size, InetAddress.getByName("255.255.255.255"), 9))
                    }
                } catch (_: Exception) {}
            }.start()
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        web = WebView(this)
        web.setBackgroundColor(Color.parseColor("#14110F"))
        web.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = true
            @Suppress("DEPRECATION")
            allowUniversalAccessFromFileURLs = true
            mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
        }
        web.addJavascriptInterface(Bridge(this) { m ->
            web.post { web.evaluateJavascript("window.gtvSay&&window.gtvSay(" + org.json.JSONObject.quote(m) + ")", null) }
        }, "Android")
        web.webViewClient = WebViewClient()
        setContentView(web)
        web.loadUrl("file:///android_asset/index.html")
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (web.canGoBack()) web.goBack() else super.onBackPressed()
    }
}

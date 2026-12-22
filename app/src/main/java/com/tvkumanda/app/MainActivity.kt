package com.tvkumanda.app

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.HapticFeedbackConstants
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject

class MainActivity : AppCompatActivity() {

    private lateinit var web: WebView
    private lateinit var atv: Atv
    private lateinit var lg: Lg

    inner class Bridge {
        @JavascriptInterface fun scan() { atv.scan() }
        @JavascriptInterface fun stopScan() { atv.stopScan() }
        @JavascriptInterface fun pair(host: String, name: String) { atv.pair(host, name) }
        @JavascriptInterface fun pin(code: String) { atv.submitPin(code) }
        @JavascriptInterface fun cancelPair() { atv.cancelPair() }
        @JavascriptInterface fun connect(host: String, port: Int, name: String) { atv.connect(host, port, name) }
        @JavascriptInterface fun disconnect() { atv.disconnect() }
        @JavascriptInterface fun key(code: Int, dir: Int) { atv.key(code, dir) }
        @JavascriptInterface fun launch(link: String) { atv.launch(link) }
        @JavascriptInterface fun forget(name: String) { atv.forget(name) }
        @JavascriptInterface fun paired(): String = atv.paired()
        @JavascriptInterface fun last(): String = atv.last()
        @JavascriptInterface fun lgScan() { lg.scan() }
        @JavascriptInterface fun lgPair(host: String, name: String) { lg.pair(host, name) }
        @JavascriptInterface fun lgPin(code: String) { lg.submitPin(code) }
        @JavascriptInterface fun lgCancel() { lg.cancelPair() }
        @JavascriptInterface fun lgConnect(host: String, name: String) { lg.connect(host, name) }
        @JavascriptInterface fun lgDisconnect() { lg.disconnect() }
        @JavascriptInterface fun lgKey(code: Int) { lg.key(code) }
        @JavascriptInterface fun lgLaunch(id: String) { lg.launch(id) }
        @JavascriptInterface fun lgForget(name: String) { lg.forget(name) }
        @JavascriptInterface fun lgPaired(): String = lg.paired()
        @JavascriptInterface fun tick() {
            runOnUiThread { web.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP) }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        web = WebView(this)
        web.setBackgroundColor(0xFF031A0E.toInt())
        setContentView(web, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))

        atv = Atv(applicationContext) { ev, obj -> push(ev, obj) }
        lg = Lg(applicationContext) { ev, obj -> push(ev, obj) }

        val loader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.addJavascriptInterface(Bridge(), "Android")
        web.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
                loader.shouldInterceptRequest(request.url)

            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val u = request.url
                if (u.host == "appassets.androidplatform.net") return false
                if (u.scheme == "http" || u.scheme == "https") {
                    try { startActivity(Intent(Intent.ACTION_VIEW, u)) } catch (e: Exception) { }
                }
                return true
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                web.evaluateJavascript("window.onBack?window.onBack():false") { r ->
                    if (r != "true") finish()
                }
            }
        })

        web.loadUrl("https://appassets.androidplatform.net/assets/index.html")
    }

    private fun push(ev: String, obj: JSONObject) {
        val js = "window.onAtv&&window.onAtv(" + JSONObject.quote(ev) + "," + JSONObject.quote(obj.toString()) + ")"
        runOnUiThread { web.evaluateJavascript(js, null) }
    }

    override fun onDestroy() {
        atv.stopScan()
        atv.disconnect()
        lg.disconnect()
        super.onDestroy()
    }
}

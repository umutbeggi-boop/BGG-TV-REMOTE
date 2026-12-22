package com.tvkumanda.app

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** Android'e özgü katman: mDNS ile bulma, iş parçacıkları, kayıtlı eşleşmeler. */
class Atv(ctx: Context, private val emit: (String, JSONObject) -> Unit) {
    private val nsd = ctx.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val sp = ctx.getSharedPreferences("tv", Context.MODE_PRIVATE)
    private val io = Executors.newSingleThreadExecutor()

    private var listener: NsdManager.DiscoveryListener? = null
    private val resolveQ = LinkedBlockingQueue<NsdServiceInfo>()
    private var resolving = false

    private val pinQ = LinkedBlockingQueue<String>()
    @Volatile private var pairing = false
    @Volatile private var session: Proto.Session? = null
    private var idCache: Tls.Identity? = null

    // ---------- kimlik (kendinden imzalı sertifika) ----------
    @Synchronized
    private fun identity(): Tls.Identity {
        idCache?.let { return it }
        val k = sp.getString("key", null)
        val c = sp.getString("cert", null)
        if (k != null && c != null) {
            try {
                val id = Tls.identity(Base64.getDecoder().decode(k), Base64.getDecoder().decode(c))
                idCache = id
                return id
            } catch (e: Exception) { /* bozuksa yeniden üret */ }
        }
        val (pk, der) = Tls.create()
        sp.edit()
            .putString("key", Base64.getEncoder().encodeToString(pk))
            .putString("cert", Base64.getEncoder().encodeToString(der))
            .apply()
        val id = Tls.identity(pk, der)
        idCache = id
        return id
    }

    // ---------- kayıtlı eşleşmeler ----------
    fun paired(): String = JSONArray(sp.getStringSet("paired", emptySet()) ?: emptySet<String>()).toString()
    fun last(): String = sp.getString("last", "") ?: ""

    private fun markPaired(name: String) {
        val s = HashSet(sp.getStringSet("paired", emptySet()) ?: emptySet<String>())
        s.add(name)
        sp.edit().putStringSet("paired", s).apply()
    }

    fun forget(name: String) {
        val s = HashSet(sp.getStringSet("paired", emptySet()) ?: emptySet<String>())
        s.remove(name)
        sp.edit().putStringSet("paired", s).apply()
    }

    // ---------- bulma (mDNS) ----------
    fun scan() {
        stopScan()
        val l = object : NsdManager.DiscoveryListener {
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                emit("scan", JSONObject().put("state", "error").put("msg", "Arama başlatılamadı ($errorCode)"))
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onDiscoveryStarted(serviceType: String) {
                emit("scan", JSONObject().put("state", "on"))
            }
            override fun onDiscoveryStopped(serviceType: String) {
                emit("scan", JSONObject().put("state", "off"))
            }
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                resolveQ.add(serviceInfo)
                resolveNext()
            }
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                emit("lost", JSONObject().put("name", serviceInfo.serviceName))
            }
        }
        listener = l
        try {
            nsd.discoverServices("_androidtvremote2._tcp.", NsdManager.PROTOCOL_DNS_SD, l)
        } catch (e: Exception) {
            emit("scan", JSONObject().put("state", "error").put("msg", e.message ?: "Arama başlatılamadı"))
        }
    }

    fun stopScan() {
        val l = listener
        listener = null
        resolveQ.clear()
        if (l != null) {
            try { nsd.stopServiceDiscovery(l) } catch (e: Exception) { }
        }
    }

    private fun resolveNext() {
        val info: NsdServiceInfo
        synchronized(this) {
            if (resolving) return
            info = resolveQ.poll() ?: return
            resolving = true
        }
        try {
            nsd.resolveService(info, object : NsdManager.ResolveListener {
                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) { resolved() }
                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    val host = serviceInfo.host?.hostAddress
                    if (host != null) {
                        emit("device", JSONObject()
                            .put("name", serviceInfo.serviceName)
                            .put("host", host)
                            .put("port", serviceInfo.port))
                    }
                    resolved()
                }
            })
        } catch (e: Exception) {
            resolved()
        }
    }

    private fun resolved() {
        synchronized(this) { resolving = false }
        resolveNext()
    }

    // ---------- eşleştirme ----------
    fun pair(host: String, name: String) {
        if (pairing) return
        pairing = true
        pinQ.clear()
        Thread {
            try {
                Proto.pair(identity(), host, Proto.PAIR_PORT, "Müşteri Kumanda",
                    getPin = {
                        val v = pinQ.poll(180, TimeUnit.SECONDS)
                        if (v == "CANCEL") null else v
                    },
                    stage = { st, msg -> emit("pair", JSONObject().put("stage", st).put("msg", msg)) })
                markPaired(name)
            } catch (e: Exception) {
                emit("pair", JSONObject().put("stage", "error").put("msg", e.message ?: "Eşleştirme başarısız"))
            } finally {
                pairing = false
            }
        }.start()
    }

    fun submitPin(code: String) { pinQ.offer(code) }
    fun cancelPair() { pinQ.offer("CANCEL") }

    // ---------- kumanda oturumu ----------
    fun connect(host: String, port: Int, name: String) {
        disconnect()
        Thread {
            var s: Proto.Session? = null
            try {
                emit("conn", JSONObject().put("state", "connecting"))
                val ns = Proto.connect(identity(), host, port)
                s = ns
                session = ns
                ns.run {
                    sp.edit().putString("last", name).apply()
                    emit("conn", JSONObject().put("state", "ready").put("name", name))
                }
                if (session === ns) {
                    emit("conn", JSONObject().put("state", "closed").put("ready", ns.ready))
                }
            } catch (e: Exception) {
                if (s == null || session === s) {
                    emit("conn", JSONObject()
                        .put("state", "error")
                        .put("msg", e.message ?: "Bağlanılamadı")
                        .put("ready", s?.ready ?: false))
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

    fun key(code: Int, dir: Int) {
        val s = session ?: return
        io.execute {
            try { s.key(code, dir) } catch (e: Exception) {
                emit("conn", JSONObject().put("state", "error").put("msg", "Gönderilemedi: " + (e.message ?: "")).put("ready", true))
            }
        }
    }

    fun launch(link: String) {
        val s = session ?: return
        io.execute {
            try { s.launch(link) } catch (e: Exception) { }
        }
    }
}

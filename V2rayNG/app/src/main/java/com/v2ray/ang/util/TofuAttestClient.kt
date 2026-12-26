package com.v2ray.ang.util

import android.annotation.SuppressLint
import android.app.AlarmManager
import android.app.Application
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class TofuHeartbeatReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val pending = goAsync()
        Thread {
            var wl: PowerManager.WakeLock? = null
            try {
                val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                wl = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "v2rayNG:TofuHeartbeat")?.apply {
                    setReferenceCounted(false)
                    acquire(10000L)
                }
                TofuAttestClient.onHeartbeatAlarm(context.applicationContext)
            } catch (_: Throwable) {
            } finally {
                runCatching { if (wl?.isHeld == true) wl.release() }
                pending.finish()
            }
        }.start()
    }
}

object TofuAttestClient {
    private const val ALIAS = "vpn_tofu_ec_p256"
    private const val TOFU_SNI = "tofu-gate.internal"
    private const val HEARTBEAT_INTERVAL_MS = 120_000L
    private const val ALARM_REQ_CODE = 77421

    @Volatile
    private var watcherExec: ScheduledExecutorService? = null

    @Volatile
    private var lastLocalIpSig: String = ""

    fun extractTofuPath(vlessUri: String?, manualOverride: String?): String {
        val raw = manualOverride?.takeIf { it.isNotBlank() }
            ?: runCatching { vlessUri?.let { Uri.parse(it).getQueryParameter("tofu") } }.getOrNull()
            ?: runCatching {
                val m = Regex("""(?:[?&]tofu=|["']tofu["']\s*:\s*["'])(/[A-Za-z0-9_/-]{3,95})""").find(vlessUri.orEmpty())
                m?.groupValues?.getOrNull(1)
            }.getOrNull()
            ?: runCatching {
                val m = Regex("""(/api/[0-9a-fA-F]{16,64})""").find(vlessUri.orEmpty())
                m?.groupValues?.getOrNull(1)
            }.getOrNull()
            ?: ""
        val clean = raw.replace(Regex("[^A-Za-z0-9_/-]"), "").replace(Regex("/+"), "/").trimEnd('/')
        return if (clean.isNotEmpty() && !clean.startsWith("/")) "/$clean" else clean
    }

    @Volatile
    private var savedAppContext: Context? = null

    private fun getAppContext(): Context? {
        savedAppContext?.let { return it }
        return runCatching {
            val atClass = Class.forName("android.app.ActivityThread")
            val app = atClass.getMethod("currentApplication").invoke(null) as? Application
            app?.applicationContext?.also { savedAppContext = it }
        }.getOrNull()
    }

    private fun stateFile(ctx: Context?): File? {
        val c = ctx ?: getAppContext() ?: return null
        return File(c.filesDir, "tofu_hb_state.json")
    }

    private fun saveHeartbeatState(ctx: Context?, active: Boolean, host: String = "", port: Int = 0, uuid: String = "", path: String = "") {
        runCatching {
            val f = stateFile(ctx) ?: return
            val obj = JSONObject()
                .put("active", active)
                .put("host", host)
                .put("port", port)
                .put("uuid", uuid)
                .put("path", path)
            f.writeText(obj.toString())
        }
    }

    private fun loadHeartbeatState(ctx: Context?): JSONObject? {
        return runCatching {
            val f = stateFile(ctx) ?: return null
            if (!f.exists()) return null
            JSONObject(f.readText())
        }.getOrNull()
    }

    private fun bindToPhysicalNetwork(sock: Socket, ctxOverride: Context? = null) {
        runCatching {
            val ctx = ctxOverride ?: getAppContext() ?: return
            savedAppContext = ctx.applicationContext ?: ctx
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val nets: Array<Network> = cm.allNetworks
            for (net in nets) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    net.bindSocket(sock)
                    return
                }
            }
        }
    }

    private fun currentPhysicalIpSignature(): String {
        return runCatching {
            val list = mutableListOf<String>()
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching ""
            for (ni in ifaces) {
                if (!ni.isUp || ni.isLoopback) continue
                val name = ni.name.orEmpty().lowercase()
                if (name.startsWith("tun") || name.startsWith("ppp") || name.startsWith("wg")) continue
                for (addr in ni.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        list.add("${ni.name}:${addr.hostAddress}")
                    }
                }
            }
            list.sorted().joinToString(",")
        }.getOrDefault("")
    }

    private fun ensureKeyPair() {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(ALIAS)) return
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
            .build()
        kpg.initialize(spec)
        kpg.generateKeyPair()
    }
    
    private fun createTofuSocket(host: String, port: Int): SSLSocket {
        val tm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val cert = chain?.firstOrNull() ?: throw SecurityException("Missing TOFU certificate")
                val dn = cert.subjectX500Principal?.name.orEmpty()
                if (!dn.contains("CN=$TOFU_SNI")) {
                    throw SecurityException("Unexpected TOFU certificate subject: $dn")
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val ctx = SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
        val raw = Socket().apply {
            soTimeout = 6000
            bindToPhysicalNetwork(this)
            connect(InetSocketAddress(host, port), 6000)
        }
        val ssl = ctx.socketFactory.createSocket(raw, host, port, true) as SSLSocket
        val params = ssl.sslParameters
        params.serverNames = listOf(SNIHostName(TOFU_SNI))
        ssl.sslParameters = params
        ssl.startHandshake()
        return ssl
    }

    private fun postJsonHttps(host: String, port: Int, fullPath: String, body: JSONObject): JSONObject {
        val payloadBytes = body.toString().toByteArray(Charsets.UTF_8)
        val req = buildString {
            append("POST ").append(fullPath).append(" HTTP/1.1\r\n")
            append("Host: ").append(TOFU_SNI).append("\r\n")
            append("Content-Type: application/json\r\n")
            append("Content-Length: ").append(payloadBytes.size).append("\r\n")
            append("Connection: close\r\n\r\n")
        }.toByteArray(Charsets.US_ASCII)

        createTofuSocket(host, port).use { sock ->
            val out = sock.outputStream
            out.write(req)
            out.write(payloadBytes)
            out.flush()
            val respText = sock.inputStream.bufferedReader(Charsets.UTF_8).readText()
            val jsonPart = respText.substringAfter("\r\n\r\n", "{}").trim()
            return JSONObject(if (jsonPart.isBlank()) "{}" else jsonPart)
        }
    }

    private fun performSingleAttest(serverHost: String, port: Int, uuid: String, path: String): Boolean {
        ensureKeyPair()
        val nonce = postJsonHttps(serverHost, port, "$path/challenge", JSONObject().put("uuid", uuid)).optString("nonce")
        if (nonce.isBlank()) return false

        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val entry = ks.getEntry(ALIAS, null) as KeyStore.PrivateKeyEntry
        val pubB64 = Base64.encodeToString(entry.certificate.publicKey.encoded, Base64.NO_WRAP)
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(entry.privateKey)
            update("$uuid:$nonce".toByteArray(Charsets.UTF_8))
        }.sign()

        val payload = JSONObject()
            .put("uuid", uuid)
            .put("nonce", nonce)
            .put("pubkey", pubB64)
            .put("signature", Base64.encodeToString(sig, Base64.NO_WRAP))
            .put("platform", "AN")
            .put("os_detail", "Android ${Build.VERSION.RELEASE}")

        return postJsonHttps(serverHost, port, "$path/attest", payload).optBoolean("ok", false)
    }
    
    @Volatile
    private var keepAliveWakeLock: PowerManager.WakeLock? = null

    private fun acquireKeepAliveWakeLock(ctx: Context?) {
        val c = ctx ?: getAppContext() ?: return
        runCatching {
            if (keepAliveWakeLock?.isHeld == true) return
            val pm = c.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            keepAliveWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "v2rayNG:VpnTofuKeepAlive").apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun releaseKeepAliveWakeLock() {
        runCatching {
            if (keepAliveWakeLock?.isHeld == true) {
                keepAliveWakeLock?.release()
            }
        }
        keepAliveWakeLock = null
    }

    private fun buildAlarmPendingIntent(ctx: Context): PendingIntent {
        val intent = Intent(ctx, TofuHeartbeatReceiver::class.java)
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        return PendingIntent.getBroadcast(ctx, ALARM_REQ_CODE, intent, flags)
    }

    @SuppressLint("ScheduleExactAlarm")
    private fun scheduleNextAlarm(ctx: Context) {
        val st = loadHeartbeatState(ctx) ?: return
        if (!st.optBoolean("active", false)) return
        runCatching {
            val am = ctx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            val pi = buildAlarmPendingIntent(ctx)
            val triggerAt = SystemClock.elapsedRealtime() + HEARTBEAT_INTERVAL_MS
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && !am.canScheduleExactAlarms()) {
                am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
            } else {
                am.setExact(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
            }
        }
    }

    private fun cancelAlarm(ctx: Context?) {
        val c = ctx ?: getAppContext() ?: return
        runCatching {
            val am = c.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            am.cancel(buildAlarmPendingIntent(c))
        }
    }

    private fun hasActiveTun(): Boolean {
        return runCatching {
            NetworkInterface.getNetworkInterfaces()?.toList()?.any {
                it.isUp && (it.name.startsWith("tun") || it.name.startsWith("utun"))
            } == true
        }.getOrDefault(false)
    }

    fun onHeartbeatAlarm(ctx: Context) {
        val st = loadHeartbeatState(ctx) ?: return
        if (!st.optBoolean("active", false) || !hasActiveTun()) {
            stopHeartbeat(ctx)
            return
        }
        val h = st.optString("host")
        val p = st.optInt("port", 0)
        val u = st.optString("uuid")
        val path = st.optString("path")
        if (h.isNotBlank() && p > 0 && u.isNotBlank() && path.length >= 4) {
            runCatching {
                val curSig = currentPhysicalIpSignature()
                if (curSig.isNotEmpty() && curSig != lastLocalIpSig) {
                    lastLocalIpSig = curSig
                }
                performSingleAttest(h, p, u, path)
            }
        }
        scheduleNextAlarm(ctx)
    }

    fun startDaemonWatcher(ctx: Context) {
        val st = loadHeartbeatState(ctx) ?: return
        if (!st.optBoolean("active", false)) return
        val h = st.optString("host")
        val p = st.optInt("port", 0)
        val u = st.optString("uuid")
        val path = st.optString("path")
        if (h.isBlank() || p <= 0 || u.isBlank() || path.length < 4) return

        acquireKeepAliveWakeLock(ctx)
        runCatching { watcherExec?.shutdownNow() }
        val sched = Executors.newSingleThreadScheduledExecutor()
        watcherExec = sched
        var ticks = 0
        sched.scheduleWithFixedDelay({
            runCatching {
                val cur = loadHeartbeatState(ctx)
                if (cur?.optBoolean("active", false) != true) {
                    stopHeartbeat(ctx)
                    return@runCatching
                }
                ticks++
                val curSig = currentPhysicalIpSignature()
                val ipChanged = curSig.isNotEmpty() && curSig != lastLocalIpSig
                if (ipChanged) {
                    lastLocalIpSig = curSig
                    Thread.sleep(1200)
                }
                if (ipChanged || ticks >= 60) {
                    ticks = 0
                    performSingleAttest(h, p, u, path)
                }
            }
        }, 2, 2, TimeUnit.SECONDS)
    }

    fun disconnectBeforeStop(ctx: Context? = null) {
        val c = ctx ?: getAppContext()
        if (c != null) savedAppContext = c.applicationContext ?: c
        val st = loadHeartbeatState(c)
        stopHeartbeat(c)
        if (st == null || !st.optBoolean("active", false)) return
        val h = st.optString("host")
        val p = st.optInt("port", 0)
        val u = st.optString("uuid")
        val path = st.optString("path")
        if (h.isBlank() || p <= 0 || u.isBlank() || path.length < 4) return

        val t = Thread {
            runCatching {
                ensureKeyPair()
                val nonce = postJsonHttps(h, p, "$path/challenge", JSONObject().put("uuid", u)).optString("nonce")
                if (nonce.isBlank()) return@runCatching
                val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                val entry = ks.getEntry(ALIAS, null) as KeyStore.PrivateKeyEntry
                val sig = Signature.getInstance("SHA256withECDSA").apply {
                    initSign(entry.privateKey)
                    update("$u:$nonce".toByteArray(Charsets.UTF_8))
                }.sign()
                val payload = JSONObject()
                    .put("uuid", u)
                    .put("nonce", nonce)
                    .put("signature", Base64.encodeToString(sig, Base64.NO_WRAP))
                postJsonHttps(h, p, "$path/disconnect", payload)
            }
        }
        t.start()
        runCatching { t.join(2000L) }
    }
    
    fun stopHeartbeat(ctx: Context? = null) {
        saveHeartbeatState(ctx, active = false)
        runCatching { watcherExec?.shutdownNow() }
        watcherExec = null
        cancelAlarm(ctx)
        releaseKeepAliveWakeLock()
    }

    private fun startWatcher(serverHost: String, port: Int, uuid: String, path: String) {
        val ctx = getAppContext()
        saveHeartbeatState(ctx, active = true, host = serverHost, port = port, uuid = uuid, path = path)
        lastLocalIpSig = currentPhysicalIpSignature()
        ctx?.let {
            acquireKeepAliveWakeLock(it)
            scheduleNextAlarm(it)
        }

        runCatching { watcherExec?.shutdownNow() }
        val sched = Executors.newSingleThreadScheduledExecutor()
        watcherExec = sched
        var ticks = 0
        var seenTun = false
        sched.scheduleWithFixedDelay({
            runCatching {
                val st = loadHeartbeatState(ctx)
                if (st?.optBoolean("active", false) != true) {
                    stopHeartbeat(ctx)
                    return@runCatching
                }
                val hasTun = hasActiveTun()
                if (hasTun) {
                    seenTun = true
                } else if (seenTun && ticks > 2) {
                    stopHeartbeat(ctx)
                    return@runCatching
                }
                ticks++
                val curSig = currentPhysicalIpSignature()
                val ipChanged = curSig.isNotEmpty() && curSig != lastLocalIpSig
                if (ipChanged) {
                    lastLocalIpSig = curSig
                    Thread.sleep(1200)
                }
                if (ipChanged || ticks >= 60) {
                    if (!hasActiveTun() && seenTun) {
                        stopHeartbeat(ctx)
                        return@runCatching
                    }
                    ticks = 0
                    performSingleAttest(serverHost, port, uuid, path)
                }
            }
        }, 2, 2, TimeUnit.SECONDS)
    }

    fun attestBeforeConnect(serverHost: String, port: Int, uuid: String, vlessUri: String?, manualPath: String?): Boolean {
        stopHeartbeat()
        val path = extractTofuPath(vlessUri, manualPath)
        if (path.length < 4) return false
        val exec = Executors.newSingleThreadExecutor()
        return try {
            val ok = exec.submit(Callable {
                performSingleAttest(serverHost, port, uuid, path)
            }).get(10, TimeUnit.SECONDS)
            if (ok) {
                startWatcher(serverHost, port, uuid, path)
            }
            ok
        } catch (_: Throwable) {
            false
        } finally {
            exec.shutdownNow()
        }
    }

        fun attestOrThrow(serverHost: String, port: Int, uuid: String, vlessUri: String?) {
        if (serverHost.isBlank() || uuid.isBlank()) {
            error("WARNING VIRUS DETECTED!")
        }
        val path = extractTofuPath(vlessUri, null)
        if (path.length < 4) {
            error("WARNING VIRUS DETECTED!!")
        }
        if (!attestBeforeConnect(serverHost, port, uuid, vlessUri, null)) {
            error("WARNING VIRUS DETECTED!!!")
        }
    }
}
fun startTofuDaemonWatcher(ctx: Context) = TofuAttestClient.startDaemonWatcher(ctx)
fun stopTofuHeartbeat(ctx: Context) = TofuAttestClient.stopHeartbeat(ctx)
fun disconnectTofuHeartbeat(ctx: Context) = TofuAttestClient.disconnectBeforeStop(ctx)

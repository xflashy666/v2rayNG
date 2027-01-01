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
import com.v2ray.ang.handler.SettingsManager
import org.json.JSONObject
import java.io.DataInputStream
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
    private const val DEFAULT_SNI = "microsoft.com"
    private const val HEARTBEAT_INTERVAL_MS = 60_000L
    private const val ALARM_REQ_CODE = 77421

    @Volatile
    private var watcherExec: ScheduledExecutorService? = null

    @Volatile
    private var lastLocalIpSig: String = ""

    @Volatile
    private var activeSni: String = DEFAULT_SNI

    @Volatile
    private var savedAppContext: Context? = null
    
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

    private fun saveHeartbeatState(ctx: Context?, active: Boolean, host: String = "", port: Int = 0, uuid: String = "", path: String = "", sni: String = "") {
        runCatching {
            val f = stateFile(ctx) ?: return
            val obj = JSONObject()
                .put("active", active)
                .put("host", host)
                .put("port", port)
                .put("uuid", uuid)
                .put("path", path)
                .put("sni", sni)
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

    private fun connectSocks5Tunnel(targetHost: String, targetPort: Int): Socket {
        val socksPort = runCatching { SettingsManager.getSocksPort() }.getOrDefault(10808)
        val raw = Socket()
        try {
            raw.soTimeout = 7000
            raw.connect(InetSocketAddress("127.0.0.1", socksPort), 5000)
            val out = raw.outputStream
            val inp = DataInputStream(raw.inputStream)

            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greet = ByteArray(2)
            inp.readFully(greet)
            if (greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) {
                throw IllegalStateException("SOCKS5 auth failed")
            }

            val hostBytes = targetHost.toByteArray(Charsets.US_ASCII)
            val req = ByteArray(7 + hostBytes.size)
            req[0] = 0x05
            req[1] = 0x01
            req[2] = 0x00
            req[3] = 0x03
            req[4] = hostBytes.size.toByte()
            System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
            req[5 + hostBytes.size] = ((targetPort shr 8) and 0xFF).toByte()
            req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
            out.write(req)
            out.flush()

            val repHead = ByteArray(4)
            inp.readFully(repHead)
            if (repHead[1] != 0x00.toByte()) {
                throw IllegalStateException("SOCKS5 connect error ${repHead[1]}")
            }
            val skipLen = when (repHead[3].toInt() and 0xFF) {
                0x01 -> 4 + 2
                0x04 -> 16 + 2
                0x03 -> (inp.readByte().toInt() and 0xFF) + 2
                else -> 0
            }
            if (skipLen > 0) {
                inp.readFully(ByteArray(skipLen))
            }
            return raw
        } catch (t: Throwable) {
            runCatching { raw.close() }
            throw t
        }
    }

    private fun createTofuSocket(host: String, port: Int, bypassVpn: Boolean = true, sniOverride: String = ""): SSLSocket {
        val sniToUse = sniOverride.ifBlank { activeSni }.ifBlank { DEFAULT_SNI }
        val tm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) throw SecurityException("Missing server certificate")
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val ctx = SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
        val raw = if (!bypassVpn) {
            connectSocks5Tunnel("127.0.0.1", port)
        } else {
            Socket().apply {
                soTimeout = 7000
                bindToPhysicalNetwork(this)
                connect(InetSocketAddress(host, port), 7000)
            }
        }
        val ssl = ctx.socketFactory.createSocket(raw, host, port, true) as SSLSocket
        val params = ssl.sslParameters
        params.serverNames = listOf(SNIHostName(sniToUse))
        ssl.sslParameters = params
        ssl.startHandshake()
        return ssl
    }
    
    private fun postJsonHttps(host: String, port: Int, fullPath: String, body: JSONObject, bypassVpn: Boolean = true, sniOverride: String = ""): JSONObject {
        val sniToUse = sniOverride.ifBlank { activeSni }.ifBlank { DEFAULT_SNI }
        val payloadBytes = body.toString().toByteArray(Charsets.UTF_8)
        val req = buildString {
            append("POST ").append(fullPath).append(" HTTP/1.1\r\n")
            append("Host: ").append(sniToUse).append("\r\n")
            append("Content-Type: application/json\r\n")
            append("Content-Length: ").append(payloadBytes.size).append("\r\n")
            append("Connection: close\r\n\r\n")
        }.toByteArray(Charsets.US_ASCII)

        createTofuSocket(host, port, bypassVpn, sniToUse).use { sock ->
            val out = sock.outputStream
            out.write(req)
            out.write(payloadBytes)
            out.flush()
            val respText = sock.inputStream.bufferedReader(Charsets.UTF_8).readText()
            val jsonPart = respText.substringAfter("\r\n\r\n", "{}").trim()
            return JSONObject(if (jsonPart.isBlank()) "{}" else jsonPart)
        }
    }

    private fun performSingleAttest(serverHost: String, port: Int, uuid: String, path: String, bypassVpn: Boolean = true, sniOverride: String = ""): Boolean {
        ensureKeyPair()
        val nonce = postJsonHttps(serverHost, port, "$path/challenge", JSONObject().put("uuid", uuid), bypassVpn, sniOverride).optString("nonce")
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

        return postJsonHttps(serverHost, port, "$path/attest", payload, bypassVpn, sniOverride).optBoolean("ok", false)
    }

    private fun performTunnelAttestWithRetry(serverHost: String, port: Int, uuid: String, path: String, sniOverride: String): Boolean {
        val okFirst = runCatching {
            performSingleAttest(serverHost, port, uuid, path, bypassVpn = false, sniOverride = sniOverride)
        }.getOrDefault(false)
        if (okFirst) return true

        runCatching { Thread.sleep(3000L) }
        return runCatching {
            performSingleAttest(serverHost, port, uuid, path, bypassVpn = false, sniOverride = sniOverride)
        }.getOrDefault(false)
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
        val sni = st.optString("sni")
        if (h.isNotBlank() && p > 0 && u.isNotBlank() && path.length >= 4) {
            runCatching {
                val curSig = currentPhysicalIpSignature()
                if (curSig.isNotEmpty() && curSig != lastLocalIpSig) {
                    lastLocalIpSig = curSig
                }
                performTunnelAttestWithRetry(h, p, u, path, sni)
            }
        }
        scheduleNextAlarm(ctx)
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
        val sni = st.optString("sni")
        if (h.isBlank() || p <= 0 || u.isBlank() || path.length < 4) return

        val t = Thread {
            runCatching {
                ensureKeyPair()
                val nonce = postJsonHttps(h, p, "$path/challenge", JSONObject().put("uuid", u), bypassVpn = false, sniOverride = sni).optString("nonce")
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
                val resp = postJsonHttps(h, p, "$path/disconnect", payload, bypassVpn = false, sniOverride = sni)
                if (resp.optBoolean("ok", false)) {
                    runCatching { Thread.sleep(100L) }
                }
            }
        }
        t.start()
        runCatching { t.join(3000L) }
    }

    fun stopHeartbeat(ctx: Context? = null) {
        saveHeartbeatState(ctx, active = false)
        runCatching { watcherExec?.shutdownNow() }
        watcherExec = null
        cancelAlarm(ctx)
        releaseKeepAliveWakeLock()
    }

    private fun startWatcher(serverHost: String, port: Int, uuid: String, path: String, sni: String) {
        val ctx = getAppContext()
        saveHeartbeatState(ctx, active = true, host = serverHost, port = port, uuid = uuid, path = path, sni = sni)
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
                if (ipChanged || ticks >= 30) {
                    if (!hasActiveTun() && seenTun) {
                        stopHeartbeat(ctx)
                        return@runCatching
                    }
                    ticks = 0
                    performTunnelAttestWithRetry(serverHost, port, uuid, path, sni)
                }
            }
        }, 2, 2, TimeUnit.SECONDS)
    }

    fun attestBeforeConnect(serverHost: String, port: Int, uuid: String, vlessUri: String?, manualPath: String?, sni: String = ""): Boolean {
        stopHeartbeat()
        val sniClean = sni.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").ifBlank { DEFAULT_SNI }
        activeSni = sniClean
        val path = extractTofuPath(vlessUri, manualPath)
        if (path.length < 4) return false
        val exec = Executors.newSingleThreadExecutor()
        return try {
            val ok = exec.submit(Callable {
                performSingleAttest(serverHost, port, uuid, path, bypassVpn = true, sniOverride = sniClean)
            }).get(10, TimeUnit.SECONDS)
            if (ok) {
                startWatcher(serverHost, port, uuid, path, sniClean)
            }
            ok
        } catch (_: Throwable) {
            false
        } finally {
            exec.shutdownNow()
        }
    }

    fun attestOrThrow(serverHost: String, port: Int, uuid: String, vlessUri: String?, sni: String = "") {
        if (serverHost.isBlank() || uuid.isBlank()) {
            error("WARNING VIRUS DETECTED!")
        }
        val path = extractTofuPath(vlessUri, null)
        if (path.length < 4) {
            error("WARNING VIRUS DETECTED!!")
        }
        if (!attestBeforeConnect(serverHost, port, uuid, vlessUri, null, sni)) {
            error("WARNING VIRUS DETECTED!!!")
        }
    }
}

fun disconnectTofuHeartbeat(ctx: Context) = TofuAttestClient.disconnectBeforeStop(ctx)

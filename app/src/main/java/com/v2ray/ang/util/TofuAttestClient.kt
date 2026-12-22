package com.v2ray.ang.util

import android.net.Uri
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object TofuAttestClient {
    private const val ALIAS = "vpn_tofu_ec_p256"
    private const val TOFU_SNI = "tofu-gate.internal"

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

    fun attestBeforeConnect(serverHost: String, port: Int, uuid: String, vlessUri: String?, manualPath: String?): Boolean {
        val path = extractTofuPath(vlessUri, manualPath)
        if (path.length < 4) return false
        val exec = Executors.newSingleThreadExecutor()
        return try {
            exec.submit(Callable {
                ensureKeyPair()
                val nonce = postJsonHttps(serverHost, port, "$path/challenge", JSONObject().put("uuid", uuid)).optString("nonce")
                if (nonce.isBlank()) return@Callable false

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

                postJsonHttps(serverHost, port, "$path/attest", payload).optBoolean("ok", false)
            }).get(10, TimeUnit.SECONDS)
        } catch (_: Throwable) {
            false
        } finally {
            exec.shutdownNow()
        }
    }
}

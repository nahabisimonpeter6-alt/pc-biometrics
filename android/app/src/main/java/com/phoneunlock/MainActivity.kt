package com.phoneunlock

import android.app.Activity
import android.content.Intent
import android.bluetooth.BluetoothManager
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.Gravity
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import com.google.zxing.integration.android.IntentIntegrator
import org.json.JSONObject
import java.io.BufferedReader
import java.net.InetSocketAddress
import java.net.Socket
import java.security.*
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import javax.net.ssl.*
import kotlin.concurrent.thread

private const val ALIAS = "phoneunlock"

class MainActivity : Activity() {
    private lateinit var status: TextView
    private val prefs by lazy { getSharedPreferences("pc", MODE_PRIVATE) }
    @Volatile private var generation = 0
    @Volatile private var socket: java.io.Closeable? = null
    private class Link(val input: InputStream, val out: OutputStream, val c: java.io.Closeable)

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        status = TextView(this).apply { textSize = 18f; gravity = Gravity.CENTER }
        val scan = Button(this).apply {
            text = "Scan pairing QR"
            setOnClickListener { IntentIntegrator(this@MainActivity).setOrientationLocked(false).initiateScan() }
        }
        if (android.os.Build.VERSION.SDK_INT >= 31)
            requestPermissions(arrayOf(android.Manifest.permission.BLUETOOTH_CONNECT), 1)
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
            addView(status)
            addView(scan)
        })
    }

    override fun onStart() { super.onStart(); connect() }
    override fun onStop() { super.onStop(); disconnect() }

    private fun disconnect() {
        generation++
        val s = socket
        thread { runCatching { s?.close() } }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        val text = IntentIntegrator.parseActivityResult(request, result, data)?.contents ?: return
        try {
            val pc = JSONObject(text)
            listOf("hosts", "port", "cert", "token").forEach { pc.get(it) }
            newKey()
            pc.put("device", UUID.randomUUID().toString())
            prefs.edit().putString("pc", pc.toString()).apply()
            disconnect()
            connect()
        } catch (e: Exception) {
            status.text = "Pairing failed: ${e.message}\nIs a fingerprint set up on this phone?"
        }
    }

    private fun newKey() {
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .build())
        }.generateKeyPair()
    }

    private fun show(gen: Int, text: String) = runOnUiThread { if (gen == generation) status.text = text }

    // Only trusts the exact certificate from the QR code
    private fun tcp(pc: JSONObject, host: String): Link {
        val trust = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<X509Certificate>, a: String) = throw java.security.cert.CertificateException()
            override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {
                val hash = MessageDigest.getInstance("SHA-256").digest(c[0].encoded)
                    .joinToString("") { "%02x".format(it) }
                if (hash != pc.getString("cert")) throw java.security.cert.CertificateException("wrong PC")
            }
            override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
        }
        val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
        val plain = Socket()
        plain.connect(InetSocketAddress(host, pc.getInt("port")), 2000)
        plain.soTimeout = 15000
        val s = ctx.socketFactory.createSocket(plain, host, pc.getInt("port"), true) as SSLSocket
        try { s.startHandshake() } catch (e: Exception) { s.close(); throw e }
        return Link(s.inputStream, s.outputStream, s)
    }

    private fun discover(port: Int): String? = runCatching {
        DatagramSocket().use { d ->
            d.broadcast = true
            d.soTimeout = 1000
            val q = "phoneunlock?".toByteArray()
            d.send(DatagramPacket(q, q.size, InetAddress.getByName("255.255.255.255"), port))
            val r = DatagramPacket(ByteArray(64), 64)
            d.receive(r)
            r.address.hostAddress
        }
    }.getOrNull()

    // RFCOMM channel 22; uses a hidden Android method, the link itself is encrypted
    private fun bluetooth(mac: String): Link {
        val device = getSystemService(BluetoothManager::class.java).adapter.getRemoteDevice(mac)
        val s = device.javaClass.getMethod("createRfcommSocket", Int::class.javaPrimitiveType)
            .invoke(device, 22) as android.bluetooth.BluetoothSocket
        try { s.connect() } catch (e: Exception) { s.close(); throw e }
        return Link(s.inputStream, s.outputStream, s)
    }

    private fun open(pc: JSONObject): Link {
        val hosts = pc.getJSONArray("hosts")
        for (i in 0 until hosts.length()) runCatching { return tcp(pc, hosts.getString(i)) }
        discover(pc.getInt("port"))?.let { runCatching { return tcp(pc, it) } }
        return bluetooth(pc.getString("bt").uppercase())
    }

    private fun send(s: Link, o: JSONObject) = synchronized(s) {
        s.out.write((o.toString() + "\n").toByteArray())
        s.out.flush()
    }

    private fun connect() {
        val gen = ++generation
        val saved = prefs.getString("pc", null)
        if (saved == null) { status.text = "Not paired"; return }
        thread {
            val pc = JSONObject(saved)
            while (gen == generation) {
                try {
                    show(gen, "Looking for your PC...")
                    val s = open(pc)
                    s.c.use {
                        socket = s.c
                        if (gen != generation) return@use
                        val input: BufferedReader = s.input.bufferedReader()
                        if (pc.has("token")) {
                            val pub = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                                .getCertificate(ALIAS).publicKey.encoded
                            send(s, JSONObject().put("type", "pair").put("token", pc.getString("token"))
                                .put("device", pc.getString("device")).put("name", android.os.Build.MODEL)
                                .put("public_key", Base64.encodeToString(pub, Base64.NO_WRAP)))
                            val reply = JSONObject(input.readLine() ?: "{}")
                            if (reply.optString("type") != "paired") {
                                prefs.edit().remove("pc").apply()
                                show(gen, "Code expired. Scan a new one.")
                                generation++
                                return@use
                            }
                            pc.remove("token")
                            prefs.edit().putString("pc", pc.toString()).apply()
                        } else {
                            send(s, JSONObject().put("type", "hello").put("device", pc.getString("device")))
                            show(gen, "Connected. Press Enter on your PC.")
                            while (true) {
                                val m = JSONObject(input.readLine() ?: break)
                                if (m.optString("type") == "challenge") runOnUiThread { if (gen == generation) ask(s, m) }
                            }
                        }
                    }
                } catch (e: Exception) {
                    show(gen, "PC not reachable, retrying")
                }
                Thread.sleep(1000)
            }
        }
    }

    private fun ask(s: Link, m: JSONObject) {
        val message = m.getString("message")
        if (!message.startsWith("phoneunlock-v1\n")) return
        val nonce = m.getString("nonce")
        fun reply(signature: String?) = thread {
            runCatching { send(s, JSONObject().put("nonce", nonce).putOpt("signature", signature)) }
        }
        try {
            val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(ALIAS, null) as PrivateKey
            val signer = Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
            val lines = message.split("\n")
            BiometricPrompt.Builder(this)
                .setTitle("Unlock ${lines[1]}?")
                .setSubtitle("User: ${lines[2]}")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButton("Deny", mainExecutor) { _, _ -> reply(null) }
                .build()
                .authenticate(BiometricPrompt.CryptoObject(signer), CancellationSignal(), mainExecutor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                            val sig = r.cryptoObject.signature!!
                            sig.update(message.toByteArray())
                            reply(Base64.encodeToString(sig.sign(), Base64.NO_WRAP))
                        }
                        override fun onAuthenticationError(code: Int, text: CharSequence) { reply(null) }
                    })
        } catch (e: Exception) {
            status.text = "Key problem, pair again: ${e.message}"
            reply(null)
        }
    }
}

package com.swarmmsg.app

import android.content.Context
import android.util.Base64
import com.google.gson.Gson
import com.goterl.lazysodium.LazySodiumAndroid
import com.goterl.lazysodium.SodiumAndroid
import com.goterl.lazysodium.exceptions.SodiumException
import com.goterl.lazysodium.interfaces.Box
import com.goterl.lazysodium.utils.KeyPair
import java.io.File
import java.util.UUID
import java.security.MessageDigest

data class Me(
    val nodeId: String,
    val nick: String,
    val publicUrl: String?,
    val signPkHex: String,
    val signSkHex: String,
    val boxPkHex: String,
    val boxSkHex: String,
) {
    val xFp: String = sha256Hex(boxPkHex.toByteArray(Charsets.UTF_8)).take(12)
    val edFp: String = sha256Hex(signPkHex.toByteArray(Charsets.UTF_8)).take(12)
}

private fun sha256Hex(data: ByteArray): String {
    val md = MessageDigest.getInstance("SHA-256")
    val dig = md.digest(data)
    val sb = StringBuilder()
    for (b in dig) sb.append(String.format("%02x", b))
    return sb.toString()
}

class AndroidIdentity(private val ctx: Context, private val gson: Gson) {
    private val dir: File = File(ctx.filesDir, "swarm").apply { mkdirs() }
    private val keysFile = File(dir, "keys.json")

    private val lazySodium = LazySodiumAndroid(SodiumAndroid())
    private val box = lazySodium as Box.Lazy

    private var cached: Me? = null

    fun ensureKeys() {
        if (cached != null) return
        if (keysFile.exists()) {
            try {
                cached = gson.fromJson(keysFile.readText(), Me::class.java)
                return
            } catch (_: Exception) {}
        }

        // Create new identity
        val nodeId = UUID.randomUUID().toString()

        val signKp = lazySodium.cryptoSignKeypair()
        val boxKp: KeyPair = box.cryptoBoxKeypair()

        val me = Me(
            nodeId = nodeId,
            nick = "user",
            publicUrl = null,
            signPkHex = signKp.publicKey.asHexString,
            signSkHex = signKp.secretKey.asHexString,
            boxPkHex = boxKp.publicKey.asHexString,
            boxSkHex = boxKp.secretKey.asHexString,
        )
        keysFile.writeText(gson.toJson(me))
        cached = me
    }

    fun me(nick: String, publicUrl: String?): Me {
        ensureKeys()
        val base = cached!!
        return base.copy(nick = nick, publicUrl = publicUrl)
    }
}

package com.swarmmsg.app

import android.content.Context
import android.util.Base64
import com.google.gson.Gson
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import kotlinx.coroutines.*
import org.java_websocket.WebSocket
import org.java_websocket.client.WebSocketClient
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.handshake.ServerHandshake
import org.java_websocket.server.WebSocketServer
import java.net.InetSocketAddress
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

import com.goterl.lazysodium.LazySodiumAndroid
import com.goterl.lazysodium.SodiumAndroid
import com.goterl.lazysodium.exceptions.SodiumException
import com.goterl.lazysodium.interfaces.Box
import com.goterl.lazysodium.interfaces.Sign
import com.goterl.lazysodium.utils.Key
import com.goterl.lazysodium.utils.KeyPair

data class Peer(
    val nodeId: String,
    val nick: String,
    val publicUrl: String?,
    val signPkHex: String,
    val boxPkHex: String,
) {
    val xFp: String = sha256Hex(boxPkHex.toByteArray(Charsets.UTF_8)).take(12)
    val edFp: String = sha256Hex(signPkHex.toByteArray(Charsets.UTF_8)).take(12)
}

data class Block(
    val chat: String,
    val fromNick: String,
    val fromNode: String,
    val fromSignPk: String,
    val fromEdFp: String,
    val toBoxPk: String,
    val toXfp: String,
    val tsMs: Long,
    val prev: String?,
    val ephBoxPk: String,
    val nonceB64: String,
    val cipherText: String,
    val hash: String,
    val sig: String,
)

private fun sha256Hex(data: ByteArray): String {
    val md = MessageDigest.getInstance("SHA-256")
    val dig = md.digest(data)
    val sb = StringBuilder()
    for (b in dig) sb.append(String.format("%02x", b))
    return sb.toString()
}

class SwarmNode(
    private val appContext: Context,
    private val nick: String,
    private val listenPort: Int,
    private val publicUrl: String?,
    private val bootstrapUrls: List<String>,
    private val onLog: (String) -> Unit,
    private val onStatus: (String) -> Unit,
) {
    companion object {
        const val PROTOCOL = "swarm-msg/1.0"
        const val CHAT = "dm"
        const val INV_LIMIT = 2000
        const val BLOCK_LIMIT = 500
    }

    private val gson = Gson()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val store = SwarmStore(appContext, gson)
    private val identity = AndroidIdentity(appContext, gson)

    private val conns = CopyOnWriteArraySet<Conn>()
    private val peersByXfp = ConcurrentHashMap<String, Peer>()

    private val knownPeerUrls = ConcurrentHashMap.newKeySet<String>().apply {
        bootstrapUrls.forEach { add(it) }
        store.loadPeerUrls().forEach { add(it) }
    }

    private val lazySodium = LazySodiumAndroid(SodiumAndroid())
    private val box = lazySodium as Box.Lazy

    private val server: WebSocketServer = object : WebSocketServer(InetSocketAddress("0.0.0.0", listenPort)) {
        override fun onOpen(conn: WebSocket, handshake: ClientHandshake) {
            val c = Conn(inbound = conn)
            conns.add(c)
            onLog("[net ] inbound connected")
            sendHello(c)
        }

        override fun onClose(conn: WebSocket, code: Int, reason: String, remote: Boolean) {
            conns.removeIfMatch { it.inbound === conn }
            onLog("[net ] inbound closed: $reason")
        }

        override fun onMessage(conn: WebSocket, message: String) {
            val c = conns.find { it.inbound === conn } ?: Conn(inbound = conn).also { conns.add(it) }
            handleMessage(c, message)
        }

        override fun onError(conn: WebSocket?, ex: Exception) {
            onLog("[err ] server: ${ex.message}")
        }

        override fun onStart() {
            onLog("[net ] server started on :$listenPort")
        }
    }

    fun start() {
        onStatus("Starting…")
        identity.ensureKeys()
        val me = identity.me(nick, publicUrl)
        onLog("[local] node_id=${me.nodeId.take(12)} nick=${me.nick} ed_fp=${me.edFp} x_fp=${me.xFp}")

        server.start()
        onStatus("Running on :$listenPort")

        // connect to known peers
        knownPeerUrls.forEach { url ->
            if (publicUrl != null && url.trimEnd('/') == publicUrl.trimEnd('/')) return@forEach
            scope.launch { connectLoop(url) }
        }

        // periodic save peer cache
        scope.launch {
            while (isActive) {
                delay(10_000)
                store.savePeerUrls(knownPeerUrls.toList().sorted())
            }
        }
    }

    fun stop() {
        try { server.stop(1000) } catch (_: Exception) {}
        scope.cancel()
        conns.forEach { it.close() }
        conns.clear()
    }

    fun findPeerByXfpPrefix(prefix: String): Peer? {
        if (prefix.isBlank()) return null
        val matches = peersByXfp.values.filter { it.xFp.startsWith(prefix.lowercase()) || it.xFp.startsWith(prefix) }
        return if (matches.size == 1) matches[0] else null
    }

    fun sendMessage(toXfp: String, plaintext: String) {
        val peer = peersByXfp[toXfp] ?: run {
            onLog("[local] unknown recipient x_fp=$toXfp")
            return
        }

        val me = identity.me(nick, publicUrl)

        val eph = try { box.cryptoBoxKeypair() } catch (e: SodiumException) {
            onLog("[err ] eph keypair: ${e.message}")
            return
        }

        val nonce = lazySodium.randomBytesBuf(Box.NONCEBYTES)
        val toPk = Key.fromHexString(peer.boxPkHex)
        val ephSk = eph.secretKey
        val encKp = KeyPair(toPk, ephSk)

        val cipher = try {
            box.cryptoBoxEasy(plaintext, nonce, encKp)
        } catch (e: SodiumException) {
            onLog("[err ] encrypt failed: ${e.message}")
            return
        }

        val prev = store.senderHead(CHAT, me.edFp)
        val nonceB64 = Base64.encodeToString(nonce, Base64.NO_WRAP)
        val ts = System.currentTimeMillis()

        val canonical = sortedMapOf<String, Any?>(
            "chat" to CHAT,
            "fromNick" to me.nick,
            "fromNode" to me.nodeId,
            "fromSignPk" to me.signPkHex,
            "fromEdFp" to me.edFp,
            "toBoxPk" to peer.boxPkHex,
            "toXfp" to peer.xFp,
            "tsMs" to ts,
            "prev" to prev,
            "ephBoxPk" to eph.publicKey.asHexString,
            "nonceB64" to nonceB64,
            "cipherText" to cipher,
        )
        val canonicalJson = gson.toJson(canonical)
        val hash = sha256Hex(canonicalJson.toByteArray(Charsets.UTF_8))

        val sig = try {
            // detached signature encoded as hex string by lazysodium
            lazySodium.cryptoSignDetached(hash, Key.fromHexString(me.signSkHex))
        } catch (e: Exception) {
            onLog("[err ] sign failed: ${e.message}")
            return
        }

        val block = Block(
            chat = CHAT,
            fromNick = me.nick,
            fromNode = me.nodeId,
            fromSignPk = me.signPkHex,
            fromEdFp = me.edFp,
            toBoxPk = peer.boxPkHex,
            toXfp = peer.xFp,
            tsMs = ts,
            prev = prev,
            ephBoxPk = eph.publicKey.asHexString,
            nonceB64 = nonceB64,
            cipherText = cipher,
            hash = hash,
            sig = sig
        )

        if (store.appendBlock(block)) {
            onLog("[msg ] -> ${peer.nick}(${peer.xFp}): $plaintext")
        }
        broadcastGossip(block)
    }

    private fun verifyBlock(block: Block): Boolean {
        val canonical = sortedMapOf<String, Any?>(
            "chat" to block.chat,
            "fromNick" to block.fromNick,
            "fromNode" to block.fromNode,
            "fromSignPk" to block.fromSignPk,
            "fromEdFp" to block.fromEdFp,
            "toBoxPk" to block.toBoxPk,
            "toXfp" to block.toXfp,
            "tsMs" to block.tsMs,
            "prev" to block.prev,
            "ephBoxPk" to block.ephBoxPk,
            "nonceB64" to block.nonceB64,
            "cipherText" to block.cipherText,
        )
        val canonicalJson = gson.toJson(canonical)
        val h = sha256Hex(canonicalJson.toByteArray(Charsets.UTF_8))
        if (h != block.hash) return false
        return try {
            lazySodium.cryptoSignVerifyDetached(block.sig, block.hash, Key.fromHexString(block.fromSignPk))
        } catch (_: Exception) {
            false
        }
    }

    private fun tryDecrypt(block: Block): String? {
        val me = identity.me(nick, publicUrl)
        if (block.toXfp != me.xFp) return null
        return try {
            val nonce = Base64.decode(block.nonceB64, Base64.NO_WRAP)
            val ephPk = Key.fromHexString(block.ephBoxPk)
            val mySk = Key.fromHexString(me.boxSkHex)
            val decKp = KeyPair(ephPk, mySk)
            box.cryptoBoxOpenEasy(block.cipherText, nonce, decKp)
        } catch (_: Exception) {
            null
        }
    }

    private fun broadcastGossip(block: Block, exclude: Conn? = null) {
        val obj = JsonObject()
        obj.addProperty("t", "gossip")
        obj.add("block", gson.toJsonTree(block))
        val s = gson.toJson(obj)
        conns.forEach { c ->
            if (exclude != null && c === exclude) return@forEach
            c.send(s)
        }
    }

    private fun sendHello(c: Conn) {
        val me = identity.me(nick, publicUrl)
        val hello = JsonObject()
        hello.addProperty("t", "hello")
        hello.addProperty("protocol", PROTOCOL)
        hello.addProperty("node_id", me.nodeId)
        hello.addProperty("nick", me.nick)
        if (me.publicUrl != null) hello.addProperty("public_url", me.publicUrl)
        hello.addProperty("sign_pk", me.signPkHex)
        hello.addProperty("box_pk", me.boxPkHex)

        val peers = JsonArray()
        knownPeerUrls.toList().take(50).forEach { peers.add(it) }
        hello.add("known_peers", peers)
        c.send(gson.toJson(hello))

        val inv = JsonObject()
        inv.addProperty("t", "inv")
        val arr = JsonArray()
        store.lastHashes(INV_LIMIT).forEach { arr.add(it) }
        inv.add("hashes", arr)
        c.send(gson.toJson(inv))
    }

    private suspend fun connectLoop(url: String) {
        while (scope.isActive) {
            try {
                val client = object : WebSocketClient(URI(url)) {
                    override fun onOpen(handshakedata: ServerHandshake) {
                        val c = Conn(outbound = this, clientUrl = url)
                        conns.add(c)
                        onLog("[net ] connected -> $url")
                        sendHello(c)
                    }

                    override fun onMessage(message: String) {
                        val c = conns.find { it.outbound === this } ?: Conn(outbound = this, clientUrl = url).also { conns.add(it) }
                        handleMessage(c, message)
                    }

                    override fun onClose(code: Int, reason: String, remote: Boolean) {
                        conns.removeIfMatch { it.outbound === this }
                        onLog("[net ] closed <- $url : $reason")
                    }

                    override fun onError(ex: Exception) {
                        onLog("[err ] client $url: ${ex.message}")
                    }
                }

                client.connectBlocking()
                while (client.isOpen && scope.isActive) delay(1000)
            } catch (_: Exception) {
                delay(2000)
            }
        }
    }

    private fun handleMessage(c: Conn, message: String) {
        val obj = try { gson.fromJson(message, JsonObject::class.java) } catch (_: Exception) { return }
        val t = obj.get("t")?.asString ?: return

        when (t) {
            "hello" -> {
                val protocol = obj.get("protocol")?.asString ?: return
                if (protocol != PROTOCOL) return

                val nodeId = obj.get("node_id")?.asString ?: return
                val pn = obj.get("nick")?.asString ?: "peer"
                val pu = obj.get("public_url")?.asString
                val signPk = obj.get("sign_pk")?.asString ?: return
                val boxPk = obj.get("box_pk")?.asString ?: return

                val peer = Peer(nodeId, pn, pu, signPk, boxPk)
                peersByXfp[peer.xFp] = peer
                onLog("[peer] ${peer.nick} ed_fp=${peer.edFp} x_fp=${peer.xFp}" + (if (pu != null) " url=$pu" else ""))

                // absorb known peers
                obj.getAsJsonArray("known_peers")?.forEach {
                    val u = it.asString
                    if (u.startsWith("ws://")) knownPeerUrls.add(u)
                }
                if (pu != null && pu.startsWith("ws://")) knownPeerUrls.add(pu)
                store.savePeerUrls(knownPeerUrls.toList().sorted())

                // connect to newly discovered peers
                knownPeerUrls.forEach { u ->
                    if (publicUrl != null && u.trimEnd('/') == publicUrl.trimEnd('/')) return@forEach
                    if (conns.any { it.clientUrl == u }) return@forEach
                    scope.launch { connectLoop(u) }
                }
            }
            "inv" -> {
                val arr = obj.getAsJsonArray("hashes") ?: return
                val want = JsonArray()
                arr.forEach {
                    val h = it.asString
                    if (!store.has(h)) want.add(h)
                }
                if (want.size() > 0) {
                    val w = JsonObject()
                    w.addProperty("t", "want")
                    w.add("hashes", want)
                    c.send(gson.toJson(w))
                }
            }
            "want" -> {
                val arr = obj.getAsJsonArray("hashes") ?: return
                val blocks = JsonArray()
                arr.take(BLOCK_LIMIT).forEach {
                    val h = it.asString
                    val b = store.getBlock(h)
                    if (b != null) blocks.add(gson.toJsonTree(b))
                }
                if (blocks.size() > 0) {
                    val resp = JsonObject()
                    resp.addProperty("t", "blocks")
                    resp.add("blocks", blocks)
                    c.send(gson.toJson(resp))
                }
            }
            "blocks" -> {
                val arr = obj.getAsJsonArray("blocks") ?: return
                arr.forEach {
                    val b = try { gson.fromJson(it, Block::class.java) } catch (_: Exception) { null } ?: return@forEach
                    if (!verifyBlock(b)) return@forEach
                    if (store.appendBlock(b)) {
                        onNewBlock(b)
                    }
                }
            }
            "gossip" -> {
                val bEl = obj.get("block") ?: return
                val b = try { gson.fromJson(bEl, Block::class.java) } catch (_: Exception) { return }
                if (!verifyBlock(b)) {
                    onLog("[warn] bad block signature/hash")
                    return
                }
                if (store.appendBlock(b)) {
                    onNewBlock(b)
                    broadcastGossip(b, exclude = c)
                }
            }
        }
    }

    private fun onNewBlock(block: Block) {
        val pt = tryDecrypt(block)
        if (pt != null) {
            onLog("[msg ] <- ${block.fromNick}(${block.fromEdFp}): $pt")
        }
    }

    private fun CopyOnWriteArraySet<Conn>.removeIfMatch(pred: (Conn) -> Boolean) {
        for (c in this) {
            if (pred(c)) this.remove(c)
        }
    }

    private data class Conn(
        val inbound: WebSocket? = null,
        val outbound: WebSocketClient? = null,
        val clientUrl: String? = null
    ) {
        fun send(text: String) {
            try {
                inbound?.send(text) ?: outbound?.send(text)
            } catch (_: Exception) {}
        }

        fun close() {
            try { inbound?.close() } catch (_: Exception) {}
            try { outbound?.close() } catch (_: Exception) {}
        }
    }
}

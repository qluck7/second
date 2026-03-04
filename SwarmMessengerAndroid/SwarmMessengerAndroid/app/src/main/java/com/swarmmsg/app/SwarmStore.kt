package com.swarmmsg.app

import android.content.Context
import com.google.gson.Gson
import java.io.File
import java.util.concurrent.ConcurrentHashMap

class SwarmStore(private val ctx: Context, private val gson: Gson) {

    private val dir: File = File(ctx.filesDir, "swarm").apply { mkdirs() }
    private val ledgerFile = File(dir, "ledger.jsonl")
    private val peersFile = File(dir, "peers.json")

    private val blocks = ConcurrentHashMap<String, Block>()
    private val senderHead = ConcurrentHashMap<String, String>() // key = chat|fromEdFp

    init {
        loadLedger()
    }

    private fun loadLedger() {
        if (!ledgerFile.exists()) return
        ledgerFile.forEachLine { line ->
            val s = line.trim()
            if (s.isBlank()) return@forEachLine
            try {
                val b = gson.fromJson(s, Block::class.java)
                blocks[b.hash] = b
                senderHead["${b.chat}|${b.fromEdFp}"] = b.hash
            } catch (_: Exception) {}
        }
    }

    fun appendBlock(b: Block): Boolean {
        if (blocks.containsKey(b.hash)) return false
        blocks[b.hash] = b
        senderHead["${b.chat}|${b.fromEdFp}"] = b.hash
        ledgerFile.appendText(gson.toJson(b) + "\n")
        return true
    }

    fun has(hash: String): Boolean = blocks.containsKey(hash)

    fun getBlock(hash: String): Block? = blocks[hash]

    fun senderHead(chat: String, fromEdFp: String): String? = senderHead["$chat|$fromEdFp"]

    fun lastHashes(limit: Int): List<String> {
        // naive: return any last N (not strictly sorted by time; adequate for sync)
        return blocks.values
            .sortedBy { it.tsMs }
            .takeLast(limit)
            .map { it.hash }
    }

    fun loadPeerUrls(): List<String> {
        if (!peersFile.exists()) return emptyList()
        return try {
            val obj = gson.fromJson(peersFile.readText(), Map::class.java)
            val arr = obj["peer_urls"] as? List<*> ?: emptyList<Any>()
            arr.mapNotNull { it as? String }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun savePeerUrls(urls: List<String>) {
        val obj = mapOf("peer_urls" to urls)
        peersFile.writeText(gson.toJson(obj))
    }
}

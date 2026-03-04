package com.swarmmsg.app

import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private lateinit var etNick: EditText
    private lateinit var etListenPort: EditText
    private lateinit var etPublicUrl: EditText
    private lateinit var etBootstrap: EditText
    private lateinit var etRecipientXfp: EditText
    private lateinit var etMessage: EditText

    private lateinit var btnStart: Button
    private lateinit var btnStop: Button
    private lateinit var btnUse: Button
    private lateinit var btnSend: Button

    private lateinit var tvStatus: TextView
    private lateinit var tvLog: TextView

    private var node: SwarmNode? = null
    private var currentRecipientXfp: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        etNick = findViewById(R.id.etNick)
        etListenPort = findViewById(R.id.etListenPort)
        etPublicUrl = findViewById(R.id.etPublicUrl)
        etBootstrap = findViewById(R.id.etBootstrap)
        etRecipientXfp = findViewById(R.id.etRecipientXfp)
        etMessage = findViewById(R.id.etMessage)

        btnStart = findViewById(R.id.btnStart)
        btnStop = findViewById(R.id.btnStop)
        btnUse = findViewById(R.id.btnUse)
        btnSend = findViewById(R.id.btnSend)

        tvStatus = findViewById(R.id.tvStatus)
        tvLog = findViewById(R.id.tvLog)

        fun log(line: String) {
            runOnUiThread {
                tvLog.append(line + "\n")
            }
        }

        fun status(s: String) {
            runOnUiThread {
                tvStatus.text = s
            }
        }

        btnStart.setOnClickListener {
            if (node != null) return@setOnClickListener

            val nick = etNick.text.toString().ifBlank { "user" }
            val port = etListenPort.text.toString().toIntOrNull() ?: 8765
            val publicUrl = etPublicUrl.text.toString().trim().ifBlank { null }
            val boot = etBootstrap.text.toString()
                .split(",")
                .map { it.trim() }
                .filter { it.isNotBlank() }

            val n = SwarmNode(
                appContext = applicationContext,
                nick = nick,
                listenPort = port,
                publicUrl = publicUrl,
                bootstrapUrls = boot,
                onLog = { log(it) },
                onStatus = { status(it) }
            )
            node = n
            n.start()
        }

        btnStop.setOnClickListener {
            node?.stop()
            node = null
            status("Stopped")
            log("[local] stopped")
        }

        btnUse.setOnClickListener {
            val pref = etRecipientXfp.text.toString().trim()
            val n = node ?: return@setOnClickListener
            val match = n.findPeerByXfpPrefix(pref)
            if (match == null) {
                log("[local] no unique match for prefix '$pref'")
            } else {
                currentRecipientXfp = match.xFp
                log("[local] recipient set to ${match.nick} x_fp=${match.xFp}")
            }
        }

        btnSend.setOnClickListener {
            val text = etMessage.text.toString()
            val n = node ?: return@setOnClickListener
            val to = currentRecipientXfp
            if (to == null) {
                log("[local] select recipient first (Use)")
                return@setOnClickListener
            }
            if (text.isBlank()) return@setOnClickListener
            n.sendMessage(to, text)
            etMessage.setText("")
        }
    }
}

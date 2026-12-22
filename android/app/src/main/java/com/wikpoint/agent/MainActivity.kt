package com.wikpoint.agent

import android.Manifest
import android.app.Activity
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date

class MainActivity : Activity() {
    private lateinit var store: AgentStore

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        store = AgentStore(this)

        val consent = findViewById<CheckBox>(R.id.consentBox)
        val enroll = findViewById<Button>(R.id.enrollButton)
        consent.setOnCheckedChangeListener { _, checked -> enroll.isEnabled = checked }
        enroll.setOnClickListener { doEnroll() }

        findViewById<Button>(R.id.reportButton).setOnClickListener {
            AgentWorker.runNow(this)
            message("Report queued. It will be sent as soon as the phone is online.")
        }
        findViewById<Button>(R.id.unenrollButton).setOnClickListener {
            AgentWorker.cancel(this)
            Notifier.clear(this)
            store.clear()
            message("Monitoring stopped and credentials removed. Ask your administrator to retire this device.")
            render()
        }
        render()
    }

    override fun onResume() {
        super.onResume()
        render()
    }

    private fun doEnroll() {
        val serverRaw = findViewById<EditText>(R.id.serverInput).text.toString()
        val code = findViewById<EditText>(R.id.codeInput).text.toString().trim()
        val button = findViewById<Button>(R.id.enrollButton)
        if (code.length < 12) { message("Enter the code shown in the console."); return }

        button.isEnabled = false
        message("Enrolling…")
        Thread {
            val result = runCatching {
                val api = ApiClient(serverRaw)
                val resp = api.post("/api/agent/enroll", JSONObject()
                    .put("code", code)
                    .put("consent", true)
                    .put("device", Posture.deviceInfo()))
                store.save(api.server, resp.getString("device_id"), resp.getString("device_token"))
            }
            runOnUiThread {
                button.isEnabled = true
                result.onSuccess {
                    requestNotificationPermission()
                    AgentWorker.schedule(this)
                    AgentWorker.runNow(this)
                    Notifier.showActive(this)
                    message("Enrolled. The first report is on its way.")
                    render()
                }.onFailure { message("Enrollment failed: ${it.message}") }
            }
        }.start()
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
    }

    private fun render() {
        val enrolled = store.enrolled
        findViewById<LinearLayout>(R.id.enrollGroup).visibility = if (enrolled) View.GONE else View.VISIBLE
        findViewById<LinearLayout>(R.id.statusGroup).visibility = if (enrolled) View.VISIBLE else View.GONE
        if (enrolled) {
            val last = store.lastReport.takeIf { it > 0 }
                ?.let { DateFormat.getDateTimeInstance().format(Date(it)) } ?: "not yet"
            findViewById<TextView>(R.id.statusText).text = buildString {
                append("Monitoring is active.\n\n")
                append("Server: ${store.server}\n")
                append("Device ID: ${store.deviceId}\n")
                append("Last report: $last")
                store.lastError?.let { append("\nLast problem: $it") }
            }
        }
    }

    private fun message(text: String) {
        findViewById<TextView>(R.id.messageText).text = text
    }
}

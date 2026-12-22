package com.wikpoint.agent

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class ApiException(val status: Int, message: String) : Exception("$status: $message")

/** Minimal JSON-over-HTTPS client. Call from a background thread only. */
class ApiClient(server: String, private val token: String? = null) {
    val server: String = normalise(server)

    fun post(path: String, body: JSONObject = JSONObject()): JSONObject {
        val conn = URL(server + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 15_000
            conn.readTimeout = 20_000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("User-Agent", "wikpoint-agent-android/${BuildConfigInfo.VERSION}")
            token?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
            conn.outputStream.use { it.write(body.toString().toByteArray()) }

            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader()?.use { it.readText() } ?: ""
            if (status !in 200..299) {
                val detail = runCatching { JSONObject(text).optString("detail", text) }.getOrDefault(text)
                throw ApiException(status, detail.take(300))
            }
            return if (text.isBlank()) JSONObject() else JSONObject(text)
        } finally {
            conn.disconnect()
        }
    }

    companion object {
        private val LOCAL = setOf("10.0.2.2", "127.0.0.1", "localhost")

        /** HTTPS required, except the emulator host / localhost for testing. */
        fun normalise(raw: String): String {
            val url = URL(raw.trim().trimEnd('/'))
            require(url.protocol == "https" || (url.protocol == "http" && url.host in LOCAL)) {
                "The server address must start with https://"
            }
            return url.toString().trimEnd('/')
        }
    }
}

object BuildConfigInfo {
    const val VERSION = "0.1.0"
}

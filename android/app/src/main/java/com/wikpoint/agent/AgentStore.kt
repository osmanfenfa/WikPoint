package com.wikpoint.agent

import android.content.Context

/**
 * Enrollment credentials, kept in app-private storage (sandboxed per app;
 * android:allowBackup="false" keeps them out of cloud/device backups).
 */
class AgentStore(context: Context) {
    private val prefs = context.getSharedPreferences("wikpoint_agent", Context.MODE_PRIVATE)

    val server: String? get() = prefs.getString("server", null)
    val deviceId: String? get() = prefs.getString("device_id", null)
    val token: String? get() = prefs.getString("device_token", null)
    val enrolled: Boolean get() = token != null && server != null

    var lastReport: Long
        get() = prefs.getLong("last_report", 0)
        set(v) = prefs.edit().putLong("last_report", v).apply()

    var lastError: String?
        get() = prefs.getString("last_error", null)
        set(v) = prefs.edit().putString("last_error", v).apply()

    fun save(server: String, deviceId: String, token: String) {
        prefs.edit()
            .putString("server", server)
            .putString("device_id", deviceId)
            .putString("device_token", token)
            .apply()
    }

    fun clear() = prefs.edit().clear().apply()
}

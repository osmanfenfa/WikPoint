package com.wikpoint.agent

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Security posture of this phone. Uses only public APIs that need no special
 * permission. Each check is true (secure), false (insecure) or null (unknown).
 */
object Posture {
    /** Oldest Android version still receiving security patches. Review yearly. */
    private const val MIN_SUPPORTED_SDK = 33   // Android 13
    private const val MAX_PATCH_AGE_DAYS = 90L

    fun deviceInfo(): JSONObject = JSONObject()
        .put("hostname", "${Build.MANUFACTURER} ${Build.MODEL}".trim().take(255))
        .put("platform", "android")
        .put("os_version", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}, patch ${Build.VERSION.SECURITY_PATCH})")
        .put("agent_version", BuildConfigInfo.VERSION)

    fun collect(context: Context): JSONObject {
        val checks = JSONObject()
            .put("disk_encryption", encryption(context) ?: JSONObject.NULL)
            .put("screen_lock", screenLock(context) ?: JSONObject.NULL)
            .put("os_supported", Build.VERSION.SDK_INT >= MIN_SUPPORTED_SDK)
            .put("patch_recent", patchRecent() ?: JSONObject.NULL)
            .put("not_rooted", !looksRooted())
            .put("developer_mode_off", developerModeOff(context) ?: JSONObject.NULL)
        return JSONObject()
            .put("device", deviceInfo())
            .put("checks", checks)
            .put("listening_ports", JSONArray())   // not readable on Android 10+
            .put("scan_findings", JSONArray())
            .put("collected_at", System.currentTimeMillis() / 1000.0)
    }

    private fun encryption(context: Context): Boolean? {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return null
        return when (dpm.storageEncryptionStatus) {
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER,
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY -> true
            DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE -> false
            else -> null
        }
    }

    private fun screenLock(context: Context): Boolean? =
        context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure

    private fun patchRecent(): Boolean? = runCatching {
        val patch = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(Build.VERSION.SECURITY_PATCH)!!
        val ageDays = TimeUnit.MILLISECONDS.toDays(System.currentTimeMillis() - patch.time)
        ageDays <= MAX_PATCH_AGE_DAYS
    }.getOrNull()

    private fun developerModeOff(context: Context): Boolean? = runCatching {
        val cr = context.contentResolver
        val dev = Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0)
        val adb = Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0)
        dev == 0 && adb == 0
    }.getOrNull()

    /** Heuristic: common su locations and test-keys builds. A determined root hides from this. */
    private fun looksRooted(): Boolean {
        if (Build.TAGS?.contains("test-keys") == true) return true
        val paths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su",
            "/data/local/bin/su", "/data/local/xbin/su", "/system/app/Superuser.apk",
            "/data/adb/magisk", "/data/adb/ksu",
        )
        return paths.any { runCatching { File(it).exists() }.getOrDefault(false) }
    }
}

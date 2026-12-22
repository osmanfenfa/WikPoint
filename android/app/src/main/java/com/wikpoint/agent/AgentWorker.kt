package com.wikpoint.agent

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * One reporting cycle: heartbeat (picks up console commands), then a posture report.
 * WorkManager runs it every 15 minutes, survives reboots and respects Doze.
 */
class AgentWorker(context: Context, params: WorkerParameters) : Worker(context, params) {

    override fun doWork(): Result {
        val store = AgentStore(applicationContext)
        val server = store.server ?: return Result.success()
        val token = store.token ?: return Result.success()
        val api = ApiClient(server, token)

        return try {
            Notifier.showActive(applicationContext)
            val hb = api.post("/api/agent/heartbeat")
            sendPosture(api)
            val commands = hb.optJSONArray("commands")
            for (i in 0 until (commands?.length() ?: 0)) {
                val cmd = commands!!.getJSONObject(i)
                // scan_now and refresh_posture both mean "report now" on Android.
                val result = runCatching { sendPosture(api) }
                api.post(
                    "/api/agent/commands/${cmd.getInt("id")}/result",
                    JSONObject().put("ok", result.isSuccess)
                        .put("message", result.exceptionOrNull()?.message?.take(500) ?: "completed"),
                )
            }
            store.lastReport = System.currentTimeMillis()
            store.lastError = null
            Result.success()
        } catch (e: ApiException) {
            store.lastError = e.message
            if (e.status == 401) {
                // Retired in the console: stop for good.
                store.clear()
                cancel(applicationContext)
                Notifier.clear(applicationContext)
                Result.failure()
            } else Result.retry()
        } catch (e: IOException) {
            store.lastError = "Cannot reach server: ${e.message}"
            Result.retry()
        }
    }

    private fun sendPosture(api: ApiClient) {
        val posture = Posture.collect(applicationContext)
        api.post("/api/agent/posture", JSONObject()
            .put("collected_at", posture.getDouble("collected_at"))
            .put("data", posture))
    }

    companion object {
        private const val PERIODIC = "wikpoint-report"
        private const val NOW = "wikpoint-report-now"
        private val online = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()

        fun schedule(context: Context) {
            val req = PeriodicWorkRequestBuilder<AgentWorker>(15, TimeUnit.MINUTES)
                .setConstraints(online).build()
            WorkManager.getInstance(context)
                .enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.KEEP, req)
        }

        fun runNow(context: Context) {
            val req = OneTimeWorkRequestBuilder<AgentWorker>().setConstraints(online).build()
            WorkManager.getInstance(context).enqueueUniqueWork(NOW, ExistingWorkPolicy.REPLACE, req)
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).apply {
                cancelUniqueWork(PERIODIC)
                cancelUniqueWork(NOW)
            }
        }
    }
}

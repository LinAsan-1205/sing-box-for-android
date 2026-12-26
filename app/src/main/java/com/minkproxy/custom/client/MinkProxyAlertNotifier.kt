package com.minkproxy.custom.client

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import io.nekohasekai.sfa.R
import java.util.concurrent.TimeUnit

/**
 * Zero-FCM quota, expiry, and security alert notifications for Android devices.
 *
 * Fires immediately when connected heartbeats return `pendingAlerts[]` and periodically via
 * [MinkProxyAlertSyncWorker] when disconnected — works reliably without Google Play Services / FCM.
 */
object MinkProxyAlertNotifier {
    const val CHANNEL_ID = "minkproxy_alerts"
    private const val CHANNEL_NAME = "Account & Quota Alerts"
    private const val CHANNEL_DESCRIPTION = "Quota, expiry, and security notifications from MinkProxy control plane"
    private const val UNIQUE_WORK_NAME = "minkproxy_periodic_alert_sync"

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            CHANNEL_NAME,
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = CHANNEL_DESCRIPTION
        }
        manager.createNotificationChannel(channel)
    }

    fun showAlerts(context: Context, alerts: List<ClientAlertDto>) {
        if (alerts.isEmpty()) return
        ensureChannel(context)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val notifier = NotificationManagerCompat.from(context)
        for (alert in alerts) {
            val priority = when (alert.severity.lowercase()) {
                "critical" -> NotificationCompat.PRIORITY_HIGH
                "warning" -> NotificationCompat.PRIORITY_DEFAULT
                else -> NotificationCompat.PRIORITY_LOW
            }
            val notification = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_menu)
                .setContentTitle(alert.title.ifBlank { "MinkProxy Alert" })
                .setContentText(alert.body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(alert.body))
                .setPriority(priority)
                .setAutoCancel(true)
                .build()
            notifier.notify(alert.id.hashCode(), notification)
        }
    }

    fun schedulePeriodicSync(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = PeriodicWorkRequestBuilder<MinkProxyAlertSyncWorker>(30, TimeUnit.MINUTES)
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            UNIQUE_WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            request,
        )
    }

    fun cancelPeriodicSync(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(UNIQUE_WORK_NAME)
    }
}

class MinkProxyAlertSyncWorker(
    appContext: Context,
    workerParams: WorkerParameters,
) : CoroutineWorker(appContext, workerParams) {
    override suspend fun doWork(): Result {
        val store = AndroidKeystoreCredentialStore(applicationContext)
        val creds = store.loadCredentials() ?: return Result.success()
        if (creds.standaloneMode || creds.accessToken.isBlank()) return Result.success()

        return runCatching {
            val client = ControlPlaneClient(
                primaryBaseUrl = creds.serverUrl,
                fallbackEndpoints = creds.fallbackApiEndpoints,
            )
            val alerts = client.listNotifications(creds.accessToken)
            val lastAcked = store.getLastAckedAlertAt()
            val unseen = alerts.filter { alert ->
                lastAcked == null || alert.createdAt > lastAcked
            }
            if (unseen.isNotEmpty()) {
                MinkProxyAlertNotifier.showAlerts(applicationContext, unseen)
                client.ackNotifications(creds.accessToken)
                unseen.maxOfOrNull { it.createdAt }?.let { newest ->
                    store.setLastAckedAlertAt(newest)
                }
            }
            Result.success()
        }.getOrElse {
            Result.retry()
        }
    }
}

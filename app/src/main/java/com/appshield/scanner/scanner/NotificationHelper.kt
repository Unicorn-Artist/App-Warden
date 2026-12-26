package com.appshield.scanner.scanner

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.appshield.scanner.MainActivity

/**
 * Manages separate Android NotificationChannels for High, Medium, and Low risk alerts
 * so users can independently toggle each severity in System Settings -> App Info -> Notifications.
 */
object NotificationHelper {

    const val CHANNEL_HIGH = "appshield_risk_high"
    const val CHANNEL_MEDIUM = "appshield_risk_medium"
    const val CHANNEL_LOW = "appshield_risk_low"

    enum class AlertLevel(val channelId: String, val priority: Int) {
        HIGH(CHANNEL_HIGH, NotificationCompat.PRIORITY_HIGH),
        MEDIUM(CHANNEL_MEDIUM, NotificationCompat.PRIORITY_DEFAULT),
        LOW(CHANNEL_LOW, NotificationCompat.PRIORITY_LOW)
    }

    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channels = listOf(
            NotificationChannel(
                CHANNEL_HIGH,
                "High Risk & Critical Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Malware detections, CVEs, and critical security failures."
            },
            NotificationChannel(
                CHANNEL_MEDIUM,
                "Medium Risk & Warnings",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Suspicious VirusTotal flags, special permissions, and IPC warnings."
            },
            NotificationChannel(
                CHANNEL_LOW,
                "Low Risk & Info Scans",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Clean app install scans and informational tracker reports."
            }
        )
        nm.createNotificationChannels(channels)
    }

    fun notifyRisk(
        context: Context,
        enabledInApp: Boolean,
        level: AlertLevel,
        notificationId: Int,
        pkgName: String?,
        title: String,
        body: String
    ) {
        if (!enabledInApp) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        ensureChannels(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return

        val openIntent = Intent(context, MainActivity::class.java).apply {
            if (!pkgName.isNullOrBlank()) putExtra("extra_package_name", pkgName)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pi = PendingIntent.getActivity(
            context,
            notificationId,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(context, level.channelId)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setContentText(body)
            .setPriority(level.priority)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()

        runCatching { nm.notify(notificationId, notification) }
    }
}

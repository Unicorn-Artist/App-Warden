package com.appshield.scanner.scanner

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.appshield.scanner.model.ActionSeverity
import com.appshield.scanner.model.ActionTarget
import com.appshield.scanner.model.AppSecurityFlags
import com.appshield.scanner.model.RecommendedAction

/**
 * Dynamic, strictly ACTIONABLE rule engine for App Warden.
 * Every returned item maps directly to a concrete user fix:
 * - Uninstall App (VT malware detections, unverified debuggable apps)
 * - Update App (Known CVEs from OSV.dev/NVD, outdated target SDK <= 30, IPC/Security failures on store apps)
 * - Turn Off Settings (Accessibility, Device Admin, Notification Access)
 * - Revoke Special Access (Overlay, Usage Access, All Files Access, Modify System Settings)
 * - Restrict (Install Unknown Apps, Unrestricted Background Battery)
 * - Revoke Permissions (Excessive dangerous runtime permissions, heavy tracker apps)
 */
object ActionAdvisor {

    fun getRecommendedActions(flags: AppSecurityFlags): List<RecommendedAction> {
        val app = flags.summary
        val actions = ArrayList<RecommendedAction>()

        // 1. VirusTotal Malware Detections -> Uninstall (or App Info for system apps)
        val vtDetections = if (app.hasVtResult) app.vtMalicious ?: 0 else 0
        val vtTotal = if (app.hasVtResult) app.vtTotal ?: 0 else 0
        if (vtDetections >= 2 && vtTotal > 0) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_vt_crit",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Flagged by VirusTotal ($vtDetections/$vtTotal)",
                    reason = "Detected as malicious by $vtDetections security engines. Remove or disable now.",
                    severity = ActionSeverity.CRITICAL,
                    buttonLabel = if (app.isSystemApp) "App Info" else "Uninstall",
                    targetAction = if (app.isSystemApp) ActionTarget.APP_INFO else ActionTarget.UNINSTALL
                )
            )
        } else if (vtDetections == 1 && vtTotal > 0) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_vt_warn",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Suspicious VirusTotal Flag ($vtDetections/$vtTotal)",
                    reason = "1 security engine flagged this APK. Update or uninstall if unexpected.",
                    severity = ActionSeverity.WARNING,
                    buttonLabel = if (app.isSystemApp) "App Info" else "Uninstall",
                    targetAction = if (app.isSystemApp) ActionTarget.APP_INFO else ActionTarget.UNINSTALL
                )
            )
        }

        // 2. Known CVEs (OSV.dev / NVD NIST) -> Update App
        if (app.cveCount > 0) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_cve",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Known CVE Vulnerabilit${if (app.cveCount == 1) "y" else "ies"} (${app.cveCount})",
                    reason = "Public advisory found via OSV.dev / NVD. Update to the latest patched version.",
                    severity = ActionSeverity.CRITICAL,
                    buttonLabel = "Update App",
                    targetAction = ActionTarget.UPDATE_APP
                )
            )
        }

        // 3. Accessibility Access Active -> Turn Off
        if (flags.hasAccessibility) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_a11y",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Accessibility Access Active",
                    reason = "Can read screen content, OTPs, and capture keystrokes.",
                    severity = ActionSeverity.CRITICAL,
                    buttonLabel = "Turn Off",
                    targetAction = ActionTarget.ACCESSIBILITY_SETTINGS
                )
            )
        }

        // 4. Device Admin Enabled -> Deactivate
        if (flags.isDeviceAdmin) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_admin",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Device Admin Enabled",
                    reason = "Blocks normal uninstall and can control device lock.",
                    severity = ActionSeverity.CRITICAL,
                    buttonLabel = "Deactivate",
                    targetAction = ActionTarget.SECURITY_SETTINGS
                )
            )
        }

        // 5. Display Over Other Apps (Overlay) -> Revoke
        if (flags.hasOverlay) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_overlay",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Display Over Other Apps",
                    reason = "Can draw fake overlays on top of banking & UPI apps.",
                    severity = ActionSeverity.WARNING,
                    buttonLabel = "Revoke",
                    targetAction = ActionTarget.OVERLAY_SETTINGS
                )
            )
        }

        // 6. Can Install Unknown Apps -> Restrict
        if (flags.canInstallPackages) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_install",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Can Install Unknown Apps",
                    reason = "Capable of sideloading external APKs without Play Store review.",
                    severity = ActionSeverity.WARNING,
                    buttonLabel = "Restrict",
                    targetAction = ActionTarget.UNKNOWN_SOURCES_SETTINGS
                )
            )
        }

        // 7. Usage Access (Usage Stats) -> Revoke
        if (flags.hasUsageAccess) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_usage",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Usage Access Enabled",
                    reason = "Tracks which apps you open, how often, and for how long.",
                    severity = if (app.isSystemApp) ActionSeverity.INFO else ActionSeverity.WARNING,
                    buttonLabel = "Revoke",
                    targetAction = ActionTarget.USAGE_ACCESS_SETTINGS
                )
            )
        }

        // 8. All Files Access (MANAGE_EXTERNAL_STORAGE) -> Revoke
        if (flags.hasAllFilesAccess) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_allfiles",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "All Files Access Enabled",
                    reason = "Bypasses scoped storage — can read and edit all shared files.",
                    severity = if (app.isSystemApp) ActionSeverity.INFO else ActionSeverity.WARNING,
                    buttonLabel = "Revoke",
                    targetAction = ActionTarget.ALL_FILES_SETTINGS
                )
            )
        }

        // 9. Modify System Settings (WRITE_SETTINGS) -> Revoke
        if (flags.hasWriteSettings) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_writesettings",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Modify System Settings Allowed",
                    reason = "Can change brightness, audio, and global device settings.",
                    severity = if (app.isSystemApp) ActionSeverity.INFO else ActionSeverity.WARNING,
                    buttonLabel = "Revoke",
                    targetAction = ActionTarget.WRITE_SETTINGS
                )
            )
        }

        // 10. Notification Access Active -> Turn Off
        if (flags.hasNotificationListener) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_notif",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Notification Access Active",
                    reason = "Can read incoming notifications and OTP messages.",
                    severity = if (app.isSystemApp) ActionSeverity.INFO else ActionSeverity.WARNING,
                    buttonLabel = "Turn Off",
                    targetAction = ActionTarget.NOTIFICATION_LISTENER_SETTINGS
                )
            )
        }

        // 11. Failed IPC / Security Tips checks on non-system apps -> Update App or Uninstall
        // Never recommend uninstalling App Warden itself (debug builds flag debuggable=true).
        if (!app.isSystemApp && app.packageName != "com.appshield.scanner" && app.hasVulnCheck && app.vulnFailCount > 0) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_ipc_fail",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = false,
                    title = "${app.vulnFailCount} Failed Security Check${if (app.vulnFailCount == 1) "" else "s"}",
                    reason = "Failed Android IPC or Security Tips rules. Update or remove if untrusted.",
                    severity = ActionSeverity.WARNING,
                    buttonLabel = if (app.isVerifiedSource) "Update App" else "Uninstall",
                    targetAction = if (app.isVerifiedSource) ActionTarget.UPDATE_APP else ActionTarget.UNINSTALL
                )
            )
        }

        // 12. Outdated Target SDK (<= 30) on non-system apps -> Update App
        if (!app.isSystemApp && app.targetSdk in 1..30) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_oldsdk",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = false,
                    title = "Outdated Target SDK (${app.targetSdk})",
                    reason = "Targets an older Android version missing modern privacy protections.",
                    severity = ActionSeverity.WARNING,
                    buttonLabel = "Update App",
                    targetAction = ActionTarget.UPDATE_APP
                )
            )
        }

        // 13. Excessive dangerous permissions on non-system apps -> Revoke Perms
        if (!app.isSystemApp && app.isScanned && app.dangerousPermissionCount >= 6) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_perms",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = false,
                    title = "High Dangerous Permissions (${app.dangerousPermissionCount})",
                    reason = "Requests extensive sensitive access. Review and revoke unused permissions.",
                    severity = ActionSeverity.WARNING,
                    buttonLabel = "Revoke Perms",
                    targetAction = ActionTarget.REVOKE_PERMISSIONS
                )
            )
        }

        // 14. Unrestricted Background Battery on non-system apps -> Restrict
        if (!app.isSystemApp && flags.isIgnoringBatteryOpt) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_battery",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = false,
                    title = "Unrestricted Background Battery",
                    reason = "Excluded from Doze power limits; can stay active continuously.",
                    severity = ActionSeverity.INFO,
                    buttonLabel = "Restrict",
                    targetAction = ActionTarget.BATTERY_SETTINGS
                )
            )
        }

        // 15. Heavy tracker activity -> Revoke / Limit
        if (app.trackerCount >= 5) {
            actions.add(
                RecommendedAction(
                    id = "${app.packageName}_trackers",
                    packageName = app.packageName,
                    appName = app.appName,
                    isSystemApp = app.isSystemApp,
                    title = "Heavy Tracker Activity (${app.trackerCount} SDKs)",
                    reason = "Contains ${app.trackerCount} tracking SDKs. Restrict background data or revoke perms.",
                    severity = ActionSeverity.INFO,
                    buttonLabel = "Revoke Perms",
                    targetAction = ActionTarget.REVOKE_PERMISSIONS
                )
            )
        }

        return actions
    }

    fun getAggregatedActions(allFlags: List<AppSecurityFlags>): List<RecommendedAction> {
        return allFlags
            .flatMap { getRecommendedActions(it) }
            .sortedWith(
                compareBy<RecommendedAction> { it.severity.ordinal }
                    .thenBy { it.isSystemApp }
                    .thenBy { it.appName.lowercase() }
            )
    }

    fun launchAction(context: Context, action: RecommendedAction): Boolean {
        val pkgUri = Uri.parse("package:${action.packageName}")
        val candidates = ArrayList<Intent>()

        when (action.targetAction) {
            ActionTarget.UNINSTALL -> candidates.add(Intent(Intent.ACTION_DELETE, pkgUri))
            ActionTarget.UPDATE_APP -> {
                candidates.add(Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=${action.packageName}")))
                candidates.add(Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=${action.packageName}")))
            }
            ActionTarget.REVOKE_PERMISSIONS, ActionTarget.APP_INFO -> Unit
            ActionTarget.ACCESSIBILITY_SETTINGS -> candidates.add(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            ActionTarget.SECURITY_SETTINGS -> candidates.add(Intent(Settings.ACTION_SECURITY_SETTINGS))
            ActionTarget.OVERLAY_SETTINGS -> {
                candidates.add(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, pkgUri))
                candidates.add(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION))
            }
            ActionTarget.UNKNOWN_SOURCES_SETTINGS -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    candidates.add(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, pkgUri))
                }
                candidates.add(Intent(Settings.ACTION_SECURITY_SETTINGS))
            }
            ActionTarget.NOTIFICATION_LISTENER_SETTINGS ->
                candidates.add(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            ActionTarget.USAGE_ACCESS_SETTINGS ->
                candidates.add(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
            ActionTarget.ALL_FILES_SETTINGS -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    candidates.add(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, pkgUri))
                    candidates.add(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                }
            }
            ActionTarget.WRITE_SETTINGS -> {
                candidates.add(Intent(Settings.ACTION_MANAGE_WRITE_SETTINGS, pkgUri))
                candidates.add(Intent(Settings.ACTION_MANAGE_WRITE_SETTINGS))
            }
            ActionTarget.BATTERY_SETTINGS ->
                candidates.add(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }

        // Always append reliable fallbacks so buttons never crash on any Android 8-15 ROM
        candidates.add(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, pkgUri))
        candidates.add(Intent(Settings.ACTION_SETTINGS))

        for (intent in candidates) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (runCatching { context.startActivity(intent) }.isSuccess) return true
        }
        return false
    }
}

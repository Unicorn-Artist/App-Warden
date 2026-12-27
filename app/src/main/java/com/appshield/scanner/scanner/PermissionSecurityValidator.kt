package com.appshield.scanner.scanner

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build
import com.appshield.scanner.model.PermissionCheckStatus
import com.appshield.scanner.model.PermissionSecurityCheck
import org.xmlpull.v1.XmlPullParser

/**
 * Validates any installed app or external APK against BOTH official Android security sources:
 * - https://github.com/android/skills/tree/main/security/android-permissions-security
 * - https://developer.android.com/privacy-and-security/security-tips
 *
 * Checks (13 total):
 * 1. Exported Activities (non-launcher)
 * 2. Exported Services
 * 3. Exported BroadcastReceivers
 * 4. Exported ContentProviders read/write access control
 * 5. Scoped URI Permission Grants (grantUriPermissions / pathPrefix="/")
 * 6. Custom <permission> protectionLevel (signature / knownSigner)
 * 7. Custom Permission Hijack Protection (undeclared references)
 * 8. Modern IPC Baseline (targetSdk >= 31)
 * 9. Backup Exposure (android:allowBackup)
 * 10. Cleartext HTTP Traffic (usesCleartextTraffic)
 * 11. Debuggable Build Flag (android:debuggable)
 * 12. Test-Only Build Flag (android:testOnly)
 * 13. Runtime Permission Baseline (minSdk >= 23)
 */
object PermissionSecurityValidator {

    fun validate(
        pm: PackageManager,
        pkgInfo: PackageInfo,
        launchActivityName: String?
    ): List<PermissionSecurityCheck> {
        val checks = ArrayList<PermissionSecurityCheck>(13)
        val appInfo = pkgInfo.applicationInfo
        val isSystem = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val appFlags = appInfo?.flags ?: 0
        val declaredPermNames = pkgInfo.permissions?.map { it.name }?.toSet().orEmpty()

        // 1. Unprotected exported Activities (excluding main launcher activity)
        val openActivities = pkgInfo.activities
            ?.filter { it.exported && it.permission.isNullOrBlank() && it.name != launchActivityName }
            ?.map { it.name.substringAfterLast('.') }
            .orEmpty()
        checks.add(
            PermissionSecurityCheck(
                id = "exported_activities",
                title = "Exported Activities",
                status = if (openActivities.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.WARN,
                summary = if (openActivities.isEmpty()) {
                    "No unprotected non-launcher exported activities."
                } else {
                    "${openActivities.size} exported activit${if (openActivities.size == 1) "y" else "ies"} without android:permission."
                },
                remediation = "Set android:exported=\"false\" or protect internal activities with a signature permission.",
                affectedItems = openActivities.take(10)
            )
        )

        // 2. Unprotected exported Services
        val openServices = pkgInfo.services
            ?.filter { it.exported && it.permission.isNullOrBlank() }
            ?.map { it.name.substringAfterLast('.') }
            .orEmpty()
        checks.add(
            PermissionSecurityCheck(
                id = "exported_services",
                title = "Exported Services",
                status = if (openServices.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.FAIL,
                summary = if (openServices.isEmpty()) {
                    "All exported services require a permission or are private."
                } else {
                    "${openServices.size} exported service(s) can be bound or started by any app."
                },
                remediation = "Restrict IPC services with exported=\"false\" or protectionLevel=\"signature\".",
                affectedItems = openServices.take(10)
            )
        )

        // 3. Unprotected exported BroadcastReceivers (excluding receivers that ONLY handle OS-protected broadcasts)
        val protectedReceivers = findProtectedBroadcastReceivers(pm, pkgInfo)
        val openReceivers = pkgInfo.receivers
            ?.filter { it.exported && it.permission.isNullOrBlank() && it.name !in protectedReceivers }
            ?.map { it.name.substringAfterLast('.') }
            .orEmpty()
        val protectedCount = pkgInfo.receivers
            ?.count { it.exported && it.permission.isNullOrBlank() && it.name in protectedReceivers } ?: 0
        checks.add(
            PermissionSecurityCheck(
                id = "exported_receivers",
                title = "Exported Receivers",
                status = if (openReceivers.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.WARN,
                summary = when {
                    openReceivers.isEmpty() && protectedCount > 0 ->
                        "All exported receivers only handle OS-protected broadcasts ($protectedCount)."
                    openReceivers.isEmpty() ->
                        "No unprotected exported broadcast receivers."
                    else ->
                        "${openReceivers.size} exported receiver(s) have no sender permission guard."
                },
                remediation = "Ensure receivers only handle system-protected broadcasts or require a signature permission.",
                affectedItems = openReceivers.take(10)
            )
        )

        // 4. Exported ContentProviders read/write protection
        val weakProviders = pkgInfo.providers
            ?.filter { it.exported && (it.readPermission.isNullOrBlank() || it.writePermission.isNullOrBlank()) }
            ?.map { p ->
                val state = when {
                    p.readPermission.isNullOrBlank() && p.writePermission.isNullOrBlank() -> "read & write open"
                    p.readPermission.isNullOrBlank() -> "read open"
                    else -> "write open"
                }
                "${p.name.substringAfterLast('.')} ($state)"
            }
            .orEmpty()
        checks.add(
            PermissionSecurityCheck(
                id = "exported_providers",
                title = "ContentProvider Access Control",
                status = if (weakProviders.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.FAIL,
                summary = if (weakProviders.isEmpty()) {
                    "No exported ContentProviders with missing read/write guards."
                } else {
                    "${weakProviders.size} exported provider(s) lack full readPermission & writePermission."
                },
                remediation = "Set exported=\"false\" or declare both android:readPermission and android:writePermission.",
                affectedItems = weakProviders.take(10)
            )
        )

        // 5. Broad grantUriPermissions / wildcard pathPrefix="/"
        val broadUriProviders = pkgInfo.providers
            ?.filter { p ->
                if (!p.grantUriPermissions) return@filter false
                val hasRootWildcard = p.pathPermissions?.any { pp ->
                    val prefix = pp.path
                    prefix == "/" || prefix == ".*"
                } == true
                p.exported && (hasRootWildcard || p.uriPermissionPatterns.isNullOrEmpty())
            }
            ?.map { it.name.substringAfterLast('.') }
            .orEmpty()
        checks.add(
            PermissionSecurityCheck(
                id = "uri_grants",
                title = "Scoped URI Permission Grants",
                status = if (broadUriProviders.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.FAIL,
                summary = if (broadUriProviders.isEmpty()) {
                    "URI grants are scoped or restricted to private FileProviders."
                } else {
                    "${broadUriProviders.size} exported provider(s) allow broad or root-wildcard URI grants."
                },
                remediation = "Set exported=\"false\" and restrict <grant-uri-permission> to narrow subdirectories (avoid pathPrefix=\"/\").",
                affectedItems = broadUriProviders.take(10)
            )
        )

        // 6. Custom <permission> protectionLevel audit
        val insecureCustomPerms = pkgInfo.permissions
            ?.filter { p ->
                val base = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    p.protection
                } else {
                    @Suppress("DEPRECATION")
                    p.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE
                }
                base == PermissionInfo.PROTECTION_NORMAL || base == PermissionInfo.PROTECTION_DANGEROUS
            }
            ?.map { p ->
                val base = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    p.protection
                } else {
                    @Suppress("DEPRECATION")
                    p.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE
                }
                val lbl = if (base == PermissionInfo.PROTECTION_DANGEROUS) "dangerous" else "normal"
                "${p.name.substringAfterLast('.')} ($lbl)"
            }
            .orEmpty()
        checks.add(
            PermissionSecurityCheck(
                id = "custom_perm_level",
                title = "Custom Permission Strength",
                status = if (insecureCustomPerms.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.FAIL,
                summary = if (insecureCustomPerms.isEmpty()) {
                    "No weak custom normal/dangerous permissions declared."
                } else {
                    "${insecureCustomPerms.size} custom permission(s) use normal or dangerous level."
                },
                remediation = "Use android:protectionLevel=\"signature\" (or \"signature|knownSigner\" on API 31+) for IPC permissions.",
                affectedItems = insecureCustomPerms.take(10)
            )
        )

        // 7. Permission hijacking check
        val referencedPerms = LinkedHashSet<String>()
        pkgInfo.activities?.filter { it.exported }?.mapNotNull { it.permission }?.forEach { referencedPerms.add(it) }
        pkgInfo.services?.filter { it.exported }?.mapNotNull { it.permission }?.forEach { referencedPerms.add(it) }
        pkgInfo.receivers?.filter { it.exported }?.mapNotNull { it.permission }?.forEach { referencedPerms.add(it) }
        pkgInfo.providers?.filter { it.exported }?.forEach { p ->
            p.readPermission?.let { referencedPerms.add(it) }
            p.writePermission?.let { referencedPerms.add(it) }
        }
        val undefinedCustomPerms = referencedPerms.filter { perm ->
            !perm.startsWith("android.permission.") &&
                perm !in declaredPermNames &&
                runCatching { pm.getPermissionInfo(perm, 0) }.isFailure
        }.map { it.substringAfterLast('.') }
        checks.add(
            PermissionSecurityCheck(
                id = "perm_hijack",
                title = "Permission Hijack Protection",
                status = if (undefinedCustomPerms.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.FAIL,
                summary = if (undefinedCustomPerms.isEmpty()) {
                    "All referenced component permissions are defined."
                } else {
                    "${undefinedCustomPerms.size} referenced permission(s) are undeclared on this device."
                },
                remediation = "Declare every custom permission locally with <permission android:protectionLevel=\"signature\" />.",
                affectedItems = undefinedCustomPerms.take(10)
            )
        )

        // 8. Modern IPC Baseline (API 31+)
        val targetSdk = appInfo?.targetSdkVersion ?: 0
        checks.add(
            PermissionSecurityCheck(
                id = "target_sdk_ipc",
                title = "Modern IPC Baseline (API 31+)",
                status = when {
                    targetSdk >= 31 -> PermissionCheckStatus.PASS
                    targetSdk in 26..30 -> PermissionCheckStatus.WARN
                    else -> PermissionCheckStatus.FAIL
                },
                summary = "Target SDK $targetSdk${if (targetSdk >= 31) " supports knownSigner & mandatory explicit exported flags." else " predates Android 12 explicit exported & knownSigner protections."}",
                remediation = "Target API 31+ (ideally 34/35) and declare android:exported explicitly on all components."
            )
        )

        // 9. Android Security Tip: allowBackup
        val allowBackup = (appFlags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        checks.add(
            PermissionSecurityCheck(
                id = "allow_backup",
                title = "Data Backup Exposure (allowBackup)",
                status = if (!allowBackup || isSystem) PermissionCheckStatus.PASS else PermissionCheckStatus.WARN,
                summary = when {
                    allowBackup && isSystem -> "android:allowBackup is enabled (exempted for privileged system app)."
                    allowBackup -> "android:allowBackup is enabled. Local app data may be backed up or extracted via USB."
                    else -> "android:allowBackup=\"false\" protects local app data from backup extraction."
                },
                remediation = "Set android:allowBackup=\"false\" or exclude sensitive files using fullBackupContent."
            )
        )

        // 10. Android Security Tip: Cleartext HTTP Traffic
        val usesCleartext = (appFlags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
        checks.add(
            PermissionSecurityCheck(
                id = "cleartext_traffic",
                title = "Encrypted Transport (No Cleartext)",
                status = if (!usesCleartext || isSystem) PermissionCheckStatus.PASS else PermissionCheckStatus.FAIL,
                summary = if (usesCleartext) {
                    "App allows unencrypted HTTP cleartext traffic vulnerable to interception."
                } else {
                    "Cleartext HTTP traffic is disabled (HTTPS enforced)."
                },
                remediation = "Set android:usesCleartextTraffic=\"false\" and use a network_security_config.xml."
            )
        )

        // 11. Android Security Tip: Debuggable Build
        val isDebuggable = (appFlags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        checks.add(
            PermissionSecurityCheck(
                id = "debuggable_flag",
                title = "Release Hardening (Non-Debuggable)",
                status = if (!isDebuggable || isSystem) PermissionCheckStatus.PASS else PermissionCheckStatus.FAIL,
                summary = if (isDebuggable) {
                    "android:debuggable=\"true\" allows attaching a debugger and dumping memory."
                } else {
                    "App is compiled as a non-debuggable build."
                },
                remediation = "Ship release builds with debuggable disabled and R8/ProGuard enabled."
            )
        )

        // 12. Android Security Tip: Test-Only Flag
        val isTestOnly = (appFlags and ApplicationInfo.FLAG_TEST_ONLY) != 0
        checks.add(
            PermissionSecurityCheck(
                id = "test_only_flag",
                title = "Production Package (Not testOnly)",
                status = if (!isTestOnly) PermissionCheckStatus.PASS else PermissionCheckStatus.WARN,
                summary = if (isTestOnly) {
                    "android:testOnly=\"true\" indicates an internal test build, not a production release."
                } else {
                    "Package is marked as a standard production build."
                },
                remediation = "Avoid shipping testOnly APKs to end users."
            )
        )

        // 13. Android Security Tip: Minimum SDK / Runtime Permissions Model (API 23+)
        val minSdk = appInfo?.minSdkVersion ?: 0
        checks.add(
            PermissionSecurityCheck(
                id = "min_sdk_runtime",
                title = "Runtime Permissions Baseline (minSdk 23+)",
                status = if (minSdk >= 23 || minSdk == 0) PermissionCheckStatus.PASS else PermissionCheckStatus.WARN,
                summary = if (minSdk >= 23) {
                    "minSdk $minSdk enforces Android's modern runtime permission model."
                } else {
                    "minSdk $minSdk supports pre-Marshmallow devices without runtime permission revocation."
                },
                remediation = "Raise minSdk to 23+ (preferably 26+) to drop legacy install-time permission behavior."
            )
        )

        return checks
    }

    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"

    /**
     * Standard Android OS protected broadcasts that only system_server can emit.
     * Receivers that listen EXCLUSIVELY to these actions must be exported="true" without a
     * custom sender permission (otherwise OS delivery breaks) and cannot be spoofed by apps.
     */
    private val PROTECTED_BROADCAST_ACTIONS = setOf(
        "android.intent.action.PACKAGE_ADDED",
        "android.intent.action.PACKAGE_REPLACED",
        "android.intent.action.PACKAGE_REMOVED",
        "android.intent.action.PACKAGE_FULLY_REMOVED",
        "android.intent.action.PACKAGE_CHANGED",
        "android.intent.action.PACKAGE_DATA_CLEARED",
        "android.intent.action.PACKAGE_FIRST_LAUNCH",
        "android.intent.action.MY_PACKAGE_REPLACED",
        "android.intent.action.BOOT_COMPLETED",
        "android.intent.action.LOCKED_BOOT_COMPLETED",
        "android.intent.action.ACTION_SHUTDOWN",
        "android.intent.action.TIMEZONE_CHANGED",
        "android.intent.action.TIME_SET",
        "android.intent.action.LOCALE_CHANGED",
        "android.intent.action.USER_PRESENT",
        "android.intent.action.BATTERY_LOW",
        "android.intent.action.BATTERY_OKAY",
        "android.intent.action.ACTION_POWER_CONNECTED",
        "android.intent.action.ACTION_POWER_DISCONNECTED",
        "android.intent.action.AIRPLANE_MODE",
        "android.intent.action.SCREEN_ON",
        "android.intent.action.SCREEN_OFF"
    )

    /**
     * Returns fully-qualified receiver class names whose manifest <intent-filter> blocks
     * declare at least one action and ONLY contain Android OS protected broadcasts.
     */
    fun findProtectedBroadcastReceivers(pm: PackageManager, pkgInfo: PackageInfo): Set<String> {
        val appInfo = pkgInfo.applicationInfo ?: return emptySet()
        val pkgName = pkgInfo.packageName ?: return emptySet()
        val receiverActions = HashMap<String, MutableSet<String>>()

        runCatching {
            val res = pm.getResourcesForApplication(appInfo)
            res.assets.openXmlResourceParser("AndroidManifest.xml").use { parser ->
                var currentReceiver: String? = null
                var inIntentFilter = false
                var event = parser.eventType
                while (event != XmlPullParser.END_DOCUMENT) {
                    when (event) {
                        XmlPullParser.START_TAG -> when (parser.name) {
                            "receiver" -> {
                                val raw = parser.getAttributeValue(ANDROID_NS, "name")
                                currentReceiver = normalizeClassName(pkgName, raw)
                            }
                            "intent-filter" -> if (currentReceiver != null) inIntentFilter = true
                            "action" -> if (currentReceiver != null && inIntentFilter) {
                                val action = parser.getAttributeValue(ANDROID_NS, "name")
                                if (!action.isNullOrBlank()) {
                                    receiverActions.getOrPut(currentReceiver!!) { HashSet() }.add(action)
                                }
                            }
                        }
                        XmlPullParser.END_TAG -> when (parser.name) {
                            "intent-filter" -> inIntentFilter = false
                            "receiver" -> {
                                currentReceiver = null
                                inIntentFilter = false
                            }
                        }
                    }
                    event = parser.next()
                }
            }
        }

        return receiverActions.entries
            .filter { (_, actions) -> actions.isNotEmpty() && actions.all { it in PROTECTED_BROADCAST_ACTIONS } }
            .map { it.key }
            .toSet()
    }

    private fun normalizeClassName(pkgName: String, raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        return when {
            raw.startsWith(".") -> pkgName + raw
            !raw.contains('.') -> "$pkgName.$raw"
            else -> raw
        }
    }
}

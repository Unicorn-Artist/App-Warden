package com.appshield.scanner.model

import android.graphics.drawable.Drawable

data class TrackerSignature(
    val id: Int,
    val name: String,
    val categories: List<String>,
    val website: String,
    val signatures: List<String>
)

data class TrackerMatch(
    val id: Int,
    val name: String,
    val categories: List<String>,
    val website: String,
    val matchedSignature: String
)

enum class RiskSeverity {
    CRITICAL,
    HIGH,
    MEDIUM,
    INFO
}

data class RiskFinding(
    val title: String,
    val detail: String,
    val severity: RiskSeverity,
    val badge: String
)

enum class ComponentType(val label: String) {
    ACTIVITY("Activity"),
    SERVICE("Service"),
    RECEIVER("Receiver"),
    PROVIDER("Provider")
}

data class ComponentInfo(
    val name: String,
    val type: ComponentType,
    val exported: Boolean,
    val permission: String?,
    val isLaunchable: Boolean = false
)

data class PermissionDetail(
    val name: String,
    val shortName: String,
    val protectionLevelLabel: String,
    val description: String,
    val isGranted: Boolean,
    val isDangerous: Boolean,
    val isHighRiskSpecial: Boolean
)

data class SignatureInfo(
    val schemeLabel: String,
    val subject: String,
    val issuer: String,
    val serialNumber: String,
    val validFrom: String,
    val validTo: String,
    val algorithm: String,
    val isSelfSigned: Boolean,
    val isDebugSigned: Boolean,
    val sha256: String,
    val sha1: String,
    val md5: String,
    val apkFileSha256: String
)

data class VtEngineResult(
    val engineName: String,
    val category: String,
    val result: String?
)

data class VtScanResult(
    val queried: Boolean,
    val found: Boolean,
    val malicious: Int,
    val suspicious: Int,
    val harmless: Int,
    val undetected: Int,
    val totalEngines: Int,
    val engines: List<VtEngineResult>,
    val message: String? = null,
    val cached: Boolean = true,
    val canUpload: Boolean = false,
    val suggestedThreatLabel: String? = null,
    val sandboxMalwareNames: List<String> = emptyList(),
    val reputation: Int? = null,
    val votesHarmless: Int = 0,
    val votesMalicious: Int = 0
)

data class CveFinding(
    val id: String,
    val source: String,
    val severity: String,
    val summary: String,
    val url: String
)

data class AppSummary(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val versionCode: Long,
    val targetSdk: Int,
    val minSdk: Int,
    val apkSizeBytes: Long,
    val firstInstallTimeMs: Long,
    val lastUpdateTimeMs: Long,
    val isSystemApp: Boolean,
    val isDebuggable: Boolean,
    val usesCleartextTraffic: Boolean,
    val installerPackage: String?,
    val isVerifiedSource: Boolean,
    val icon: Drawable?,
    val sourceDir: String,
    val splitSourceDirs: List<String>,
    val permissionCount: Int,
    val dangerousPermissionCount: Int,
    val trackerCount: Int,
    val localRiskCount: Int,
    val vtMalicious: Int? = null,
    val vtTotal: Int? = null,
    val apkSha256: String? = null,
    val isScanned: Boolean = false,
    val hasLaunchActivity: Boolean = true,
    val vulnFailCount: Int = 0,
    val vulnWarnCount: Int = 0,
    val cveCount: Int = 0,
    val hasVulnCheck: Boolean = false
) {
    val totalVulnIssues: Int
        get() = vulnFailCount + cveCount

    val hasVtResult: Boolean
        get() = vtMalicious != null && vtTotal != null && vtTotal > 0

    val displayDetectionsCount: Int
        get() = if (hasVtResult) vtMalicious!! else localRiskCount

    val displayDetectionsLabel: String
        get() = if (hasVtResult) {
            "${vtMalicious}/${vtTotal}"
        } else if (isScanned) {
            "$localRiskCount"
        } else {
            "—"
        }

    val needsAttention: Boolean
        get() = (hasVtResult && vtMalicious!! > 0) ||
            localRiskCount >= 3 ||
            isDebuggable ||
            vulnFailCount > 0 ||
            cveCount > 0

    val hasIpcIssues: Boolean
        get() = vulnFailCount > 0 || vulnWarnCount > 0

    val ipcSortScore: Int
        get() = vulnFailCount * 100 + vulnWarnCount

    val hasCves: Boolean
        get() = cveCount > 0

    val riskBucket: RiskFilter
        get() = when {
            !isScanned -> RiskFilter.UNSCANNED
            (hasVtResult && vtMalicious!! >= 2) || localRiskCount >= 3 || isDebuggable -> RiskFilter.HIGH
            (hasVtResult && vtMalicious!! == 1) || localRiskCount in 1..2 -> RiskFilter.MEDIUM
            else -> RiskFilter.LOW
        }
}

enum class PermissionCheckStatus(val label: String) {
    PASS("PASS"),
    WARN("WARN"),
    FAIL("FAIL")
}

data class PermissionSecurityCheck(
    val id: String,
    val title: String,
    val status: PermissionCheckStatus,
    val summary: String,
    val remediation: String,
    val affectedItems: List<String> = emptyList()
)

data class AppDetailReport(
    val summary: AppSummary,
    val isExternalApk: Boolean,
    val trackers: List<TrackerMatch>,
    val permissions: List<PermissionDetail>,
    val components: List<ComponentInfo>,
    val signatures: List<SignatureInfo>,
    val riskFindings: List<RiskFinding>,
    val nativeAbis: List<String>,
    val dexCount: Int,
    val vtResult: VtScanResult? = null,
    val securityChecks: List<PermissionSecurityCheck> = emptyList(),
    val cveFindings: List<CveFinding> = emptyList()
)

enum class SortOption(val label: String) {
    DETECTIONS("Risks"),
    VT("VT"),
    IPC("Audit"),
    CVE("CVE"),
    TRACKERS("Trackers"),
    PERMISSIONS("Perm"),
    VERIFIED("Verified")
}

enum class SortDirection {
    DESC,
    ASC
}

enum class FilterType(val label: String) {
    ALL("All Types"),
    VERIFIED("Verified"),
    UNVERIFIED("Unverified"),
    HAS_TRACKERS("Trackers"),
    VT_SCANNED("VT Scanned"),
    VT_UNSCANNED("No VT")
}

enum class ScanMode(
    val buttonLabel: String,
    val title: String,
    val subtitle: String
) {
    FULL_VT(
        buttonLabel = "Full Scan",
        title = "Full Scan",
        subtitle = "Updates Exodus trackers, CVEs, and security rules, checks all permissions and OWASP rules, and scans app hashes with VirusTotal."
    ),
    HASH_VT(
        buttonLabel = "Hash Scan",
        title = "Hash Scan (VirusTotal)",
        subtitle = "Checks app SHA-256 hashes on 65+ VirusTotal engines using your saved trackers, CVEs, permissions, and OWASP rules."
    ),
    ONLINE_NO_VT(
        buttonLabel = "Cloud Sync",
        title = "Cloud Sync Scan",
        subtitle = "Downloads the latest Exodus trackers, OSV.dev CVEs, and security rules, then checks permissions and OWASP rules without using VT quota."
    ),
    OFFLINE(
        buttonLabel = "Offline Scan",
        title = "Offline Scan",
        subtitle = "Checks locally cached rules, permissions, and OWASP security privately on your device with no internet or VirusTotal."
    )
}

enum class RiskFilter(val label: String) {
    ALL("All"),
    HIGH("High"),
    MEDIUM("Medium"),
    LOW("Low"),
    VULN_IPC("Audit"),
    CVE("CVE"),
    UNSCANNED("Unscanned")
}

enum class AppSegment {
    INSTALLED,
    SYSTEM
}

enum class DetailTab(val label: String) {
    VIRUSTOTAL("VirusTotal"),
    SECURITY("Audit"),
    TRACKERS("Trackers"),
    PERMISSIONS("Permissions"),
    COMPONENTS("Components"),
    SIGNATURES("Signatures")
}

enum class AuditCategory(val label: String) {
    ACCESSIBILITY("Accessibility"),
    DEVICE_ADMIN("Device Admin"),
    NOTIFICATION_LISTENER("Notification Access"),
    OVERLAY("Overlay"),
    UNKNOWN_SOURCES("Install Unknown Apps"),
    USAGE_ACCESS("Usage Access"),
    ALL_FILES_ACCESS("All Files Access"),
    WRITE_SETTINGS("Modify System Settings")
}

data class SecurityAuditItem(
    val packageName: String,
    val appName: String,
    val category: AuditCategory,
    val detail: String,
    val isSystemApp: Boolean
)

enum class ActionSeverity(val label: String) {
    CRITICAL("Critical"),
    WARNING("Warning"),
    INFO("Info")
}

data class RecommendedAction(
    val id: String,
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val title: String,
    val reason: String,
    val severity: ActionSeverity,
    val buttonLabel: String,
    val targetAction: ActionTarget
)

enum class ActionTarget {
    UNINSTALL,
    UPDATE_APP,
    REVOKE_PERMISSIONS,
    ACCESSIBILITY_SETTINGS,
    SECURITY_SETTINGS,
    OVERLAY_SETTINGS,
    UNKNOWN_SOURCES_SETTINGS,
    NOTIFICATION_LISTENER_SETTINGS,
    USAGE_ACCESS_SETTINGS,
    ALL_FILES_SETTINGS,
    WRITE_SETTINGS,
    BATTERY_SETTINGS,
    APP_INFO
}

data class AppSecurityFlags(
    val summary: AppSummary,
    val hasAccessibility: Boolean = false,
    val isDeviceAdmin: Boolean = false,
    val hasOverlay: Boolean = false,
    val canInstallPackages: Boolean = false,
    val hasNotificationListener: Boolean = false,
    val hasUsageAccess: Boolean = false,
    val hasAllFilesAccess: Boolean = false,
    val hasWriteSettings: Boolean = false,
    val isIgnoringBatteryOpt: Boolean = false
)

data class VtQuotaStatus(
    val isValid: Boolean,
    val hourlyUsed: Int? = null,
    val hourlyLimit: Int? = null,
    val dailyUsed: Int? = null,
    val dailyLimit: Int? = null,
    val monthlyUsed: Int? = null,
    val monthlyLimit: Int? = null,
    val message: String
)

data class ScannerPreferences(
    val hasVtKey: Boolean,
    val vtApiKeyMasked: String,
    val autoScanNewInstalls: Boolean,
    val includeSystemPackages: Boolean,
    val autoSyncExodus: Boolean = true,
    val autoSyncCves: Boolean = true,
    val autoAuditIpc: Boolean = true,
    val notificationsEnabled: Boolean = true,
    val lastScanEpochMs: Long,
    val exodusTrackerCount: Int,
    val exodusLastUpdatedEpochMs: Long,
    val cveTotalCount: Int = 0,
    val cveLastSyncedEpochMs: Long = 0L,
    val vtHourlyUsed: Int,
    val vtHourlyLimit: Int,
    val vtDailyUsed: Int,
    val vtDailyLimit: Int,
    val vtMonthlyUsed: Int,
    val vtMonthlyLimit: Int
)

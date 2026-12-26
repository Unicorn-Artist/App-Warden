package com.appshield.scanner.scanner

import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.os.PowerManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.content.pm.Signature
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.appshield.scanner.model.AppDetailReport
import com.appshield.scanner.model.AppSecurityFlags
import com.appshield.scanner.model.AppSummary
import com.appshield.scanner.model.AuditCategory
import com.appshield.scanner.model.ComponentInfo
import com.appshield.scanner.model.ComponentType
import com.appshield.scanner.model.PermissionCheckStatus
import com.appshield.scanner.model.PermissionDetail
import com.appshield.scanner.model.RiskFinding
import com.appshield.scanner.model.RiskSeverity
import com.appshield.scanner.model.SecurityAuditItem
import com.appshield.scanner.model.SignatureInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class ApkAnalyzer(
    private val context: Context,
    private val trackerRepository: TrackerRepository
) {

    private val pm: PackageManager = context.packageManager

    private val trustedInstallers = setOf(
        "com.android.vending",
        "com.google.android.feedback",
        "com.sec.android.app.samsungapps",
        "com.amazon.venezia",
        "org.fdroid.fdroid",
        "com.aurora.store"
    )

    private val highRiskSpecialPermissions = mapOf(
        "android.permission.SYSTEM_ALERT_WINDOW" to "Draw overlays on top of other apps",
        "android.permission.QUERY_ALL_PACKAGES" to "Enumerate all installed apps on device",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Request installation of arbitrary APKs",
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to "Read screen content & automate taps",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to "Read all incoming notifications",
        "android.permission.PACKAGE_USAGE_STATS" to "Monitor app foreground usage history",
        "android.permission.WRITE_SETTINGS" to "Modify global system settings",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "Full read/write access to shared storage",
        "android.permission.REQUEST_DELETE_PACKAGES" to "Prompt uninstallation of apps"
    )

    private val dangerousPermissionDescriptions = mapOf(
        "android.permission.READ_SMS" to "Read text messages & OTP codes",
        "android.permission.SEND_SMS" to "Send SMS messages (potential premium fraud)",
        "android.permission.RECEIVE_SMS" to "Intercept incoming text messages",
        "android.permission.READ_CALL_LOG" to "Access call history & phone numbers",
        "android.permission.READ_CONTACTS" to "Read saved contacts directory",
        "android.permission.RECORD_AUDIO" to "Record audio via microphone",
        "android.permission.CAMERA" to "Capture photos and video",
        "android.permission.ACCESS_FINE_LOCATION" to "Access precise GPS location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Track location while app is closed",
        "android.permission.READ_PHONE_STATE" to "Read device identifiers & call status",
        "android.permission.READ_MEDIA_IMAGES" to "Read photos and images",
        "android.permission.READ_EXTERNAL_STORAGE" to "Read files from shared storage",
        "android.permission.WRITE_EXTERNAL_STORAGE" to "Modify files on shared storage",
        "android.permission.POST_NOTIFICATIONS" to "Display push notifications"
    )

    suspend fun loadInstalledSummaries(
        existingByPkg: Map<String, AppSummary> = emptyMap()
    ): List<AppSummary> = withContext(Dispatchers.IO) {
        val packages = runCatching {
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }.getOrElse {
            // Fallback for devices with 400-600+ packages where single Binder IPC throws TransactionTooLargeException
            runCatching { pm.getInstalledPackages(0) }.getOrDefault(emptyList()).map { basic ->
                runCatching { pm.getPackageInfo(basic.packageName, PackageManager.GET_PERMISSIONS) }
                    .getOrDefault(basic)
            }
        }
        packages.mapNotNull { pkgInfo ->
            val appInfo = pkgInfo.applicationInfo ?: return@mapNotNull null
            val prev = existingByPkg[pkgInfo.packageName]
            val cachedIcon = if (prev != null && prev.lastUpdateTimeMs == pkgInfo.lastUpdateTime) prev.icon else null
            buildSummary(pkgInfo, appInfo, scanResults = null, cachedIcon = cachedIcon)
        }.sortedBy { it.appName.lowercase() }
    }

    data class LightAuditResult(
        val vulnFailCount: Int,
        val vulnWarnCount: Int,
        val permissionCount: Int,
        val dangerousPermissionCount: Int
    )

    /**
     * Ultra-fast manifest-only IPC + Security Tips + permission count check (~2-4 ms per app).
     * Zero DEX parsing, zero SHA-256 hashing, zero network requests.
     */
    suspend fun quickIpcAndPermCheck(packageName: String): LightAuditResult? = withContext(Dispatchers.IO) {
        val pkgInfo = runCatching {
            pm.getPackageInfo(packageName, getFullPackageFlags())
        }.getOrNull() ?: return@withContext null
        val launchName = resolveLaunchActivity(packageName)
        val checks = PermissionSecurityValidator.validate(pm, pkgInfo, launchName)
        val perms = buildPermissions(pkgInfo)
        LightAuditResult(
            vulnFailCount = checks.count { it.status == PermissionCheckStatus.FAIL },
            vulnWarnCount = checks.count { it.status == PermissionCheckStatus.WARN },
            permissionCount = perms.size,
            dangerousPermissionCount = perms.count { it.isDangerous || it.isHighRiskSpecial }
        )
    }

    suspend fun quickScanSummary(base: AppSummary): AppSummary = withContext(Dispatchers.IO) {
        val index = trackerRepository.getSignatureIndex()
        val paths = listOf(base.sourceDir) + base.splitSourceDirs
        val owaspCollector = OwaspAnalyzer.DexCollector()
        // Single-pass DEX read: Exodus tracker matching + OWASP string rules together (half RAM & ~2x faster)
        val dexScan = DexStringScanner.scanApk(paths, index, onSecurityString = owaspCollector::inspect)
        val sha256 = base.apkSha256?.takeIf { it.length == 64 } ?: computeSha256(File(base.sourceDir))

        val pkgInfo = runCatching {
            pm.getPackageInfo(base.packageName, getFullPackageFlags())
        }.getOrNull() ?: runCatching {
            pm.getPackageInfo(base.packageName, PackageManager.GET_PERMISSIONS or signingFlag())
        }.getOrNull()

        val permDetails = pkgInfo?.let { buildPermissions(it) }.orEmpty()
        val hasDebugKey = pkgInfo?.let { isDebugCertificate(it) } == true
        val riskCount = computeQuickRiskCount(base, permDetails, dexScan.matches.size, hasDebugKey)
        val launchName = resolveLaunchActivity(base.packageName)
        val protectedReceivers = pkgInfo?.let { PermissionSecurityValidator.findProtectedBroadcastReceivers(pm, it) }.orEmpty()
        val baseChecks = pkgInfo?.let { PermissionSecurityValidator.validate(pm, it, launchName) }.orEmpty()
        val owaspChecks = pkgInfo?.let { OwaspAnalyzer.analyze(it, paths, launchName, protectedReceivers, owaspCollector) }.orEmpty()
        val secChecks = baseChecks + owaspChecks
        val failCount = secChecks.count { it.status == PermissionCheckStatus.FAIL }
        val warnCount = secChecks.count { it.status == PermissionCheckStatus.WARN }

        base.copy(
            trackerCount = dexScan.matches.size,
            permissionCount = permDetails.size.takeIf { it > 0 } ?: base.permissionCount,
            dangerousPermissionCount = permDetails.count { it.isDangerous || it.isHighRiskSpecial },
            localRiskCount = riskCount,
            apkSha256 = sha256,
            isScanned = true,
            vulnFailCount = failCount,
            vulnWarnCount = warnCount,
            hasVulnCheck = secChecks.isNotEmpty()
        )
    }

    private fun resolveLaunchActivity(packageName: String): String? {
        pm.getLaunchIntentForPackage(packageName)?.component?.className?.let { return it }
        val query = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(packageName)
        val fromQuery = runCatching {
            val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(query, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(query, 0)
            }
            list.firstOrNull()?.activityInfo?.name
        }.getOrNull()
        if (!fromQuery.isNullOrBlank()) return fromQuery
        return if (packageName == context.packageName) {
            "com.appshield.scanner.MainActivity"
        } else {
            null
        }
    }

    suspend fun analyzeInstalledPackage(packageName: String): AppDetailReport? = withContext(Dispatchers.IO) {
        val flags = getFullPackageFlags()
        val pkgInfo = runCatching { pm.getPackageInfo(packageName, flags) }.getOrNull() ?: return@withContext null
        val appInfo = pkgInfo.applicationInfo ?: return@withContext null
        val launchActivityName = resolveLaunchActivity(packageName)
        buildFullReport(pkgInfo, appInfo, isExternalApk = false, launchActivityName = launchActivityName, overrideSourcePath = null)
    }

    suspend fun analyzeApkUri(uri: Uri): AppDetailReport? = withContext(Dispatchers.IO) {
        // Strictly allow only content:// and file:// schemes
        val scheme = uri.scheme?.lowercase(Locale.US)
        if (scheme != android.content.ContentResolver.SCHEME_CONTENT &&
            scheme != android.content.ContentResolver.SCHEME_FILE
        ) {
            return@withContext null
        }

        // Clean up any stale temporary APKs from prior inspections
        context.cacheDir.listFiles { f -> f.name.startsWith("inspect_") && f.name.endsWith(".apk") }
            ?.forEach { runCatching { it.delete() } }

        val tempFile = File(context.cacheDir, "inspect_${System.currentTimeMillis()}.apk")
        val cacheRoot = runCatching { context.cacheDir.canonicalPath }.getOrNull() ?: return@withContext null
        if (!runCatching { tempFile.canonicalPath.startsWith(cacheRoot + File.separator) }.getOrDefault(false)) {
            return@withContext null
        }

        val maxImportBytes = 512L * 1024L * 1024L
        runCatching {
            var copied = 0L
            var firstBytesRead = 0
            val header = ByteArray(4)
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { output ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val read = input.read(buf)
                        if (read <= 0) break
                        if (firstBytesRead < 4) {
                            val toCopy = minOf(4 - firstBytesRead, read)
                            System.arraycopy(buf, 0, header, firstBytesRead, toCopy)
                            firstBytesRead += toCopy
                        }
                        copied += read
                        if (copied > maxImportBytes) {
                            runCatching { tempFile.delete() }
                            return@withContext null
                        }
                        output.write(buf, 0, read)
                    }
                }
            } ?: run {
                runCatching { tempFile.delete() }
                return@withContext null
            }

            // Validate ZIP/APK magic header (PK\x03\x04) before handing to PackageManager
            val isZipMagic = firstBytesRead >= 4 &&
                header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
                header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
            if (!isZipMagic) {
                runCatching { tempFile.delete() }
                return@withContext null
            }

            val flags = getFullPackageFlags()
            val pkgInfo = pm.getPackageArchiveInfo(tempFile.absolutePath, flags)
            val appInfo = pkgInfo?.applicationInfo
            if (pkgInfo == null || appInfo == null) {
                runCatching { tempFile.delete() }
                return@withContext null
            }
            appInfo.sourceDir = tempFile.absolutePath
            appInfo.publicSourceDir = tempFile.absolutePath

            buildFullReport(
                pkgInfo = pkgInfo,
                appInfo = appInfo,
                isExternalApk = true,
                launchActivityName = null,
                overrideSourcePath = tempFile.absolutePath
            )
        }.onFailure {
            runCatching { tempFile.delete() }
        }.getOrNull()
    }

    private fun buildFullReport(
        pkgInfo: PackageInfo,
        appInfo: ApplicationInfo,
        isExternalApk: Boolean,
        launchActivityName: String?,
        overrideSourcePath: String?
    ): AppDetailReport {
        val sourcePath = overrideSourcePath ?: appInfo.sourceDir.orEmpty()
        val splits = if (isExternalApk) emptyList() else appInfo.splitSourceDirs?.toList().orEmpty()
        val allPaths = listOf(sourcePath).filter { it.isNotBlank() } + splits

        val owaspCollector = OwaspAnalyzer.DexCollector()
        val dexScan = DexStringScanner.scanApk(allPaths, trackerRepository.getSignatureIndex(), onSecurityString = owaspCollector::inspect)
        val permissions = buildPermissions(pkgInfo)
        val components = buildComponents(pkgInfo, launchActivityName)
        val protectedReceivers = PermissionSecurityValidator.findProtectedBroadcastReceivers(pm, pkgInfo)
        val securityChecks = PermissionSecurityValidator.validate(pm, pkgInfo, launchActivityName) +
            OwaspAnalyzer.analyze(pkgInfo, allPaths, launchActivityName, protectedReceivers, owaspCollector)
        val apkSha256 = if (sourcePath.isNotBlank()) computeSha256(File(sourcePath)) else ""
        val signatures = buildSignatures(pkgInfo, apkSha256)

        val baseSummary = buildSummary(
            pkgInfo,
            appInfo,
            scanResults = null,
            overrideSourcePath = if (isExternalApk) sourcePath else null
        )
        val riskFindings = buildRiskFindings(baseSummary, permissions, components, signatures, dexScan.matches.size, isExternalApk, protectedReceivers)
        val seriousRiskCount = riskFindings.count {
            it.severity == RiskSeverity.CRITICAL || it.severity == RiskSeverity.HIGH
        }

        val finalSummary = baseSummary.copy(
            permissionCount = permissions.size,
            dangerousPermissionCount = permissions.count { it.isDangerous || it.isHighRiskSpecial },
            trackerCount = dexScan.matches.size,
            localRiskCount = seriousRiskCount,
            apkSha256 = apkSha256.ifBlank { null },
            isScanned = true,
            vulnFailCount = securityChecks.count { it.status == PermissionCheckStatus.FAIL },
            vulnWarnCount = securityChecks.count { it.status == PermissionCheckStatus.WARN },
            hasVulnCheck = securityChecks.isNotEmpty()
        )

        return AppDetailReport(
            summary = finalSummary,
            isExternalApk = isExternalApk,
            trackers = dexScan.matches,
            permissions = permissions,
            components = components,
            signatures = signatures,
            riskFindings = riskFindings,
            nativeAbis = dexScan.nativeAbis,
            dexCount = dexScan.dexCount,
            securityChecks = securityChecks
        )
    }

    private fun buildSummary(
        pkgInfo: PackageInfo,
        appInfo: ApplicationInfo,
        scanResults: Pair<Int, Int>?,
        overrideSourcePath: String? = null,
        cachedIcon: android.graphics.drawable.Drawable? = null
    ): AppSummary {
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val usesCleartext = (appInfo.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0

        val sourcePath = overrideSourcePath ?: appInfo.sourceDir.orEmpty()
        val splits = appInfo.splitSourceDirs?.toList().orEmpty()
        var totalSize = runCatching { File(sourcePath).length() }.getOrDefault(0L)
        for (split in splits) {
            totalSize += runCatching { File(split).length() }.getOrDefault(0L)
        }

        val installer = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkgInfo.packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pkgInfo.packageName)
            }
        }.getOrNull()

        val isVerifiedSource = isSystem || installer in trustedInstallers
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.versionCode.toLong()
        }

        val label = runCatching { appInfo.loadLabel(pm).toString() }.getOrNull().takeUnless { it.isNullOrBlank() }
            ?: pkgInfo.packageName
        val icon = cachedIcon ?: runCatching { appInfo.loadIcon(pm) }.getOrNull()
        val requestedPermsCount = pkgInfo.requestedPermissions?.size ?: 0
        val hasLauncher = overrideSourcePath == null && resolveLaunchActivity(pkgInfo.packageName) != null

        return AppSummary(
            packageName = pkgInfo.packageName,
            appName = label,
            versionName = pkgInfo.versionName ?: "—",
            versionCode = versionCode,
            targetSdk = appInfo.targetSdkVersion,
            minSdk = appInfo.minSdkVersion,
            apkSizeBytes = totalSize,
            firstInstallTimeMs = pkgInfo.firstInstallTime,
            lastUpdateTimeMs = pkgInfo.lastUpdateTime,
            isSystemApp = isSystem,
            isDebuggable = isDebuggable,
            usesCleartextTraffic = usesCleartext,
            installerPackage = installer,
            isVerifiedSource = isVerifiedSource,
            icon = icon,
            sourceDir = sourcePath,
            splitSourceDirs = splits,
            permissionCount = requestedPermsCount,
            dangerousPermissionCount = 0,
            trackerCount = scanResults?.first ?: 0,
            localRiskCount = scanResults?.second ?: 0,
            isScanned = scanResults != null,
            hasLaunchActivity = hasLauncher
        )
    }

    private fun buildPermissions(pkgInfo: PackageInfo): List<PermissionDetail> {
        val names = pkgInfo.requestedPermissions ?: return emptyList()
        val flags = pkgInfo.requestedPermissionsFlags
        val list = ArrayList<PermissionDetail>(names.size)

        for (i in names.indices) {
            val permName = names[i]
            val granted = flags != null && i < flags.size &&
                (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0

            val info = runCatching { pm.getPermissionInfo(permName, 0) }.getOrNull()
            val baseLevel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info?.protection ?: android.content.pm.PermissionInfo.PROTECTION_NORMAL
            } else {
                @Suppress("DEPRECATION")
                info?.protectionLevel?.and(android.content.pm.PermissionInfo.PROTECTION_MASK_BASE)
                    ?: android.content.pm.PermissionInfo.PROTECTION_NORMAL
            }
            val isDangerous = baseLevel == PermissionInfo.PROTECTION_DANGEROUS
            val specialDesc = highRiskSpecialPermissions[permName]
            val isSpecial = specialDesc != null

            val levelLabel = when {
                isSpecial -> "High Risk"
                isDangerous -> "Dangerous"
                baseLevel == PermissionInfo.PROTECTION_SIGNATURE -> "Signature"
                else -> "Normal"
            }

            val description = specialDesc
                ?: dangerousPermissionDescriptions[permName]
                ?: runCatching { info?.loadDescription(pm)?.toString() }.getOrNull()?.takeIf { it.isNotBlank() }
                ?: "App capability declaration"

            list.add(
                PermissionDetail(
                    name = permName,
                    shortName = permName.substringAfterLast('.'),
                    protectionLevelLabel = levelLabel,
                    description = description,
                    isGranted = granted,
                    isDangerous = isDangerous,
                    isHighRiskSpecial = isSpecial
                )
            )
        }

        return list.sortedWith(
            compareByDescending<PermissionDetail> { it.isHighRiskSpecial }
                .thenByDescending { it.isDangerous }
                .thenByDescending { it.isGranted }
                .thenBy { it.shortName }
        )
    }

    private fun buildComponents(pkgInfo: PackageInfo, launchActivityName: String?): List<ComponentInfo> {
        val list = ArrayList<ComponentInfo>()

        pkgInfo.activities?.forEach {
            list.add(
                ComponentInfo(
                    name = it.name,
                    type = ComponentType.ACTIVITY,
                    exported = it.exported,
                    permission = it.permission,
                    isLaunchable = it.name == launchActivityName
                )
            )
        }
        pkgInfo.services?.forEach {
            list.add(
                ComponentInfo(
                    name = it.name,
                    type = ComponentType.SERVICE,
                    exported = it.exported,
                    permission = it.permission
                )
            )
        }
        pkgInfo.receivers?.forEach {
            list.add(
                ComponentInfo(
                    name = it.name,
                    type = ComponentType.RECEIVER,
                    exported = it.exported,
                    permission = it.permission
                )
            )
        }
        pkgInfo.providers?.forEach {
            list.add(
                ComponentInfo(
                    name = it.name,
                    type = ComponentType.PROVIDER,
                    exported = it.exported,
                    permission = it.readPermission ?: it.writePermission
                )
            )
        }

        return list.sortedWith(
            compareByDescending<ComponentInfo> { it.isLaunchable }
                .thenByDescending { it.exported }
                .thenBy { it.type.ordinal }
                .thenBy { it.name }
        )
    }

    private fun buildSignatures(pkgInfo: PackageInfo, apkFileSha256: String): List<SignatureInfo> {
        val rawSigs: Array<Signature> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = pkgInfo.signingInfo ?: return emptyList()
            if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners else signingInfo.signingCertificateHistory
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.signatures
        } ?: return emptyList()

        val schemeLabel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) "APK Signature v2/v3" else "APK Signature v1/v2"
        val dateFmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        val cf = CertificateFactory.getInstance("X.509")

        return rawSigs.mapNotNull { sig ->
            runCatching {
                val bytes = sig.toByteArray()
                val cert = cf.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
                val subject = cert.subjectX500Principal.name
                val issuer = cert.issuerX500Principal.name
                val isSelfSigned = subject == issuer
                val isDebug = subject.contains("CN=Android Debug", ignoreCase = true)

                SignatureInfo(
                    schemeLabel = schemeLabel,
                    subject = subject,
                    issuer = issuer,
                    serialNumber = cert.serialNumber.toString(16).uppercase(Locale.US),
                    validFrom = dateFmt.format(cert.notBefore),
                    validTo = dateFmt.format(cert.notAfter),
                    algorithm = cert.sigAlgName,
                    isSelfSigned = isSelfSigned,
                    isDebugSigned = isDebug,
                    sha256 = digestHex("SHA-256", bytes),
                    sha1 = digestHex("SHA-1", bytes),
                    md5 = digestHex("MD5", bytes),
                    apkFileSha256 = apkFileSha256
                )
            }.getOrNull()
        }
    }

    private fun computeQuickRiskCount(
        summary: AppSummary,
        permissions: List<PermissionDetail>,
        trackerCount: Int,
        hasDebugKey: Boolean
    ): Int {
        var count = 0
        if (summary.isDebuggable) count++
        if (hasDebugKey) count++
        if (summary.usesCleartextTraffic) count++
        if (!summary.isVerifiedSource) count++
        if (summary.targetSdk in 1..30) count++
        if (permissions.any { it.isHighRiskSpecial && it.isGranted }) count++
        if (trackerCount >= 5) count++
        return count
    }

    private fun signingFlag(): Int = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        PackageManager.GET_SIGNING_CERTIFICATES
    } else {
        @Suppress("DEPRECATION")
        PackageManager.GET_SIGNATURES
    }

    private fun isDebugCertificate(pkgInfo: PackageInfo): Boolean {
        val rawSigs: Array<Signature> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = pkgInfo.signingInfo ?: return false
            if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners else signingInfo.signingCertificateHistory
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.signatures
        } ?: return false
        val cf = CertificateFactory.getInstance("X.509")
        return rawSigs.any { sig ->
            runCatching {
                val cert = cf.generateCertificate(ByteArrayInputStream(sig.toByteArray())) as X509Certificate
                cert.subjectX500Principal.name.contains("CN=Android Debug", ignoreCase = true)
            }.getOrDefault(false)
        }
    }

    private fun buildRiskFindings(
        summary: AppSummary,
        permissions: List<PermissionDetail>,
        components: List<ComponentInfo>,
        signatures: List<SignatureInfo>,
        trackerCount: Int,
        isExternalApk: Boolean,
        protectedReceivers: Set<String> = emptySet()
    ): List<RiskFinding> {
        val findings = ArrayList<RiskFinding>()

        if (summary.isDebuggable) {
            findings.add(
                RiskFinding(
                    title = "Debuggable Build Enabled",
                    detail = "android:debuggable=\"true\" allows attaching debuggers and reading app memory.",
                    severity = RiskSeverity.CRITICAL,
                    badge = "Critical"
                )
            )
        }
        if (signatures.any { it.isDebugSigned }) {
            findings.add(
                RiskFinding(
                    title = "Signed with Debug Keystore",
                    detail = "Certificate subject contains CN=Android Debug; not a production release key.",
                    severity = RiskSeverity.HIGH,
                    badge = "Debug Key"
                )
            )
        }
        if (!summary.isVerifiedSource && !isExternalApk) {
            findings.add(
                RiskFinding(
                    title = "Sideloaded / Unverified Installer",
                    detail = "Installer: ${summary.installerPackage ?: "Unknown / ADB / Local APK"}.",
                    severity = RiskSeverity.HIGH,
                    badge = "Unverified"
                )
            )
        }
        if (summary.usesCleartextTraffic) {
            findings.add(
                RiskFinding(
                    title = "Cleartext HTTP Traffic Allowed",
                    detail = "usesCleartextTraffic is enabled, exposing network requests to interception.",
                    severity = RiskSeverity.MEDIUM,
                    badge = "Warning"
                )
            )
        }
        if (summary.targetSdk in 1..30) {
            findings.add(
                RiskFinding(
                    title = "Outdated Target SDK (${summary.targetSdk})",
                    detail = "Older target SDK bypasses modern Android runtime privacy protections.",
                    severity = RiskSeverity.MEDIUM,
                    badge = "Legacy SDK"
                )
            )
        }

        val specialGranted = permissions.filter { it.isHighRiskSpecial && it.isGranted }
        if (specialGranted.isNotEmpty()) {
            findings.add(
                RiskFinding(
                    title = "High-Risk Special Permissions (${specialGranted.size})",
                    detail = specialGranted.joinToString(", ") { it.shortName },
                    severity = RiskSeverity.HIGH,
                    badge = "Elevated"
                )
            )
        }

        val unguardedExported = components.count {
            it.exported && it.permission.isNullOrBlank() && !it.isLaunchable && it.name !in protectedReceivers
        }
        if (unguardedExported > 0) {
            findings.add(
                RiskFinding(
                    title = "Exported Unprotected Components ($unguardedExported)",
                    detail = "Activities, services, or receivers exposed to other apps without a permission guard.",
                    severity = RiskSeverity.MEDIUM,
                    badge = "Exposed"
                )
            )
        }

        if (trackerCount > 0) {
            findings.add(
                RiskFinding(
                    title = "Embedded Tracking SDKs ($trackerCount)",
                    detail = "Matched against Exodus Privacy signatures inside classes*.dex.",
                    severity = if (trackerCount >= 5) RiskSeverity.HIGH else RiskSeverity.INFO,
                    badge = "$trackerCount SDKs"
                )
            )
        }

        if (findings.isEmpty()) {
            findings.add(
                RiskFinding(
                    title = "Static Hygiene Check Passed",
                    detail = "No debug flags, cleartext issues, trackers, or high-risk permissions detected locally.",
                    severity = RiskSeverity.INFO,
                    badge = "Clean"
                )
            )
        }

        return findings.sortedBy { it.severity.ordinal }
    }

    private fun getFullPackageFlags(): Int {
        var flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or
            PackageManager.GET_URI_PERMISSION_PATTERNS
        flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            flags or PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            flags or PackageManager.GET_SIGNATURES
        }
        return flags
    }

    private val hexChars = "0123456789abcdef".toCharArray()

    private fun computeSha256(file: File): String {
        if (!file.exists() || !file.canRead()) return ""
        return runCatching {
            val md = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    md.update(buf, 0, read)
                }
            }
            val digest = md.digest()
            val out = CharArray(digest.size * 2)
            for (i in digest.indices) {
                val v = digest[i].toInt() and 0xFF
                out[i * 2] = hexChars[v ushr 4]
                out[i * 2 + 1] = hexChars[v and 0x0F]
            }
            String(out)
        }.getOrDefault("")
    }

    private fun digestHex(algorithm: String, bytes: ByteArray): String {
        val md = MessageDigest.getInstance(algorithm)
        return md.digest(bytes).joinToString(":") { "%02X".format(it) }
    }

    fun launchApp(packageName: String): Boolean {
        val intent = pm.getLaunchIntentForPackage(packageName) ?: run {
            val cls = resolveLaunchActivity(packageName) ?: return false
            Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setClassName(packageName, cls)
        }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return runCatching {
            context.startActivity(intent)
            true
        }.getOrDefault(false)
    }

    fun launchComponent(packageName: String, className: String): Boolean {
        val intent = Intent().apply {
            setClassName(packageName, className)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(intent)
            true
        }.getOrDefault(false)
    }

    fun requestUninstall(packageName: String): Boolean {
        val intent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(intent)
            true
        }.getOrDefault(false)
    }

    fun openSystemAppInfo(packageName: String): Boolean {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:$packageName")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(intent)
            true
        }.getOrDefault(false)
    }

    /**
     * Quick live device security audit (Android 8+ safe):
     * derived directly from collectAppSecurityFlags so Quick Audit & Recommended Actions stay 100% in sync.
     */
    suspend fun runDeviceSecurityAudit(allApps: List<AppSummary>): List<SecurityAuditItem> =
        withContext(Dispatchers.IO) {
            val allFlags = collectAppSecurityFlags(allApps)
            val items = ArrayList<SecurityAuditItem>()
            for (f in allFlags) {
                val app = f.summary
                if (f.hasAccessibility) {
                    items.add(
                        SecurityAuditItem(
                            packageName = app.packageName,
                            appName = app.appName,
                            category = AuditCategory.ACCESSIBILITY,
                            detail = "Can read screen content, OTPs & automate taps",
                            isSystemApp = app.isSystemApp
                        )
                    )
                }
                if (f.isDeviceAdmin) {
                    items.add(
                        SecurityAuditItem(
                            packageName = app.packageName,
                            appName = app.appName,
                            category = AuditCategory.DEVICE_ADMIN,
                            detail = "Blocks uninstall & can control device lock",
                            isSystemApp = app.isSystemApp
                        )
                    )
                }
                if (f.hasNotificationListener) {
                    items.add(
                        SecurityAuditItem(
                            packageName = app.packageName,
                            appName = app.appName,
                            category = AuditCategory.NOTIFICATION_LISTENER,
                            detail = "Can read incoming notifications & OTP messages",
                            isSystemApp = app.isSystemApp
                        )
                    )
                }
                if (f.hasOverlay) {
                    items.add(
                        SecurityAuditItem(
                            packageName = app.packageName,
                            appName = app.appName,
                            category = AuditCategory.OVERLAY,
                            detail = "Allowed to draw overlays above other apps",
                            isSystemApp = app.isSystemApp
                        )
                    )
                }
                if (f.canInstallPackages) {
                    items.add(
                        SecurityAuditItem(
                            packageName = app.packageName,
                            appName = app.appName,
                            category = AuditCategory.UNKNOWN_SOURCES,
                            detail = "Allowed to install unknown APK files",
                            isSystemApp = app.isSystemApp
                        )
                    )
                }
                if (f.hasUsageAccess) {
                    items.add(
                        SecurityAuditItem(
                            packageName = app.packageName,
                            appName = app.appName,
                            category = AuditCategory.USAGE_ACCESS,
                            detail = "Tracks app launches and usage history",
                            isSystemApp = app.isSystemApp
                        )
                    )
                }
                if (f.hasAllFilesAccess) {
                    items.add(
                        SecurityAuditItem(
                            packageName = app.packageName,
                            appName = app.appName,
                            category = AuditCategory.ALL_FILES_ACCESS,
                            detail = "Broad read/write access to all shared files",
                            isSystemApp = app.isSystemApp
                        )
                    )
                }
                if (f.hasWriteSettings) {
                    items.add(
                        SecurityAuditItem(
                            packageName = app.packageName,
                            appName = app.appName,
                            category = AuditCategory.WRITE_SETTINGS,
                            detail = "Allowed to modify global system settings",
                            isSystemApp = app.isSystemApp
                        )
                    )
                }
            }
            items.sortedWith(compareBy<SecurityAuditItem> { it.isSystemApp }.thenBy { it.category.ordinal }.thenBy { it.appName.lowercase() })
        }

    /**
     * Collect real runtime security flags across all apps for the ActionAdvisor engine.
     * Safe on Android 8 (API 26) through Android 15 (API 35).
     */
    suspend fun collectAppSecurityFlags(allApps: List<AppSummary>): List<AppSecurityFlags> =
        withContext(Dispatchers.IO) {
            val a11yPkgs = runCatching {
                Settings.Secure.getString(
                    context.contentResolver,
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
                ).orEmpty()
            }.getOrDefault("")
                .split(':')
                .mapNotNull { ComponentName.unflattenFromString(it)?.packageName }
                .toSet()

            val notifPkgs = runCatching {
                Settings.Secure.getString(
                    context.contentResolver,
                    "enabled_notification_listeners"
                ).orEmpty()
            }.getOrDefault("")
                .split(':')
                .mapNotNull { ComponentName.unflattenFromString(it)?.packageName }
                .toSet()

            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            val adminPkgs = runCatching {
                dpm?.activeAdmins?.map { it.packageName }?.toSet().orEmpty()
            }.getOrDefault(emptySet())

            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            val powerMgr = context.getSystemService(Context.POWER_SERVICE) as? PowerManager

            fun checkOpAllowed(opStr: String, uid: Int, pkg: String): Boolean = runCatching {
                if (appOps == null) return@runCatching false
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    appOps.unsafeCheckOpNoThrow(opStr, uid, pkg)
                } else {
                    @Suppress("DEPRECATION")
                    appOps.checkOpNoThrow(opStr, uid, pkg)
                }
                mode == AppOpsManager.MODE_ALLOWED
            }.getOrDefault(false)

            allApps.map { app ->
                val isSelf = app.packageName == context.packageName
                var hasOverlay = false
                var canInstall = false
                var hasUsage = false
                var hasAllFiles = false
                var hasWrite = false
                var ignoringBattery = false
                if (!app.isSystemApp && !isSelf) {
                    val uid = runCatching { pm.getApplicationInfo(app.packageName, 0).uid }.getOrNull()
                    if (uid != null) {
                        hasOverlay = checkOpAllowed(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, app.packageName)
                        canInstall = checkOpAllowed("android:request_install_packages", uid, app.packageName)
                        hasUsage = checkOpAllowed(AppOpsManager.OPSTR_GET_USAGE_STATS, uid, app.packageName)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            hasAllFiles = checkOpAllowed("android:manage_external_storage", uid, app.packageName)
                        }
                        hasWrite = checkOpAllowed(AppOpsManager.OPSTR_WRITE_SETTINGS, uid, app.packageName)
                    }
                    ignoringBattery = runCatching {
                        powerMgr?.isIgnoringBatteryOptimizations(app.packageName) == true
                    }.getOrDefault(false)
                }
                AppSecurityFlags(
                    summary = app,
                    hasAccessibility = app.packageName in a11yPkgs,
                    isDeviceAdmin = app.packageName in adminPkgs,
                    hasOverlay = hasOverlay,
                    canInstallPackages = canInstall,
                    hasNotificationListener = app.packageName in notifPkgs,
                    hasUsageAccess = hasUsage,
                    hasAllFilesAccess = hasAllFiles,
                    hasWriteSettings = hasWrite,
                    isIgnoringBatteryOpt = ignoringBattery
                )
            }
        }

    companion object {
        fun formatBytes(bytes: Long): String {
            if (bytes <= 0) return "0 KB"
            val kb = bytes / 1024.0
            if (kb < 1024) return String.format(Locale.US, "%.0f KB", kb)
            val mb = kb / 1024.0
            if (mb < 1024) return String.format(Locale.US, "%.1f MB", mb)
            return String.format(Locale.US, "%.2f GB", mb / 1024.0)
        }

        fun formatInstallDate(timeMs: Long): String {
            if (timeMs <= 0) return "Unknown"
            return SimpleDateFormat("MMM d, yyyy", Locale.US).format(Date(timeMs))
        }
    }
}

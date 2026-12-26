package com.appshield.scanner.scanner

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.appshield.scanner.AppShieldApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

class PackageInstallReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return
        if (intent.data?.scheme != "package") return
        val pkgName = intent.data?.schemeSpecificPart ?: return
        if (pkgName == context.packageName) return

        val app = context.applicationContext as? AppShieldApplication ?: return
        val prefs = app.prefs
        if (!prefs.autoScanNewInstalls) return

        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val report = app.apkAnalyzer.analyzeInstalledPackage(pkgName) ?: return@launch
                val sha = report.summary.apkSha256

                val vtKey = prefs.getVtApiKey().orEmpty()
                val isHexKey = vtKey.length == 64 && vtKey.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
                val vtClient = app.virusTotalClient
                vtClient.rateLimiter.restoreCallTimestamps(prefs.loadVtCallTimestamps())

                val vtRes = if (isHexKey && !sha.isNullOrBlank()) {
                    val res = vtClient.lookupFileHash(vtKey, sha)
                    if (res.queried) prefs.incrementVtUsage()
                    res
                } else null

                val cves = app.cveRepository.checkAppCves(report.summary, forceRefresh = false)

                val vtDetections = if (vtRes != null && vtRes.found && vtRes.totalEngines > 0) {
                    vtRes.malicious + vtRes.suspicious
                } else 0

                if (vtRes != null && vtRes.found && vtRes.totalEngines > 0 && !sha.isNullOrBlank()) {
                    persistVtReportAndCache(
                        app.filesDir, pkgName, report.summary.lastUpdateTimeMs,
                        report.trackers.size, report.summary.permissionCount,
                        report.summary.dangerousPermissionCount, report.summary.localRiskCount,
                        sha, vtDetections, vtRes.totalEngines,
                        report.summary.vulnFailCount, report.summary.vulnWarnCount,
                        cves.size, report.summary.hasVulnCheck, vtRes
                    )
                }

                val alertLevel = when {
                    vtDetections >= 2 || cves.isNotEmpty() || report.summary.vulnFailCount >= 2 || report.summary.localRiskCount >= 3 ->
                        NotificationHelper.AlertLevel.HIGH
                    vtDetections == 1 || report.summary.vulnFailCount == 1 || report.summary.localRiskCount in 1..2 ->
                        NotificationHelper.AlertLevel.MEDIUM
                    else -> NotificationHelper.AlertLevel.LOW
                }

                val summaryText = when {
                    vtRes != null && vtRes.found && vtRes.totalEngines > 0 ->
                        "$vtDetections/${vtRes.totalEngines} VT · ${report.summary.vulnFailCount + cves.size} vuln · ${report.trackers.size} trackers"
                    cves.isNotEmpty() ->
                        "${cves.size} CVE(s) · ${report.summary.vulnFailCount} failed checks · ${report.trackers.size} trackers"
                    else ->
                        "${report.summary.vulnFailCount} vuln · ${report.trackers.size} trackers · ${report.summary.localRiskCount} risk flags"
                }

                NotificationHelper.notifyRisk(
                    context = context,
                    enabledInApp = prefs.notificationsEnabled,
                    level = alertLevel,
                    notificationId = pkgName.hashCode(),
                    pkgName = pkgName,
                    title = "Scanned: ${report.summary.appName}",
                    body = summaryText
                )
            } catch (_: Throwable) {
                // Keep background install receiver crash-free on transient system/IO errors.
            } finally {
                pendingResult.finish()
            }
        }
    }

    private fun persistVtReportAndCache(
        filesDir: File,
        pkgName: String,
        lastUpdateTimeMs: Long,
        trackerCount: Int,
        permCount: Int,
        dangerousPermCount: Int,
        riskCount: Int,
        sha256: String,
        vtMal: Int,
        vtTot: Int,
        vulnFail: Int,
        vulnWarn: Int,
        cveCount: Int,
        hasVulnCheck: Boolean,
        result: com.appshield.scanner.model.VtScanResult
    ) {
        runCatching {
            val vtDir = File(filesDir, "vt_reports").apply { mkdirs() }
            val enginesArr = JSONArray()
            result.engines.take(80).forEach { e ->
                enginesArr.put(
                    JSONObject().apply {
                        put("n", e.engineName)
                        put("c", e.category)
                        if (e.result != null) put("r", e.result)
                    }
                )
            }
            val vtObj = JSONObject().apply {
                put("mal", result.malicious)
                put("sus", result.suspicious)
                put("har", result.harmless)
                put("und", result.undetected)
                put("tot", result.totalEngines)
                put("cac", result.cached)
                if (result.suggestedThreatLabel != null) put("lbl", result.suggestedThreatLabel)
                if (result.reputation != null) put("rep", result.reputation)
                put("vh", result.votesHarmless)
                put("vm", result.votesMalicious)
                put("eng", enginesArr)
            }
            File(vtDir, "${sha256.lowercase()}.json").writeText(vtObj.toString(), Charsets.UTF_8)

            val cacheFile = File(filesDir, "scan_cache.json")
            val root = if (cacheFile.exists()) JSONObject(cacheFile.readText(Charsets.UTF_8)) else JSONObject()
            root.put(
                pkgName,
                JSONObject().apply {
                    put("upd", lastUpdateTimeMs)
                    put("trk", trackerCount)
                    put("prm", permCount)
                    put("dprm", dangerousPermCount)
                    put("rsk", riskCount)
                    put("sha", sha256)
                    put("vtm", vtMal)
                    put("vtt", vtTot)
                    put("vfl", vulnFail)
                    put("vwr", vulnWarn)
                    put("cvc", cveCount)
                    put("hvc", hasVulnCheck)
                    put("isc", true)
                }
            )
            cacheFile.writeText(root.toString(), Charsets.UTF_8)
        }
    }
}

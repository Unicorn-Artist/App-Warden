package com.appshield.scanner.viewmodel

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.appshield.scanner.AppShieldApplication
import com.appshield.scanner.model.AppDetailReport
import com.appshield.scanner.model.AppSegment
import com.appshield.scanner.model.AppSummary
import com.appshield.scanner.model.FilterType
import com.appshield.scanner.model.RecommendedAction
import com.appshield.scanner.model.RiskFilter
import com.appshield.scanner.model.ScanMode
import com.appshield.scanner.model.ScannerPreferences
import com.appshield.scanner.model.SecurityAuditItem
import com.appshield.scanner.model.SortDirection
import com.appshield.scanner.model.SortOption
import com.appshield.scanner.scanner.ActionAdvisor
import com.appshield.scanner.scanner.NotificationHelper
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicInteger

enum class MissingVtAction {
    UPLOAD,
    IGNORE_ONE,
    IGNORE_ALL
}

data class MissingVtPrompt(
    val app: AppSummary,
    val apkSizeBytes: Long,
    val remainingCount: Int
)

data class MainUiState(
    val isLoadingApps: Boolean = true,
    val isScanning: Boolean = false,
    val scanProgress: Float = 0f,
    val scanDoneCount: Int = 0,
    val scanTotalCount: Int = 0,
    val scanMode: ScanMode = ScanMode.FULL_VT,
    val scanningAppName: String = "",
    val scanStatusDetail: String? = null,
    val missingVtPrompt: MissingVtPrompt? = null,
    val apps: List<AppSummary> = emptyList(),
    val segment: AppSegment = AppSegment.INSTALLED,
    val sortOption: SortOption = SortOption.DETECTIONS,
    val sortDirection: SortDirection = SortDirection.DESC,
    val filterType: FilterType = FilterType.ALL,
    val riskFilter: RiskFilter = RiskFilter.ALL,
    val attentionOnly: Boolean = false,
    val searchQuery: String = "",
    val isSearchVisible: Boolean = false,
    val selectedPackageName: String? = null,
    val detailReport: AppDetailReport? = null,
    val isLoadingDetail: Boolean = false,
    val isQueryingVt: Boolean = false,
    val vtProgressMessage: String? = null,
    val isUpdatingExodus: Boolean = false,
    val isSyncingCves: Boolean = false,
    val isCheckingDetailCves: Boolean = false,
    val cveStatusMessage: String? = null,
    val isTestingVtKey: Boolean = false,
    val isRunningAudit: Boolean = false,
    val showAuditSheet: Boolean = false,
    val auditItems: List<SecurityAuditItem> = emptyList(),
    val recommendedActions: List<RecommendedAction> = emptyList(),
    val vtStatusMessage: String? = null,
    val vtMinuteUsed: Int = 0,
    val exodusStatusMessage: String? = null,
    val prefs: ScannerPreferences = ScannerPreferences(
        hasVtKey = false,
        vtApiKeyMasked = "",
        autoScanNewInstalls = true,
        includeSystemPackages = false,
        lastScanEpochMs = 0L,
        exodusTrackerCount = 428,
        exodusLastUpdatedEpochMs = System.currentTimeMillis(),
        vtHourlyUsed = 0,
        vtHourlyLimit = 240,
        vtDailyUsed = 0,
        vtDailyLimit = 500,
        vtMonthlyUsed = 0,
        vtMonthlyLimit = 15500
    ),
    val toastMessage: String? = null
)

class AppShieldViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as AppShieldApplication
    private val prefs = app.prefs
    private val trackerRepo = app.trackerRepository
    private val analyzer = app.apkAnalyzer
    private val cveRepo = app.cveRepository
    private val vtClient = app.virusTotalClient

    private val _uiState = MutableStateFlow(MainUiState(prefs = prefs.snapshot()))
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private var scanJob: Job? = null
    private var trackerSyncJob: Job? = null
    private val scanGeneration = AtomicInteger(0)
    private val cacheWriteLock = Any()
    private var missingVtDeferred: CompletableDeferred<MissingVtAction>? = null

    init {
        val restoredMode = runCatching { ScanMode.valueOf(prefs.selectedScanModeName) }.getOrDefault(ScanMode.FULL_VT)
        _uiState.update { it.copy(scanMode = restoredMode) }
        vtClient.rateLimiter.restoreCallTimestamps(prefs.loadVtCallTimestamps())
        vtClient.rateLimiter.onCallRecorded = { stamps ->
            prefs.saveVtCallTimestamps(stamps)
            _uiState.update { it.copy(vtMinuteUsed = vtClient.rateLimiter.callsInCurrentMinute()) }
        }
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                // Purge any legacy/non-hex corrupt API key so Settings can never crash on launch
                val saved = prefs.getVtApiKey().orEmpty()
                val isHexKey = saved.length == 64 && saved.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
                if (saved.isNotEmpty() && !isHexKey) {
                    prefs.saveVtApiKey("")
                }
                trackerRepo.ensureLoaded()
                prefs.exodusTrackerCount = trackerRepo.count()
            }
            _uiState.update {
                it.copy(
                    prefs = prefs.snapshot(),
                    vtMinuteUsed = vtClient.rateLimiter.callsInCurrentMinute()
                )
            }
            // Load inventory instantly without auto-scanning all 241+ packages on every launch.
            // Cached scan results are restored immediately; user taps "Scan Now" to scan.
            refreshApps(autoScan = false)
        }
    }

    private val scanCacheFile: File
        get() = File(app.filesDir, "scan_cache.json")

    private data class CachedScanEntry(
        val lastUpdateTimeMs: Long,
        val trackerCount: Int,
        val permissionCount: Int,
        val dangerousPermissionCount: Int,
        val localRiskCount: Int,
        val apkSha256: String?,
        val vtMalicious: Int?,
        val vtTotal: Int?,
        val vulnFailCount: Int = 0,
        val vulnWarnCount: Int = 0,
        val cveCount: Int = 0,
        val hasVulnCheck: Boolean = false,
        val isScanned: Boolean = true
    )

    private fun loadScanCache(): Map<String, CachedScanEntry> = runCatching {
        if (!scanCacheFile.exists()) return emptyMap()
        val obj = org.json.JSONObject(scanCacheFile.readText(Charsets.UTF_8))
        val map = HashMap<String, CachedScanEntry>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val pkg = keys.next()
            val item = obj.optJSONObject(pkg) ?: continue
            map[pkg] = CachedScanEntry(
                lastUpdateTimeMs = item.optLong("upd", 0L),
                trackerCount = item.optInt("trk", 0),
                permissionCount = item.optInt("prm", 0),
                dangerousPermissionCount = item.optInt("dprm", 0),
                localRiskCount = item.optInt("rsk", 0),
                apkSha256 = if (item.isNull("sha")) null else item.optString("sha").ifBlank { null },
                vtMalicious = if (item.isNull("vtm")) null else item.optInt("vtm"),
                vtTotal = if (item.isNull("vtt")) null else item.optInt("vtt"),
                vulnFailCount = item.optInt("vfl", 0),
                vulnWarnCount = item.optInt("vwr", 0),
                cveCount = item.optInt("cvc", 0),
                hasVulnCheck = item.optBoolean("hvc", false),
                isScanned = item.optBoolean("isc", true)
            )
        }
        map
    }.getOrDefault(emptyMap())

    private fun saveScanCache(apps: List<AppSummary>) {
        synchronized(cacheWriteLock) {
            runCatching {
                val root = org.json.JSONObject()
                apps.filter { it.isScanned || it.hasVulnCheck || it.hasVtResult }.forEach { a ->
                    root.put(
                        a.packageName,
                        org.json.JSONObject().apply {
                            put("upd", a.lastUpdateTimeMs)
                            put("trk", a.trackerCount)
                            put("prm", a.permissionCount)
                            put("dprm", a.dangerousPermissionCount)
                            put("rsk", a.localRiskCount)
                            if (a.apkSha256 != null) put("sha", a.apkSha256)
                            if (a.vtMalicious != null) put("vtm", a.vtMalicious)
                            if (a.vtTotal != null) put("vtt", a.vtTotal)
                            put("vfl", a.vulnFailCount)
                            put("vwr", a.vulnWarnCount)
                            put("cvc", a.cveCount)
                            put("hvc", a.hasVulnCheck)
                            put("isc", a.isScanned)
                        }
                    )
                }
                val tmp = File(scanCacheFile.parentFile, "${scanCacheFile.name}.tmp")
                tmp.writeText(root.toString(), Charsets.UTF_8)
                if (!tmp.renameTo(scanCacheFile)) {
                    scanCacheFile.writeText(root.toString(), Charsets.UTF_8)
                    runCatching { tmp.delete() }
                }
            }
        }
    }

    fun refreshApps(autoScan: Boolean = false) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoadingApps = true) }
            val loaded = analyzer.loadInstalledSummaries()
            val cache = withContext(Dispatchers.IO) { loadScanCache() }
            var cacheDirty = false
            val hydrated = withContext(Dispatchers.IO) {
                loaded.map { fresh ->
                    val hit = cache[fresh.packageName]
                    if (hit != null && hit.lastUpdateTimeMs == fresh.lastUpdateTimeMs) {
                        var vtMal = hit.vtMalicious
                        var vtTot = hit.vtTotal
                        // Re-hydrate VT badge from vt_reports/<sha256>.json if scan_cache missed it
                        if ((vtMal == null || vtTot == null || vtTot <= 0) && !hit.apkSha256.isNullOrBlank()) {
                            val diskVt = loadVtReportCache(hit.apkSha256)
                            if (diskVt != null && diskVt.totalEngines > 0) {
                                vtMal = diskVt.malicious + diskVt.suspicious
                                vtTot = diskVt.totalEngines
                                cacheDirty = true
                            }
                        }
                        val cachedCves = cveRepo.getCachedForPackage(fresh.packageName)
                        fresh.copy(
                            trackerCount = hit.trackerCount,
                            permissionCount = hit.permissionCount.takeIf { it > 0 } ?: fresh.permissionCount,
                            dangerousPermissionCount = hit.dangerousPermissionCount,
                            localRiskCount = hit.localRiskCount,
                            apkSha256 = hit.apkSha256,
                            vtMalicious = vtMal,
                            vtTotal = vtTot,
                            isScanned = hit.isScanned,
                            vulnFailCount = hit.vulnFailCount,
                            vulnWarnCount = hit.vulnWarnCount,
                            cveCount = maxOf(hit.cveCount, cachedCves.size),
                            hasVulnCheck = hit.hasVulnCheck
                        )
                    } else fresh
                }
            }
            if (cacheDirty) {
                withContext(Dispatchers.IO) { saveScanCache(hydrated) }
            }
            val defaultPkg = _uiState.value.selectedPackageName
                ?: hydrated.firstOrNull { !it.isSystemApp }?.packageName
                ?: hydrated.firstOrNull()?.packageName

            _uiState.update {
                it.copy(
                    isLoadingApps = false,
                    apps = hydrated,
                    selectedPackageName = defaultPkg
                )
            }
            refreshRecommendedActions()
            // Silently populate manifest-only IPC, Security Tips & dangerous permission counts for any missing pills
            if (prefs.autoAuditIpc) {
                syncLocalIpcAndPillData(hydrated)
            }
            // Auto-update Exodus signatures every 7 days & CVE feed (OSV.dev + NVD) every 24 hours (when toggled on)
            val nowMs = System.currentTimeMillis()
            if (prefs.autoSyncExodus && nowMs - prefs.exodusLastUpdatedEpochMs > 7L * 24L * 60L * 60L * 1000L) {
                viewModelScope.launch {
                    trackerRepo.updateFromExodus().onSuccess { count ->
                        prefs.exodusTrackerCount = count
                        prefs.exodusLastUpdatedEpochMs = System.currentTimeMillis()
                        _uiState.update {
                            it.copy(
                                prefs = prefs.snapshot(),
                                exodusStatusMessage = "Auto-updated to $count tracker signatures"
                            )
                        }
                    }
                }
            }
            if (prefs.autoSyncCves && hydrated.isNotEmpty() && nowMs - prefs.cveLastSyncedEpochMs > 24L * 60L * 60L * 1000L) {
                viewModelScope.launch {
                    syncCveDatabaseInternal(hydrated, silent = true)
                }
            }
            if (autoScan) {
                startScan(onlyCurrentSegment = !prefs.includeSystemPackages)
            }
        }
    }

    private val vtCacheDir: File
        get() = File(app.filesDir, "vt_reports").apply { mkdirs() }

    private fun saveVtReportCache(sha256: String, result: com.appshield.scanner.model.VtScanResult) {
        if (sha256.isBlank() || !result.found) return
        runCatching {
            val enginesArr = org.json.JSONArray()
            result.engines.take(80).forEach { e ->
                enginesArr.put(
                    org.json.JSONObject().apply {
                        put("n", e.engineName)
                        put("c", e.category)
                        if (e.result != null) put("r", e.result)
                    }
                )
            }
            val obj = org.json.JSONObject().apply {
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
            File(vtCacheDir, "${sha256.lowercase()}.json").writeText(obj.toString(), Charsets.UTF_8)
        }
    }

    private fun loadVtReportCache(sha256: String): com.appshield.scanner.model.VtScanResult? = runCatching {
        if (sha256.isBlank()) return null
        val f = File(vtCacheDir, "${sha256.lowercase()}.json")
        if (!f.exists()) return null
        val obj = org.json.JSONObject(f.readText(Charsets.UTF_8))
        val engArr = obj.optJSONArray("eng") ?: org.json.JSONArray()
        val engines = List(engArr.length()) { i ->
            val e = engArr.getJSONObject(i)
            com.appshield.scanner.model.VtEngineResult(
                engineName = e.optString("n"),
                category = e.optString("c", "undetected"),
                result = if (e.isNull("r")) null else e.optString("r").ifBlank { null }
            )
        }
        val tot = obj.optInt("tot", 0)
        if (tot <= 0) return null
        com.appshield.scanner.model.VtScanResult(
            queried = true,
            found = true,
            malicious = obj.optInt("mal", 0),
            suspicious = obj.optInt("sus", 0),
            harmless = obj.optInt("har", 0),
            undetected = obj.optInt("und", 0),
            totalEngines = tot,
            engines = engines,
            cached = true,
            suggestedThreatLabel = if (obj.isNull("lbl")) null else obj.optString("lbl").ifBlank { null },
            reputation = if (obj.has("rep") && !obj.isNull("rep")) obj.optInt("rep") else null,
            votesHarmless = obj.optInt("vh", 0),
            votesMalicious = obj.optInt("vm", 0)
        )
    }.getOrNull()

    fun clearScanCache() {
        runCatching { if (scanCacheFile.exists()) scanCacheFile.delete() }
        runCatching { vtCacheDir.deleteRecursively() }
        cveRepo.clearCache()
        prefs.lastScanEpochMs = 0L
        prefs.cveTotalCount = 0
        prefs.cveLastSyncedEpochMs = 0L
        _uiState.update { state ->
            state.copy(
                apps = state.apps.map {
                    it.copy(
                        trackerCount = 0,
                        dangerousPermissionCount = 0,
                        localRiskCount = 0,
                        vtMalicious = null,
                        vtTotal = null,
                        apkSha256 = null,
                        isScanned = false,
                        vulnFailCount = 0,
                        vulnWarnCount = 0,
                        cveCount = 0,
                        hasVulnCheck = false
                    )
                },
                detailReport = null,
                prefs = prefs.snapshot(),
                toastMessage = "Scan cache cleared"
            )
        }
    }

    private fun syncLocalIpcAndPillData(initialApps: List<AppSummary>) {
        // Guard against duplicate background passes or racing an active user scan
        if (trackerSyncJob?.isActive == true || scanJob?.isActive == true) return
        val missingIpc = initialApps
            .filter { !it.hasVulnCheck }
            .sortedBy { it.isSystemApp }
        val missingTrackers = initialApps
            .filter { !it.isScanned }
            .sortedBy { it.isSystemApp }
        if (missingIpc.isEmpty() && missingTrackers.isEmpty()) return

        trackerSyncJob = viewModelScope.launch(Dispatchers.IO) {
            val semaphore = Semaphore(2)
            var anySaved = false

            // Phase 1: Ultra-fast manifest-only Audit & Perm counts (Installed apps first)
            if (missingIpc.isNotEmpty()) {
                val batch = HashMap<String, com.appshield.scanner.scanner.ApkAnalyzer.LightAuditResult>()
                val batchLock = Mutex()
                suspend fun flushIpcBatch() {
                    val snapshotBatch = batchLock.withLock {
                        if (batch.isEmpty()) return@withLock null
                        val copy = HashMap(batch)
                        batch.clear()
                        copy
                    } ?: return
                    anySaved = true
                    _uiState.update { state ->
                        val merged = state.apps.map { a ->
                            val u = snapshotBatch[a.packageName]
                            val cachedCves = cveRepo.getCachedForPackage(a.packageName).size
                            if (u != null) {
                                a.copy(
                                    vulnFailCount = u.vulnFailCount,
                                    vulnWarnCount = u.vulnWarnCount,
                                    hasVulnCheck = true,
                                    permissionCount = u.permissionCount.takeIf { it > 0 } ?: a.permissionCount,
                                    dangerousPermissionCount = u.dangerousPermissionCount,
                                    cveCount = maxOf(a.cveCount, cachedCves)
                                )
                            } else {
                                a.copy(cveCount = maxOf(a.cveCount, cachedCves))
                            }
                        }
                        state.copy(apps = merged)
                    }
                }

                for (group in listOf(missingIpc.filter { !it.isSystemApp }, missingIpc.filter { it.isSystemApp })) {
                    if (group.isEmpty()) continue
                    coroutineScope {
                        group.map { item ->
                            async {
                                val res = semaphore.withPermit {
                                    analyzer.quickIpcAndPermCheck(item.packageName)
                                } ?: return@async
                                val count = batchLock.withLock {
                                    batch[item.packageName] = res
                                    batch.size
                                }
                                if (count >= 20) flushIpcBatch()
                            }
                        }.awaitAll()
                    }
                    flushIpcBatch()
                }
            }

            // Phase 2: Lightweight single-pass DEX tracker + OWASP scan so outside "Trackers" pills populate
            // automatically without needing to open every app (cached apps are skipped immediately!).
            val unscannedNow = _uiState.value.apps.filter { !it.isScanned }.sortedBy { it.isSystemApp }
            if (unscannedNow.isNotEmpty()) {
                val dexBatch = HashMap<String, AppSummary>()
                val dexLock = Mutex()
                suspend fun flushDexBatch(saveToDisk: Boolean) {
                    val copy = dexLock.withLock {
                        if (dexBatch.isEmpty()) return@withLock null
                        val c = HashMap(dexBatch)
                        dexBatch.clear()
                        c
                    } ?: return
                    anySaved = true
                    _uiState.update { state ->
                        val merged = state.apps.map { a ->
                            val updated = copy[a.packageName] ?: return@map a
                            val cachedCves = cveRepo.getCachedForPackage(a.packageName).size
                            updated.copy(
                                vtMalicious = a.vtMalicious ?: updated.vtMalicious,
                                vtTotal = a.vtTotal ?: updated.vtTotal,
                                cveCount = maxOf(a.cveCount, cachedCves)
                            )
                        }
                        state.copy(apps = merged)
                    }
                    if (saveToDisk) {
                        saveScanCache(_uiState.value.apps)
                    }
                }

                for (group in listOf(unscannedNow.filter { !it.isSystemApp }, unscannedNow.filter { it.isSystemApp })) {
                    if (group.isEmpty()) continue
                    coroutineScope {
                        group.map { item ->
                            async {
                                val updated = semaphore.withPermit {
                                    val base = analyzer.quickScanSummary(item)
                                    val sha = base.apkSha256
                                    if (!base.hasVtResult && !sha.isNullOrBlank()) {
                                        val diskVt = loadVtReportCache(sha)
                                        if (diskVt != null && diskVt.totalEngines > 0) {
                                            base.copy(
                                                vtMalicious = diskVt.malicious + diskVt.suspicious,
                                                vtTotal = diskVt.totalEngines
                                            )
                                        } else base
                                    } else base
                                }
                                val count = dexLock.withLock {
                                    dexBatch[updated.packageName] = updated
                                    dexBatch.size
                                }
                                if (count >= 12) flushDexBatch(saveToDisk = true)
                            }
                        }.awaitAll()
                    }
                    flushDexBatch(saveToDisk = true)
                }
            }

            if (anySaved) {
                saveScanCache(_uiState.value.apps)
                refreshRecommendedActions()
            }
        }
    }

    fun refreshRecommendedActions() {
        val currentApps = _uiState.value.apps
        if (currentApps.isEmpty()) return
        viewModelScope.launch {
            val flags = analyzer.collectAppSecurityFlags(currentApps)
            val actions = ActionAdvisor.getAggregatedActions(flags)
            val audit = if (_uiState.value.showAuditSheet) {
                analyzer.runDeviceSecurityAudit(currentApps)
            } else _uiState.value.auditItems
            _uiState.update { it.copy(recommendedActions = actions, auditItems = audit) }
        }
    }

    fun refreshPackagesIfChanged() {
        if (_uiState.value.isLoadingApps || _uiState.value.isScanning) return
        viewModelScope.launch {
            val prevByPkg = _uiState.value.apps.associateBy { it.packageName }
            val loaded = analyzer.loadInstalledSummaries(prevByPkg)
            _uiState.update { state ->
                val existingByPkg = state.apps.associateBy { it.packageName }
                val merged = loaded.map { fresh ->
                    val prev = existingByPkg[fresh.packageName]
                    if (prev != null && prev.lastUpdateTimeMs == fresh.lastUpdateTimeMs && prev.isScanned) {
                        prev
                    } else {
                        fresh
                    }
                }
                val changed = merged.size != state.apps.size ||
                    merged.zip(state.apps).any { (a, b) ->
                        a.packageName != b.packageName || a.lastUpdateTimeMs != b.lastUpdateTimeMs
                    }
                if (!changed) state else state.copy(apps = merged)
            }
            // Always re-evaluate runtime permissions & fill any missing IPC pills on resume if auto-audit is enabled
            if (prefs.autoAuditIpc) {
                syncLocalIpcAndPillData(_uiState.value.apps)
                refreshRecommendedActions()
            }
        }
    }

    fun respondToMissingVt(action: MissingVtAction) {
        _uiState.update { it.copy(missingVtPrompt = null) }
        missingVtDeferred?.complete(action)
        missingVtDeferred = null
    }

    fun cancelScan() {
        scanGeneration.incrementAndGet()
        missingVtDeferred?.cancel()
        missingVtDeferred = null
        scanJob?.cancel()
        scanJob = null
        val snapshotApps = _uiState.value.apps
        viewModelScope.launch(Dispatchers.IO) { saveScanCache(snapshotApps) }
        _uiState.update {
            it.copy(
                isScanning = false,
                scanProgress = 0f,
                scanDoneCount = 0,
                scanTotalCount = 0,
                scanningAppName = "",
                scanStatusDetail = null,
                missingVtPrompt = null
            )
        }
    }

    fun setScanMode(mode: ScanMode) {
        prefs.selectedScanModeName = mode.name
        _uiState.update { it.copy(scanMode = mode) }
    }

    fun startScan(onlyCurrentSegment: Boolean = false, requestedMode: ScanMode = _uiState.value.scanMode) {
        if (scanJob?.isActive == true) {
            cancelScan()
            return
        }
        // Cancel background auto-sync immediately so it can never race or overwrite scan results
        trackerSyncJob?.cancel()
        trackerSyncJob = null
        val myGen = scanGeneration.incrementAndGet()
        scanJob = viewModelScope.launch {
            fun isCurrent() = scanGeneration.get() == myGen
            val state = _uiState.value
            val inCurrentTab = state.apps.filter {
                if (state.segment == AppSegment.INSTALLED) !it.isSystemApp else it.isSystemApp
            }
            val baseTargets = when {
                onlyCurrentSegment -> inCurrentTab
                state.segment == AppSegment.SYSTEM -> inCurrentTab
                prefs.includeSystemPackages -> state.apps
                else -> inCurrentTab
            }
            if (baseTargets.isEmpty()) return@launch

            val vtKey = prefs.getVtApiKey().orEmpty()
            val hasValidVtKey = vtKey.length == 64 && vtKey.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

            val effectiveMode = when {
                requestedMode == ScanMode.FULL_VT && !hasValidVtKey -> {
                    _uiState.update {
                        it.copy(
                            toastMessage = "No VT key set, running Cloud Sync Scan instead. Add a key in Settings for VirusTotal."
                        )
                    }
                    ScanMode.ONLINE_NO_VT
                }
                requestedMode == ScanMode.HASH_VT && !hasValidVtKey -> {
                    _uiState.update {
                        it.copy(
                            toastMessage = "No VT key set, running Offline Scan instead. Add a key in Settings for VirusTotal."
                        )
                    }
                    ScanMode.OFFLINE
                }
                else -> requestedMode
            }

            val canUseVt = (effectiveMode == ScanMode.FULL_VT || effectiveMode == ScanMode.HASH_VT) && hasValidVtKey
            val shouldSyncCloud = effectiveMode == ScanMode.ONLINE_NO_VT || effectiveMode == ScanMode.FULL_VT

            // Step 1: Cloud rules & CVE sync in parallel (Online No VT / Full Scan only)
            if (shouldSyncCloud) {
                _uiState.update {
                    it.copy(
                        isScanning = true,
                        scanProgress = 0.05f,
                        scanDoneCount = 0,
                        scanTotalCount = baseTargets.size,
                        scanningAppName = "Cloud Rules",
                        scanStatusDetail = "Syncing Exodus trackers & OSV.dev / NVD CVEs…",
                        missingVtPrompt = null
                    )
                }
                val prevCves = prefs.cveTotalCount
                coroutineScope {
                    val exodusDeferred = async(Dispatchers.IO) { trackerRepo.updateFromExodus() }
                    val cveDeferred = async(Dispatchers.IO) { cveRepo.syncCvesForApps(baseTargets) }
                    exodusDeferred.await().onSuccess { count ->
                        prefs.exodusTrackerCount = count
                        prefs.exodusLastUpdatedEpochMs = System.currentTimeMillis()
                    }
                    cveDeferred.await().onSuccess { total ->
                        prefs.cveTotalCount = total
                        prefs.cveLastSyncedEpochMs = System.currentTimeMillis()
                        if (total > prevCves) {
                            NotificationHelper.notifyRisk(
                                context = app,
                                enabledInApp = prefs.notificationsEnabled,
                                level = NotificationHelper.AlertLevel.HIGH,
                                notificationId = 9002,
                                pkgName = null,
                                title = "New CVE Matches Found",
                                body = "${total - prevCves} new CVE advisory match(es) detected."
                            )
                        }
                    }
                }
                if (!isCurrent()) return@launch
                _uiState.update { it.copy(scanProgress = 0.12f, prefs = prefs.snapshot()) }
            }
            if (!isCurrent()) return@launch

            // Sort targets alphabetically so visible apps in the list populate top-to-bottom.
            // Prioritize apps that still need local scan OR VirusTotal lookup.
            val targets = baseTargets
                .sortedWith(
                    compareBy<AppSummary> { it.isScanned }
                        .thenBy { if (canUseVt) it.hasVtResult else true }
                        .thenBy { it.appName.lowercase() }
                )
            var ignoreAllMissing = false

            _uiState.update {
                it.copy(
                    isScanning = true,
                    scanProgress = if (shouldSyncCloud) 0.12f else 0f,
                    scanDoneCount = 0,
                    scanTotalCount = targets.size,
                    scanningAppName = targets.first().appName,
                    scanStatusDetail = when (effectiveMode) {
                        ScanMode.OFFLINE -> "Running private offline scan…"
                        ScanMode.ONLINE_NO_VT -> "Syncing rules & checking offline security…"
                        ScanMode.HASH_VT -> "Scanning hashes on VirusTotal + local checks…"
                        ScanMode.FULL_VT -> "Running full audit with VirusTotal…"
                    },
                    missingVtPrompt = null
                )
            }

            var dirtySinceSave = false
            try {
                if (!canUseVt) {
                    // Fast bounded-parallel local + CVE + tracker + cached-VT scan (low RAM, ~3x faster!)
                    val parallelism = minOf(3, Runtime.getRuntime().availableProcessors().coerceAtLeast(2))
                    val semaphore = Semaphore(parallelism)
                    val doneCounter = AtomicInteger(0)
                    val pendingUpdates = HashMap<String, AppSummary>()
                    val updateLock = Mutex()
                    val baseProgress = if (shouldSyncCloud) 0.12f else 0f

                    suspend fun flushUpdates(forceCacheSave: Boolean) {
                        val batch = updateLock.withLock {
                            if (pendingUpdates.isEmpty()) return@withLock null
                            val copy = HashMap(pendingUpdates)
                            pendingUpdates.clear()
                            copy
                        }
                        if (batch != null) {
                            val done = doneCounter.get()
                            val progress = baseProgress + (1f - baseProgress) * (done.toFloat() / targets.size.toFloat())
                            val lastApp = batch.values.lastOrNull()?.appName.orEmpty()
                            _uiState.update { cur ->
                                val merged = cur.apps.map { item -> batch[item.packageName] ?: item }
                                cur.copy(
                                    apps = merged,
                                    scanProgress = progress.coerceIn(0f, 1f),
                                    scanDoneCount = done,
                                    scanTotalCount = targets.size,
                                    scanningAppName = lastApp
                                )
                            }
                            dirtySinceSave = true
                        }
                        if (forceCacheSave && dirtySinceSave) {
                            val snap = _uiState.value.apps
                            withContext(Dispatchers.IO) { saveScanCache(snap) }
                            dirtySinceSave = false
                        }
                    }

                    val existingMap = _uiState.value.apps.associateBy { it.packageName }
                    coroutineScope {
                        targets.map { target ->
                            async(Dispatchers.IO) {
                                val updated = semaphore.withPermit {
                                    val existing = existingMap[target.packageName] ?: target
                                    val scanned = if (existing.isScanned && existing.hasVulnCheck && !existing.apkSha256.isNullOrBlank()) {
                                        existing
                                    } else {
                                        analyzer.quickScanSummary(existing)
                                    }
                                    val pkgCveCount = if (shouldSyncCloud) {
                                        cveRepo.getCachedForPackage(scanned.packageName).size
                                    } else scanned.cveCount

                                    var vtMal: Int? = scanned.vtMalicious
                                    var vtTot: Int? = scanned.vtTotal
                                    if ((vtMal == null || vtTot == null || vtTot <= 0) && !scanned.apkSha256.isNullOrBlank()) {
                                        val diskVt = loadVtReportCache(scanned.apkSha256)
                                        if (diskVt != null && diskVt.totalEngines > 0) {
                                            vtMal = diskVt.malicious + diskVt.suspicious
                                            vtTot = diskVt.totalEngines
                                        }
                                    }
                                    scanned.copy(
                                        vtMalicious = vtMal,
                                        vtTotal = vtTot,
                                        cveCount = maxOf(scanned.cveCount, pkgCveCount)
                                    )
                                }
                                val done = doneCounter.incrementAndGet()
                                val shouldFlush = updateLock.withLock {
                                    pendingUpdates[updated.packageName] = updated
                                    pendingUpdates.size >= 8 || done == targets.size
                                }
                                if (shouldFlush) {
                                    flushUpdates(forceCacheSave = done % 16 == 0 || done == targets.size)
                                }
                            }
                        }.awaitAll()
                    }
                    flushUpdates(forceCacheSave = true)
                } else {
                    var vtUnreachable = false
                    targets.forEachIndexed { index, target ->
                        val existing = _uiState.value.apps.firstOrNull { it.packageName == target.packageName } ?: target

                        // Skip re-parsing APK DEX/zip if already locally scanned with a valid SHA-256 and vuln check
                        val scanned = if (existing.isScanned && existing.hasVulnCheck && !existing.apkSha256.isNullOrBlank()) {
                            existing
                        } else {
                            _uiState.update {
                                it.copy(
                                    scanningAppName = target.appName,
                                    scanStatusDetail = "Analyzing DEX, permissions, 18 audit rules & signatures…"
                                )
                            }
                            analyzer.quickScanSummary(existing)
                        }

                        // Sync cached CVE count for this package
                        val pkgCveCount = if (shouldSyncCloud) {
                            cveRepo.getCachedForPackage(scanned.packageName).size
                        } else scanned.cveCount

                        // Reuse disk VT cache first so we never drop cached badges or waste VT quota
                        var vtMal: Int? = scanned.vtMalicious
                        var vtTot: Int? = scanned.vtTotal
                        if ((vtMal == null || vtTot == null || vtTot <= 0) && !scanned.apkSha256.isNullOrBlank()) {
                            val diskVt = withContext(Dispatchers.IO) { loadVtReportCache(scanned.apkSha256) }
                            if (diskVt != null && diskVt.totalEngines > 0) {
                                vtMal = diskVt.malicious + diskVt.suspicious
                                vtTot = diskVt.totalEngines
                            }
                        }

                        // Check VirusTotal for every target app that doesn't already have a cached VT verdict
                        var fetchedNewVt = false
                        val alreadyHasVt = vtMal != null && vtTot != null && vtTot > 0
                        if (!alreadyHasVt && !vtUnreachable && !scanned.apkSha256.isNullOrBlank()) {
                            _uiState.update {
                                it.copy(
                                    scanningAppName = scanned.appName,
                                    scanStatusDetail = "Checking VirusTotal…"
                                )
                            }
                            val vtRes = vtClient.lookupFileHash(vtKey, scanned.apkSha256) { msg ->
                                _uiState.update { it.copy(scanStatusDetail = msg) }
                            }
                            if (vtRes.queried) prefs.incrementVtUsage()

                            if (vtRes.found && vtRes.totalEngines > 0) {
                                vtMal = vtRes.malicious + vtRes.suspicious
                                vtTot = vtRes.totalEngines
                                fetchedNewVt = true
                                saveVtReportCache(scanned.apkSha256, vtRes)
                                if (vtMal > 0) {
                                    val lvl = if (vtMal >= 2) NotificationHelper.AlertLevel.HIGH else NotificationHelper.AlertLevel.MEDIUM
                                    NotificationHelper.notifyRisk(
                                        context = app,
                                        enabledInApp = prefs.notificationsEnabled,
                                        level = lvl,
                                        notificationId = scanned.packageName.hashCode(),
                                        pkgName = scanned.packageName,
                                        title = "Risk Found: ${scanned.appName}",
                                        body = "$vtMal/$vtTot VirusTotal detections found."
                                    )
                                }
                            } else if (vtRes.canUpload && !ignoreAllMissing) {
                                val deferred = CompletableDeferred<MissingVtAction>()
                                missingVtDeferred = deferred
                                _uiState.update {
                                    it.copy(
                                        scanStatusDetail = "Waiting for your choice…",
                                        missingVtPrompt = MissingVtPrompt(
                                            app = scanned,
                                            apkSizeBytes = scanned.apkSizeBytes,
                                            remainingCount = (targets.size - index - 1).coerceAtLeast(0)
                                        )
                                    )
                                }
                                val decision = deferred.await()
                                when (decision) {
                                    MissingVtAction.UPLOAD -> {
                                        _uiState.update { it.copy(scanStatusDetail = "Uploading APK to VirusTotal…") }
                                        val uploadRes = vtClient.uploadAndAnalyzeFile(
                                            apiKey = vtKey,
                                            file = File(scanned.sourceDir),
                                            sha256 = scanned.apkSha256
                                        ) { msg ->
                                            _uiState.update { it.copy(scanStatusDetail = msg) }
                                        }
                                        if (uploadRes.queried) prefs.incrementVtUsage()
                                        if (uploadRes.found && uploadRes.totalEngines > 0) {
                                            vtMal = uploadRes.malicious + uploadRes.suspicious
                                            vtTot = uploadRes.totalEngines
                                            fetchedNewVt = true
                                            saveVtReportCache(scanned.apkSha256, uploadRes)
                                        } else if (!uploadRes.message.isNullOrBlank()) {
                                            _uiState.update { it.copy(toastMessage = "${target.appName}: ${uploadRes.message}") }
                                        }
                                    }
                                    MissingVtAction.IGNORE_ONE -> {}
                                    MissingVtAction.IGNORE_ALL -> ignoreAllMissing = true
                                }
                            } else if (!vtRes.found && !vtRes.canUpload && !vtRes.message.isNullOrBlank()) {
                                val msg = vtRes.message
                                val isNetFail = msg.contains("Cannot reach", ignoreCase = true) ||
                                    msg.contains("did not answer", ignoreCase = true) ||
                                    msg.contains("Failed to connect", ignoreCase = true) ||
                                    msg.contains("Network unreachable", ignoreCase = true) ||
                                    msg.contains("timeout", ignoreCase = true) ||
                                    msg.contains("Unable to resolve", ignoreCase = true)
                                if (isNetFail) {
                                    vtUnreachable = true
                                    _uiState.update {
                                        it.copy(toastMessage = "VirusTotal is unreachable on this network. Finishing local and CVE checks.")
                                    }
                                } else {
                                    _uiState.update { it.copy(toastMessage = "${target.appName}: $msg") }
                                }
                            }
                        }

                        val progress = (if (shouldSyncCloud) 0.12f else 0f) +
                            (1f - (if (shouldSyncCloud) 0.12f else 0f)) * ((index + 1).toFloat() / targets.size.toFloat())
                        _uiState.update { cur ->
                            val sha = scanned.apkSha256
                            val merged = cur.apps.map { appItem ->
                                if (appItem.packageName == target.packageName) {
                                    scanned.copy(vtMalicious = vtMal, vtTotal = vtTot, cveCount = maxOf(scanned.cveCount, pkgCveCount))
                                } else if (vtMal != null && vtTot != null && vtTot > 0 && !sha.isNullOrBlank() && appItem.apkSha256 == sha) {
                                    appItem.copy(vtMalicious = vtMal, vtTotal = vtTot)
                                } else appItem
                            }
                            cur.copy(
                                apps = merged,
                                scanProgress = progress.coerceIn(0f, 1f),
                                scanDoneCount = index + 1,
                                scanTotalCount = targets.size,
                                scanningAppName = scanned.appName,
                                vtMinuteUsed = vtClient.rateLimiter.callsInCurrentMinute(),
                                prefs = prefs.snapshot()
                            )
                        }
                        dirtySinceSave = true
                        if (fetchedNewVt || (index + 1) % 8 == 0 || index == targets.lastIndex) {
                            val snap = _uiState.value.apps
                            withContext(Dispatchers.IO) { saveScanCache(snap) }
                            dirtySinceSave = false
                        }
                    }
                }

                if (!isCurrent()) return@launch
                prefs.lastScanEpochMs = System.currentTimeMillis()
                _uiState.update {
                    it.copy(
                        isScanning = false,
                        scanProgress = 1f,
                        scanDoneCount = 0,
                        scanTotalCount = 0,
                        scanningAppName = "",
                        scanStatusDetail = null,
                        missingVtPrompt = null,
                        vtMinuteUsed = vtClient.rateLimiter.callsInCurrentMinute(),
                        prefs = prefs.snapshot()
                    )
                }
                refreshRecommendedActions()
            } finally {
                if (isCurrent()) {
                    missingVtDeferred = null
                    if (dirtySinceSave) {
                        val snap = _uiState.value.apps
                        withContext(Dispatchers.IO) { saveScanCache(snap) }
                    }
                    if (_uiState.value.isScanning) {
                        _uiState.update {
                            it.copy(isScanning = false, scanStatusDetail = null, missingVtPrompt = null)
                        }
                    }
                }
            }
        }
    }

    fun toggleSearchVisible() {
        _uiState.update {
            val next = !it.isSearchVisible
            it.copy(isSearchVisible = next, searchQuery = if (!next) "" else it.searchQuery)
        }
    }

    fun setSearchQuery(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
    }

    fun setSegment(segment: AppSegment) {
        _uiState.update { it.copy(segment = segment) }
    }

    fun setSortOption(option: SortOption) {
        _uiState.update { it.copy(sortOption = option) }
    }

    fun toggleSortDirection() {
        _uiState.update {
            it.copy(
                sortDirection = if (it.sortDirection == SortDirection.DESC) SortDirection.ASC else SortDirection.DESC
            )
        }
    }

    fun setSortDirection(direction: SortDirection) {
        _uiState.update { it.copy(sortDirection = direction) }
    }

    fun setFilterType(type: FilterType) {
        _uiState.update { it.copy(filterType = type) }
    }

    fun clearAllFilters() {
        _uiState.update {
            it.copy(
                filterType = FilterType.ALL,
                riskFilter = RiskFilter.ALL,
                searchQuery = "",
                isSearchVisible = false,
                attentionOnly = false
            )
        }
    }

    fun setRiskFilter(filter: RiskFilter) {
        _uiState.update {
            it.copy(
                riskFilter = filter,
                attentionOnly = false
            )
        }
    }

    fun toggleAttentionOnly() {
        _uiState.update {
            val next = !it.attentionOnly
            it.copy(
                attentionOnly = next,
                riskFilter = if (next) RiskFilter.ALL else it.riskFilter
            )
        }
    }

    fun openAppDetails(packageName: String) {
        _uiState.update { it.copy(selectedPackageName = packageName, isLoadingDetail = true) }
        viewModelScope.launch {
            val report = analyzer.analyzeInstalledPackage(packageName)
            if (report != null) {
                val cachedSameDetail = _uiState.value.detailReport?.takeIf {
                    it.summary.packageName == packageName &&
                        it.summary.apkSha256 != null &&
                        it.summary.apkSha256 == report.summary.apkSha256 &&
                        it.vtResult?.found == true
                }
                val diskVt = report.summary.apkSha256?.let { sha ->
                    withContext(Dispatchers.IO) { loadVtReportCache(sha) }
                }
                val mergedReport = if (cachedSameDetail != null) {
                    report.copy(
                        summary = report.summary.copy(
                            vtMalicious = cachedSameDetail.summary.vtMalicious,
                            vtTotal = cachedSameDetail.summary.vtTotal
                        ),
                        vtResult = cachedSameDetail.vtResult
                    )
                } else if (diskVt != null) {
                    report.copy(
                        summary = report.summary.copy(
                            vtMalicious = diskVt.malicious + diskVt.suspicious,
                            vtTotal = diskVt.totalEngines
                        ),
                        vtResult = diskVt
                    )
                } else {
                    val prevSummary = _uiState.value.apps.firstOrNull { it.packageName == packageName }
                    if (prevSummary?.hasVtResult == true && prevSummary.apkSha256 == report.summary.apkSha256) {
                        report.copy(
                            summary = report.summary.copy(
                                vtMalicious = prevSummary.vtMalicious,
                                vtTotal = prevSummary.vtTotal
                            )
                        )
                    } else report
                }
                val cachedCves = withContext(Dispatchers.IO) { cveRepo.getCachedForPackage(packageName) }
                val withCves = mergedReport.copy(
                    summary = mergedReport.summary.copy(cveCount = cachedCves.size),
                    cveFindings = cachedCves
                )
                // Keep summary synced back to main list
                _uiState.update { state ->
                    val updatedList = state.apps.map {
                        if (it.packageName == packageName) withCves.summary else it
                    }
                    state.copy(
                        apps = updatedList,
                        detailReport = withCves,
                        isLoadingDetail = false
                    )
                }
                val latest = _uiState.value.apps
                withContext(Dispatchers.IO) { saveScanCache(latest) }
                refreshRecommendedActions()
                val vtKey = prefs.getVtApiKey()
                if (withCves.vtResult == null && !vtKey.isNullOrBlank() && !withCves.summary.apkSha256.isNullOrBlank()) {
                    queryVirusTotalForCurrentDetail(withCves.summary.apkSha256)
                }
                if (cachedCves.isEmpty()) {
                    checkCvesForCurrentDetail(forceRefresh = false)
                }
            } else {
                _uiState.update { it.copy(isLoadingDetail = false, toastMessage = "Unable to inspect $packageName") }
            }
        }
    }

    fun ensureDefaultDetailLoaded() {
        val state = _uiState.value
        if (state.detailReport == null && !state.isLoadingDetail) {
            val targetPkg = state.selectedPackageName
                ?: state.apps.firstOrNull { !it.isSystemApp }?.packageName
                ?: state.apps.firstOrNull()?.packageName
            if (targetPkg != null) {
                openAppDetails(targetPkg)
            }
        }
    }

    fun openExternalApk(uri: Uri) {
        _uiState.update { it.copy(isLoadingDetail = true) }
        viewModelScope.launch {
            val report = analyzer.analyzeApkUri(uri)
            if (report != null) {
                _uiState.update {
                    it.copy(
                        detailReport = report,
                        selectedPackageName = report.summary.packageName,
                        isLoadingDetail = false
                    )
                }
                val vtKey = prefs.getVtApiKey()
                if (!vtKey.isNullOrBlank() && !report.summary.apkSha256.isNullOrBlank()) {
                    queryVirusTotalForCurrentDetail(report.summary.apkSha256)
                }
            } else {
                _uiState.update {
                    it.copy(
                        isLoadingDetail = false,
                        toastMessage = "Selected file is not a valid APK"
                    )
                }
            }
        }
    }

    fun queryVirusTotalForCurrentDetail(overrideHash: String? = null) {
        val current = _uiState.value.detailReport ?: return
        val targetPkg = current.summary.packageName
        val sha256 = overrideHash ?: current.summary.apkSha256 ?: return
        val key = prefs.getVtApiKey()
        if (key.isNullOrBlank()) {
            _uiState.update { it.copy(toastMessage = "Add a VirusTotal API key in Settings first") }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(isQueryingVt = true, vtProgressMessage = "Checking VirusTotal…") }
            val result = vtClient.lookupFileHash(key, sha256) { msg ->
                _uiState.update { it.copy(vtProgressMessage = msg) }
            }
            if (result.queried) prefs.incrementVtUsage()
            applyVtResult(targetPkg, sha256, result)
        }
    }

    fun uploadCurrentApkToVt() {
        val current = _uiState.value.detailReport ?: return
        val targetPkg = current.summary.packageName
        val sha256 = current.summary.apkSha256 ?: return
        val key = prefs.getVtApiKey()
        if (key.isNullOrBlank()) {
            _uiState.update { it.copy(toastMessage = "Add a VirusTotal API key in Settings first") }
            return
        }
        val apkFile = File(current.summary.sourceDir)
        viewModelScope.launch {
            _uiState.update { it.copy(isQueryingVt = true, vtProgressMessage = "Preparing APK upload…") }
            val result = vtClient.uploadAndAnalyzeFile(key, apkFile, sha256) { msg ->
                _uiState.update { it.copy(vtProgressMessage = msg) }
            }
            if (result.queried) prefs.incrementVtUsage()
            applyVtResult(targetPkg, sha256, result)
        }
    }

    private fun applyVtResult(
        targetPackageName: String,
        targetSha256: String,
        result: com.appshield.scanner.model.VtScanResult
    ) {
        if (result.found && result.totalEngines > 0 && targetSha256.isNotBlank()) {
            viewModelScope.launch(Dispatchers.IO) { saveVtReportCache(targetSha256, result) }
        }
        _uiState.update { state ->
            val hasValidVerdict = result.found && result.totalEngines > 0
            val updatedDetail = state.detailReport?.let { d ->
                if (d.summary.packageName == targetPackageName &&
                    (targetSha256.isBlank() || d.summary.apkSha256 == targetSha256)
                ) {
                    val updatedSummary = if (hasValidVerdict) {
                        d.summary.copy(
                            vtMalicious = result.malicious + result.suspicious,
                            vtTotal = result.totalEngines
                        )
                    } else d.summary
                    d.copy(summary = updatedSummary, vtResult = result)
                } else d
            }
            val updatedApps = if (hasValidVerdict) {
                state.apps.map { item ->
                    val shaMatches = targetSha256.isNotBlank() && item.apkSha256 == targetSha256
                    if (item.packageName == targetPackageName || shaMatches) {
                        item.copy(
                            vtMalicious = result.malicious + result.suspicious,
                            vtTotal = result.totalEngines,
                            apkSha256 = item.apkSha256 ?: targetSha256.ifBlank { null },
                            isScanned = true
                        )
                    } else item
                }
            } else state.apps
            state.copy(
                detailReport = updatedDetail,
                apps = updatedApps,
                isQueryingVt = false,
                vtProgressMessage = null,
                vtMinuteUsed = vtClient.rateLimiter.callsInCurrentMinute(),
                prefs = prefs.snapshot()
            )
        }
        val latest = _uiState.value.apps
        viewModelScope.launch(Dispatchers.IO) { saveScanCache(latest) }
        refreshRecommendedActions()
    }

    fun saveVtApiKey(rawKey: String) {
        val trimmed = rawKey.filterNot { it.isWhitespace() }
        val isHexKey = trimmed.length == 64 && trimmed.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        if (trimmed.isNotEmpty() && !isHexKey) {
            _uiState.update {
                it.copy(vtStatusMessage = "Invalid key format: VirusTotal keys are 64 hex characters (0-9, a-f).")
            }
            return
        }
        prefs.saveVtApiKey(trimmed)
        _uiState.update {
            it.copy(
                prefs = prefs.snapshot(),
                vtStatusMessage = if (trimmed.isNotEmpty()) {
                    "API key encrypted & saved · Checking quota…"
                } else {
                    "API key cleared"
                }
            )
        }
        if (trimmed.isNotEmpty()) testVtApiKey(trimmed)
    }

    fun testVtApiKey(candidateKey: String) {
        val keyToTest = candidateKey.filterNot { it.isWhitespace() }.ifBlank { prefs.getVtApiKey().orEmpty() }
        viewModelScope.launch {
            _uiState.update { it.copy(isTestingVtKey = true, vtStatusMessage = "Checking VirusTotal quotas…") }
            val status = vtClient.testApiKey(keyToTest)
            if (status.hourlyUsed != null) prefs.vtHourlyUsed = status.hourlyUsed
            if (status.hourlyLimit != null && status.hourlyLimit > 0) prefs.vtHourlyLimit = status.hourlyLimit
            if (status.dailyUsed != null) prefs.vtDailyUsed = status.dailyUsed
            if (status.dailyLimit != null && status.dailyLimit > 0) prefs.vtDailyLimit = status.dailyLimit
            if (status.monthlyUsed != null) prefs.vtMonthlyUsed = status.monthlyUsed
            if (status.monthlyLimit != null && status.monthlyLimit > 0) prefs.vtMonthlyLimit = status.monthlyLimit
            _uiState.update {
                it.copy(
                    isTestingVtKey = false,
                    vtStatusMessage = status.message,
                    vtMinuteUsed = vtClient.rateLimiter.callsInCurrentMinute(),
                    prefs = prefs.snapshot()
                )
            }
        }
    }

    fun getSavedVtKeyRaw(): String {
        val raw = prefs.getVtApiKey().orEmpty()
        val isHexKey = raw.length == 64 && raw.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        return if (isHexKey) raw else ""
    }

    fun setAutoScanNewInstalls(enabled: Boolean) {
        prefs.autoScanNewInstalls = enabled
        _uiState.update { it.copy(prefs = prefs.snapshot()) }
    }

    fun setIncludeSystemPackages(enabled: Boolean) {
        prefs.includeSystemPackages = enabled
        _uiState.update { it.copy(prefs = prefs.snapshot()) }
    }

    fun setAutoSyncExodus(enabled: Boolean) {
        prefs.autoSyncExodus = enabled
        _uiState.update { it.copy(prefs = prefs.snapshot()) }
    }

    fun setAutoSyncCves(enabled: Boolean) {
        prefs.autoSyncCves = enabled
        _uiState.update { it.copy(prefs = prefs.snapshot()) }
    }

    fun setAutoAuditIpc(enabled: Boolean) {
        prefs.autoAuditIpc = enabled
        _uiState.update { it.copy(prefs = prefs.snapshot()) }
        if (enabled) {
            syncLocalIpcAndPillData(_uiState.value.apps)
            refreshRecommendedActions()
        }
    }

    fun setNotificationsEnabled(enabled: Boolean) {
        prefs.notificationsEnabled = enabled
        _uiState.update { it.copy(prefs = prefs.snapshot()) }
    }

    fun checkCvesForCurrentDetail(forceRefresh: Boolean = true) {
        val current = _uiState.value.detailReport ?: return
        val pkg = current.summary.packageName
        viewModelScope.launch {
            _uiState.update { it.copy(isCheckingDetailCves = true) }
            val findings = cveRepo.checkAppCves(current.summary, forceRefresh = forceRefresh)
            _uiState.update { state ->
                val updatedDetail = state.detailReport?.let { d ->
                    if (d.summary.packageName == pkg) {
                        d.copy(
                            summary = d.summary.copy(cveCount = findings.size),
                            cveFindings = findings
                        )
                    } else d
                }
                val updatedApps = state.apps.map {
                    if (it.packageName == pkg) it.copy(cveCount = findings.size) else it
                }
                state.copy(
                    detailReport = updatedDetail,
                    apps = updatedApps,
                    isCheckingDetailCves = false,
                    prefs = prefs.snapshot().copy(cveTotalCount = cveRepo.totalCachedCves())
                )
            }
            prefs.cveTotalCount = cveRepo.totalCachedCves()
            val latest = _uiState.value.apps
            withContext(Dispatchers.IO) { saveScanCache(latest) }
        }
    }

    fun syncCveDatabase() {
        val currentApps = _uiState.value.apps
        if (currentApps.isEmpty() || _uiState.value.isSyncingCves) return
        viewModelScope.launch {
            syncCveDatabaseInternal(currentApps, silent = false)
        }
    }

    private suspend fun syncCveDatabaseInternal(apps: List<AppSummary>, silent: Boolean) {
        if (!silent) {
            _uiState.update { it.copy(isSyncingCves = true, cveStatusMessage = "Syncing OSV.dev & NVD NIST…") }
        } else {
            _uiState.update { it.copy(isSyncingCves = true) }
        }
        val prevTotal = prefs.cveTotalCount
        val result = cveRepo.syncCvesForApps(apps)
        result.onSuccess { total ->
            prefs.cveTotalCount = total
            prefs.cveLastSyncedEpochMs = System.currentTimeMillis()
            if (total > prevTotal) {
                NotificationHelper.notifyRisk(
                    context = app,
                    enabledInApp = prefs.notificationsEnabled,
                    level = NotificationHelper.AlertLevel.HIGH,
                    notificationId = 9002,
                    pkgName = null,
                    title = "New CVE Matches Found",
                    body = "${total - prevTotal} new CVE advisory match(es) detected via OSV.dev & NVD."
                )
            }
            _uiState.update { state ->
                val merged = state.apps.map { a ->
                    a.copy(cveCount = maxOf(a.cveCount, cveRepo.getCachedForPackage(a.packageName).size))
                }
                state.copy(
                    isSyncingCves = false,
                    apps = merged,
                    cveStatusMessage = "Synced · $total CVE match(es) cached",
                    prefs = prefs.snapshot()
                )
            }
            val snap = _uiState.value.apps
            withContext(Dispatchers.IO) { saveScanCache(snap) }
        }.onFailure { err ->
            _uiState.update {
                it.copy(
                    isSyncingCves = false,
                    cveStatusMessage = if (silent) null else "CVE sync failed: ${err.localizedMessage ?: "offline"}"
                )
            }
        }
    }

    fun updateExodusTrackers() {
        viewModelScope.launch {
            _uiState.update { it.copy(isUpdatingExodus = true, exodusStatusMessage = "Downloading signatures...") }
            val result = trackerRepo.updateFromExodus()
            result.onSuccess { count ->
                prefs.exodusTrackerCount = count
                prefs.exodusLastUpdatedEpochMs = System.currentTimeMillis()
                _uiState.update {
                    it.copy(
                        isUpdatingExodus = false,
                        exodusStatusMessage = "Updated to $count tracker signatures",
                        prefs = prefs.snapshot()
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isUpdatingExodus = false,
                        exodusStatusMessage = "Update failed: ${err.localizedMessage ?: "offline"}"
                    )
                }
            }
        }
    }

    fun launchApp(packageName: String) {
        val ok = analyzer.launchApp(packageName)
        if (!ok) {
            _uiState.update { it.copy(toastMessage = "No launchable activity found for this app") }
        }
    }

    fun launchComponent(packageName: String, className: String) {
        val ok = analyzer.launchComponent(packageName, className)
        if (!ok) {
            _uiState.update { it.copy(toastMessage = "Unable to launch exported component") }
        }
    }

    fun runQuickSecurityAudit() {
        _uiState.update { it.copy(showAuditSheet = true, isRunningAudit = true) }
        viewModelScope.launch {
            val items = analyzer.runDeviceSecurityAudit(_uiState.value.apps)
            val flags = analyzer.collectAppSecurityFlags(_uiState.value.apps)
            val actions = ActionAdvisor.getAggregatedActions(flags)
            _uiState.update { it.copy(auditItems = items, recommendedActions = actions, isRunningAudit = false) }
        }
    }

    fun closeSecurityAudit() {
        _uiState.update { it.copy(showAuditSheet = false) }
    }

    fun requestUninstall(packageName: String) {
        if (!analyzer.requestUninstall(packageName)) {
            _uiState.update { it.copy(toastMessage = "Unable to open system uninstaller") }
        }
    }

    fun openSystemAppInfo(packageName: String) {
        if (!analyzer.openSystemAppInfo(packageName)) {
            _uiState.update { it.copy(toastMessage = "Unable to open App Info settings") }
        }
    }

    fun shareApk(summary: AppSummary) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val src = File(summary.sourceDir)
                val shareDir = File(app.cacheDir, "shared_apks").apply {
                    mkdirs()
                    listFiles()?.forEach { runCatching { it.delete() } }
                }
                val dest = File(shareDir, "${summary.packageName}.apk")
                FileInputStream(src).use { input ->
                    FileOutputStream(dest).use { output -> input.copyTo(output) }
                }
                val uri = FileProvider.getUriForFile(app, "${app.packageName}.fileprovider", dest)
                val shareIntent = Intent(Intent.ACTION_SEND).apply {
                    type = "application/vnd.android.package-archive"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                app.startActivity(Intent.createChooser(shareIntent, "Share ${summary.appName} APK").apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                })
            }.onFailure {
                _uiState.update { it.copy(toastMessage = "Could not export APK file") }
            }
        }
    }

    fun clearToast() {
        _uiState.update { it.copy(toastMessage = null) }
    }
}

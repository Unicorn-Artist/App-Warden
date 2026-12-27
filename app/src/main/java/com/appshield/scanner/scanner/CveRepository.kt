package com.appshield.scanner.scanner

import android.content.Context
import com.appshield.scanner.BuildConfig
import com.appshield.scanner.model.AppSummary
import com.appshield.scanner.model.CveFinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URLEncoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

/**
 * Queries real public CVE databases per official API specs with strict installed-version
 * filtering, version-keyed disk caching (schema v3), and 24h auto-sync:
 * - OSV.dev: POST https://api.osv.dev/v1/query with exact installed "version".
 *   Note: OSV's "Android" ecosystem tracks AOSP source paths (e.g. platform/frameworks/base)
 *   rather than Play Store APK package IDs, so user apps normally return 0 hits (no false positives).
 * - NVD NIST v2.0: GET https://services.nvd.nist.gov/rest/json/cves/2.0
 *   Uses official virtualMatchString + versionStart/versionEnd (including) for known CPEs,
 *   paced at >= 6.2s per request to comply with NVD's anonymous 5 req / 30s rate limit.
 *   All results are also verified locally against CPE product, OS, and version bounds.
 */
class CveRepository(private val context: Context) {

    private val client = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .dns(PreferIpv6Dns)
        .build()

    private val cacheFile: File
        get() = File(context.filesDir, "cve_cache.json")

    private data class CachedCveEntry(
        val versionName: String,
        val items: List<CveFinding>
    )

    @Volatile
    private var memoryCache: HashMap<String, CachedCveEntry> = HashMap()

    @Volatile
    private var loaded = false

    private val nvdMutex = Mutex()

    @Volatile
    private var lastNvdCallMs = 0L

    private suspend fun awaitNvdSlot() {
        nvdMutex.withLock {
            val now = System.currentTimeMillis()
            val waitMs = NVD_MIN_INTERVAL_MS - (now - lastNvdCallMs)
            if (waitMs > 0L) delay(waitMs)
            lastNvdCallMs = System.currentTimeMillis()
        }
    }

    private fun ensureLoaded() {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            val map = HashMap<String, CachedCveEntry>()
            runCatching {
                if (cacheFile.exists()) {
                    val root = JSONObject(cacheFile.readText(Charsets.UTF_8))
                    // Automatically ignore legacy v1 cache that lacked version filtering
                    if (root.optInt("schema", 1) == CACHE_SCHEMA_VERSION) {
                        val entries = root.optJSONObject("entries")
                        if (entries != null) {
                            val keys = entries.keys()
                            while (keys.hasNext()) {
                                val pkg = keys.next()
                                val entryObj = entries.optJSONObject(pkg) ?: continue
                                val ver = entryObj.optString("ver", "")
                                val arr = entryObj.optJSONArray("items") ?: continue
                                val list = ArrayList<CveFinding>(arr.length())
                                for (i in 0 until arr.length()) {
                                    val o = arr.getJSONObject(i)
                                    list.add(
                                        CveFinding(
                                            id = o.optString("id"),
                                            source = o.optString("src", "OSV.dev"),
                                            severity = o.optString("sev", "MEDIUM"),
                                            summary = o.optString("sum"),
                                            url = o.optString("url")
                                        )
                                    )
                                }
                                map[pkg] = CachedCveEntry(versionName = ver, items = list)
                            }
                        }
                    }
                }
            }
            memoryCache = map
            loaded = true
        }
    }

    private fun persist() {
        runCatching {
            val entriesObj = JSONObject()
            val snapshot = synchronized(this) { HashMap(memoryCache) }
            for ((pkg, entry) in snapshot) {
                val arr = JSONArray()
                entry.items.forEach { f ->
                    arr.put(
                        JSONObject().apply {
                            put("id", f.id)
                            put("src", f.source)
                            put("sev", f.severity)
                            put("sum", f.summary)
                            put("url", f.url)
                        }
                    )
                }
                entriesObj.put(
                    pkg,
                    JSONObject().apply {
                        put("ver", entry.versionName)
                        put("items", arr)
                    }
                )
            }
            val root = JSONObject().apply {
                put("schema", CACHE_SCHEMA_VERSION)
                put("entries", entriesObj)
            }
            val tmp = File(cacheFile.parentFile, "${cacheFile.name}.tmp")
            tmp.writeText(root.toString(), Charsets.UTF_8)
            if (!tmp.renameTo(cacheFile)) {
                cacheFile.writeText(root.toString(), Charsets.UTF_8)
                runCatching { tmp.delete() }
            }
        }
    }

    /**
     * Returns cached CVEs only if they match the currently installed versionName.
     * Pass null to retrieve the entry regardless of version (e.g. aggregate count).
     */
    fun getCachedForPackage(packageName: String, currentVersionName: String? = null): List<CveFinding> {
        ensureLoaded()
        return synchronized(this) {
            val entry = memoryCache[packageName] ?: return@synchronized emptyList()
            if (currentVersionName != null && entry.versionName != normalizeVersion(currentVersionName)) {
                emptyList()
            } else {
                entry.items
            }
        }
    }

    fun totalCachedCves(): Int {
        ensureLoaded()
        return synchronized(this) { memoryCache.values.sumOf { it.items.size } }
    }

    fun clearCache() {
        synchronized(this) {
            memoryCache.clear()
            loaded = true
        }
        runCatching { if (cacheFile.exists()) cacheFile.delete() }
    }

    /**
     * Query OSV.dev + NVD NIST for a single app's currently installed version and cache it.
     */
    suspend fun checkAppCves(app: AppSummary, forceRefresh: Boolean = false): List<CveFinding> =
        withContext(Dispatchers.IO) {
            ensureLoaded()
            val normVer = normalizeVersion(app.versionName)
            if (!forceRefresh) {
                val existing = synchronized(this@CveRepository) { memoryCache[app.packageName] }
                if (existing != null && existing.versionName == normVer) {
                    return@withContext existing.items
                }
            }

            if (normVer.isEmpty()) {
                synchronized(this@CveRepository) {
                    memoryCache[app.packageName] = CachedCveEntry("", emptyList())
                }
                persist()
                return@withContext emptyList()
            }

            val combined = LinkedHashMap<String, CveFinding>()

            // 1. OSV.dev exact package + installed version query
            queryOsv(app.packageName, normVer).forEach { combined.putIfAbsent(it.id, it) }

            // 2. NVD NIST recent-window query with strict CPE product, OS & version-range filtering
            val target = buildNvdTarget(app)
            if (target != null) {
                queryNvd(target, normVer).forEach { combined.putIfAbsent(it.id, it) }
            }

            val list = combined.values.take(10).toList()
            synchronized(this@CveRepository) {
                memoryCache[app.packageName] = CachedCveEntry(versionName = normVer, items = list)
            }
            persist()
            list
        }

    /**
     * Fast parallel OSV.dev + paced NVD sync with strict version matching and one atomic write.
     */
    suspend fun syncCvesForApps(apps: List<AppSummary>): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            ensureLoaded()
            val prioritized = apps
                .filter { !it.isSystemApp || it.packageName in HIGH_PROFILE_SYSTEM_PACKAGES }
                .take(12)

            // 1. Query OSV.dev in parallel using each app's exact installed version
            val osvSem = Semaphore(4)
            val osvMap = coroutineScope {
                prioritized.map { app ->
                    async {
                        val normVer = normalizeVersion(app.versionName)
                        val hits = if (normVer.isNotEmpty()) {
                            osvSem.withPermit { queryOsv(app.packageName, normVer) }
                        } else emptyList()
                        app.packageName to hits
                    }
                }.awaitAll().toMap()
            }

            // 2. Query NVD respecting the official 5 req / 30s anonymous rate limit (max 4 targets per sync)
            val nvdTargets = prioritized
                .mapNotNull { app ->
                    val normVer = normalizeVersion(app.versionName)
                    val target = if (normVer.isNotEmpty()) buildNvdTarget(app) else null
                    if (target != null) Triple(app.packageName, target, normVer) else null
                }
                .take(4)
            val nvdMap = HashMap<String, List<CveFinding>>()
            for (triple in nvdTargets) {
                nvdMap[triple.first] = queryNvd(triple.second, triple.third)
            }

            // 3. Merge into version-keyed cache and persist ONCE atomically
            synchronized(this@CveRepository) {
                for (app in prioritized) {
                    val normVer = normalizeVersion(app.versionName)
                    val combined = LinkedHashMap<String, CveFinding>()
                    osvMap[app.packageName].orEmpty().forEach { combined.putIfAbsent(it.id, it) }
                    nvdMap[app.packageName].orEmpty().forEach { combined.putIfAbsent(it.id, it) }
                    memoryCache[app.packageName] = CachedCveEntry(
                        versionName = normVer,
                        items = combined.values.take(10).toList()
                    )
                }
            }
            persist()
            totalCachedCves()
        }
    }

    private data class NvdTarget(
        val virtualMatchCpe: String?,
        val keyword: String,
        val productTokens: Set<String>
    )

    private fun buildNvdTarget(app: AppSummary): NvdTarget? {
        val pkg = app.packageName.lowercase(Locale.US)
        if (pkg == context.packageName) return null
        val segments = pkg.split('.').filter { it.length >= 4 && it !in GENERIC_SEGMENTS }
        return when {
            pkg.contains("webview") -> NvdTarget("cpe:2.3:a:google:chrome", "android webview", setOf("webview", "chrome"))
            pkg.contains("chrome") -> NvdTarget("cpe:2.3:a:google:chrome", "google chrome android", setOf("chrome"))
            pkg.contains("outlook") -> NvdTarget("cpe:2.3:a:microsoft:outlook:*:*:*:*:*:android", "microsoft outlook android", setOf("outlook"))
            pkg.contains("brave") -> NvdTarget("cpe:2.3:a:brave:brave:*:*:*:*:*:android", "brave browser android", setOf("brave"))
            pkg.contains("youtube") -> NvdTarget(null, "youtube android", setOf("youtube"))
            pkg.contains("gms") -> NvdTarget(null, "google play services", setOf("play_services", "gms"))
            segments.size >= 2 -> {
                val product = segments.last()
                NvdTarget(null, "${segments[0]} $product android", setOf(product))
            }
            segments.size == 1 && !app.isSystemApp -> {
                val product = segments[0]
                NvdTarget(null, "$product android", setOf(product))
            }
            else -> null
        }
    }

    private fun queryOsv(packageName: String, installedVersion: String): List<CveFinding> = runCatching {
        val payload = JSONObject().apply {
            put("version", installedVersion)
            put("package", JSONObject().apply {
                put("name", packageName)
                put("ecosystem", "Android")
            })
        }.toString()
        val req = Request.Builder()
            .url("https://api.osv.dev/v1/query")
            .post(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
            .build()
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) return emptyList()
            val body = resp.body?.string().orEmpty()
            val vulns = JSONObject(body).optJSONArray("vulns") ?: return emptyList()
            val out = ArrayList<CveFinding>()
            for (i in 0 until minOf(vulns.length(), 8)) {
                val v = vulns.getJSONObject(i)
                val id = v.optString("id")
                if (id.isBlank()) continue
                val summary = v.optString("summary")
                    .ifBlank { v.optString("details").take(140) }
                    .ifBlank { "Advisory reported in OSV.dev for v$installedVersion" }
                val sev = v.optJSONObject("database_specific")?.optString("severity")
                    ?.takeIf { it.isNotBlank() }
                    ?.uppercase(Locale.US)
                    ?: "MEDIUM"
                out.add(
                    CveFinding(
                        id = id,
                        source = "OSV.dev",
                        severity = sev,
                        summary = summary.take(180),
                        url = "https://osv.dev/vulnerability/$id"
                    )
                )
            }
            out
        }
    }.getOrDefault(emptyList())

    private suspend fun queryNvd(target: NvdTarget, installedVersion: String): List<CveFinding> {
        awaitNvdSlot()
        return runCatching {
            val url = if (!target.virtualMatchCpe.isNullOrBlank()) {
                // Official NVD v2.0 exact version-range query (no 120-day limit, no wildcard * noise)
                val vms = URLEncoder.encode(target.virtualMatchCpe, "UTF-8")
                val ver = URLEncoder.encode(installedVersion, "UTF-8")
                "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=$vms&versionStart=$ver&versionStartType=including&versionEnd=$ver&versionEndType=including&noRejected&resultsPerPage=20"
            } else {
                // Fallback keyword search limited to recent 115-day window (within NVD v2.0 120-day max)
                val enc = URLEncoder.encode(target.keyword, "UTF-8")
                val nowMs = System.currentTimeMillis()
                val startMs = nowMs - 115L * 24L * 60L * 60L * 1000L
                val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
                    timeZone = TimeZone.getTimeZone("UTC")
                }
                val pubStart = URLEncoder.encode(fmt.format(Date(startMs)), "UTF-8")
                val pubEnd = URLEncoder.encode(fmt.format(Date(nowMs)), "UTF-8")
                "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$enc&pubStartDate=$pubStart&pubEndDate=$pubEnd&noRejected&resultsPerPage=20"
            }
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "AppWarden-Android/${BuildConfig.VERSION_NAME}")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return emptyList()
                val body = resp.body?.string().orEmpty()
                val arr = JSONObject(body).optJSONArray("vulnerabilities") ?: return emptyList()
                val out = ArrayList<CveFinding>()
                for (i in 0 until arr.length()) {
                    val cve = arr.getJSONObject(i).optJSONObject("cve") ?: continue
                    val id = cve.optString("id")
                    if (id.isBlank()) continue
                    // Strictly keep ONLY CVEs whose CPE configuration marks this installed version vulnerable
                    if (!isCveAffectingVersion(cve, target.productTokens, installedVersion)) continue

                    val descs = cve.optJSONArray("descriptions")
                    var desc = "CVE affecting installed version v$installedVersion."
                    if (descs != null) {
                        for (j in 0 until descs.length()) {
                            val d = descs.getJSONObject(j)
                            if (d.optString("lang") == "en") {
                                desc = d.optString("value", desc)
                                break
                            }
                        }
                    }
                    val metrics = cve.optJSONObject("metrics")
                    val sev = metrics?.optJSONArray("cvssMetricV31")?.optJSONObject(0)
                        ?.optJSONObject("cvssData")?.optString("baseSeverity")
                        ?.takeIf { it.isNotBlank() }
                        ?: metrics?.optJSONArray("cvssMetricV30")?.optJSONObject(0)
                            ?.optJSONObject("cvssData")?.optString("baseSeverity")
                            ?.takeIf { it.isNotBlank() }
                        ?: "MEDIUM"
                    out.add(
                        CveFinding(
                            id = id,
                            source = "NVD",
                            severity = sev.uppercase(Locale.US),
                            summary = desc.take(180),
                            url = "https://nvd.nist.gov/vuln/detail/$id"
                        )
                    )
                    if (out.size >= 8) break
                }
                out
            }
        }.getOrDefault(emptyList())
    }

    /**
     * Checks NVD v2.0 configurations[].nodes[].cpeMatch[] strictly so only CVEs
     * whose vulnerable product + Android platform + version range match the currently
     * installed version are reported.
     */
    private fun isCveAffectingVersion(
        cve: JSONObject,
        productTokens: Set<String>,
        installedVersion: String
    ): Boolean {
        val configs = cve.optJSONArray("configurations") ?: return false
        for (cIdx in 0 until configs.length()) {
            val nodes = configs.optJSONObject(cIdx)?.optJSONArray("nodes") ?: continue
            var nodeHasNonAndroidOs = false
            var nodeHasAndroidOs = false
            val appMatches = ArrayList<JSONObject>()

            for (nIdx in 0 until nodes.length()) {
                val cpeMatches = nodes.optJSONObject(nIdx)?.optJSONArray("cpeMatch") ?: continue
                for (mIdx in 0 until cpeMatches.length()) {
                    val m = cpeMatches.optJSONObject(mIdx) ?: continue
                    val criteria = m.optString("criteria", "").lowercase(Locale.US)
                    val parts = criteria.split(':')
                    if (parts.size < 6) continue
                    val partType = parts[2] // 'a' = app, 'o' = os, 'h' = hardware
                    val product = parts[4]
                    if (partType == "o") {
                        if (product.contains("android")) nodeHasAndroidOs = true
                        else if (product != "*" && product != "-") nodeHasNonAndroidOs = true
                    } else if (partType == "a" && m.optBoolean("vulnerable", false)) {
                        val prodParts = product.split('_', '-')
                        if (product in productTokens || prodParts.any { it in productTokens }) {
                            appMatches.add(m)
                        }
                    }
                }
            }

            // If this configuration restricts to another OS (e.g. Windows/iOS/macOS only), skip it
            if (nodeHasNonAndroidOs && !nodeHasAndroidOs) continue

            for (m in appMatches) {
                if (isCpeVersionMatch(m, installedVersion)) return true
            }
        }
        return false
    }

    private fun isCpeVersionMatch(cpeMatch: JSONObject, installedVersion: String): Boolean {
        val criteria = cpeMatch.optString("criteria", "")
        val parts = criteria.split(':')
        val exactVer = if (parts.size > 5) parts[5] else "*"

        val startInc = cpeMatch.optString("versionStartIncluding").takeIf { it.isNotBlank() }
        val startExc = cpeMatch.optString("versionStartExcluding").takeIf { it.isNotBlank() }
        val endInc = cpeMatch.optString("versionEndIncluding").takeIf { it.isNotBlank() }
        val endExc = cpeMatch.optString("versionEndExcluding").takeIf { it.isNotBlank() }
        val hasRange = startInc != null || startExc != null || endInc != null || endExc != null

        if (!hasRange) {
            // Never blindly match wildcard "*" / "-" (avoids flagging patched versions)
            if (exactVer.isBlank() || exactVer == "*" || exactVer == "-") return false
            val normExact = normalizeVersion(exactVer)
            return normExact.isNotEmpty() && compareVersions(installedVersion, normExact) == 0
        }

        if (startInc != null) {
            val s = normalizeVersion(startInc)
            if (s.isNotEmpty() && compareVersions(installedVersion, s) < 0) return false
        }
        if (startExc != null) {
            val s = normalizeVersion(startExc)
            if (s.isNotEmpty() && compareVersions(installedVersion, s) <= 0) return false
        }
        if (endInc != null) {
            val e = normalizeVersion(endInc)
            if (e.isNotEmpty() && compareVersions(installedVersion, e) > 0) return false
        }
        if (endExc != null) {
            val e = normalizeVersion(endExc)
            if (e.isNotEmpty() && compareVersions(installedVersion, e) >= 0) return false
        }
        return true
    }

    internal fun normalizeVersion(raw: String): String {
        if (raw.isBlank() || raw == "—") return ""
        val match = VERSION_REGEX.find(raw) ?: return ""
        return match.value
    }

    internal fun compareVersions(a: String, b: String): Int {
        val pa = a.split('.').map { it.toLongOrNull() ?: 0L }
        val pb = b.split('.').map { it.toLongOrNull() ?: 0L }
        val len = maxOf(pa.size, pb.size)
        for (i in 0 until len) {
            val va = if (i < pa.size) pa[i] else 0L
            val vb = if (i < pb.size) pb[i] else 0L
            if (va != vb) return va.compareTo(vb)
        }
        return 0
    }

    companion object {
        private const val CACHE_SCHEMA_VERSION = 3
        private const val NVD_MIN_INTERVAL_MS = 6_200L
        private val VERSION_REGEX = Regex("""\d+(?:\.\d+)*""")

        private val GENERIC_SEGMENTS = setOf(
            "android", "google", "apps", "internal", "providers", "systemui",
            "overlay", "theme", "config", "settings", "service", "services",
            "launcher", "core", "common", "base", "data", "util", "test"
        )
        private val HIGH_PROFILE_SYSTEM_PACKAGES = setOf(
            "com.google.android.webview",
            "com.android.chrome",
            "com.google.android.gms",
            "com.google.android.youtube"
        )
    }
}

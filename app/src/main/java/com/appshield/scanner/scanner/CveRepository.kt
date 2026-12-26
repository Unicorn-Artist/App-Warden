package com.appshield.scanner.scanner

import android.content.Context
import com.appshield.scanner.model.AppSummary
import com.appshield.scanner.model.CveFinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Semaphore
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
import java.util.concurrent.TimeUnit

/**
 * Queries real public CVE databases with disk caching and 24h auto-sync:
 * - OSV.dev: POST https://api.osv.dev/v1/query
 * - NVD NIST v2.0: GET https://services.nvd.nist.gov/rest/json/cves/2.0
 */
class CveRepository(private val context: Context) {

    private val client = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .dns(PreferIpv6Dns)
        .build()

    private val cacheFile: File
        get() = File(context.filesDir, "cve_cache.json")

    @Volatile
    private var memoryCache: HashMap<String, List<CveFinding>> = HashMap()

    @Volatile
    private var loaded = false

    private fun ensureLoaded() {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            val map = HashMap<String, List<CveFinding>>()
            runCatching {
                if (cacheFile.exists()) {
                    val root = JSONObject(cacheFile.readText(Charsets.UTF_8))
                    val keys = root.keys()
                    while (keys.hasNext()) {
                        val pkg = keys.next()
                        val arr = root.optJSONArray(pkg) ?: continue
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
                        map[pkg] = list
                    }
                }
            }
            memoryCache = map
            loaded = true
        }
    }

    private fun persist() {
        runCatching {
            val root = JSONObject()
            val snapshot = synchronized(this) { HashMap(memoryCache) }
            for ((pkg, list) in snapshot) {
                val arr = JSONArray()
                list.forEach { f ->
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
                root.put(pkg, arr)
            }
            val tmp = File(cacheFile.parentFile, "${cacheFile.name}.tmp")
            tmp.writeText(root.toString(), Charsets.UTF_8)
            if (!tmp.renameTo(cacheFile)) {
                cacheFile.writeText(root.toString(), Charsets.UTF_8)
                runCatching { tmp.delete() }
            }
        }
    }

    fun getCachedForPackage(packageName: String): List<CveFinding> {
        ensureLoaded()
        return synchronized(this) { memoryCache[packageName].orEmpty() }
    }

    fun totalCachedCves(): Int {
        ensureLoaded()
        return synchronized(this) { memoryCache.values.sumOf { it.size } }
    }

    fun clearCache() {
        synchronized(this) {
            memoryCache.clear()
            loaded = true
        }
        runCatching { if (cacheFile.exists()) cacheFile.delete() }
    }

    /**
     * Query OSV.dev + NVD NIST for a single app/package and cache the result.
     */
    suspend fun checkAppCves(app: AppSummary, forceRefresh: Boolean = false): List<CveFinding> =
        withContext(Dispatchers.IO) {
            ensureLoaded()
            if (!forceRefresh) {
                val existing = synchronized(this@CveRepository) { memoryCache[app.packageName] }
                if (existing != null) return@withContext existing
            }

            val combined = LinkedHashMap<String, CveFinding>()

            // 1. OSV.dev query (exact package identifier in Android / Maven ecosystem)
            queryOsv(app.packageName).forEach { combined.putIfAbsent(it.id, it) }

            // 2. NVD NIST keyword query (conservative: only distinctive non-generic package names/segments)
            val keyword = pickSearchKeyword(app)
            if (keyword != null) {
                queryNvd(keyword).forEach { combined.putIfAbsent(it.id, it) }
            }

            val list = combined.values.take(10).toList()
            synchronized(this@CveRepository) {
                memoryCache[app.packageName] = list
            }
            persist()
            list
        }

    /**
     * Fast parallel OSV.dev + paced NVD sync with a single atomic cache write at the end.
     */
    suspend fun syncCvesForApps(apps: List<AppSummary>): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            ensureLoaded()
            val prioritized = apps
                .filter { !it.isSystemApp || it.packageName in HIGH_PROFILE_SYSTEM_PACKAGES }
                .take(12)

            // 1. Query OSV.dev in parallel (fast, ~0.5-1.5s total)
            val osvSem = Semaphore(4)
            val osvMap = coroutineScope {
                prioritized.map { app ->
                    async {
                        app.packageName to osvSem.withPermit { queryOsv(app.packageName) }
                    }
                }.awaitAll().toMap()
            }

            // 2. Query NVD with tight timeouts & short pacing for distinctive packages (max 8)
            val nvdTargets = prioritized
                .mapNotNull { app -> pickSearchKeyword(app)?.let { kw -> app.packageName to kw } }
                .take(8)
            val nvdMap = HashMap<String, List<CveFinding>>()
            for ((idx, pair) in nvdTargets.withIndex()) {
                nvdMap[pair.first] = queryNvd(pair.second)
                if (idx < nvdTargets.lastIndex) delay(500L)
            }

            // 3. Merge into memory and persist ONCE atomically
            synchronized(this@CveRepository) {
                for (app in prioritized) {
                    val combined = LinkedHashMap<String, CveFinding>()
                    osvMap[app.packageName].orEmpty().forEach { combined.putIfAbsent(it.id, it) }
                    nvdMap[app.packageName].orEmpty().forEach { combined.putIfAbsent(it.id, it) }
                    memoryCache[app.packageName] = combined.values.take(10).toList()
                }
            }
            persist()
            totalCachedCves()
        }
    }

    private fun pickSearchKeyword(app: AppSummary): String? {
        val pkg = app.packageName.lowercase()
        // Avoid noisy single-word queries like "settings" or "phone" or our own package
        if (pkg == context.packageName) return null
        val segments = pkg.split('.').filter { it.length >= 4 && it !in GENERIC_SEGMENTS }
        return when {
            pkg.contains("webview") -> "android webview"
            pkg.contains("chrome") -> "google chrome android"
            pkg.contains("youtube") -> "youtube android"
            pkg.contains("gms") -> "google play services"
            segments.size >= 2 -> "${segments[0]} ${segments.last()} android"
            segments.size == 1 && !app.isSystemApp -> "${segments[0]} android"
            else -> null
        }
    }

    private fun queryOsv(packageName: String): List<CveFinding> = runCatching {
        val payload = JSONObject().apply {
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
                    .ifBlank { "Advisory reported in OSV.dev" }
                val sev = v.optJSONObject("database_specific")?.optString("severity")
                    ?.takeIf { it.isNotBlank() }
                    ?.uppercase()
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

    private fun queryNvd(keyword: String): List<CveFinding> = runCatching {
        val enc = URLEncoder.encode(keyword, "UTF-8")
        val url = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$enc&resultsPerPage=5"
        val req = Request.Builder()
            .url(url)
            .header("User-Agent", "AppWarden-Android/1.0")
            .get()
            .build()
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) return emptyList()
            val body = resp.body?.string().orEmpty()
            val arr = JSONObject(body).optJSONArray("vulnerabilities") ?: return emptyList()
            val out = ArrayList<CveFinding>()
            for (i in 0 until minOf(arr.length(), 5)) {
                val cve = arr.getJSONObject(i).optJSONObject("cve") ?: continue
                val id = cve.optString("id")
                if (id.isBlank()) continue
                val descs = cve.optJSONArray("descriptions")
                var desc = "CVE listed in NVD NIST database."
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
                        severity = sev.uppercase(),
                        summary = desc.take(180),
                        url = "https://nvd.nist.gov/vuln/detail/$id"
                    )
                )
            }
            out
        }
    }.getOrDefault(emptyList())

    companion object {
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

package com.appshield.scanner.scanner

import com.appshield.scanner.model.VtEngineResult
import com.appshield.scanner.model.VtQuotaStatus
import com.appshield.scanner.model.VtScanResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import org.json.JSONObject
import java.io.File
import java.net.Inet6Address
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit

/**
 * VirusTotal API v3 client modeled directly after rushiranpise/helper-for-morphe's VirusTotalScanner.
 *
 * Key details matched from helper-for-morphe:
 * - Quota endpoint: GET /api/v3/users/{apiKey}/overall_quotas (read-only, does NOT consume quota,
 *   returns hourly / daily / monthly buckets — avoids the 403/401 error from /users/{apiKey}).
 * - Error parser: extracts VirusTotal's own `error.message` (e.g. "HTTP 401: Wrong API key").
 * - Report lookup: GET /api/v3/files/{sha256} with automatic 429 rolling-60s window wait + retry
 *   and non-JSON transient response retries.
 * - Full upload + polling fallback: POST /files (<= 32 MB) or GET /files/upload_url + multipart POST
 *   (up to 650 MB), then poll GET /analyses/{id} until completed.
 * - Global 4 lookups/min RateLimiter shared across all consuming calls.
 */
/**
 * Shared OkHttp DNS resolver that tries IPv6 (AAAA) addresses before IPv4 (A).
 * Automatically falls back to IPv4 on IPv4-only networks while avoiding multi-second
 * stalls on dual-stack / IPv6-first networks where IPv4 routes time out.
 */
internal object PreferIpv6Dns : Dns {
    override fun lookup(hostname: String) =
        Dns.SYSTEM.lookup(hostname).sortedByDescending { it is Inet6Address }
}

class VirusTotalClient {

    private val client = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(90, TimeUnit.SECONDS)
        .dns(PreferIpv6Dns)
        .build()

    class RateLimiter(private val minGapMs: Long = MIN_CALL_GAP_MS) {
        private val lock = Any()
        private var lastCallAtMs = 0L
        private val callTimestamps = ArrayDeque<Long>()

        @Volatile
        var onCallRecorded: ((List<Long>) -> Unit)? = null

        fun restoreCallTimestamps(timestamps: Collection<Long>) {
            synchronized(lock) {
                val now = System.currentTimeMillis()
                val cutoff = now - 60_000L
                callTimestamps.clear()
                timestamps.filter { it in cutoff..now }.sorted().forEach { callTimestamps.addLast(it) }
                pruneLocked()
                callTimestamps.lastOrNull()?.let { lastCallAtMs = it }
            }
        }

        suspend fun awaitSlot() {
            while (true) {
                val waitMs: Long
                synchronized(lock) {
                    waitMs = lastCallAtMs + minGapMs - System.currentTimeMillis()
                    if (waitMs <= 0) {
                        lastCallAtMs = System.currentTimeMillis()
                        recordLocked()
                        return
                    }
                }
                delay(minOf(waitMs, 1000L))
            }
        }

        fun recordLookup() {
            synchronized(lock) {
                lastCallAtMs = System.currentTimeMillis()
                recordLocked()
            }
        }

        fun callsInCurrentMinute(): Int {
            synchronized(lock) {
                val minuteStart = System.currentTimeMillis() / 60_000L * 60_000L
                return callTimestamps.count { it >= minuteStart }
            }
        }

        fun callsInLastMinute(): Int {
            synchronized(lock) {
                pruneLocked()
                return callTimestamps.size
            }
        }

        fun millisUntilWindowClears(): Long {
            synchronized(lock) {
                val oldest = callTimestamps.firstOrNull() ?: return 0L
                return (oldest + 60_000L - System.currentTimeMillis()).coerceAtLeast(0L)
            }
        }

        suspend fun waitForWindowClear(onWait: ((Long) -> Unit)? = null) {
            while (true) {
                val remaining = millisUntilWindowClears()
                if (remaining <= 0L) {
                    delay(1000L)
                    return
                }
                onWait?.invoke((remaining / 1000L) + 1L)
                delay(1000L)
            }
        }

        private fun recordLocked() {
            callTimestamps.addLast(System.currentTimeMillis())
            pruneLocked()
            onCallRecorded?.invoke(callTimestamps.toList())
        }

        private fun pruneLocked() {
            val cutoff = System.currentTimeMillis() - 60_000L
            while (callTimestamps.isNotEmpty() && callTimestamps.first() < cutoff) {
                callTimestamps.removeFirst()
            }
        }
    }

    val rateLimiter = RateLimiter()

    /** Strip any whitespace/newlines accidental when pasting from mobile clipboard. */
    private fun sanitizeKey(raw: String): String = raw.filterNot { it.isWhitespace() }

    private fun isHexApiKey(key: String): Boolean =
        key.length == 64 && key.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    /**
     * Query VirusTotal's read-only overall_quotas endpoint (matches helper-for-morphe exactly).
     * Does NOT consume API quota.
     */
    suspend fun testApiKey(apiKey: String): VtQuotaStatus = withContext(Dispatchers.IO) {
        val cleanKey = sanitizeKey(apiKey)
        if (cleanKey.isBlank()) {
            return@withContext VtQuotaStatus(
                isValid = false,
                message = "No API key entered"
            )
        }
        if (!isHexApiKey(cleanKey)) {
            return@withContext VtQuotaStatus(
                isValid = false,
                message = "Invalid key format: VirusTotal keys are 64 hex characters (0-9, a-f)."
            )
        }

        runCatching {
            val req = Request.Builder()
                .url("$BASE_URL/users/$cleanKey/overall_quotas")
                .addHeader("x-apikey", cleanKey)
                .get()
                .build()

            client.newCall(req).execute().use { resp ->
                val body = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    return@withContext VtQuotaStatus(
                        isValid = false,
                        message = httpFailureReason(resp.code, body)
                    )
                }
                if (!isJsonObject(body)) {
                    return@withContext VtQuotaStatus(
                        isValid = false,
                        message = "Unexpected response from VirusTotal"
                    )
                }
                val data = JSONObject(body).optJSONObject("data")
                    ?: return@withContext VtQuotaStatus(
                        isValid = false,
                        message = "Unexpected quota format from VirusTotal"
                    )

                val h = data.optJSONObject("api_requests_hourly")?.optJSONObject("user")
                val d = data.optJSONObject("api_requests_daily")?.optJSONObject("user")
                val m = data.optJSONObject("api_requests_monthly")?.optJSONObject("user")

                val hUsed = h?.optInt("used", 0) ?: 0
                val hAllowed = h?.optInt("allowed", 0) ?: 0
                val dUsed = d?.optInt("used", 0) ?: 0
                val dAllowed = d?.optInt("allowed", 0) ?: 0
                val mUsed = m?.optInt("used", 0) ?: 0
                val mAllowed = m?.optInt("allowed", 0) ?: 0

                VtQuotaStatus(
                    isValid = true,
                    hourlyUsed = hUsed,
                    hourlyLimit = hAllowed,
                    dailyUsed = dUsed,
                    dailyLimit = dAllowed,
                    monthlyUsed = mUsed,
                    monthlyLimit = mAllowed,
                    message = "Verified · $dUsed / $dAllowed daily · $hUsed / $hAllowed hourly"
                )
            }
        }.getOrElse { err ->
            val reason = when (err) {
                is UnknownHostException -> "Cannot reach virustotal.com"
                is SocketTimeoutException -> "VirusTotal did not answer in time"
                else -> err.message ?: "Network error"
            }
            VtQuotaStatus(isValid = false, message = reason)
        }
    }

    /**
     * Fast GET /files/{sha256} lookup with automatic 429 rolling-60s wait & non-JSON retry.
     */
    suspend fun lookupFileHash(
        apiKey: String,
        sha256: String,
        onProgress: ((String) -> Unit)? = null
    ): VtScanResult = withContext(Dispatchers.IO) {
        val cleanKey = sanitizeKey(apiKey)
        if (cleanKey.isBlank()) {
            return@withContext VtScanResult(
                queried = false, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "No VirusTotal API key configured. Add one in Settings."
            )
        }

        if (!isHexApiKey(cleanKey)) {
            return@withContext VtScanResult(
                queried = false, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "Invalid VirusTotal API key format (expected 64 hex characters)."
            )
        }

        runCatching {
            val req = Request.Builder()
                .url("$BASE_URL/files/${sha256.lowercase()}")
                .addHeader("x-apikey", cleanKey)
                .get()
                .build()

            rateLimiter.recordLookup()
            var resp = client.newCall(req).execute()
            var attempts429 = 0
            while (resp.code == 429 && attempts429 < 3) {
                attempts429++
                resp.close()
                rateLimiter.waitForWindowClear { secs ->
                    onProgress?.invoke("Rate limit hit — retrying in ${secs}s…")
                }
                rateLimiter.recordLookup()
                resp = client.newCall(req).execute()
            }

            resp.use { r ->
                var body = r.body?.string().orEmpty()
                if (r.code == 404) {
                    return@withContext VtScanResult(
                        queried = true, found = false, malicious = 0, suspicious = 0,
                        harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                        canUpload = true,
                        message = "Not yet in VirusTotal's database. Tap Upload APK to analyze it."
                    )
                }
                if (!r.isSuccessful) {
                    return@withContext VtScanResult(
                        queried = true, found = false, malicious = 0, suspicious = 0,
                        harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                        message = httpFailureReason(r.code, body)
                    )
                }

                // Retry up to 3x if upstream returns non-JSON 2xx (matches helper-for-morphe)
                var currentBody = body
                for (attempt in 1..3) {
                    if (isJsonObject(currentBody)) {
                        return@withContext parseFileReport(currentBody)
                    }
                    delay(1500L * attempt)
                    client.newCall(req).execute().use { retryResp ->
                        if (retryResp.code == 404) {
                            return@withContext VtScanResult(
                                queried = true, found = false, malicious = 0, suspicious = 0,
                                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                                canUpload = true,
                                message = "Not yet in VirusTotal's database. Tap Upload APK to analyze it."
                            )
                        }
                        if (!retryResp.isSuccessful) {
                            return@withContext VtScanResult(
                                queried = true, found = false, malicious = 0, suspicious = 0,
                                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                                message = httpFailureReason(retryResp.code, retryResp.body?.string().orEmpty())
                            )
                        }
                        currentBody = retryResp.body?.string().orEmpty()
                    }
                }
                if (isJsonObject(currentBody)) {
                    parseFileReport(currentBody)
                } else {
                    VtScanResult(
                        queried = true, found = false, malicious = 0, suspicious = 0,
                        harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                        message = "VirusTotal returned a non-JSON response."
                    )
                }
            }
        }.getOrElse { err ->
            if (err is CancellationException) throw err
            val reason = when (err) {
                is UnknownHostException -> "Cannot reach virustotal.com"
                is SocketTimeoutException -> "VirusTotal did not answer in time"
                else -> err.message ?: "Network error"
            }
            VtScanResult(
                queried = false, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = reason
            )
        }
    }

    /**
     * Upload an APK file (<= 32 MB direct POST /files; > 32 MB presigned /files/upload_url)
     * and poll GET /analyses/{id} until VirusTotal finishes scanning it.
     */
    suspend fun uploadAndAnalyzeFile(
        apiKey: String,
        file: File,
        sha256: String,
        onProgress: ((String) -> Unit)? = null
    ): VtScanResult = withContext(Dispatchers.IO) {
        val cleanKey = sanitizeKey(apiKey)
        if (cleanKey.isBlank()) {
            return@withContext VtScanResult(
                queried = false, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "No VirusTotal API key configured."
            )
        }
        if (!isHexApiKey(cleanKey)) {
            return@withContext VtScanResult(
                queried = false, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "Invalid VirusTotal API key format (expected 64 hex characters)."
            )
        }
        if (!file.exists() || !file.canRead()) {
            return@withContext VtScanResult(
                queried = true, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "Cannot read APK file on disk."
            )
        }
        if (file.length() > 650L * 1024L * 1024L) {
            return@withContext VtScanResult(
                queried = true, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "APK exceeds VirusTotal's 650 MB upload limit."
            )
        }

        runCatching {
            onProgress?.invoke("Uploading ${file.name} to VirusTotal…")
            rateLimiter.awaitSlot()

            val uploadUrl = if (file.length() > 32L * 1024L * 1024L) {
                val urlReq = Request.Builder()
                    .url("$BASE_URL/files/upload_url")
                    .addHeader("x-apikey", cleanKey)
                    .get()
                    .build()
                client.newCall(urlReq).execute().use { r ->
                    val b = r.body?.string().orEmpty()
                    if (!r.isSuccessful) error(httpFailureReason(r.code, b))
                    JSONObject(b).optString("data").ifBlank { error("Missing upload URL") }
                }
            } else {
                "$BASE_URL/files"
            }

            val body = MultipartBody.Builder()
                .setType(MultipartBody.FORM)
                .addFormDataPart(
                    "file",
                    file.name,
                    file.asRequestBody("application/octet-stream".toMediaType())
                )
                .build()

            val uploadReq = Request.Builder()
                .url(uploadUrl)
                .addHeader("x-apikey", cleanKey)
                .post(body)
                .build()

            val analysisId: String
            client.newCall(uploadReq).execute().use { resp ->
                val respBody = resp.body?.string().orEmpty()
                if (resp.code == 409) {
                    // Already submitted between lookup and upload -> fetch stored report
                    return@withContext lookupFileHash(cleanKey, sha256, onProgress)
                }
                if (!resp.isSuccessful) {
                    error(httpFailureReason(resp.code, respBody))
                }
                if (!isJsonObject(respBody)) error("Upload returned a non-JSON body")
                analysisId = JSONObject(respBody).optJSONObject("data")?.optString("id").orEmpty()
                if (analysisId.isBlank()) error("No analysis ID returned")
            }

            // Poll GET /analyses/{id} (read-only, does NOT consume 4/min quota)
            onProgress?.invoke("Waiting for VirusTotal engines…")
            var lastStatus = ""
            var attempts = 0
            var retries429 = 0
            while (attempts < 90) {
                delay(3000L)
                val pollReq = Request.Builder()
                    .url("$BASE_URL/analyses/$analysisId")
                    .addHeader("x-apikey", cleanKey)
                    .get()
                    .build()

                var hit429 = false
                var completedResult: VtScanResult? = null
                client.newCall(pollReq).execute().use { pollResp ->
                    if (pollResp.code == 429) {
                        hit429 = true
                    } else {
                        val pollBody = pollResp.body?.string().orEmpty()
                        if (!pollResp.isSuccessful) error(httpFailureReason(pollResp.code, pollBody))
                        if (!isJsonObject(pollBody)) error("Analysis poll returned a non-JSON body")

                        val attrs = JSONObject(pollBody).optJSONObject("data")?.optJSONObject("attributes")
                        val status = attrs?.optString("status").orEmpty()
                        if (status == "completed") {
                            completedResult = parseAnalysisReport(attrs!!)
                        } else if (status != lastStatus) {
                            lastStatus = status
                            onProgress?.invoke(
                                when (status) {
                                    "queued" -> "Queued at VirusTotal — waiting for engines…"
                                    "in-progress" -> "VirusTotal engines scanning…"
                                    else -> "Waiting for analysis…"
                                }
                            )
                        }
                    }
                }
                if (completedResult != null) return@withContext completedResult!!
                if (hit429) {
                    retries429++
                    if (retries429 > 5) error("Rate limit persisted (HTTP 429). Try again shortly.")
                    rateLimiter.waitForWindowClear { secs ->
                        onProgress?.invoke("Rate limit hit — retrying in ${secs}s…")
                    }
                    continue
                }
                attempts++
            }
            error("Analysis timed out (VirusTotal queue is busy)")
        }.getOrElse { err ->
            if (err is CancellationException) throw err
            VtScanResult(
                queried = true, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "Upload failed: ${err.message ?: "unknown error"}"
            )
        }
    }

    internal fun parseFileReport(jsonText: String): VtScanResult {
        val attrs = JSONObject(jsonText).optJSONObject("data")?.optJSONObject("attributes")
            ?: return VtScanResult(
                queried = true, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "No file data in the VirusTotal report"
            )
        val stats = attrs.optJSONObject("last_analysis_stats")
            ?: return VtScanResult(
                queried = true, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "No analysis stats in the VirusTotal report"
            )
        return buildResultFromStats(
            stats = stats,
            resultsObj = attrs.optJSONObject("last_analysis_results"),
            cached = true,
            attrs = attrs
        )
    }

    private fun parseAnalysisReport(attrs: JSONObject): VtScanResult {
        val stats = attrs.optJSONObject("stats")
            ?: return VtScanResult(
                queried = true, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "No analysis stats available"
            )
        return buildResultFromStats(
            stats = stats,
            resultsObj = attrs.optJSONObject("results"),
            cached = false,
            attrs = attrs
        )
    }

    private fun buildResultFromStats(
        stats: JSONObject,
        resultsObj: JSONObject?,
        cached: Boolean,
        attrs: JSONObject
    ): VtScanResult {
        val malicious = stats.optInt("malicious", 0)
        val suspicious = stats.optInt("suspicious", 0)
        val harmless = stats.optInt("harmless", 0)
        val undetected = stats.optInt("undetected", 0)
        val timeout = stats.optInt("timeout", 0)
        val typeUnsupported = stats.optInt("type-unsupported", 0)
        val failure = stats.optInt("failure", 0)
        val confirmedTimeout = stats.optInt("confirmed-timeout", 0)
        val total = harmless + malicious + suspicious + undetected + timeout +
            typeUnsupported + failure + confirmedTimeout
        if (total == 0) {
            return VtScanResult(
                queried = true, found = false, malicious = 0, suspicious = 0,
                harmless = 0, undetected = 0, totalEngines = 0, engines = emptyList(),
                message = "No engine results available yet — VirusTotal may still be scanning."
            )
        }

        val engines = ArrayList<VtEngineResult>()
        if (resultsObj != null) {
            val keys = resultsObj.keys()
            while (keys.hasNext()) {
                val engineKey = keys.next()
                val e = resultsObj.optJSONObject(engineKey) ?: continue
                val name = e.optString("engine_name").ifBlank { engineKey }
                val cat = e.optString("category", "undetected")
                val res = if (e.isNull("result")) null else e.optString("result").ifBlank { null }
                if (cat == "malicious" || cat == "suspicious" || cat == "harmless" || cat == "undetected") {
                    engines.add(VtEngineResult(engineName = name, category = cat, result = res))
                }
            }
        }

        val sorted = engines.sortedWith(
            compareBy<VtEngineResult> {
                when (it.category) {
                    "malicious" -> 0
                    "suspicious" -> 1
                    "harmless" -> 2
                    else -> 3
                }
            }.thenBy { it.engineName.lowercase() }
        )

        val sandboxNames = ArrayList<String>()
        attrs.optJSONObject("sandbox_verdicts")?.let { verdicts ->
            val vKeys = verdicts.keys()
            while (vKeys.hasNext()) {
                val v = verdicts.optJSONObject(vKeys.next()) ?: continue
                val arr = v.optJSONArray("malware_names") ?: continue
                for (i in 0 until arr.length()) {
                    val s = arr.optString(i)
                    if (s.isNotBlank() && s !in sandboxNames) sandboxNames.add(s)
                }
            }
        }

        val mostCommonLabel = sorted
            .filter { (it.category == "malicious" || it.category == "suspicious") && !it.result.isNullOrBlank() }
            .groupBy { it.result!! }
            .maxByOrNull { it.value.size }
            ?.key

        val suggested = attrs.optJSONArray("threat_names")?.optString(0)?.takeIf { it.isNotBlank() }
            ?: sandboxNames.firstOrNull()
            ?: mostCommonLabel

        val votes = attrs.optJSONObject("total_votes")
        val reputation = if (attrs.has("reputation") && !attrs.isNull("reputation")) attrs.optInt("reputation") else null

        return VtScanResult(
            queried = true,
            found = true,
            malicious = malicious,
            suspicious = suspicious,
            harmless = harmless,
            undetected = undetected,
            totalEngines = total,
            engines = sorted,
            cached = cached,
            suggestedThreatLabel = suggested,
            sandboxMalwareNames = sandboxNames.take(4),
            reputation = reputation,
            votesHarmless = votes?.optInt("harmless", 0) ?: 0,
            votesMalicious = votes?.optInt("malicious", 0) ?: 0
        )
    }

    /** Formats "HTTP 401: Wrong API key" directly from VirusTotal's JSON error body. */
    private fun httpFailureReason(code: Int, body: String): String {
        val message = runCatching {
            JSONObject(body).optJSONObject("error")?.optString("message")
        }.getOrNull()
        return if (message.isNullOrBlank()) "HTTP $code" else "HTTP $code: $message"
    }

    private fun isJsonObject(s: String?): Boolean = s?.trimStart()?.startsWith("{") == true

    companion object {
        private const val BASE_URL = "https://virustotal.com/api/v3"
        const val MINUTE_LOOKUP_LIMIT = 4
        const val MIN_CALL_GAP_MS = 16_000L
    }
}

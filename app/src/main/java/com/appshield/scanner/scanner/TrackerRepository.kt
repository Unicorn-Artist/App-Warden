package com.appshield.scanner.scanner

import android.content.Context
import com.appshield.scanner.model.TrackerSignature
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

class TrackerRepository(private val context: Context) {

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .dns(PreferIpv6Dns)
        .build()

    private val cachedFile: File
        get() = File(context.filesDir, "exodus_trackers.json")

    @Volatile
    private var loadedTrackers: List<TrackerSignature> = emptyList()

    @Volatile
    private var signatureIndex: Map<String, List<Pair<String, TrackerSignature>>> = emptyMap()

    fun ensureLoaded() {
        if (loadedTrackers.isNotEmpty()) return
        synchronized(this) {
            if (loadedTrackers.isNotEmpty()) return
            val jsonText = if (cachedFile.exists() && cachedFile.length() > 100) {
                runCatching { cachedFile.readText(Charsets.UTF_8) }.getOrNull()
            } else {
                null
            } ?: runCatching {
                context.assets.open("exodus_trackers.json").bufferedReader(Charsets.UTF_8).use { it.readText() }
            }.getOrDefault("[]")

            val parsed = parseCompactJson(jsonText)
            setTrackers(parsed)
        }
    }

    fun getTrackers(): List<TrackerSignature> {
        ensureLoaded()
        return loadedTrackers
    }

    fun getSignatureIndex(): Map<String, List<Pair<String, TrackerSignature>>> {
        ensureLoaded()
        return signatureIndex
    }

    fun count(): Int {
        ensureLoaded()
        return loadedTrackers.size
    }

    private fun setTrackers(list: List<TrackerSignature>) {
        loadedTrackers = list
        // Bucket by first 2 package segments (e.g. "com.appsflyer") for ultra-fast DEX scanning
        val map = HashMap<String, MutableList<Pair<String, TrackerSignature>>>(list.size * 2)
        for (tracker in list) {
            for (rawSig in tracker.signatures) {
                val normalized = rawSig.trim().removeSuffix(".").removePrefix("L").replace('/', '.')
                if (normalized.length < 4) continue
                val parts = normalized.split('.')
                val bucketKey = if (parts.size >= 2) "${parts[0]}.${parts[1]}" else parts[0]
                map.getOrPut(bucketKey) { ArrayList() }.add(normalized to tracker)
            }
        }
        signatureIndex = map
    }

    private fun parseCompactJson(text: String): List<TrackerSignature> {
        val result = ArrayList<TrackerSignature>(450)
        runCatching {
            val arr = JSONArray(text)
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val catsArr = obj.optJSONArray("categories") ?: JSONArray()
                val cats = List(catsArr.length()) { catsArr.optString(it) }.filter { it.isNotBlank() }
                val sigsArr = obj.optJSONArray("signatures") ?: JSONArray()
                val sigs = List(sigsArr.length()) { sigsArr.optString(it) }.filter { it.isNotBlank() }
                if (sigs.isNotEmpty()) {
                    result.add(
                        TrackerSignature(
                            id = obj.optInt("id"),
                            name = obj.optString("name", "Unknown Tracker"),
                            categories = cats,
                            website = obj.optString("website", ""),
                            signatures = sigs
                        )
                    )
                }
            }
        }
        return result
    }

    suspend fun updateFromExodus(): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url("https://reports.exodus-privacy.eu.org/api/trackers")
                .header("User-Agent", "AppShield-Android/1.0")
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) error("Exodus API returned HTTP ${resp.code}")
                val body = resp.body?.string() ?: error("Empty Exodus response")
                val root = JSONObject(body)
                val trackersObj = root.getJSONObject("trackers")
                val compact = JSONArray()
                val parsed = ArrayList<TrackerSignature>(500)
                val keys = trackersObj.keys()
                while (keys.hasNext()) {
                    val idStr = keys.next()
                    val t = trackersObj.getJSONObject(idStr)
                    val codeSig = t.optString("code_signature", "")
                    val sigs = codeSig.split('|').map { it.trim() }.filter { it.isNotEmpty() }
                    if (sigs.isEmpty()) continue
                    val catsArr = t.optJSONArray("categories") ?: JSONArray()
                    val cats = List(catsArr.length()) { catsArr.optString(it) }.filter { it.isNotBlank() }
                    val item = JSONObject().apply {
                        put("id", idStr.toIntOrNull() ?: 0)
                        put("name", t.optString("name", "Unknown Tracker"))
                        put("categories", JSONArray(cats))
                        put("website", t.optString("website", ""))
                        put("signatures", JSONArray(sigs))
                    }
                    compact.put(item)
                    parsed.add(
                        TrackerSignature(
                            id = idStr.toIntOrNull() ?: 0,
                            name = t.optString("name", "Unknown Tracker"),
                            categories = cats,
                            website = t.optString("website", ""),
                            signatures = sigs
                        )
                    )
                }
                if (parsed.size < 50) error("Unexpected tracker count (${parsed.size})")
                val tmp = File(cachedFile.parentFile, "${cachedFile.name}.tmp")
                tmp.writeText(compact.toString(), Charsets.UTF_8)
                if (!tmp.renameTo(cachedFile)) {
                    cachedFile.writeText(compact.toString(), Charsets.UTF_8)
                    runCatching { tmp.delete() }
                }
                setTrackers(parsed)
                parsed.size
            }
        }
    }
}

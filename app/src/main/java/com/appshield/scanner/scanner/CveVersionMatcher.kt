package com.appshield.scanner.scanner

import org.json.JSONObject
import java.util.Locale

/**
 * Pure Kotlin CVE version and OS-floor matcher using package name and versionName only
 * (never APK hashes). Designed to be unit-tested on the JVM without Android framework deps.
 */
object CveVersionMatcher {

    private val VERSION_REGEX = Regex("""\d+(?:\.\d+)*""")
    private val CVE_YEAR_REGEX = Regex("""^CVE-(\d{4})-\d+$""", RegexOption.IGNORE_CASE)

    /**
     * Maps Android API level (Build.VERSION.SDK_INT) to its Android OS release year.
     * Starting floor: API 26 (Android 8.0) = 2017.
     */
    fun androidReleaseYearForSdk(sdkInt: Int): Int = when {
        sdkInt >= 37 -> 2026 // Android 17
        sdkInt == 36 -> 2025 // Android 16
        sdkInt == 35 -> 2024 // Android 15
        sdkInt == 34 -> 2023 // Android 14
        sdkInt == 33 -> 2022 // Android 13
        sdkInt == 32 -> 2022 // Android 12L
        sdkInt == 31 -> 2021 // Android 12
        sdkInt == 30 -> 2020 // Android 11
        sdkInt == 29 -> 2019 // Android 10
        sdkInt == 28 -> 2018 // Android 9
        sdkInt == 27 -> 2017 // Android 8.1
        sdkInt == 26 -> 2017 // Android 8.0
        else -> 2016
    }

    /**
     * Extracts the 4-digit year from a CVE ID such as "CVE-2012-6636".
     */
    fun extractCveYear(cveId: String): Int? {
        val match = CVE_YEAR_REGEX.matchEntire(cveId.trim()) ?: return null
        return match.groupValues[1].toIntOrNull()
    }

    /**
     * Returns true when an OS or system-package CVE predates the device's Android OS release year.
     */
    fun isBelowOsReleaseYearFloor(
        cveId: String,
        deviceSdkInt: Int,
        isSystemOrOsPackage: Boolean
    ): Boolean {
        if (!isSystemOrOsPackage) return false
        val year = extractCveYear(cveId) ?: return false
        return year < androidReleaseYearForSdk(deviceSdkInt)
    }

    /**
     * Extracts a clean dotted numeric version string (e.g. "131.0.6778.135").
     * Returns "" for blank, wildcard, dash, or non-numeric strings.
     */
    fun normalizeVersion(raw: String): String {
        val t = raw.trim()
        if (t.isEmpty() || t == "*" || t == "-" || t == "\u2014") return ""
        return VERSION_REGEX.find(t)?.value ?: ""
    }

    /**
     * Compares dotted numeric/semantic versions segment-by-segment as Long integers.
     * Example: "131.0.6778.135" > "131.0.6778.99", "2.10" > "2.9".
     */
    fun compareVersions(a: String, b: String): Int {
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

    /**
     * Strictly matches an OSV.dev vulnerability JSON object against packageName + installedVersion:
     * 1. Enforces Android OS release year floor on OS/system packages (checks id + CVE aliases).
     * 2. Requires affected[].package.name to match packageName when present.
     * 3. Matches explicit affected[].versions[] OR affected[].ranges[].events[]
     *    (introduced, fixed, last_affected).
     * 4. Discards records with no valid version range and no matching explicit version.
     */
    fun matchesOsvVulnerability(
        vuln: JSONObject,
        packageName: String,
        installedVersion: String,
        deviceSdkInt: Int,
        isSystemOrOsPackage: Boolean
    ): Boolean {
        val normInstalled = normalizeVersion(installedVersion)
        if (normInstalled.isEmpty()) return false

        val id = vuln.optString("id", "").trim()
        if (id.isNotEmpty() && isBelowOsReleaseYearFloor(id, deviceSdkInt, isSystemOrOsPackage)) {
            return false
        }
        val aliases = vuln.optJSONArray("aliases")
        if (aliases != null) {
            for (i in 0 until aliases.length()) {
                val alias = aliases.optString(i, "").trim()
                if (alias.isNotEmpty() && isBelowOsReleaseYearFloor(alias, deviceSdkInt, isSystemOrOsPackage)) {
                    return false
                }
            }
        }

        val affected = vuln.optJSONArray("affected") ?: return false
        if (affected.length() == 0) return false

        for (i in 0 until affected.length()) {
            val entry = affected.optJSONObject(i) ?: continue

            val pkgName = entry.optJSONObject("package")?.optString("name", "")?.trim().orEmpty()
            if (pkgName.isNotEmpty() && !pkgName.equals(packageName, ignoreCase = true)) {
                continue
            }

            // Explicit versions list match
            val versions = entry.optJSONArray("versions")
            if (versions != null) {
                for (vIdx in 0 until versions.length()) {
                    val vNorm = normalizeVersion(versions.optString(vIdx, ""))
                    if (vNorm.isNotEmpty() && compareVersions(normInstalled, vNorm) == 0) {
                        return true
                    }
                }
            }

            // Structured ranges[].events[] match
            val ranges = entry.optJSONArray("ranges") ?: continue
            for (rIdx in 0 until ranges.length()) {
                val range = ranges.optJSONObject(rIdx) ?: continue
                val type = range.optString("type", "").uppercase(Locale.US)
                // Commit-hash GIT ranges cannot be matched against APK versionName
                if (type == "GIT") continue

                val events = range.optJSONArray("events") ?: continue
                if (matchesOsvEvents(events, normInstalled)) {
                    return true
                }
            }
        }
        return false
    }

    private fun matchesOsvEvents(events: org.json.JSONArray, normInstalled: String): Boolean {
        if (events.length() == 0) return false

        var activeInterval = false
        var intervalIntroducedRaw: String? = null
        var intervalFixedRaw: String? = null
        var intervalLastAffectedRaw: String? = null

        fun evalCurrentInterval(): Boolean {
            if (!activeInterval) return false
            val introRaw = intervalIntroducedRaw
            val fixedRaw = intervalFixedRaw
            val lastRaw = intervalLastAffectedRaw

            val isWildcardIntro = introRaw == null || introRaw == "0"
            val introNorm = if (isWildcardIntro) "" else normalizeVersion(introRaw.orEmpty())
            val fixedNorm = fixedRaw?.let { normalizeVersion(it) }.orEmpty()
            val lastNorm = lastRaw?.let { normalizeVersion(it) }.orEmpty()

            // Must have at least one valid numeric bound (never guess on empty/unbounded "0" ranges)
            val hasValidLower = !isWildcardIntro && introNorm.isNotEmpty()
            val hasValidUpper = fixedNorm.isNotEmpty() || lastNorm.isNotEmpty()
            if (!hasValidLower && !hasValidUpper) return false

            if (hasValidLower && compareVersions(normInstalled, introNorm) < 0) return false
            if (fixedNorm.isNotEmpty() && compareVersions(normInstalled, fixedNorm) >= 0) return false
            if (lastNorm.isNotEmpty() && compareVersions(normInstalled, lastNorm) > 0) return false
            return true
        }

        for (i in 0 until events.length()) {
            val ev = events.optJSONObject(i) ?: continue
            when {
                ev.has("introduced") -> {
                    if (evalCurrentInterval()) return true
                    activeInterval = true
                    intervalIntroducedRaw = ev.optString("introduced", "").trim()
                    intervalFixedRaw = null
                    intervalLastAffectedRaw = null
                }
                ev.has("fixed") -> {
                    if (!activeInterval) {
                        activeInterval = true
                        intervalIntroducedRaw = null
                    }
                    intervalFixedRaw = ev.optString("fixed", "").trim()
                    if (evalCurrentInterval()) return true
                    activeInterval = false
                    intervalIntroducedRaw = null
                    intervalFixedRaw = null
                    intervalLastAffectedRaw = null
                }
                ev.has("last_affected") -> {
                    if (!activeInterval) {
                        activeInterval = true
                        intervalIntroducedRaw = null
                    }
                    intervalLastAffectedRaw = ev.optString("last_affected", "").trim()
                    if (evalCurrentInterval()) return true
                    activeInterval = false
                    intervalIntroducedRaw = null
                    intervalFixedRaw = null
                    intervalLastAffectedRaw = null
                }
            }
        }
        return evalCurrentInterval()
    }

    /**
     * Strictly matches an NVD v2.0 CVE object against product tokens, Android OS floor,
     * and CPE version bounds.
     */
    fun matchesNvdCve(
        cve: JSONObject,
        productTokens: Set<String>,
        installedVersion: String,
        deviceSdkInt: Int,
        isSystemOrOsPackage: Boolean
    ): Boolean {
        val normInstalled = normalizeVersion(installedVersion)
        if (normInstalled.isEmpty()) return false

        val id = cve.optString("id", "").trim()
        if (id.isNotEmpty() && isBelowOsReleaseYearFloor(id, deviceSdkInt, isSystemOrOsPackage)) {
            return false
        }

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
                    val partType = parts[2]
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

            if (nodeHasNonAndroidOs && !nodeHasAndroidOs) continue

            for (m in appMatches) {
                if (isCpeVersionMatch(m, normInstalled)) return true
            }
        }
        return false
    }

    internal fun isCpeVersionMatch(cpeMatch: JSONObject, normInstalled: String): Boolean {
        val criteria = cpeMatch.optString("criteria", "")
        val parts = criteria.split(':')
        val exactVer = if (parts.size > 5) parts[5] else "*"

        val startInc = cpeMatch.optString("versionStartIncluding").takeIf { it.isNotBlank() }
        val startExc = cpeMatch.optString("versionStartExcluding").takeIf { it.isNotBlank() }
        val endInc = cpeMatch.optString("versionEndIncluding").takeIf { it.isNotBlank() }
        val endExc = cpeMatch.optString("versionEndExcluding").takeIf { it.isNotBlank() }
        val hasRange = startInc != null || startExc != null || endInc != null || endExc != null

        if (!hasRange) {
            if (exactVer.isBlank() || exactVer == "*" || exactVer == "-") return false
            val normExact = normalizeVersion(exactVer)
            return normExact.isNotEmpty() && compareVersions(normInstalled, normExact) == 0
        }

        if (startInc != null) {
            val s = normalizeVersion(startInc)
            if (s.isNotEmpty() && compareVersions(normInstalled, s) < 0) return false
        }
        if (startExc != null) {
            val s = normalizeVersion(startExc)
            if (s.isNotEmpty() && compareVersions(normInstalled, s) <= 0) return false
        }
        if (endInc != null) {
            val e = normalizeVersion(endInc)
            if (e.isNotEmpty() && compareVersions(normInstalled, e) > 0) return false
        }
        if (endExc != null) {
            val e = normalizeVersion(endExc)
            if (e.isNotEmpty() && compareVersions(normInstalled, e) >= 0) return false
        }
        return true
    }
}

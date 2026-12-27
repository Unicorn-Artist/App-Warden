package com.appshield.scanner.scanner

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CveVersionMatcherTest {

    @Test
    fun androidReleaseYearFloor_mapsApi26ThroughApi36() {
        assertEquals(2017, CveVersionMatcher.androidReleaseYearForSdk(26))
        assertEquals(2017, CveVersionMatcher.androidReleaseYearForSdk(27))
        assertEquals(2018, CveVersionMatcher.androidReleaseYearForSdk(28))
        assertEquals(2019, CveVersionMatcher.androidReleaseYearForSdk(29))
        assertEquals(2020, CveVersionMatcher.androidReleaseYearForSdk(30))
        assertEquals(2021, CveVersionMatcher.androidReleaseYearForSdk(31))
        assertEquals(2022, CveVersionMatcher.androidReleaseYearForSdk(32))
        assertEquals(2022, CveVersionMatcher.androidReleaseYearForSdk(33))
        assertEquals(2023, CveVersionMatcher.androidReleaseYearForSdk(34))
        assertEquals(2024, CveVersionMatcher.androidReleaseYearForSdk(35))
        assertEquals(2025, CveVersionMatcher.androidReleaseYearForSdk(36))
    }

    @Test
    fun compareVersions_handlesMultiDigitSegments() {
        assertTrue(CveVersionMatcher.compareVersions("131.0.6778.135", "131.0.6778.99") > 0)
        assertTrue(CveVersionMatcher.compareVersions("2.10.0", "2.9.99") > 0)
        assertEquals(0, CveVersionMatcher.compareVersions("120.0.6099.144", "120.0.6099.144"))
        assertTrue(CveVersionMatcher.compareVersions("120.0.6099.144", "121.0.0.0") < 0)
        assertEquals(0, CveVersionMatcher.compareVersions("1.2", "1.2.0"))
    }

    @Test
    fun cve2012_6636_ignoredOnModernWebView_osvAndNvd() {
        val osvOldWebView = JSONObject().apply {
            put("id", "CVE-2012-6636")
            put("affected", JSONArray().put(
                JSONObject().apply {
                    put("package", JSONObject().apply {
                        put("name", "com.google.android.webview")
                        put("ecosystem", "Android")
                    })
                    put("ranges", JSONArray().put(
                        JSONObject().apply {
                            put("type", "ECOSYSTEM")
                            put("events", JSONArray()
                                .put(JSONObject().put("introduced", "0"))
                                .put(JSONObject().put("fixed", "4.2"))
                            )
                        }
                    ))
                }
            ))
        }
        assertFalse(
            CveVersionMatcher.matchesOsvVulnerability(
                vuln = osvOldWebView,
                packageName = "com.google.android.webview",
                installedVersion = "131.0.6778.135",
                deviceSdkInt = 35,
                isSystemOrOsPackage = true
            )
        )
        // Also rejected on API 26 (2017 floor)
        assertFalse(
            CveVersionMatcher.matchesOsvVulnerability(
                vuln = osvOldWebView,
                packageName = "com.google.android.webview",
                installedVersion = "131.0.6778.135",
                deviceSdkInt = 26,
                isSystemOrOsPackage = true
            )
        )

        val nvdOldWebView = JSONObject().apply {
            put("id", "CVE-2012-6636")
            put("configurations", JSONArray().put(
                JSONObject().put("nodes", JSONArray().put(
                    JSONObject().put("cpeMatch", JSONArray().put(
                        JSONObject().apply {
                            put("vulnerable", true)
                            put("criteria", "cpe:2.3:a:google:webview:*:*:*:*:*:android:*:*")
                            put("versionEndExcluding", "4.2")
                        }
                    ))
                ))
            ))
        }
        assertFalse(
            CveVersionMatcher.matchesNvdCve(
                cve = nvdOldWebView,
                productTokens = setOf("webview", "chrome"),
                installedVersion = "131.0.6778.135",
                deviceSdkInt = 35,
                isSystemOrOsPackage = true
            )
        )
    }

    @Test
    fun osv_flagsGenuineUnpatchedVersion_andDiscardsFixedOrPreIntroduced() {
        val vuln = JSONObject().apply {
            put("id", "CVE-2025-12345")
            put("affected", JSONArray().put(
                JSONObject().apply {
                    put("package", JSONObject().apply {
                        put("name", "com.google.android.webview")
                        put("ecosystem", "Android")
                    })
                    put("ranges", JSONArray().put(
                        JSONObject().apply {
                            put("type", "ECOSYSTEM")
                            put("events", JSONArray()
                                .put(JSONObject().put("introduced", "130.0.0.0"))
                                .put(JSONObject().put("fixed", "132.0.6834.83"))
                            )
                        }
                    ))
                }
            ))
        }
        // Unpatched (inside [130.0.0.0, 132.0.6834.83)) -> MUST flag
        assertTrue(
            CveVersionMatcher.matchesOsvVulnerability(
                vuln, "com.google.android.webview", "131.0.6778.135", 35, true
            )
        )
        // Fixed (installed == fixed) -> MUST discard
        assertFalse(
            CveVersionMatcher.matchesOsvVulnerability(
                vuln, "com.google.android.webview", "132.0.6834.83", 35, true
            )
        )
        // Fixed (installed > fixed) -> MUST discard
        assertFalse(
            CveVersionMatcher.matchesOsvVulnerability(
                vuln, "com.google.android.webview", "133.0.6900.10", 35, true
            )
        )
        // Pre-introduced (installed < introduced) -> MUST discard
        assertFalse(
            CveVersionMatcher.matchesOsvVulnerability(
                vuln, "com.google.android.webview", "129.0.6600.10", 35, true
            )
        )
    }

    @Test
    fun osv_respectsLastAffected_andExplicitVersionsList() {
        val lastAffectedVuln = JSONObject().apply {
            put("id", "CVE-2025-22222")
            put("affected", JSONArray().put(
                JSONObject().apply {
                    put("package", JSONObject().put("name", "com.example.app"))
                    put("ranges", JSONArray().put(
                        JSONObject().apply {
                            put("type", "SEMVER")
                            put("events", JSONArray()
                                .put(JSONObject().put("introduced", "1.0.0"))
                                .put(JSONObject().put("last_affected", "1.4.2"))
                            )
                        }
                    ))
                }
            ))
        }
        assertTrue(CveVersionMatcher.matchesOsvVulnerability(lastAffectedVuln, "com.example.app", "1.4.2", 35, false))
        assertFalse(CveVersionMatcher.matchesOsvVulnerability(lastAffectedVuln, "com.example.app", "1.4.3", 35, false))

        val explicitVersionsVuln = JSONObject().apply {
            put("id", "CVE-2025-33333")
            put("affected", JSONArray().put(
                JSONObject().apply {
                    put("package", JSONObject().put("name", "com.example.app"))
                    put("versions", JSONArray().put("2.0.1").put("2.0.2"))
                }
            ))
        }
        assertTrue(CveVersionMatcher.matchesOsvVulnerability(explicitVersionsVuln, "com.example.app", "2.0.2", 35, false))
        assertFalse(CveVersionMatcher.matchesOsvVulnerability(explicitVersionsVuln, "com.example.app", "2.0.3", 35, false))
    }

    @Test
    fun osv_discardsRecordsWithoutValidRangeOrMatchingVersion() {
        val noRange = JSONObject().apply {
            put("id", "CVE-2025-44444")
            put("affected", JSONArray().put(
                JSONObject().put("package", JSONObject().put("name", "com.example.app"))
            ))
        }
        assertFalse(CveVersionMatcher.matchesOsvVulnerability(noRange, "com.example.app", "1.0.0", 35, false))

        val unboundedZero = JSONObject().apply {
            put("id", "CVE-2025-55555")
            put("affected", JSONArray().put(
                JSONObject().apply {
                    put("package", JSONObject().put("name", "com.example.app"))
                    put("ranges", JSONArray().put(
                        JSONObject().apply {
                            put("type", "ECOSYSTEM")
                            put("events", JSONArray().put(JSONObject().put("introduced", "0")))
                        }
                    ))
                }
            ))
        }
        assertFalse(CveVersionMatcher.matchesOsvVulnerability(unboundedZero, "com.example.app", "1.0.0", 35, false))
    }

    @Test
    fun osv_enforcesOsFloorOnCveAlias_andIgnoresWrongPackageName() {
        val aliasVuln = JSONObject().apply {
            put("id", "ASB-A-20120001")
            put("aliases", JSONArray().put("CVE-2012-6636"))
            put("affected", JSONArray().put(
                JSONObject().apply {
                    put("package", JSONObject().put("name", "com.google.android.webview"))
                    put("versions", JSONArray().put("131.0.6778.135"))
                }
            ))
        }
        assertFalse(
            CveVersionMatcher.matchesOsvVulnerability(
                aliasVuln, "com.google.android.webview", "131.0.6778.135", 35, true
            )
        )

        val wrongPkg = JSONObject().apply {
            put("id", "CVE-2025-66666")
            put("affected", JSONArray().put(
                JSONObject().apply {
                    put("package", JSONObject().put("name", "com.other.app"))
                    put("versions", JSONArray().put("1.0.0"))
                }
            ))
        }
        assertFalse(
            CveVersionMatcher.matchesOsvVulnerability(wrongPkg, "com.example.app", "1.0.0", 35, false)
        )
    }

    @Test
    fun nvd_flagsGenuineUnpatchedModernWebView_andIgnoresPatchedOrOldYear() {
        val genuine = JSONObject().apply {
            put("id", "CVE-2025-9865")
            put("configurations", JSONArray().put(
                JSONObject().put("nodes", JSONArray().put(
                    JSONObject().put("cpeMatch", JSONArray().put(
                        JSONObject().apply {
                            put("vulnerable", true)
                            put("criteria", "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*")
                            put("versionEndExcluding", "132.0.6834.83")
                        }
                    ))
                ))
            ))
        }
        assertTrue(
            CveVersionMatcher.matchesNvdCve(
                genuine, setOf("webview", "chrome"), "131.0.6778.135", 35, true
            )
        )
        assertFalse(
            CveVersionMatcher.matchesNvdCve(
                genuine, setOf("webview", "chrome"), "132.0.6834.83", 35, true
            )
        )
    }
}

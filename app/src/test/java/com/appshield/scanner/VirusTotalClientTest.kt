package com.appshield.scanner

import com.appshield.scanner.scanner.VirusTotalClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VirusTotalClientTest {

    private val client = VirusTotalClient()

    @Test
    fun parsesFlaggedVirusTotalReportAccurately() {
        val json = """
            {
              "data": {
                "attributes": {
                  "last_analysis_stats": {
                    "malicious": 2,
                    "suspicious": 1,
                    "harmless": 5,
                    "undetected": 67
                  },
                  "popular_threat_classification": {
                    "suggested_threat_label": "trojan.android/sample"
                  },
                  "reputation": -12,
                  "total_votes": { "harmless": 1, "malicious": 4 },
                  "last_analysis_results": {
                    "EngineA": { "category": "malicious", "result": "Android.Trojan" },
                    "EngineB": { "category": "undetected", "result": null }
                  }
                }
              }
            }
        """.trimIndent()

        val res = client.parseFileReport(json)
        assertTrue(res.found)
        assertEquals(2, res.malicious)
        assertEquals(1, res.suspicious)
        assertEquals(75, res.totalEngines)
        assertEquals("trojan.android/sample", res.suggestedThreatLabel)
        assertEquals(-12, res.reputation)
        assertEquals(4, res.votesMalicious)
        assertEquals("EngineA", res.engines.first().engineName)
    }

    @Test
    fun rejectsEmptyZeroEngineStats() {
        val json = """
            {
              "data": {
                "attributes": {
                  "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0
                  }
                }
              }
            }
        """.trimIndent()

        val res = client.parseFileReport(json)
        assertFalse(res.found)
        assertEquals(0, res.totalEngines)
    }
}

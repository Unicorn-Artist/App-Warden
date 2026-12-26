package com.appshield.scanner

import com.appshield.scanner.model.TrackerSignature
import com.appshield.scanner.scanner.DexStringScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DexStringScannerTest {

    @Test
    fun matchesExactTrackerBoundariesAndExtractsAbis() {
        val dex = buildMinimalDex(
            listOf(
                "Lcom/appsflyer/AppsFlyerLib;",
                "Lcom/appsflyerx/NotATracker;",
                "Lcom/google/firebase/analytics/FirebaseAnalytics;"
            )
        )
        val tempApk = File.createTempFile("test_scan_", ".apk")
        try {
            ZipOutputStream(tempApk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(dex)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("lib/arm64-v8a/libnative.so"))
                zip.write(byteArrayOf(0x7F, 0x45, 0x4C, 0x46))
                zip.closeEntry()
            }

            val appsFlyer = TrackerSignature(1, "AppsFlyer", listOf("Analytics"), "https://appsflyer.com", listOf("com.appsflyer"))
            val firebase = TrackerSignature(2, "Google Firebase Analytics", listOf("Analytics"), "https://firebase.google.com", listOf("com.google.firebase.analytics"))
            val index = mapOf(
                "com.appsflyer" to listOf("com.appsflyer" to appsFlyer),
                "com.appsflyerx" to emptyList(),
                "com.google" to listOf("com.google.firebase.analytics" to firebase)
            )

            val out = DexStringScanner.scanApk(listOf(tempApk.absolutePath), index)
            assertEquals(1, out.dexCount)
            assertEquals(listOf("arm64-v8a"), out.nativeAbis)
            assertEquals(listOf("AppsFlyer", "Google Firebase Analytics"), out.matches.map { it.name })
        } finally {
            tempApk.delete()
        }
    }

    @Test
    fun doesNotCrashOnCorruptDex() {
        val tempApk = File.createTempFile("corrupt_", ".apk")
        try {
            ZipOutputStream(tempApk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write(ByteArray(200) { 0x42 })
                zip.closeEntry()
            }
            val out = DexStringScanner.scanApk(listOf(tempApk.absolutePath), emptyMap())
            assertTrue(out.matches.isEmpty())
            assertEquals(1, out.dexCount)
        } finally {
            tempApk.delete()
        }
    }

    private fun buildMinimalDex(strings: List<String>): ByteArray {
        val headerSize = 112
        val stringIdsOff = headerSize
        val dataStart = stringIdsOff + strings.size * 4
        val dataStream = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for ((i, s) in strings.withIndex()) {
            offsets[i] = dataStart + dataStream.size()
            val bytes = s.toByteArray(Charsets.UTF_8)
            dataStream.write(bytes.size) // single-byte ULEB128 for short strings
            dataStream.write(bytes)
            dataStream.write(0)
        }
        val stringData = dataStream.toByteArray()
        val totalSize = dataStart + stringData.size
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("dex\n035\u0000".toByteArray(Charsets.US_ASCII))
        buf.position(56)
        buf.putInt(strings.size) // string_ids_size
        buf.putInt(stringIdsOff) // string_ids_off
        buf.position(stringIdsOff)
        offsets.forEach { buf.putInt(it) }
        buf.position(dataStart)
        buf.put(stringData)
        return buf.array()
    }
}

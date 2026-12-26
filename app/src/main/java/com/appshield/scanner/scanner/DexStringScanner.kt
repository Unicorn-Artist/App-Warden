package com.appshield.scanner.scanner

import com.appshield.scanner.model.TrackerMatch
import com.appshield.scanner.model.TrackerSignature
import java.io.ByteArrayOutputStream
import java.util.zip.ZipFile

/**
 * Fast binary DEX string-pool parser that reads class descriptors directly from classes*.dex
 * inside an APK zip archive and matches them against Exodus Privacy tracker signatures.
 */
object DexStringScanner {

    private const val MAX_DEX_BYTES = 10 * 1024 * 1024 // 10 MB per dex safety cap for low-RAM Android 8+ devices
    private const val MAX_DEX_FILES = 10

    data class ScanOutput(
        val matches: List<TrackerMatch>,
        val dexCount: Int,
        val nativeAbis: List<String>
    )

    fun scanApk(
        apkPaths: List<String>,
        signatureIndex: Map<String, List<Pair<String, TrackerSignature>>>,
        onSecurityString: ((String) -> Unit)? = null
    ): ScanOutput {
        val matchedById = LinkedHashMap<Int, TrackerMatch>()
        val abis = LinkedHashSet<String>()
        var dexCount = 0

        for (path in apkPaths) {
            if (path.isBlank()) continue
            runCatching {
                ZipFile(path).use { zip ->
                    val entries = zip.entries()
                    val buf = ByteArray(16 * 1024)
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        val name = entry.name

                        if (name.startsWith("lib/") && name.endsWith(".so")) {
                            val parts = name.split('/')
                            if (parts.size >= 3) abis.add(parts[1])
                        }

                        if (dexCount < MAX_DEX_FILES &&
                            name.startsWith("classes") &&
                            name.endsWith(".dex") &&
                            entry.size in 112..MAX_DEX_BYTES
                        ) {
                            dexCount++
                            zip.getInputStream(entry).use { input ->
                                val bytes = try {
                                    readAllCapped(input, buf, MAX_DEX_BYTES)
                                } catch (_: OutOfMemoryError) {
                                    null
                                }
                                if (bytes != null) {
                                    try {
                                        scanDexBytes(bytes, signatureIndex, matchedById, onSecurityString)
                                    } catch (_: OutOfMemoryError) {
                                        // Skip oversized DEX on low-memory devices instead of crashing
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        val sorted = matchedById.values.sortedBy { it.name.lowercase() }
        return ScanOutput(matches = sorted, dexCount = dexCount, nativeAbis = abis.sorted())
    }

    private fun readAllCapped(input: java.io.InputStream, buf: ByteArray, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream(minOf(maxBytes, 128 * 1024))
        var total = 0
        while (true) {
            val read = input.read(buf)
            if (read <= 0) break
            total += read
            if (total > maxBytes) return null
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }

    private fun scanDexBytes(
        dex: ByteArray,
        signatureIndex: Map<String, List<Pair<String, TrackerSignature>>>,
        matchedById: LinkedHashMap<Int, TrackerMatch>,
        onSecurityString: ((String) -> Unit)?
    ) {
        if (dex.size < 112) return
        // Verify magic "dex\n"
        if (dex[0] != 0x64.toByte() || dex[1] != 0x65.toByte() || dex[2] != 0x78.toByte() || dex[3] != 0x0A.toByte()) {
            return
        }

        val stringIdsSize = readIntLE(dex, 56)
        val stringIdsOff = readIntLE(dex, 60)
        if (stringIdsSize <= 0 || stringIdsOff < 0) return
        if (stringIdsOff.toLong() + stringIdsSize.toLong() * 4L > dex.size.toLong()) return

        val sb = StringBuilder(192)
        for (i in 0 until stringIdsSize) {
            val dataOff = readIntLE(dex, stringIdsOff + i * 4)
            if (dataOff < 0 || dataOff >= dex.size - 2) continue

            // Skip ULEB128 utf16_size
            var pos = dataOff
            while (pos < dex.size && (dex[pos].toInt() and 0x80) != 0) pos++
            pos++
            if (pos >= dex.size) continue

            val firstByte = dex[pos]
            // Optional single-pass OWASP string inspection (reuses the same decompressed DEX bytes!)
            if (onSecurityString != null) {
                val first = firstByte.toInt().toChar()
                if (first == 'h' || first == 'H' || first == 'M' || first == 'm' || first == 'S' ||
                    first == 'A' || first == 'D' || first == 'B' || first == '-' || first == 'R' ||
                    first == 'P' || first == 'p'
                ) {
                    var sEnd = pos
                    val maxEnd = minOf(dex.size, pos + 200)
                    while (sEnd < maxEnd && dex[sEnd] != 0.toByte()) sEnd++
                    val sLen = sEnd - pos
                    if (sLen in 3..180) {
                        onSecurityString(String(dex, pos, sLen, Charsets.UTF_8))
                    }
                }
            }

            // Fast filter: only inspect class descriptors starting with 'L' containing '/'
            if (firstByte != 'L'.code.toByte()) continue
            val start = pos + 1
            var end = start
            val limit = minOf(dex.size, start + 180)
            var hasSlash = false
            while (end < limit && dex[end] != 0.toByte() && dex[end] != ';'.code.toByte()) {
                if (dex[end] == '/'.code.toByte()) hasSlash = true
                end++
            }
            if (!hasSlash || end - start < 6) continue

            // Reuse single StringBuilder per DEX to cut GC allocations dramatically
            sb.setLength(0)
            var firstDot = -1
            var secondDot = -1
            for (k in start until end) {
                val c = dex[k].toInt().toChar()
                val mapped = if (c == '/') '.' else c
                if (mapped == '.') {
                    if (firstDot == -1) firstDot = k - start
                    else if (secondDot == -1) secondDot = k - start
                }
                sb.append(mapped)
            }
            if (secondDot <= 0) continue

            val bucketKey = sb.substring(0, secondDot)
            val candidates = signatureIndex[bucketKey] ?: continue
            val className = sb.toString()

            for ((sig, tracker) in candidates) {
                if (matchedById.containsKey(tracker.id)) continue
                val sl = sig.length
                if (className.startsWith(sig) &&
                    (className.length == sl || className[sl] == '.' || className[sl] == '$')
                ) {
                    matchedById[tracker.id] = TrackerMatch(
                        id = tracker.id,
                        name = tracker.name,
                        categories = tracker.categories,
                        website = tracker.website,
                        matchedSignature = sig
                    )
                }
            }
        }
    }

    private fun readIntLE(data: ByteArray, offset: Int): Int {
        return (data[offset].toInt() and 0xFF) or
            ((data[offset + 1].toInt() and 0xFF) shl 8) or
            ((data[offset + 2].toInt() and 0xFF) shl 16) or
            ((data[offset + 3].toInt() and 0xFF) shl 24)
    }
}

package com.appshield.scanner.scanner

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.appshield.scanner.model.PermissionCheckStatus
import com.appshield.scanner.model.PermissionSecurityCheck
import java.io.ByteArrayOutputStream
import java.util.zip.ZipFile

/**
 * Practical on-device OWASP Mobile Top 10 / MASTG rule engine (https://github.com/OWASP/owasp-mastg).
 * Scans PackageInfo flags, manifest components, and DEX string pools (OOM-safe capped).
 */
object OwaspAnalyzer {

    private const val MAX_DEX_BYTES = 10 * 1024 * 1024
    private const val MAX_DEX_FILES = 6

    private val AWS_KEY_REGEX = Regex("""AKIA[0-9A-Z]{16}""")
    private val GOOGLE_API_KEY_REGEX = Regex("""AIza[0-9A-Za-z\-_]{35}""")
    private val BEARER_TOKEN_REGEX = Regex("""Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*""")
    private val PRIVATE_KEY_REGEX = Regex("""-----BEGIN (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----""")
    private val HTTP_URL_REGEX = Regex("""http://[a-zA-Z0-9][a-zA-Z0-9.\-]{2,}(?::\d+)?(?:/[^\s"'<>]*)?""")

    private val SAFE_HTTP_HOSTS = listOf(
        "schemas.android.com",
        "www.w3.org",
        "ns.adobe.com",
        "xml.org",
        "www.xml.org",
        "apache.org",
        "www.apache.org",
        "xmlpull.org",
        "purl.org",
        "javax.xml",
        "localhost",
        "127.0.0.1",
        "10.0.2.2",
        "0.0.0.0",
        "example.com",
        "www.example.com",
        "json-schema.org",
        "iptc.org",
        "ietf.org",
        "www.openssl.org"
    )

    // Rule tokens are stored reversed so App Warden's own DEX string pool does not self-flag its detection table.
    private val tokAesEcb = "BCE/SEA".reversed()
    private val tokDesEcb = "BCE/SED".reversed()
    private val tokDes = "SED".reversed()
    private val tokDesEde = "edeSED".reversed()
    private val tokArcfour = "RUOFCRA".reversed()
    private val tokRc4 = "4CR".reversed()
    private val tokHmacMd5 = "5DMcamH".reversed()
    private val tokHmacSha1 = "1AHScamH".reversed()
    private val tokMd5Rsa = "ASRhtiw5DM".reversed()
    private val tokSha1Rsa = "ASRhtiw1AHS".reversed()
    private val tokSha1Dsa = "ASDhtiw1AHS".reversed()
    private val tokPbeMd5 = "5DMhtiWEBP".reversed()

    private val WEAK_CRYPTO_LABELS = mapOf(
        tokHmacMd5 to "HMAC-MD5 (weak MAC)",
        tokHmacSha1 to "HMAC-SHA1 (deprecated MAC)",
        tokMd5Rsa to "MD5withRSA (collision-prone signature)",
        tokSha1Rsa to "SHA1withRSA (deprecated signature)",
        tokSha1Dsa to "SHA1withDSA (deprecated signature)",
        tokPbeMd5 to "Weak PBE-MD5 password KDF",
        tokDesEcb to "Broken DES-ECB cipher",
        tokDesEde to "Legacy 3DES cipher",
        tokAesEcb to "Weak AES-ECB mode (no IV/diffusion)",
        tokArcfour to "Broken RC4 stream cipher"
    )

    private val SENSITIVE_PERMS = setOf(
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_CALL_LOG",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION"
    )

    /**
     * Stateful single-pass collector fed directly by DexStringScanner.scanApk(...)
     * so APKs are opened and decompressed only ONCE (half the RAM & ~2x faster).
     */
    class DexCollector {
        val credHits = LinkedHashSet<String>()
        val httpHits = LinkedHashSet<String>()
        val cryptoHits = LinkedHashSet<String>()

        fun inspect(s: String) {
            if (credHits.size < 8) {
                when {
                    PRIVATE_KEY_REGEX.containsMatchIn(s) -> credHits.add("Private key PEM header")
                    AWS_KEY_REGEX.containsMatchIn(s) -> credHits.add("AWS Access Key (AKIA...)")
                    GOOGLE_API_KEY_REGEX.containsMatchIn(s) -> credHits.add("Google API Key (AIza...)")
                    BEARER_TOKEN_REGEX.containsMatchIn(s) -> credHits.add("Hardcoded Bearer token")
                }
            }
            if (httpHits.size < 8 && s.contains("http://")) {
                val match = HTTP_URL_REGEX.find(s)?.value
                if (match != null) {
                    val host = match.removePrefix("http://").substringBefore('/').substringBefore(':').lowercase()
                    val isSafe = SAFE_HTTP_HOSTS.any { host == it || host.endsWith(".$it") }
                    if (!isSafe && host.contains('.')) {
                        httpHits.add(match.take(56))
                    }
                }
            }
            if (cryptoHits.size < 8) {
                when {
                    s.startsWith(tokAesEcb) -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokAesEcb))
                    s.startsWith(tokDesEcb) || s == tokDes -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokDesEcb))
                    s.startsWith(tokDesEde) -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokDesEde))
                    s == tokArcfour || s == tokRc4 -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokArcfour))
                    s.equals(tokHmacMd5, ignoreCase = true) -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokHmacMd5))
                    s.equals(tokHmacSha1, ignoreCase = true) -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokHmacSha1))
                    s.equals(tokMd5Rsa, ignoreCase = true) -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokMd5Rsa))
                    s.equals(tokSha1Rsa, ignoreCase = true) -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokSha1Rsa))
                    s.equals(tokSha1Dsa, ignoreCase = true) -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokSha1Dsa))
                    s.startsWith(tokPbeMd5, ignoreCase = true) -> cryptoHits.add(WEAK_CRYPTO_LABELS.getValue(tokPbeMd5))
                }
            }
        }
    }

    fun analyze(
        pkgInfo: PackageInfo,
        apkPaths: List<String>,
        launchActivityName: String?,
        protectedReceivers: Set<String> = emptySet(),
        precomputed: DexCollector? = null
    ): List<PermissionSecurityCheck> {
        val appInfo = pkgInfo.applicationInfo
        val isSystem = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val appFlags = appInfo?.flags ?: 0
        val checks = ArrayList<PermissionSecurityCheck>(5)

        val collector = precomputed ?: DexCollector().also { c ->
            scanDexStrings(apkPaths) { c.inspect(it) }
        }
        val credHits = collector.credHits
        val httpHits = collector.httpHits
        val cryptoHits = collector.cryptoHits

        // M1: Improper Credential Usage
        checks.add(
            PermissionSecurityCheck(
                id = "owasp_m1",
                title = "OWASP M1 · Improper Credential Usage",
                status = if (credHits.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.FAIL,
                summary = if (credHits.isEmpty()) {
                    "No hardcoded AWS/Google keys, bearer tokens, or private keys spotted in DEX strings."
                } else {
                    "Found ${credHits.size} potential hardcoded credential pattern(s) in DEX bytecode."
                },
                remediation = "Move secrets to a secure backend or Android Keystore; rotate any embedded API keys.",
                affectedItems = credHits.toList()
            )
        )

        // M5: Insecure Communication
        val usesCleartext = (appFlags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
        val m5Issues = ArrayList<String>()
        if (usesCleartext) m5Issues.add("usesCleartextTraffic=true")
        m5Issues.addAll(httpHits.take(6))
        checks.add(
            PermissionSecurityCheck(
                id = "owasp_m5",
                title = "OWASP M5 · Insecure Communication",
                status = when {
                    usesCleartext && !isSystem -> PermissionCheckStatus.FAIL
                    httpHits.isNotEmpty() && !isSystem -> PermissionCheckStatus.WARN
                    else -> PermissionCheckStatus.PASS
                },
                summary = when {
                    m5Issues.isEmpty() -> "HTTPS enforced and no non-localhost http:// endpoints found in DEX."
                    usesCleartext -> "Cleartext HTTP enabled with ${httpHits.size} http:// endpoint string(s) detected."
                    else -> "Found ${httpHits.size} hardcoded http:// endpoint(s) in DEX bytecode."
                },
                remediation = "Disable cleartext traffic via network_security_config.xml and switch endpoints to HTTPS/TLS.",
                affectedItems = m5Issues
            )
        )

        // M8: Security Misconfiguration (composite summary)
        val misconfig = ArrayList<String>()
        if ((appFlags and ApplicationInfo.FLAG_DEBUGGABLE) != 0 && !isSystem) misconfig.add("debuggable=true")
        if ((appFlags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0 && !isSystem) misconfig.add("allowBackup=true")
        val targetSdk = appInfo?.targetSdkVersion ?: 0
        if (targetSdk in 1..30) misconfig.add("targetSdk=$targetSdk (<31)")
        val openComps = (pkgInfo.activities?.count { it.exported && it.permission.isNullOrBlank() && it.name != launchActivityName } ?: 0) +
            (pkgInfo.services?.count { it.exported && it.permission.isNullOrBlank() } ?: 0) +
            (pkgInfo.receivers?.count { it.exported && it.permission.isNullOrBlank() && it.name !in protectedReceivers } ?: 0) +
            (pkgInfo.providers?.count { it.exported && (it.readPermission.isNullOrBlank() || it.writePermission.isNullOrBlank()) } ?: 0)
        if (openComps > 0) misconfig.add("$openComps unprotected exported component(s)")
        checks.add(
            PermissionSecurityCheck(
                id = "owasp_m8",
                title = "OWASP M8 · Security Misconfiguration",
                status = when {
                    misconfig.any { it == "debuggable=true" } -> PermissionCheckStatus.FAIL
                    misconfig.isNotEmpty() -> PermissionCheckStatus.WARN
                    else -> PermissionCheckStatus.PASS
                },
                summary = if (misconfig.isEmpty()) {
                    "No debuggable, backup, outdated SDK, or unprotected exported component misconfigurations."
                } else {
                    "${misconfig.size} misconfiguration indicator(s) detected."
                },
                remediation = "Disable debuggable/allowBackup in release builds, target API 31+, and guard exported IPC components.",
                affectedItems = misconfig
            )
        )

        // M9: Insecure Data Storage
        val reqPerms = pkgInfo.requestedPermissions?.toSet().orEmpty()
        val hasBroadStorage = "android.permission.MANAGE_EXTERNAL_STORAGE" in reqPerms ||
            "android.permission.WRITE_EXTERNAL_STORAGE" in reqPerms
        val hasExternalFlag = (appFlags and ApplicationInfo.FLAG_EXTERNAL_STORAGE) != 0
        val matchedSensitive = reqPerms.filter { it in SENSITIVE_PERMS }.map { it.substringAfterLast('.') }
        val storageIssues = ArrayList<String>()
        if (hasBroadStorage && matchedSensitive.isNotEmpty()) {
            storageIssues.add("Broad storage + ${matchedSensitive.take(3).joinToString("/")}")
        }
        if (hasExternalFlag) storageIssues.add("FLAG_EXTERNAL_STORAGE")
        checks.add(
            PermissionSecurityCheck(
                id = "owasp_m9",
                title = "OWASP M9 · Insecure Data Storage",
                status = if (storageIssues.isEmpty() || isSystem) PermissionCheckStatus.PASS else PermissionCheckStatus.WARN,
                summary = if (storageIssues.isEmpty()) {
                    "No broad external storage exposure paired with sensitive data categories."
                } else {
                    "App combines broad/external storage with sensitive permissions."
                },
                remediation = "Store sensitive data inside encrypted app-private storage (Android Keystore) instead of shared storage.",
                affectedItems = storageIssues
            )
        )

        // M10: Insufficient Cryptography
        checks.add(
            PermissionSecurityCheck(
                id = "owasp_m10",
                title = "OWASP M10 · Insufficient Cryptography",
                status = if (cryptoHits.isEmpty()) PermissionCheckStatus.PASS else PermissionCheckStatus.WARN,
                summary = if (cryptoHits.isEmpty()) {
                    "No weak cipher, MAC, KDF, or signature algorithms (DES, 3DES, AES/ECB, RC4, HmacMD5/SHA1) spotted."
                } else {
                    "Detected ${cryptoHits.size} weak cryptographic algorithm reference(s) in DEX."
                },
                remediation = "Replace weak ciphers/MACs/signatures with AES-GCM, SHA-256+, and HmacSHA256 via Android Keystore.",
                affectedItems = cryptoHits.toList()
            )
        )

        return checks
    }

    private fun scanDexStrings(apkPaths: List<String>, onString: (String) -> Unit) {
        var dexCount = 0
        for (path in apkPaths) {
            if (path.isBlank()) continue
            runCatching {
                ZipFile(path).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements() && dexCount < MAX_DEX_FILES) {
                        val entry = entries.nextElement()
                        val name = entry.name
                        if (name.startsWith("classes") && name.endsWith(".dex") && entry.size in 112..MAX_DEX_BYTES) {
                            dexCount++
                            val bytes = try {
                                zip.getInputStream(entry).use { input ->
                                    val out = ByteArrayOutputStream(minOf(MAX_DEX_BYTES, 256 * 1024))
                                    val buf = ByteArray(16 * 1024)
                                    var total = 0
                                    while (true) {
                                        val read = input.read(buf)
                                        if (read <= 0) break
                                        total += read
                                        if (total > MAX_DEX_BYTES) return@use null
                                        out.write(buf, 0, read)
                                    }
                                    out.toByteArray()
                                }
                            } catch (_: OutOfMemoryError) {
                                null
                            } ?: continue

                            if (bytes.size < 112 ||
                                bytes[0] != 0x64.toByte() || bytes[1] != 0x65.toByte() ||
                                bytes[2] != 0x78.toByte() || bytes[3] != 0x0A.toByte()
                            ) continue

                            val count = readIntLE(bytes, 56)
                            val off = readIntLE(bytes, 60)
                            if (count <= 0 || off < 0 || off.toLong() + count.toLong() * 4L > bytes.size.toLong()) continue

                            for (i in 0 until count) {
                                val dataOff = readIntLE(bytes, off + i * 4)
                                if (dataOff < 0 || dataOff >= bytes.size - 2) continue
                                var pos = dataOff
                                while (pos < bytes.size && (bytes[pos].toInt() and 0x80) != 0) pos++
                                pos++
                                if (pos >= bytes.size) continue
                                var end = pos
                                val maxEnd = minOf(bytes.size, pos + 200)
                                while (end < maxEnd && bytes[end] != 0.toByte()) end++
                                val len = end - pos
                                if (len in 3..180) {
                                    // Fast pre-check before allocating String
                                    val first = bytes[pos].toInt().toChar()
                                    if (first == 'h' || first == 'H' || first == 'M' || first == 'm' || first == 'S' ||
                                        first == 'A' || first == 'D' || first == 'B' || first == '-' || first == 'R' ||
                                        first == 'P' || first == 'p'
                                    ) {
                                        onString(String(bytes, pos, len, Charsets.UTF_8))
                                    }
                                }
                            }
                        }
                    }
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

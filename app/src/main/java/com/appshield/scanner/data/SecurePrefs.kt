package com.appshield.scanner.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.appshield.scanner.model.ScannerPreferences
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecurePrefs(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    fun saveVtApiKey(rawKey: String) {
        val trimmed = rawKey.filterNot { it.isWhitespace() }
        if (trimmed.isEmpty()) {
            prefs.edit().remove(KEY_VT_ENC).remove(KEY_VT_IV).apply()
            return
        }
        runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            val encrypted = cipher.doFinal(trimmed.toByteArray(Charsets.UTF_8))
            prefs.edit()
                .putString(KEY_VT_ENC, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                .putString(KEY_VT_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                .apply()
        }
    }

    fun getVtApiKey(): String? {
        val encB64 = prefs.getString(KEY_VT_ENC, null) ?: return null
        val ivB64 = prefs.getString(KEY_VT_IV, null) ?: return null
        return runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(Base64.decode(encB64, Base64.NO_WRAP)), Charsets.UTF_8)
        }.getOrNull()
    }

    var autoScanNewInstalls: Boolean
        get() = prefs.getBoolean(KEY_AUTO_SCAN, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_SCAN, value).apply()

    var includeSystemPackages: Boolean
        get() = prefs.getBoolean(KEY_INCLUDE_SYSTEM, false)
        set(value) = prefs.edit().putBoolean(KEY_INCLUDE_SYSTEM, value).apply()

    var autoSyncExodus: Boolean
        get() = prefs.getBoolean(KEY_AUTO_SYNC_EXODUS, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_SYNC_EXODUS, value).apply()

    var autoSyncCves: Boolean
        get() = prefs.getBoolean(KEY_AUTO_SYNC_CVES, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_SYNC_CVES, value).apply()

    var autoAuditIpc: Boolean
        get() = prefs.getBoolean(KEY_AUTO_AUDIT_IPC, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_AUDIT_IPC, value).apply()

    var notificationsEnabled: Boolean
        get() = prefs.getBoolean(KEY_NOTIF_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_NOTIF_ENABLED, value).apply()

    var selectedScanModeName: String
        get() = prefs.getString(KEY_SCAN_MODE, "FULL_VT") ?: "FULL_VT"
        set(value) = prefs.edit().putString(KEY_SCAN_MODE, value).apply()

    var lastScanEpochMs: Long
        get() = prefs.getLong(KEY_LAST_SCAN, 0L)
        set(value) = prefs.edit().putLong(KEY_LAST_SCAN, value).apply()

    var exodusTrackerCount: Int
        get() = prefs.getInt(KEY_EXODUS_COUNT, 428)
        set(value) = prefs.edit().putInt(KEY_EXODUS_COUNT, value).apply()

    var exodusLastUpdatedEpochMs: Long
        get() = prefs.getLong(KEY_EXODUS_UPDATED, System.currentTimeMillis())
        set(value) = prefs.edit().putLong(KEY_EXODUS_UPDATED, value).apply()

    var cveTotalCount: Int
        get() = prefs.getInt(KEY_CVE_COUNT, 0)
        set(value) = prefs.edit().putInt(KEY_CVE_COUNT, value).apply()

    var cveLastSyncedEpochMs: Long
        get() = prefs.getLong(KEY_CVE_SYNCED, 0L)
        set(value) = prefs.edit().putLong(KEY_CVE_SYNCED, value).apply()

    var vtHourlyUsed: Int
        get() = prefs.getInt(KEY_VT_HOURLY_USED, 0)
        set(value) = prefs.edit().putInt(KEY_VT_HOURLY_USED, value).apply()

    var vtHourlyLimit: Int
        get() = prefs.getInt(KEY_VT_HOURLY_LIMIT, 240)
        set(value) = prefs.edit().putInt(KEY_VT_HOURLY_LIMIT, value).apply()

    var vtDailyUsed: Int
        get() = prefs.getInt(KEY_VT_USED, 0)
        set(value) = prefs.edit().putInt(KEY_VT_USED, value).apply()

    var vtDailyLimit: Int
        get() = prefs.getInt(KEY_VT_LIMIT, 500)
        set(value) = prefs.edit().putInt(KEY_VT_LIMIT, value).apply()

    var vtMonthlyUsed: Int
        get() = prefs.getInt(KEY_VT_MONTHLY_USED, 0)
        set(value) = prefs.edit().putInt(KEY_VT_MONTHLY_USED, value).apply()

    var vtMonthlyLimit: Int
        get() = prefs.getInt(KEY_VT_MONTHLY_LIMIT, 15500)
        set(value) = prefs.edit().putInt(KEY_VT_MONTHLY_LIMIT, value).apply()

    fun saveVtCallTimestamps(timestamps: List<Long>) {
        prefs.edit().putString(KEY_VT_TIMESTAMPS, timestamps.joinToString(",")).apply()
    }

    fun loadVtCallTimestamps(): List<Long> {
        val raw = prefs.getString(KEY_VT_TIMESTAMPS, null) ?: return emptyList()
        return raw.split(',').mapNotNull { it.toLongOrNull() }
    }

    fun incrementVtUsage() {
        vtDailyUsed += 1
        vtHourlyUsed += 1
        vtMonthlyUsed += 1
    }

    fun snapshot(): ScannerPreferences {
        val raw = getVtApiKey().orEmpty()
        return ScannerPreferences(
            hasVtKey = raw.length >= 16,
            vtApiKeyMasked = if (raw.length > 8) "${raw.take(4)}••••••••${raw.takeLast(4)}" else "",
            autoScanNewInstalls = autoScanNewInstalls,
            includeSystemPackages = includeSystemPackages,
            autoSyncExodus = autoSyncExodus,
            autoSyncCves = autoSyncCves,
            autoAuditIpc = autoAuditIpc,
            notificationsEnabled = notificationsEnabled,
            lastScanEpochMs = lastScanEpochMs,
            exodusTrackerCount = exodusTrackerCount,
            exodusLastUpdatedEpochMs = exodusLastUpdatedEpochMs,
            cveTotalCount = cveTotalCount,
            cveLastSyncedEpochMs = cveLastSyncedEpochMs,
            vtHourlyUsed = vtHourlyUsed,
            vtHourlyLimit = vtHourlyLimit,
            vtDailyUsed = vtDailyUsed,
            vtDailyLimit = vtDailyLimit,
            vtMonthlyUsed = vtMonthlyUsed,
            vtMonthlyLimit = vtMonthlyLimit
        )
    }

    companion object {
        private const val PREFS_NAME = "appshield_secure_prefs"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "appshield_vt_aes_key"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"

        private const val KEY_VT_ENC = "vt_key_enc"
        private const val KEY_VT_IV = "vt_key_iv"
        private const val KEY_AUTO_SCAN = "auto_scan_new_installs"
        private const val KEY_INCLUDE_SYSTEM = "include_system_packages"
        private const val KEY_AUTO_SYNC_EXODUS = "auto_sync_exodus"
        private const val KEY_AUTO_SYNC_CVES = "auto_sync_cves"
        private const val KEY_AUTO_AUDIT_IPC = "auto_audit_ipc"
        private const val KEY_NOTIF_ENABLED = "notifications_enabled"
        private const val KEY_SCAN_MODE = "selected_scan_mode"
        private const val KEY_LAST_SCAN = "last_scan_epoch_ms"
        private const val KEY_EXODUS_COUNT = "exodus_tracker_count"
        private const val KEY_EXODUS_UPDATED = "exodus_last_updated_ms"
        private const val KEY_CVE_COUNT = "cve_total_count"
        private const val KEY_CVE_SYNCED = "cve_last_synced_ms"
        private const val KEY_VT_HOURLY_USED = "vt_hourly_used"
        private const val KEY_VT_HOURLY_LIMIT = "vt_hourly_limit"
        private const val KEY_VT_USED = "vt_daily_used"
        private const val KEY_VT_LIMIT = "vt_daily_limit"
        private const val KEY_VT_MONTHLY_USED = "vt_monthly_used"
        private const val KEY_VT_MONTHLY_LIMIT = "vt_monthly_limit"
        private const val KEY_VT_TIMESTAMPS = "vt_call_timestamps"
    }
}

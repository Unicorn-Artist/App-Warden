package com.appshield.scanner

import android.app.Application
import com.appshield.scanner.data.SecurePrefs
import com.appshield.scanner.scanner.ApkAnalyzer
import com.appshield.scanner.scanner.CveRepository
import com.appshield.scanner.scanner.NotificationHelper
import com.appshield.scanner.scanner.TrackerRepository
import com.appshield.scanner.scanner.VirusTotalClient

class AppShieldApplication : Application() {
    lateinit var prefs: SecurePrefs
        private set
    lateinit var trackerRepository: TrackerRepository
        private set
    lateinit var apkAnalyzer: ApkAnalyzer
        private set
    lateinit var cveRepository: CveRepository
        private set
    lateinit var virusTotalClient: VirusTotalClient
        private set

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.ensureChannels(this)
        prefs = SecurePrefs(this)
        trackerRepository = TrackerRepository(this)
        apkAnalyzer = ApkAnalyzer(this, trackerRepository)
        cveRepository = CveRepository(this)
        virusTotalClient = VirusTotalClient().apply {
            rateLimiter.restoreCallTimestamps(prefs.loadVtCallTimestamps())
            rateLimiter.onCallRecorded = { stamps ->
                prefs.saveVtCallTimestamps(stamps)
            }
        }
    }
}

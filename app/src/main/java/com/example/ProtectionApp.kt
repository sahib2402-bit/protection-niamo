package com.example

import android.app.Application
import com.example.data.AppDatabase
import com.example.data.OfflineDataRepository
import com.example.data.SettingsRepository
import com.example.engine.ApkAnalyzer
import com.example.engine.ApkExportManager
import com.example.engine.ApkProtectionEngine
import com.example.engine.ApkSigningEngine
import com.example.engine.AntiTamperEngine
import com.example.engine.InstalledAppsRepository

class AppContainer(application: Application) {
    val database: AppDatabase = AppDatabase.getInstance(application)
    val offlineRepository: OfflineDataRepository = OfflineDataRepository(database)
    val settingsRepository: SettingsRepository = SettingsRepository(application)
    val apkAnalyzer: ApkAnalyzer = ApkAnalyzer(application)
    val antiTamperEngine: AntiTamperEngine = AntiTamperEngine(application, apkAnalyzer)
    val signingEngine: ApkSigningEngine = ApkSigningEngine(application, apkAnalyzer)
    val exportManager: ApkExportManager = ApkExportManager(application)
    val protectionEngine: ApkProtectionEngine = ApkProtectionEngine(application, signingEngine, exportManager, antiTamperEngine)
    val installedAppsRepository: InstalledAppsRepository = InstalledAppsRepository(application)
}

class ProtectionApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}

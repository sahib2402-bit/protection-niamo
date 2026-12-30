package com.example.ui

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.ProtectionApp
import com.example.data.BuildBaselineEntity
import com.example.data.KeystoreEntity
import com.example.data.ProjectEntity
import com.example.data.ProtectionRecordEntity
import com.example.data.SecurityEventEntity
import com.example.engine.ApkExportManager
import com.example.engine.ApkSigningEngine
import com.example.model.ApkAnalysisReport
import com.example.model.AppSettingsState
import com.example.model.BuildFingerprint
import com.example.model.DefenseGuardResult
import com.example.model.GuardStatus
import com.example.model.InstalledAppInfo
import com.example.model.IntegrityLockState
import com.example.model.KeystoreProfile
import com.example.model.ModuleStatus
import com.example.model.NavDestination
import com.example.model.ProcessingMode
import com.example.model.ProtectionBuildResult
import com.example.model.ProtectionOptions
import com.example.model.ProtectionPreset
import com.example.model.ProtectionProfile
import com.example.model.ProtectionProgress
import com.example.model.TamperVerificationReport
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

data class MainUiState(
    val currentDestination: NavDestination = NavDestination.HOME,
    val selectedProfile: ProtectionProfile = ProtectionProfile.ADVANCED,
    val isAnalyzing: Boolean = false,
    val analysisStage: String = "",
    val analysisPercent: Int = 0,
    val activeProjectId: Long = 0L,
    val activeAnalysis: ApkAnalysisReport? = null,
    val protectionProgress: ProtectionProgress = ProtectionProgress(),
    val latestBuildResult: ProtectionBuildResult? = null,
    val installedApps: List<InstalledAppInfo> = emptyList(),
    val isLoadingInstalledApps: Boolean = false,
    val selectedReportRecordId: Long? = null,
    val statusBannerMessage: String? = null,
    val errorDialogMessage: String? = null,
    val pendingInstallPermissionIntent: Intent? = null,
    val activeKeystore: KeystoreProfile? = null,
    val selfRuntimeGuards: List<DefenseGuardResult> = emptyList(),
    val latestTamperReport: TamperVerificationReport? = null,
    val isVerifyingTamper: Boolean = false,
    val pendingTamperBaseline: BuildFingerprint? = null,
    val integrityLockState: IntegrityLockState = IntegrityLockState()
)

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val container = (application as ProtectionApp).container
    private val offlineRepo = container.offlineRepository
    private val settingsRepo = container.settingsRepository
    private val analyzer = container.apkAnalyzer
    private val antiTamperEngine = container.antiTamperEngine
    private val signingEngine = container.signingEngine
    private val exportManager = container.exportManager
    private val protectionEngine = container.protectionEngine
    val installedAppsRepo = container.installedAppsRepository

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private val navHistory = ArrayDeque<NavDestination>()

    val projects: StateFlow<List<ProjectEntity>> = offlineRepo.projects
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val records: StateFlow<List<ProtectionRecordEntity>> = offlineRepo.records
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val keystores: StateFlow<List<KeystoreEntity>> = offlineRepo.keystores
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val baselines: StateFlow<List<BuildBaselineEntity>> = offlineRepo.baselines
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val securityEvents: StateFlow<List<SecurityEventEntity>> = offlineRepo.securityEvents
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val settings: StateFlow<AppSettingsState> = settingsRepo.settingsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), AppSettingsState())

    init {
        _uiState.update { it.copy(selfRuntimeGuards = antiTamperEngine.getSelfRuntimeIntegritySummary()) }
        viewModelScope.launch {
            bootstrapDefaultKeystore()
            settingsRepo.settingsFlow.collect { s ->
                _uiState.update { it.copy(selectedProfile = s.defaultProfile) }
                refreshActiveKeystore(s.activeKeystoreId)
            }
        }
    }

    fun refreshSelfIntegrity() {
        val guards = antiTamperEngine.getSelfRuntimeIntegritySummary()
        _uiState.update { it.copy(selfRuntimeGuards = guards) }
    }

    private suspend fun bootstrapDefaultKeystore() {
        runCatching {
            val existing = offlineRepo.getBuiltInKeystore()
            if (existing == null || !File(existing.filePath).exists()) {
                val created = signingEngine.ensureDefaultKeystore()
                val entity = KeystoreEntity(
                    displayName = created.displayName,
                    filePath = created.filePath,
                    alias = created.alias,
                    storeType = created.storeType,
                    storePassword = ApkSigningEngine.DEFAULT_PASS,
                    keyPassword = ApkSigningEngine.DEFAULT_PASS,
                    certSubject = created.certSubject,
                    certSha256 = created.certSha256,
                    validUntil = created.validUntil,
                    isBuiltIn = true,
                    createdAtMillis = created.createdAtMillis
                )
                val id = offlineRepo.saveKeystore(entity)
                if (settings.value.activeKeystoreId == null) {
                    settingsRepo.updateActiveKeystoreId(id)
                }
                _uiState.update { it.copy(activeKeystore = created.copy(id = id)) }
            } else {
                _uiState.update { it.copy(activeKeystore = existing.toProfile()) }
            }
        }.onFailure { err ->
            _uiState.update {
                it.copy(errorDialogMessage = "Failed to initialize local signing keystore: ${err.message}")
            }
        }
    }

    private suspend fun refreshActiveKeystore(preferredId: Long?) {
        val chosen = (preferredId?.let { offlineRepo.getKeystoreById(it) })
            ?: offlineRepo.getBuiltInKeystore()
        if (chosen != null) {
            _uiState.update { it.copy(activeKeystore = chosen.toProfile()) }
        }
    }

    fun navigateTo(destination: NavDestination) {
        val current = _uiState.value.currentDestination
        if (current != destination) {
            navHistory.addLast(current)
            if (navHistory.size > 20) navHistory.removeFirst()
            _uiState.update { it.copy(currentDestination = destination) }
        }
        if (destination == NavDestination.INSTALLED_APPS && _uiState.value.installedApps.isEmpty()) {
            loadInstalledApps()
        }
    }

    fun navigateBack(): Boolean {
        return if (navHistory.isNotEmpty()) {
            val prev = navHistory.removeLast()
            _uiState.update { it.copy(currentDestination = prev) }
            true
        } else if (_uiState.value.currentDestination != NavDestination.HOME) {
            _uiState.update { it.copy(currentDestination = NavDestination.HOME) }
            true
        } else {
            false
        }
    }

    fun clearBanner() {
        _uiState.update { it.copy(statusBannerMessage = null) }
    }

    fun dismissError() {
        _uiState.update { it.copy(errorDialogMessage = null) }
    }

    fun dismissPendingPermissionIntent() {
        _uiState.update { it.copy(pendingInstallPermissionIntent = null) }
    }

    fun selectProfile(profile: ProtectionProfile) {
        _uiState.update { it.copy(selectedProfile = profile) }
        viewModelScope.launch { settingsRepo.updateProfile(profile) }
    }

    fun importApkUri(uri: Uri) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isAnalyzing = true,
                    analysisStage = "Copying APK into secure offline workspace…",
                    analysisPercent = 5,
                    latestBuildResult = null,
                    protectionProgress = ProtectionProgress(),
                    currentDestination = NavDestination.PROTECTION
                )
            }
            settingsRepo.updateLastImportUri(uri.toString())

            val copyResult = exportManager.copyUriToWorkFile(uri, "imported")
            val (localFile, displayName) = copyResult.getOrElse { err ->
                _uiState.update {
                    it.copy(
                        isAnalyzing = false,
                        errorDialogMessage = err.message ?: "Unable to read the selected APK file."
                    )
                }
                return@launch
            }

            runAnalysis(
                file = localFile,
                sourceLabel = displayName,
                sourceUriString = uri.toString(),
                isFromInstalled = false,
                splitPaths = emptyList()
            )
        }
    }

    fun loadInstalledApps(forceRefresh: Boolean = false) {
        if (_uiState.value.isLoadingInstalledApps) return
        if (!forceRefresh && _uiState.value.installedApps.isNotEmpty()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isLoadingInstalledApps = true) }
            val list = installedAppsRepo.loadInstalledApps()
            _uiState.update {
                it.copy(
                    installedApps = list,
                    isLoadingInstalledApps = false
                )
            }
        }
    }

    fun selectInstalledApp(app: InstalledAppInfo) {
        viewModelScope.launch {
            val baseFile = File(app.sourceDir)
            if (!baseFile.exists() || !baseFile.canRead()) {
                _uiState.update {
                    it.copy(errorDialogMessage = "Selected application APK path is no longer accessible.")
                }
                return@launch
            }
            _uiState.update {
                it.copy(
                    isAnalyzing = true,
                    analysisStage = "Reading ${app.appName} APK…",
                    analysisPercent = 8,
                    latestBuildResult = null,
                    protectionProgress = ProtectionProgress(),
                    currentDestination = NavDestination.PROTECTION
                )
            }
            runAnalysis(
                file = baseFile,
                sourceLabel = "${app.appName}.apk",
                sourceUriString = null,
                isFromInstalled = true,
                splitPaths = app.splitSourceDirs
            )
        }
    }

    fun openSavedProject(project: ProjectEntity) {
        viewModelScope.launch {
            val apkFile = File(project.localApkPath)
            if (!apkFile.exists() || !apkFile.canRead()) {
                _uiState.update {
                    it.copy(errorDialogMessage = "Saved project APK file is missing or was removed from storage.")
                }
                return@launch
            }
            _uiState.update {
                it.copy(
                    isAnalyzing = true,
                    analysisStage = "Reloading analysis for ${project.appName}…",
                    analysisPercent = 10,
                    latestBuildResult = null,
                    protectionProgress = ProtectionProgress(),
                    currentDestination = NavDestination.PROTECTION
                )
            }
            val splitPaths = project.splitPathsJoined.split("|").filter { it.isNotBlank() }
            runAnalysis(
                file = apkFile,
                sourceLabel = "${project.appName}.apk",
                sourceUriString = project.sourceUriString,
                isFromInstalled = project.isFromInstalledApp,
                splitPaths = splitPaths,
                existingProjectId = project.id
            )
        }
    }

    private suspend fun runAnalysis(
        file: File,
        sourceLabel: String,
        sourceUriString: String?,
        isFromInstalled: Boolean,
        splitPaths: List<String>,
        existingProjectId: Long = 0L
    ) {
        val currentSettings = settings.value
        val result = analyzer.analyzeApkFile(
            apkFile = file,
            sourceLabel = sourceLabel,
            sourceUriString = sourceUriString,
            isFromInstalledApp = isFromInstalled,
            splitApkPaths = splitPaths,
            bufferSize = currentSettings.processingMode.bufferSizeBytes,
            scanDexStrings = true,
            onStage = { stage, pct ->
                _uiState.update { it.copy(analysisStage = stage, analysisPercent = pct) }
            }
        )

        result.onSuccess { report ->
            val projectId = if (existingProjectId > 0L) {
                existingProjectId
            } else {
                offlineRepo.saveProject(
                    ProjectEntity(
                        appName = report.appName,
                        packageName = report.packageName,
                        versionName = report.versionName,
                        versionCode = report.versionCode,
                        localApkPath = report.localFilePath,
                        sourceUriString = report.sourceUriString,
                        isFromInstalledApp = report.isFromInstalledApp,
                        fileSizeBytes = report.fileSizeBytes,
                        apkSha256 = report.apkSha256,
                        securityScore = report.securityScore,
                        dexCount = report.dexFiles.size,
                        nativeAbiSummary = report.detectedAbis.joinToString(", ").ifBlank { "Pure DEX" },
                        isSplitApk = report.isSplitApk,
                        splitApkCount = report.splitApkCount,
                        splitPathsJoined = report.splitApkPaths.joinToString("|"),
                        certSha256 = report.certificates.firstOrNull()?.sha256,
                        analyzedAtMillis = report.analyzedAtMillis
                    )
                )
            }
            _uiState.update {
                it.copy(
                    isAnalyzing = false,
                    analysisStage = "",
                    analysisPercent = 100,
                    activeProjectId = projectId,
                    activeAnalysis = report,
                    statusBannerMessage = "Analyzed ${report.appName} (Score: ${report.securityScore}/100)"
                )
            }
        }.onFailure { err ->
            _uiState.update {
                it.copy(
                    isAnalyzing = false,
                    analysisStage = "",
                    errorDialogMessage = err.message ?: "The selected file is not a valid APK archive."
                )
            }
        }
    }

    fun startProtection() {
        if (_uiState.value.integrityLockState.isLocked) {
            _uiState.update {
                it.copy(errorDialogMessage = "Protected operations are locked due to a failed integrity verification. Review the diagnostic report or reset safe mode first.")
            }
            return
        }
        val analysis = _uiState.value.activeAnalysis ?: run {
            _uiState.update { it.copy(errorDialogMessage = "Please import or select an APK first.") }
            return
        }
        if (_uiState.value.protectionProgress.isRunning) return

        viewModelScope.launch {
            val currentSettings = settings.value
            val ksEntity = (currentSettings.activeKeystoreId?.let { offlineRepo.getKeystoreById(it) })
                ?: offlineRepo.getBuiltInKeystore()
                ?: run {
                    bootstrapDefaultKeystore()
                    offlineRepo.getBuiltInKeystore()
                }
            if (ksEntity == null || !File(ksEntity.filePath).exists()) {
                _uiState.update { it.copy(errorDialogMessage = "Signing keystore could not be loaded.") }
                return@launch
            }

            _uiState.update {
                it.copy(
                    latestBuildResult = null,
                    protectionProgress = ProtectionProgress(
                        isRunning = true,
                        percent = 2,
                        currentStage = "Preparing protection engine…"
                    )
                )
            }

            val buildResult = protectionEngine.runProtection(
                projectId = _uiState.value.activeProjectId,
                analysis = analysis,
                profile = _uiState.value.selectedProfile,
                settings = currentSettings,
                keystore = ksEntity.toProfile(),
                keystoreStorePassword = ksEntity.storePassword,
                keystoreKeyPassword = ksEntity.keyPassword,
                onProgress = { progress ->
                    _uiState.update { it.copy(protectionProgress = progress) }
                }
            )

            buildResult.onSuccess { built ->
                val recId = offlineRepo.saveRecord(
                    ProtectionRecordEntity(
                        projectId = built.projectId,
                        appName = built.appName,
                        packageName = built.packageName,
                        profileName = built.profile.displayName,
                        outputApkName = built.outputApkName,
                        outputApkPath = built.outputApkPath,
                        exportedApkUri = built.exportedApkUri,
                        exportedFolderUri = built.exportedFolderUri,
                        exportedFolderDisplay = built.exportedFolderDisplay,
                        reportFilePath = built.reportFilePath,
                        backupApkPath = built.backupApkPath,
                        originalSizeBytes = built.originalSizeBytes,
                        outputSizeBytes = built.outputSizeBytes,
                        durationMs = built.durationMs,
                        verifiedPassed = built.verification.isVerified,
                        v1Verified = built.verification.v1Verified,
                        v2Verified = built.verification.v2Verified,
                        v3Verified = built.verification.v3Verified,
                        identityChanged = built.identityChanged,
                        newCertSha256 = built.newCertSha256,
                        appliedCount = built.modules.count { it.status == ModuleStatus.APPLIED },
                        warningCount = built.modules.count { it.status == ModuleStatus.WARNING } + built.warnings.size,
                        skippedCount = built.modules.count { it.status == ModuleStatus.SKIPPED },
                        reportText = built.fullReportText,
                        createdAtMillis = built.createdAtMillis
                    )
                )
                built.coverage?.buildFingerprint?.let { fp ->
                    offlineRepo.saveBaseline(BuildBaselineEntity.fromModel(fp))
                }
                _uiState.update {
                    it.copy(
                        latestBuildResult = built.copy(recordId = recId),
                        selectedReportRecordId = recId,
                        latestTamperReport = null,
                        statusBannerMessage = "Protected APK verified, fingerprinted & exported."
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        errorDialogMessage = err.message ?: "APK protection failed. Original file is untouched."
                    )
                }
            }
        }
    }

    fun clearActiveBuild() {
        _uiState.update {
            it.copy(
                latestBuildResult = null,
                protectionProgress = ProtectionProgress()
            )
        }
    }

    fun installApk(apkPath: String) {
        when (val outcome = exportManager.launchApkInstaller(apkPath)) {
            is ApkExportManager.InstallLaunchOutcome.Launched -> {
                _uiState.update { it.copy(statusBannerMessage = "Opened Android Package Installer.") }
            }
            is ApkExportManager.InstallLaunchOutcome.NeedsPermission -> {
                _uiState.update { it.copy(pendingInstallPermissionIntent = outcome.settingsIntent) }
            }
            is ApkExportManager.InstallLaunchOutcome.Error -> {
                _uiState.update { it.copy(errorDialogMessage = outcome.message) }
            }
        }
    }

    fun openOutputFolder(folderUri: String?, displayFolder: String) {
        val opened = exportManager.openOutputFolder(folderUri, displayFolder)
        if (!opened) {
            _uiState.update {
                it.copy(statusBannerMessage = "Output saved at: $displayFolder")
            }
        }
    }

    fun shareReport(reportPath: String, appName: String) {
        runCatching { exportManager.shareReport(reportPath, appName) }
            .onFailure {
                _uiState.update { st -> st.copy(errorDialogMessage = "Unable to share report: ${it.message}") }
            }
    }

    fun viewReportForRecord(recordId: Long) {
        _uiState.update { it.copy(selectedReportRecordId = recordId) }
        navigateTo(NavDestination.REPORTS)
    }

    fun deleteProject(id: Long) {
        viewModelScope.launch {
            offlineRepo.deleteProject(id)
            if (_uiState.value.activeProjectId == id) {
                _uiState.update { it.copy(activeProjectId = 0L, activeAnalysis = null, latestBuildResult = null) }
            }
        }
    }

    fun deleteRecord(id: Long) {
        viewModelScope.launch {
            offlineRepo.deleteRecord(id)
            if (_uiState.value.selectedReportRecordId == id) {
                _uiState.update { it.copy(selectedReportRecordId = null) }
            }
        }
    }

    fun setOutputFolderUri(uri: Uri?) {
        viewModelScope.launch {
            if (uri == null) {
                settingsRepo.updateOutputTree(null, null)
                _uiState.update { it.copy(statusBannerMessage = "Reset export folder to Downloads/N Ultimate Protection Maker/") }
            } else {
                val label = uri.lastPathSegment?.substringAfter(':') ?: uri.toString()
                settingsRepo.updateOutputTree(uri.toString(), label)
                _uiState.update { it.copy(statusBannerMessage = "Export folder updated: $label") }
            }
        }
    }

    fun updateSignSchemes(v1: Boolean, v2: Boolean, v3: Boolean) {
        if (!v1 && !v2 && !v3) {
            _uiState.update { it.copy(statusBannerMessage = "At least one signature scheme (V1/V2/V3) must remain enabled.") }
            return
        }
        viewModelScope.launch { settingsRepo.updateSignSchemes(v1, v2, v3) }
    }

    fun updateAlignPage(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateAlignPage(enabled) }
    }

    fun updateAutoBackup(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateAutoBackup(enabled) }
    }

    fun updateEmbedManifest(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.updateEmbedManifest(enabled) }
    }

    fun updateProcessingMode(mode: ProcessingMode) {
        viewModelScope.launch { settingsRepo.updateProcessingMode(mode) }
    }

    fun setActiveKeystore(id: Long) {
        viewModelScope.launch {
            settingsRepo.updateActiveKeystoreId(id)
            refreshActiveKeystore(id)
            _uiState.update { it.copy(statusBannerMessage = "Active signing keystore updated.") }
        }
    }

    fun deleteCustomKeystore(id: Long) {
        viewModelScope.launch {
            val active = settings.value.activeKeystoreId
            offlineRepo.deleteCustomKeystore(id)
            if (active == id) {
                val builtin = offlineRepo.getBuiltInKeystore()
                if (builtin != null) {
                    settingsRepo.updateActiveKeystoreId(builtin.id)
                    _uiState.update { it.copy(activeKeystore = builtin.toProfile()) }
                }
            }
        }
    }

    fun generateCustomKeystore(
        displayName: String,
        commonName: String,
        organization: String,
        alias: String,
        password: String
    ) {
        viewModelScope.launch {
            runCatching {
                val profile = signingEngine.createOfflineKeystore(
                    displayName = displayName,
                    commonName = commonName,
                    organization = organization,
                    alias = alias,
                    password = password
                )
                val id = offlineRepo.saveKeystore(
                    KeystoreEntity(
                        displayName = profile.displayName,
                        filePath = profile.filePath,
                        alias = profile.alias,
                        storeType = profile.storeType,
                        storePassword = password.ifBlank { ApkSigningEngine.DEFAULT_PASS },
                        keyPassword = password.ifBlank { ApkSigningEngine.DEFAULT_PASS },
                        certSubject = profile.certSubject,
                        certSha256 = profile.certSha256,
                        validUntil = profile.validUntil,
                        isBuiltIn = false,
                        createdAtMillis = profile.createdAtMillis
                    )
                )
                settingsRepo.updateActiveKeystoreId(id)
                _uiState.update {
                    it.copy(
                        activeKeystore = profile.copy(id = id),
                        statusBannerMessage = "Generated RSA-2048 keystore: ${profile.displayName}"
                    )
                }
            }.onFailure { err ->
                _uiState.update { it.copy(errorDialogMessage = "Keystore generation failed: ${err.message}") }
            }
        }
    }

    fun importCustomKeystore(
        uri: Uri,
        displayName: String,
        alias: String,
        storePassword: String,
        keyPassword: String
    ) {
        viewModelScope.launch {
            val copy = exportManager.copyUriToWorkFile(uri, "keystore")
            val (tempFile, fileName) = copy.getOrElse { err ->
                _uiState.update { it.copy(errorDialogMessage = "Failed to read keystore file: ${err.message}") }
                return@launch
            }
            val result = signingEngine.inspectAndCopyCustomKeystore(
                tempFile = tempFile,
                displayName = displayName.ifBlank { fileName },
                alias = alias,
                storePassword = storePassword,
                keyPassword = keyPassword.ifBlank { storePassword }
            )
            runCatching { tempFile.delete() }

            result.onSuccess { profile ->
                val id = offlineRepo.saveKeystore(
                    KeystoreEntity(
                        displayName = profile.displayName,
                        filePath = profile.filePath,
                        alias = profile.alias,
                        storeType = profile.storeType,
                        storePassword = storePassword,
                        keyPassword = keyPassword.ifBlank { storePassword },
                        certSubject = profile.certSubject,
                        certSha256 = profile.certSha256,
                        validUntil = profile.validUntil,
                        isBuiltIn = false,
                        createdAtMillis = profile.createdAtMillis
                    )
                )
                settingsRepo.updateActiveKeystoreId(id)
                _uiState.update {
                    it.copy(
                        activeKeystore = profile.copy(id = id),
                        statusBannerMessage = "Imported keystore: ${profile.displayName}"
                    )
                }
            }.onFailure { err ->
                _uiState.update { it.copy(errorDialogMessage = err.message ?: "Keystore import failed.") }
            }
        }
    }

    fun selectPreset(preset: ProtectionPreset) {
        viewModelScope.launch {
            val current = settings.value.protectionOptions
            val updated = preset.toDefaultOptions(
                currentExclusions = current.stringExclusionsCsv,
                currentClassExclusions = current.classExclusionsCsv
            )
            settingsRepo.updateProtectionOptions(updated)
            _uiState.update {
                it.copy(
                    selectedProfile = preset.toProfile(),
                    statusBannerMessage = "Activated ${preset.displayName} preset (real options updated)."
                )
            }
        }
    }

    fun updateProtectionOptions(options: ProtectionOptions) {
        viewModelScope.launch {
            settingsRepo.updateProtectionOptions(options)
        }
    }

    fun unlockIntegrityLock() {
        _uiState.update {
            it.copy(
                integrityLockState = IntegrityLockState(),
                statusBannerMessage = "Integrity lock cleared (no user data or APKs were deleted)."
            )
        }
    }

    fun verifyLatestBuildIntegrity() {
        val built = _uiState.value.latestBuildResult ?: return
        val fp = built.coverage?.buildFingerprint ?: run {
            _uiState.update { it.copy(statusBannerMessage = "No build fingerprint recorded for this build.") }
            return
        }
        viewModelScope.launch {
            val target = File(built.outputApkPath)
            if (!target.exists()) {
                _uiState.update { it.copy(errorDialogMessage = "Protected APK file is no longer at ${built.outputApkPath}") }
                return@launch
            }
            _uiState.update { it.copy(isVerifyingTamper = true) }
            val report = antiTamperEngine.verifyApkAgainstBaseline(
                targetApk = target,
                baseline = fp,
                options = settings.value.protectionOptions
            )
            handleTamperReport(fp.appName, report)
        }
    }

    fun verifySavedRecordIntegrity(record: ProtectionRecordEntity) {
        viewModelScope.launch {
            val baselineEntity = offlineRepo.getLatestBaselineForPackage(record.packageName)
            if (baselineEntity == null) {
                _uiState.update {
                    it.copy(statusBannerMessage = "No trusted Room baseline found for ${record.appName}. Rebuild with v2 engine first.")
                }
                return@launch
            }
            val target = File(record.outputApkPath)
            if (!target.exists()) {
                _uiState.update { it.copy(errorDialogMessage = "Saved APK file missing: ${record.outputApkName}") }
                return@launch
            }
            _uiState.update { it.copy(isVerifyingTamper = true) }
            val report = antiTamperEngine.verifyApkAgainstBaseline(
                targetApk = target,
                baseline = baselineEntity.toModel(),
                options = settings.value.protectionOptions
            )
            handleTamperReport(record.appName, report)
        }
    }

    fun prepareExternalTamperVerify(baseline: BuildFingerprint) {
        _uiState.update { it.copy(pendingTamperBaseline = baseline) }
    }

    fun clearPendingTamperBaseline() {
        _uiState.update { it.copy(pendingTamperBaseline = null) }
    }

    fun verifyExternalApkUri(uri: Uri) {
        val baseline = _uiState.value.pendingTamperBaseline ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isVerifyingTamper = true, pendingTamperBaseline = null) }
            val copied = exportManager.copyUriToWorkFile(uri, "verify")
            val (tempFile, _) = copied.getOrElse { err ->
                _uiState.update {
                    it.copy(isVerifyingTamper = false, errorDialogMessage = "Unable to read APK for verification: ${err.message}")
                }
                return@launch
            }
            try {
                val report = antiTamperEngine.verifyApkAgainstBaseline(
                    targetApk = tempFile,
                    baseline = baseline,
                    options = settings.value.protectionOptions
                )
                handleTamperReport(baseline.appName, report)
            } finally {
                runCatching { tempFile.delete() }
            }
        }
    }

    private suspend fun handleTamperReport(appName: String, report: TamperVerificationReport) {
        val failedList = report.guards
            .filter { it.status == GuardStatus.TAMPERED }
            .map { it.name }
        val tamperResponseActive = settings.value.protectionOptions.enableTamperResponse

        if (!report.isOverallIntact) {
            offlineRepo.saveSecurityEvent(
                SecurityEventEntity(
                    buildId = report.buildId,
                    appName = appName,
                    packageName = report.packageName,
                    failedGuards = failedList.joinToString(", "),
                    summaryMessage = report.summaryMessage,
                    severity = "CRITICAL",
                    createdAtMillis = report.checkedAtMillis
                )
            )
        }
        _uiState.update {
            it.copy(
                isVerifyingTamper = false,
                latestTamperReport = report,
                integrityLockState = if (!report.isOverallIntact && tamperResponseActive) {
                    IntegrityLockState(
                        isLocked = true,
                        buildId = report.buildId,
                        appName = appName,
                        summaryMessage = report.summaryMessage,
                        failedGuards = failedList,
                        detectedAtMillis = report.checkedAtMillis
                    )
                } else {
                    it.integrityLockState
                },
                statusBannerMessage = report.summaryMessage
            )
        }
    }

    fun dismissTamperReport() {
        _uiState.update { it.copy(latestTamperReport = null) }
    }

    fun deleteSecurityEvent(id: Long) {
        viewModelScope.launch { offlineRepo.deleteSecurityEvent(id) }
    }

    fun clearSecurityEvents() {
        viewModelScope.launch { offlineRepo.clearSecurityEvents() }
    }

    fun clearTempCache() {
        viewModelScope.launch {
            val cache = File(getApplication<Application>().cacheDir, "apk_work")
            val freed = runCatching {
                val size = cache.walkTopDown().filter { it.isFile }.sumOf { it.length() }
                cache.deleteRecursively()
                cache.mkdirs()
                size
            }.getOrDefault(0L)
            _uiState.update {
                it.copy(
                    statusBannerMessage = "Cleared temporary work cache (${com.example.engine.CryptoUtils.formatBytes(freed)} freed)."
                )
            }
        }
    }
}

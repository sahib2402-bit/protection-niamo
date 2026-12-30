package com.example.model

enum class NavDestination(val label: String, val shortLabel: String) {
    HOME("Home", "Home"),
    PROJECTS("Projects", "Projects"),
    PROTECTION("APK Protection", "Protect"),
    INSTALLED_APPS("Installed Apps", "Apps"),
    HISTORY("Protection History", "History"),
    REPORTS("Security Reports", "Reports"),
    SETTINGS("Settings", "Settings")
}

enum class ProtectionProfile(
    val displayName: String,
    val subtitle: String,
    val badge: String
) {
    STANDARD(
        displayName = "STANDARD",
        subtitle = "Integrity verification, certificate check, resource validation & clean V1/V2/V3 signing",
        badge = "Fast & Safe"
    ),
    ADVANCED(
        displayName = "ADVANCED",
        subtitle = "Standard checks plus DEX header/string audit, asset hashing, native ELF validation & tamper manifest",
        badge = "Recommended"
    ),
    MAXIMUM(
        displayName = "MAXIMUM",
        subtitle = "Full multi-layer integrity manifest, HMAC-style seal, strict ABI & certificate audit, comprehensive report",
        badge = "Deep Audit"
    )
}

enum class ProcessingMode(val label: String, val bufferSizeBytes: Int, val description: String) {
    BALANCED("Balanced (8GB RAM)", 64 * 1024, "64 KB streaming buffers for fast APK hashing and packaging"),
    LOW_MEMORY("Low Memory", 16 * 1024, "16 KB streaming buffers to minimize peak RAM usage")
}

enum class ModuleStatus {
    PENDING,
    RUNNING,
    APPLIED,
    WARNING,
    SKIPPED,
    FAILED
}

enum class Severity(val weight: Int, val label: String) {
    INFO(0, "INFO"),
    LOW(2, "LOW"),
    MEDIUM(6, "MEDIUM"),
    HIGH(12, "HIGH"),
    CRITICAL(20, "CRITICAL")
}

data class DexFileInfo(
    val entryName: String,
    val uncompressedSize: Long,
    val compressedSize: Long,
    val sha256: String,
    val crc32Hex: String,
    val dexVersion: String,
    val headerChecksumHex: String,
    val stringIdsCount: Int,
    val typeIdsCount: Int,
    val fieldIdsCount: Int,
    val methodIdsCount: Int,
    val classDefsCount: Int,
    val sensitiveStringHits: Int,
    val sampleFindings: List<String>,
    val isHeaderValid: Boolean
)

data class NativeLibInfo(
    val entryName: String,
    val abi: String,
    val fileName: String,
    val uncompressedSize: Long,
    val sha256: String,
    val isElfValid: Boolean,
    val elfBits: Int,
    val matchesAbiWidth: Boolean,
    val isDeviceCompatible: Boolean
)

data class CertificateInfo(
    val subject: String,
    val issuer: String,
    val serialHex: String,
    val algorithm: String,
    val validFrom: String,
    val validTo: String,
    val sha256: String,
    val sha1: String,
    val md5: String,
    val isExpired: Boolean,
    val isSelfSigned: Boolean,
    val isDebugCert: Boolean
)

data class SecurityFinding(
    val id: String,
    val title: String,
    val category: String,
    val severity: Severity,
    val detail: String,
    val recommendation: String
)

data class ApkAnalysisReport(
    val sourceLabel: String,
    val localFilePath: String,
    val sourceUriString: String?,
    val isFromInstalledApp: Boolean,
    val appName: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val fileSizeBytes: Long,
    val apkSha256: String,
    val totalZipEntries: Int,
    val hasAndroidManifest: Boolean,
    val hasResourcesArsc: Boolean,
    val resourceFileCount: Int,
    val resourceTotalBytes: Long,
    val assetFileCount: Int,
    val assetTotalBytes: Long,
    val executableAssetWarnings: List<String>,
    val dexFiles: List<DexFileInfo>,
    val isMultiDex: Boolean,
    val nativeLibs: List<NativeLibInfo>,
    val detectedAbis: List<String>,
    val deviceAbis: List<String>,
    val supportsCurrentDeviceAbi: Boolean,
    val hasV1Signature: Boolean,
    val hasV2Signature: Boolean,
    val hasV3Signature: Boolean,
    val hasV31Signature: Boolean,
    val certificates: List<CertificateInfo>,
    val permissions: List<String>,
    val activitiesCount: Int,
    val servicesCount: Int,
    val receiversCount: Int,
    val providersCount: Int,
    val exportedComponentsCount: Int,
    val isDebuggable: Boolean,
    val allowBackup: Boolean,
    val usesCleartextTraffic: Boolean,
    val isSplitApk: Boolean,
    val splitApkCount: Int,
    val splitApkPaths: List<String>,
    val findings: List<SecurityFinding>,
    val securityScore: Int,
    val analyzedAtMillis: Long,
    val sensitiveStringsTotal: Int,
    val warnings: List<String>
)

data class InstalledAppInfo(
    val appName: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val sourceDir: String,
    val splitSourceDirs: List<String>,
    val isSystemApp: Boolean,
    val isSplitApk: Boolean,
    val totalApkSizeBytes: Long,
    val minSdk: Int,
    val targetSdk: Int
)

data class ProtectionModuleResult(
    val id: String,
    val category: String,
    val name: String,
    val description: String,
    val status: ModuleStatus,
    val detail: String,
    val durationMs: Long = 0L
)

data class ProtectionProgress(
    val isRunning: Boolean = false,
    val percent: Int = 0,
    val currentStage: String = "",
    val elapsedMs: Long = 0L,
    val modules: List<ProtectionModuleResult> = emptyList(),
    val warnings: List<String> = emptyList(),
    val errorMessage: String? = null
)

data class ApkVerificationResult(
    val isVerified: Boolean,
    val v1Verified: Boolean,
    val v2Verified: Boolean,
    val v3Verified: Boolean,
    val v31Verified: Boolean,
    val packageInfoReadable: Boolean,
    val verifiedCertificates: List<CertificateInfo>,
    val errors: List<String>,
    val warnings: List<String>
)

data class ProtectionBuildResult(
    val recordId: Long,
    val projectId: Long,
    val appName: String,
    val packageName: String,
    val profile: ProtectionProfile,
    val outputApkName: String,
    val outputApkPath: String,
    val exportedApkUri: String?,
    val exportedFolderUri: String?,
    val exportedFolderDisplay: String,
    val reportFilePath: String,
    val backupApkPath: String?,
    val originalSizeBytes: Long,
    val outputSizeBytes: Long,
    val durationMs: Long,
    val modules: List<ProtectionModuleResult>,
    val verification: ApkVerificationResult,
    val originalCertSha256: String?,
    val newCertSha256: String?,
    val identityChanged: Boolean,
    val warnings: List<String>,
    val fullReportText: String,
    val createdAtMillis: Long,
    val coverage: ProtectionCoverageSummary? = null
)

enum class GuardStatus {
    VERIFIED,
    WARNING,
    TAMPERED,
    SKIPPED
}

data class DefenseGuardResult(
    val id: String,
    val name: String,
    val status: GuardStatus,
    val expected: String,
    val actual: String,
    val detail: String
)

data class BuildFingerprint(
    val buildId: String,
    val appName: String,
    val packageName: String,
    val signingCertSha256: String,
    val appIconSha256: String,
    val criticalResourcesSha256: String,
    val protectedTextVaultSha256: String,
    val dexInventorySha256: String,
    val bytecodeMerkleRoot: String,
    val nativeLibsSha256: String,
    val manifestSha256: String,
    val masterSealHmacSha256: String,
    val createdAtMillis: Long
)

data class TamperVerificationReport(
    val buildId: String,
    val packageName: String,
    val isOverallIntact: Boolean,
    val guards: List<DefenseGuardResult>,
    val checkedAtMillis: Long,
    val summaryMessage: String
)

data class ProtectionCoverageSummary(
    val dexCount: Int,
    val totalClasses: Int,
    val totalMethods: Int,
    val vmCompiledMethods: Int,
    val vmValidatedMethods: Int,
    val vmSelfTestPassed: Boolean,
    val dex2cTranspiledMethods: Int,
    val dex2cCompiledToSo: Boolean,
    val obfClassesEligible: Int,
    val obfMethodsEligible: Int,
    val obfFieldsEligible: Int,
    val debugClassesFound: Int,
    val debugMethodsFound: Int,
    val encryptedStringsCount: Int,
    val excludedStringsCount: Int = 0,
    val metadataFilesStripped: Int = 0,
    val controlFlowOpaqueBlocksAdded: Int = 0,
    val stringAlgorithm: String = "AES-256-GCM",
    val activePresetName: String = "ADVANCED",
    val canConsolidateDex: Boolean,
    val consolidationReason: String,
    val skippedBreakdown: Map<String, Int>,
    val buildFingerprint: BuildFingerprint?,
    val dex2cBundlePath: String?,
    val vmContainerPath: String?,
    val obfMapPath: String?
)

enum class StringProtectionMode(val displayName: String, val description: String) {
    STANDARD("Standard", "Salted XOR + Base64 + HMAC-SHA256 tag (fast, UTF-8 safe)"),
    ADVANCED("Advanced", "AES-256-GCM authenticated encryption (256-bit key, 96-bit IV)"),
    SELECTIVE("Selective", "AES-256-GCM applied only to URLs, tokens & config strings")
}

enum class ProtectionPreset(
    val displayName: String,
    val badge: String,
    val subtitle: String
) {
    BASIC(
        displayName = "Basic",
        badge = "Fast",
        subtitle = "Class rename map, debug info audit, standard string vault, DEX & signing cert checks"
    ),
    ADVANCED(
        displayName = "Advanced",
        badge = "Recommended",
        subtitle = "Class/method/field map, metadata reduction, AES-256-GCM strings, VM IR & resource guards"
    ),
    PRO(
        displayName = "Pro",
        badge = "Strong",
        subtitle = "Package repackaging rules, DEX2C C11/JNI export, native lib & runtime guards, tamper response"
    ),
    EXTREME(
        displayName = "Extreme",
        badge = "Max Offline",
        subtitle = "All 10 obfuscation controls, control-flow opaque predicates in VM/C IR, HMAC seal & strict lock"
    );

    fun toProfile(): ProtectionProfile = when (this) {
        BASIC -> ProtectionProfile.STANDARD
        ADVANCED -> ProtectionProfile.ADVANCED
        PRO -> ProtectionProfile.ADVANCED
        EXTREME -> ProtectionProfile.MAXIMUM
    }

    fun toDefaultOptions(currentExclusions: String = "", currentClassExclusions: String = ""): ProtectionOptions = when (this) {
        BASIC -> ProtectionOptions(
            preset = BASIC,
            enableCodeObfuscation = true,
            enableStringProtection = true,
            enableDexIntegrity = true,
            enableResourceIntegrity = false,
            enableSigningCertVerification = true,
            enableNativeLibIntegrity = false,
            enableRuntimeIntegrity = false,
            enableTamperResponse = false,
            safeCloseOnTamper = false,
            obfuscateClasses = true,
            obfuscateMethods = false,
            obfuscateFields = false,
            obfuscatePackages = false,
            controlFlowObfuscation = false,
            removeDebugInfo = true,
            metadataReduction = false,
            stringLiteralProtection = true,
            resourceNameObfuscation = false,
            reflectionCompatibility = true,
            stringProtectionMode = StringProtectionMode.STANDARD,
            stringExclusionsCsv = currentExclusions,
            classExclusionsCsv = currentClassExclusions
        )
        ADVANCED -> ProtectionOptions(
            preset = ADVANCED,
            enableCodeObfuscation = true,
            enableStringProtection = true,
            enableDexIntegrity = true,
            enableResourceIntegrity = true,
            enableSigningCertVerification = true,
            enableNativeLibIntegrity = true,
            enableRuntimeIntegrity = false,
            enableTamperResponse = true,
            safeCloseOnTamper = false,
            obfuscateClasses = true,
            obfuscateMethods = true,
            obfuscateFields = true,
            obfuscatePackages = false,
            controlFlowObfuscation = false,
            removeDebugInfo = true,
            metadataReduction = true,
            stringLiteralProtection = true,
            resourceNameObfuscation = false,
            reflectionCompatibility = true,
            stringProtectionMode = StringProtectionMode.ADVANCED,
            stringExclusionsCsv = currentExclusions,
            classExclusionsCsv = currentClassExclusions
        )
        PRO -> ProtectionOptions(
            preset = PRO,
            enableCodeObfuscation = true,
            enableStringProtection = true,
            enableDexIntegrity = true,
            enableResourceIntegrity = true,
            enableSigningCertVerification = true,
            enableNativeLibIntegrity = true,
            enableRuntimeIntegrity = true,
            enableTamperResponse = true,
            safeCloseOnTamper = false,
            obfuscateClasses = true,
            obfuscateMethods = true,
            obfuscateFields = true,
            obfuscatePackages = true,
            controlFlowObfuscation = false,
            removeDebugInfo = true,
            metadataReduction = true,
            stringLiteralProtection = true,
            resourceNameObfuscation = true,
            reflectionCompatibility = true,
            stringProtectionMode = StringProtectionMode.ADVANCED,
            stringExclusionsCsv = currentExclusions,
            classExclusionsCsv = currentClassExclusions
        )
        EXTREME -> ProtectionOptions(
            preset = EXTREME,
            enableCodeObfuscation = true,
            enableStringProtection = true,
            enableDexIntegrity = true,
            enableResourceIntegrity = true,
            enableSigningCertVerification = true,
            enableNativeLibIntegrity = true,
            enableRuntimeIntegrity = true,
            enableTamperResponse = true,
            safeCloseOnTamper = false,
            obfuscateClasses = true,
            obfuscateMethods = true,
            obfuscateFields = true,
            obfuscatePackages = true,
            controlFlowObfuscation = true,
            removeDebugInfo = true,
            metadataReduction = true,
            stringLiteralProtection = true,
            resourceNameObfuscation = true,
            reflectionCompatibility = true,
            stringProtectionMode = StringProtectionMode.ADVANCED,
            stringExclusionsCsv = currentExclusions,
            classExclusionsCsv = currentClassExclusions
        )
    }
}

data class ProtectionOptions(
    val preset: ProtectionPreset = ProtectionPreset.ADVANCED,
    // Module 6 Top-Level Feature Switches
    val enableCodeObfuscation: Boolean = true,
    val enableStringProtection: Boolean = true,
    val enableDexIntegrity: Boolean = true,
    val enableResourceIntegrity: Boolean = true,
    val enableSigningCertVerification: Boolean = true,
    val enableNativeLibIntegrity: Boolean = true,
    val enableRuntimeIntegrity: Boolean = true,
    val enableTamperResponse: Boolean = true,
    val safeCloseOnTamper: Boolean = false,
    // Module 1 Granular Obfuscation Controls (1-10)
    val obfuscateClasses: Boolean = true,
    val obfuscateMethods: Boolean = true,
    val obfuscateFields: Boolean = true,
    val obfuscatePackages: Boolean = false,
    val controlFlowObfuscation: Boolean = false,
    val removeDebugInfo: Boolean = true,
    val metadataReduction: Boolean = true,
    val stringLiteralProtection: Boolean = true,
    val resourceNameObfuscation: Boolean = false,
    val reflectionCompatibility: Boolean = true,
    // Module 2 String Protection Controls
    val stringProtectionMode: StringProtectionMode = StringProtectionMode.ADVANCED,
    val stringExclusionsCsv: String = "",
    val classExclusionsCsv: String = ""
)

data class IntegrityLockState(
    val isLocked: Boolean = false,
    val buildId: String = "",
    val appName: String = "",
    val summaryMessage: String = "",
    val failedGuards: List<String> = emptyList(),
    val detectedAtMillis: Long = 0L
)

data class KeystoreProfile(
    val id: Long = 0L,
    val displayName: String,
    val filePath: String,
    val alias: String,
    val storeType: String,
    val certSubject: String,
    val certSha256: String,
    val validUntil: String,
    val isBuiltIn: Boolean,
    val createdAtMillis: Long
)

data class AppSettingsState(
    val defaultProfile: ProtectionProfile = ProtectionProfile.ADVANCED,
    val signV1: Boolean = true,
    val signV2: Boolean = true,
    val signV3: Boolean = true,
    val alignPage4096: Boolean = true,
    val autoBackupOriginal: Boolean = true,
    val embedIntegrityManifest: Boolean = true,
    val processingMode: ProcessingMode = ProcessingMode.BALANCED,
    val outputTreeUri: String? = null,
    val outputTreeDisplayName: String? = null,
    val activeKeystoreId: Long? = null,
    val lastImportUri: String? = null,
    val protectionOptions: ProtectionOptions = ProtectionOptions()
)

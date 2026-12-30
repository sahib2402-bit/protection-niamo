package com.example.engine

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.example.model.ApkAnalysisReport
import com.example.model.AppSettingsState
import com.example.model.BuildFingerprint
import com.example.model.KeystoreProfile
import com.example.model.ModuleStatus
import com.example.model.ProtectionBuildResult
import com.example.model.ProtectionCoverageSummary
import com.example.model.ProtectionModuleResult
import com.example.model.ProtectionOptions
import com.example.model.ProtectionPreset
import com.example.model.ProtectionProfile
import com.example.model.ProtectionProgress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Executes the REAL offline APK binary transformation, resource/asset encryption,
 * integrity baseline generation, V1/V2/V3 signing, verification, and export pipeline.
 *
 * Uses Google's `smali-dexlib2` (`DexBinaryTransformer`) to genuinely rewrite
 * `classes*.dex` (identifier renaming, debug stripping, keyed UTF-8 string encryption
 * with injected `StrVault`, control-flow opaque predicates, `AssetVault` redirection,
 * and `TamperGuard` certificate verification) plus `ResourceAssetVaultEngine` for
 * real AES-256-GCM asset encryption with authenticated runtime recovery.
 */
class ApkProtectionEngine(
    private val context: Context,
    private val signingEngine: ApkSigningEngine,
    private val exportManager: ApkExportManager,
    private val antiTamperEngine: AntiTamperEngine
) {
    private val workDir: File
        get() = File(context.cacheDir, "apk_work").apply { mkdirs() }

    suspend fun runProtection(
        projectId: Long,
        analysis: ApkAnalysisReport,
        profile: ProtectionProfile,
        settings: AppSettingsState,
        keystore: KeystoreProfile,
        keystoreStorePassword: String,
        keystoreKeyPassword: String,
        onProgress: (ProtectionProgress) -> Unit
    ): Result<ProtectionBuildResult> = withContext(Dispatchers.IO) {
        val options = settings.protectionOptions
        val startMs = System.currentTimeMillis()
        val moduleResults = mutableListOf<ProtectionModuleResult>()
        val warnings = mutableListOf<String>()

        fun emit(percent: Int, stage: String) {
            onProgress(
                ProtectionProgress(
                    isRunning = true,
                    percent = percent.coerceIn(0, 100),
                    currentStage = stage,
                    elapsedMs = System.currentTimeMillis() - startMs,
                    modules = moduleResults.toList(),
                    warnings = warnings.toList()
                )
            )
        }

        val srcFile = File(analysis.localFilePath)
        val unsignedWorkApk = File(workDir, "unsigned_${System.currentTimeMillis()}.apk")
        val signedWorkApk = File(workDir, "signed_${System.currentTimeMillis()}.apk")

        runCatching {
            try {
            if (!srcFile.exists() || !srcFile.canRead() || srcFile.length() == 0L) {
                throw IllegalArgumentException("Source APK file is missing or unreadable: ${analysis.sourceLabel}")
            }

            // Check available free disk space (~2.5x APK size headroom)
            val requiredBytes = (srcFile.length() * 2.5).toLong() + 16L * 1024L * 1024L
            if (workDir.usableSpace < requiredBytes) {
                throw IllegalStateException(
                    "Insufficient storage space. Need at least ${CryptoUtils.formatBytes(requiredBytes)} free."
                )
            }

            val bufSize = settings.processingMode.bufferSizeBytes
            emit(5, "Validating source APK & initializing workspace…")

            // Module 1: Source Integrity Baseline
            val m1Start = System.currentTimeMillis()
            val originalSha256 = CryptoUtils.sha256File(srcFile, bufSize)
            moduleResults.add(
                ProtectionModuleResult(
                    id = "source_baseline",
                    category = "Integrity",
                    name = "Source APK SHA-256 Baseline",
                    description = "Cryptographic fingerprint of the unmodified source archive",
                    status = ModuleStatus.APPLIED,
                    detail = "SHA-256: ${CryptoUtils.shortFingerprint(originalSha256)}",
                    durationMs = System.currentTimeMillis() - m1Start
                )
            )
            emit(12, "Hashing DEX, resources, assets & native libraries…")

            // Module 2: Original Backup check (saved during export)
            if (analysis.isSplitApk) {
                warnings.add("Split APK detected: re-signing only the base APK may break split installation compatibility.")
            }

            // Module 3: Deep Multi-DEX Bytecode Analysis & Consolidation Check
            val mDexStart = System.currentTimeMillis()
            emit(18, "Deep-parsing Multi-DEX classes, methods & code items…")
            val deepDex = DexDeepAnalyzer.analyzeApk(srcFile)
            val dexHashes = JSONArray()
            var invalidDexCount = 0
            analysis.dexFiles.forEach { dex ->
                if (!dex.isHeaderValid) invalidDexCount++
                val deepMatch = deepDex.dexSummaries.find { it.dexName == dex.entryName }
                dexHashes.put(
                    JSONObject()
                        .put("name", dex.entryName)
                        .put("size", dex.uncompressedSize)
                        .put("sha256", dex.sha256)
                        .put("crc32", dex.crc32Hex)
                        .put("version", dex.dexVersion)
                        .put("classes", deepMatch?.totalClasses ?: dex.classDefsCount)
                        .put("methods", deepMatch?.totalMethodIds ?: dex.methodIdsCount)
                        .put("debugClasses", deepMatch?.classesWithSourceDebug ?: 0)
                        .put("debugMethods", deepMatch?.methodsWithDebugInfo ?: 0)
                        .put("bytecodeMerkleRoot", deepMatch?.bytecodeMerkleRoot ?: dex.sha256)
                        .put("sensitiveHits", dex.sensitiveStringHits)
                )
            }
            val dexStatus = if (invalidDexCount > 0) ModuleStatus.WARNING else ModuleStatus.APPLIED
            moduleResults.add(
                ProtectionModuleResult(
                    id = "dex_integrity",
                    category = "Code Integrity",
                    name = "Multi-DEX Deep Parser & Merkle Binding",
                    description = "Parses class_defs, methods, code_item instructions & computes bytecode Merkle root across all classes*.dex files",
                    status = dexStatus,
                    detail = if (analysis.dexFiles.isEmpty()) {
                        "No classes*.dex files present in archive"
                    } else {
                        "${deepDex.consolidation.dexCount} DEX • ${deepDex.consolidation.totalClasses} classes • ${deepDex.consolidation.totalMethodRefs} method refs • Merkle ${CryptoUtils.shortFingerprint(deepDex.globalBytecodeMerkleRoot)}"
                    },
                    durationMs = System.currentTimeMillis() - mDexStart
                )
            )
            moduleResults.add(
                ProtectionModuleResult(
                    id = "dex_consolidation_eval",
                    category = "Multi-DEX",
                    name = "Single-DEX Consolidation Evaluation",
                    description = "Checks Android 65,536 method/field/type limits before attempting merge",
                    status = if (deepDex.consolidation.dexCount <= 1) ModuleStatus.APPLIED else ModuleStatus.SKIPPED,
                    detail = deepDex.consolidation.reason
                )
            )

            // Module 4: Options-Driven Obfuscation Planner + UTF-8 String Vault + VM IR + DEX2C
            var obfResult: ObfuscationEngine.ObfuscationResult? = null
            var vmResult: VmVirtualizationEngine.VmBuildResult? = null
            var dex2cResult: Dex2CEngine.Dex2CBuildResult? = null
            val skippedBreakdown = mutableMapOf<String, Int>()
            val enableControlFlow = options.enableCodeObfuscation && options.controlFlowObfuscation

            if (options.enableCodeObfuscation || options.enableStringProtection) {
                emit(22, "Running ${options.preset.displayName} obfuscation plan & UTF-8 string vault…")
                val mObfStart = System.currentTimeMillis()
                val obf = ObfuscationEngine.buildObfuscationPlanAndVault(analysis.packageName, deepDex, options)
                obfResult = obf
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "obfuscation_planner",
                        category = "Module 1 — Obfuscation",
                        name = "Code Obfuscation Plan (${options.preset.displayName})",
                        description = "Honors all 10 obfuscation controls & reflection exclusions; exports R8-compatible mapping & ruleset",
                        status = if (options.enableCodeObfuscation) ModuleStatus.APPLIED else ModuleStatus.SKIPPED,
                        detail = if (options.enableCodeObfuscation) {
                            "${obf.classesEligibleForRename} classes, ${obf.methodsEligibleForRename} methods, ${obf.fieldsEligibleForRename} fields eligible (${obf.classesPreserved} preserved) • ${obf.classesWithSourceDebug} debug-file classes flagged"
                        } else {
                            "Disabled in Protection Settings"
                        },
                        durationMs = System.currentTimeMillis() - mObfStart
                    )
                )
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "aes_string_vault",
                        category = "Module 2 — String Protection",
                        name = "Unicode String Vault (${options.stringProtectionMode.displayName})",
                        description = "UTF-8 safe protection (Bengali/English/Unicode) honoring custom exclusion rules",
                        status = if (options.enableStringProtection && options.stringLiteralProtection) ModuleStatus.APPLIED else ModuleStatus.SKIPPED,
                        detail = if (options.enableStringProtection && options.stringLiteralProtection) {
                            "${obf.sensitiveStringsEncryptedCount} protected (${obf.unicodeStringsCount} Unicode) • ${obf.excludedStringsCount} excluded • ${obf.stringAlgorithm}"
                        } else {
                            "String Protection disabled in settings"
                        },
                        durationMs = 0L
                    )
                )
                if (options.enableStringProtection && options.stringLiteralProtection && analysis.sensitiveStringsTotal > 0) {
                    warnings.add("DEX audit flagged ${analysis.sensitiveStringsTotal} sensitive string pattern(s); ${obf.sensitiveStringsEncryptedCount} literal(s) sealed with ${obf.stringAlgorithm}.")
                }
            } else {
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "obfuscation_disabled",
                        category = "Module 1 & 2",
                        name = "Code Obfuscation & String Protection",
                        description = "Controlled by Protection Settings switches",
                        status = ModuleStatus.SKIPPED,
                        detail = "Both switches are currently turned off."
                    )
                )
            }

            if (options.preset != ProtectionPreset.BASIC) {
                emit(27, "Compiling eligible methods to custom VM bytecode (.nvm)…")
                val mVmStart = System.currentTimeMillis()
                val vm = VmVirtualizationEngine.compileEligibleMethods(
                    methods = deepDex.allMethods,
                    enableControlFlowObfuscation = enableControlFlow
                )
                vmResult = vm
                vm.skippedReasons.forEach { (k, v) -> skippedBreakdown["VM: $k"] = v }
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "vm_virtualization",
                        category = "Module 3 — VM Virtualization",
                        name = "Custom Register-VM Bytecode (.nvm)",
                        description = "Compiles Dalvik numeric/branch methods into randomized opcode IR + XOR keystream" +
                            if (enableControlFlow) " with opaque predicates" else "",
                        status = if (vm.selfTestPassed) ModuleStatus.APPLIED else ModuleStatus.WARNING,
                        detail = "${vm.compiledMethodsCount}/${vm.totalMethodsExamined} compiled (${vm.validatedMethodsCount} validated, ${vm.opaqueBlocksAdded} CF blocks) • Self-test: ${if (vm.selfTestPassed) "PASS" else "FAIL"}",
                        durationMs = System.currentTimeMillis() - mVmStart
                    )
                )

                if (options.preset == ProtectionPreset.PRO || options.preset == ProtectionPreset.EXTREME || enableControlFlow) {
                    emit(31, "Transpiling pure methods to C11/JNI (DEX2C bundle)…")
                    val mD2cStart = System.currentTimeMillis()
                    val d2c = Dex2CEngine.generateNativeBundle(
                        packageName = analysis.packageName,
                        methods = deepDex.allMethods,
                        enableControlFlowObfuscation = enableControlFlow
                    )
                    dex2cResult = d2c
                    d2c.skippedReasons.forEach { (k, v) -> skippedBreakdown["DEX2C: $k"] = v }
                    moduleResults.add(
                        ProtectionModuleResult(
                            id = "dex2c_transpiler",
                            category = "Module 3 — DEX2C Native",
                            name = "C11/JNI Native Source Generator",
                            description = "Translates eligible pure Dalvik methods into compilable C11/JNI + CMakeLists.txt (arm64-v8a / armeabi-v7a)",
                            status = ModuleStatus.WARNING,
                            detail = "${d2c.transpiledMethodsCount}/${d2c.totalMethodsExamined} transpiled (${d2c.opaqueBlocksAdded} CF guards) • .so compile requires NDK/Clang on build host",
                            durationMs = System.currentTimeMillis() - mD2cStart
                        )
                    )
                }
            } else {
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "advanced_engines_basic",
                        category = "Module 3 — Code Transformation",
                        name = "VM / DEX2C Transformation",
                        description = "Enabled automatically in Advanced, Pro & Extreme presets",
                        status = ModuleStatus.SKIPPED,
                        detail = "Skipped under Basic preset for fastest safe rebuild."
                    )
                )
            }

            // Module 4b: REAL AES-256-GCM Asset Protection (before DEX rewrite so AssetManager.open hooks align)
            emit(33, "Encrypting eligible sensitive assets with AES-256-GCM…")
            val mAssetStart = System.currentTimeMillis()
            val assetVaultResult = ResourceAssetVaultEngine.encryptEligibleAssets(
                srcApk = srcFile,
                enabled = options.enableResourceIntegrity && options.enableStringProtection,
                exclusions = StringVaultCodec.parseExclusions(options.stringExclusionsCsv)
            )
            moduleResults.add(
                ProtectionModuleResult(
                    id = "real_asset_encryption",
                    category = "Step 3 — Resource Protection",
                    name = "AES-256-GCM Asset Encryption & Recovery",
                    description = "Encrypts eligible assets/*.{json,xml,txt,cfg,properties,...} with 256-bit AES-GCM and strips plaintext copies",
                    status = when {
                        assetVaultResult.encryptedCount > 0 -> ModuleStatus.APPLIED
                        !options.enableResourceIntegrity || !options.enableStringProtection -> ModuleStatus.SKIPPED
                        else -> ModuleStatus.SKIPPED
                    },
                    detail = when {
                        assetVaultResult.encryptedCount > 0 ->
                            "${assetVaultResult.encryptedCount} asset(s) encrypted (${CryptoUtils.formatBytes(assetVaultResult.totalPlaintextBytesRemoved)} plaintext stripped) • ${assetVaultResult.skippedAssets.size} skipped"
                        else -> "No eligible sensitive asset files found to encrypt (${assetVaultResult.skippedAssets.size} non-sensitive/binary preserved)"
                    },
                    durationMs = System.currentTimeMillis() - mAssetStart
                )
            )

            // Module 4c: REAL On-Device Binary DEX Transformation (smali-dexlib2)
            emit(38, "Rewriting classes*.dex bytecode (renaming, debug strip, strings, CF, runtime guards)…")
            val mDexRwStart = System.currentTimeMillis()
            val manifestProtectedClasses = collectManifestComponentClasses(srcFile)
            val dexTransformResult = DexBinaryTransformer.transformApkDexFiles(
                srcApk = srcFile,
                packageName = analysis.packageName,
                options = options,
                signingCertSha256 = keystore.certSha256,
                assetVaultResult = assetVaultResult,
                manifestProtectedClasses = manifestProtectedClasses,
                apiLevel = analysis.minSdk.takeIf { it in 24..35 } ?: 28
            )
            dexTransformResult.skippedReasons.forEach { (k, v) -> skippedBreakdown["DEX: $k"] = v }
            if (dexTransformResult.dexFilesFailed.isNotEmpty()) {
                dexTransformResult.dexFilesFailed.forEach { (d, err) ->
                    warnings.add("DEX transform failed for $d: $err")
                }
            }
            val dexTransformStatus = when {
                dexTransformResult.dexFilesFailed.isNotEmpty() && dexTransformResult.dexFilesModifiedCount == 0 -> ModuleStatus.FAILED
                dexTransformResult.dexFilesFailed.isNotEmpty() -> ModuleStatus.WARNING
                dexTransformResult.dexFilesModifiedCount > 0 -> ModuleStatus.APPLIED
                else -> ModuleStatus.WARNING
            }
            moduleResults.add(
                ProtectionModuleResult(
                    id = "real_dex_transformation",
                    category = "Step 2 — Binary DEX Rewrite",
                    name = "Real Binary DEX Transformation (dexlib2)",
                    description = "Physically rewrites classes*.dex and verifies output via DEX parser (sorted tables, SHA-1, Adler-32)",
                    status = dexTransformStatus,
                    detail = buildString {
                        append("${dexTransformResult.dexFilesModifiedCount} DEX modified (${dexTransformResult.verifiedOutputDexCount} verified)")
                        append(" • ${dexTransformResult.classesRenamedCount}c/${dexTransformResult.methodsRenamedCount}m/${dexTransformResult.fieldsRenamedCount}f renamed")
                        append(" • ${dexTransformResult.debugClassesStripped}c/${dexTransformResult.debugMethodsStripped}m debug stripped")
                        append(" • ${dexTransformResult.stringsEncryptedCount} strings encrypted")
                        if (dexTransformResult.cfGuardsInjectedCount > 0) append(" • ${dexTransformResult.cfGuardsInjectedCount} CF guards")
                        if (dexTransformResult.tamperHooksPatched > 0) append(" • ${dexTransformResult.tamperHooksPatched} tamper hook(s)")
                        if (dexTransformResult.assetOpenHooksPatched > 0) append(" • ${dexTransformResult.assetOpenHooksPatched} asset hook(s)")
                    },
                    durationMs = System.currentTimeMillis() - mDexRwStart
                )
            )
            if (dexTransformResult.runtimeClassesInjected.isNotEmpty()) {
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "injected_runtime_classes",
                        category = "Step 2 & 4 — Injected Runtime",
                        name = "Compatible Runtime Classes Injected in DEX",
                        description = "Executes string recovery, asset decryption, and cert verification inside the target app itself",
                        status = ModuleStatus.APPLIED,
                        detail = "Injected: ${dexTransformResult.runtimeClassesInjected.joinToString { it.substringAfterLast('/').removeSuffix(";") }} • Tamper hooks: ${dexTransformResult.tamperHooksPatched}"
                    )
                )
            }

            // Module 5: Rebuild APK with transformed DEX, encrypted assets, integrity manifest & safe metadata reduction
            emit(45, "Rebuilding APK with modified DEX & encrypted assets…")
            val mResStart = System.currentTimeMillis()
            val resourceHashes = JSONArray()
            val assetHashes = JSONArray()
            val nativeHashes = JSONArray()
            var copiedCount = 0
            var strippedSigEntries = 0
            var strippedMetadataEntries = 0
            var replacedDexEntries = 0
            var replacedAssetEntries = 0
            var totalUncompressedBytes = 0L
            val stripMetadata = options.enableCodeObfuscation && options.metadataReduction
            val writtenDexNames = mutableSetOf<String>()

            ZipFile(srcFile).use { zip ->
                val entries = zip.entries().toList()
                val totalEntries = maxOf(entries.size, 1)

                ZipOutputStream(BufferedOutputStream(FileOutputStream(unsignedWorkApk), bufSize)).use { zos ->
                    zos.setLevel(6)

                    entries.forEachIndexed { idx, entry ->
                        val name = entry.name
                        if (entry.isDirectory) return@forEachIndexed

                        // Strip previous signature files so V1/V2/V3 re-signing is clean & valid
                        if (isOldSignatureEntry(name)) {
                            strippedSigEntries++
                            return@forEachIndexed
                        }

                        // Real Metadata Reduction (safe Android non-executable metadata files only)
                        if (stripMetadata && isReducibleMetadataEntry(name)) {
                            strippedMetadataEntries++
                            return@forEachIndexed
                        }

                        // Skip stale previous N-Protect artifacts if re-processing an already processed APK
                        if (name == "assets/n_protect_manifest.json" ||
                            name == "assets/n_protect_strings.enc" ||
                            name == "assets/n_protect_vm_programs.nvm" ||
                            name == ResourceAssetVaultEngine.INDEX_ENTRY_NAME ||
                            name.startsWith(ResourceAssetVaultEngine.ENCRYPTED_DIR_PREFIX) ||
                            name == "META-INF/N_PROTECT.HASHES"
                        ) {
                            return@forEachIndexed
                        }

                        // Strip plaintext original asset if encrypted into assets/n_protect_enc/
                        if (assetVaultResult.encryptedEntriesByOriginal.containsKey(name)) {
                            replacedAssetEntries++
                            return@forEachIndexed
                        }

                        // Write REAL transformed classes*.dex bytes instead of copying original bytes!
                        val rewrittenDex = dexTransformResult.transformedDexBytes[name]
                        if (rewrittenDex != null) {
                            writtenDexNames.add(name)
                            replacedDexEntries++
                            val outEntry = ZipEntry(name).apply {
                                method = ZipEntry.DEFLATED
                                time = entry.time
                            }
                            zos.putNextEntry(outEntry)
                            zos.write(rewrittenDex)
                            zos.closeEntry()
                            totalUncompressedBytes += rewrittenDex.size.toLong()
                            copiedCount++
                            return@forEachIndexed
                        }

                        // Preserve STORED for resources.arsc and uncompressed .so / media entries when requested
                        val keepStored = entry.method == ZipEntry.STORED && (
                            name == "resources.arsc" ||
                                (settings.alignPage4096 && name.endsWith(".so")) ||
                                entry.size >= 0L
                            )

                        if (keepStored) {
                            if (entry.size >= 0L && entry.crc >= 0L) {
                                val shaDigest = java.security.MessageDigest.getInstance("SHA-256")
                                val outEntry = ZipEntry(name).apply {
                                    method = ZipEntry.STORED
                                    size = entry.size
                                    compressedSize = entry.size
                                    crc = entry.crc
                                    time = entry.time
                                }
                                zos.putNextEntry(outEntry)
                                var entrySize = 0L
                                val buf = ByteArray(bufSize)
                                zip.getInputStream(entry).use { input ->
                                    while (true) {
                                        val r = input.read(buf)
                                        if (r <= 0) break
                                        shaDigest.update(buf, 0, r)
                                        zos.write(buf, 0, r)
                                        entrySize += r
                                    }
                                }
                                zos.closeEntry()
                                totalUncompressedBytes += entrySize
                                recordComponentHash(
                                    name = name,
                                    size = entrySize,
                                    sha256 = CryptoUtils.bytesToHex(shaDigest.digest()),
                                    profile = profile,
                                    resourceHashes = resourceHashes,
                                    assetHashes = assetHashes,
                                    nativeHashes = nativeHashes
                                )
                            } else {
                                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                                val sha = CryptoUtils.sha256(bytes)
                                val crcVal = CRC32().apply { update(bytes) }.value
                                recordComponentHash(
                                    name = name,
                                    size = bytes.size.toLong(),
                                    sha256 = sha,
                                    profile = profile,
                                    resourceHashes = resourceHashes,
                                    assetHashes = assetHashes,
                                    nativeHashes = nativeHashes
                                )
                                val outEntry = ZipEntry(name).apply {
                                    method = ZipEntry.STORED
                                    size = bytes.size.toLong()
                                    compressedSize = bytes.size.toLong()
                                    crc = crcVal
                                    time = entry.time
                                }
                                zos.putNextEntry(outEntry)
                                zos.write(bytes)
                                zos.closeEntry()
                                totalUncompressedBytes += bytes.size.toLong()
                            }
                        } else {
                            val shaDigest = java.security.MessageDigest.getInstance("SHA-256")
                            val outEntry = ZipEntry(name).apply {
                                method = ZipEntry.DEFLATED
                                time = entry.time
                            }
                            zos.putNextEntry(outEntry)
                            var entrySize = 0L
                            val buf = ByteArray(bufSize)
                            zip.getInputStream(entry).use { input ->
                                while (true) {
                                    val r = input.read(buf)
                                    if (r <= 0) break
                                    shaDigest.update(buf, 0, r)
                                    zos.write(buf, 0, r)
                                    entrySize += r
                                }
                            }
                            zos.closeEntry()
                            totalUncompressedBytes += entrySize
                            recordComponentHash(
                                name = name,
                                size = entrySize,
                                sha256 = CryptoUtils.bytesToHex(shaDigest.digest()),
                                profile = profile,
                                resourceHashes = resourceHashes,
                                assetHashes = assetHashes,
                                nativeHashes = nativeHashes
                            )
                        }

                        copiedCount++
                        if (idx % 40 == 0) {
                            val pct = 35 + (35 * idx / totalEntries)
                            emit(pct, "Packaging & hashing entries ($idx/${entries.size})…")
                        }
                    }

                    // Write any newly emitted runtime secondary DEX (e.g. when primary DEX was full)
                    dexTransformResult.transformedDexBytes.forEach { (dexName, bytes) ->
                        if (dexName !in writtenDexNames) {
                            zos.putNextEntry(ZipEntry(dexName).apply { method = ZipEntry.DEFLATED })
                            zos.write(bytes)
                            zos.closeEntry()
                            replacedDexEntries++
                            totalUncompressedBytes += bytes.size.toLong()
                        }
                    }

                    // Write REAL AES-256-GCM encrypted assets & index
                    assetVaultResult.encryptedPayloads.forEach { (encName, encBytes) ->
                        zos.putNextEntry(ZipEntry(encName).apply { method = ZipEntry.DEFLATED })
                        zos.write(encBytes)
                        zos.closeEntry()
                        recordComponentHash(
                            name = encName,
                            size = encBytes.size.toLong(),
                            sha256 = CryptoUtils.sha256(encBytes),
                            profile = profile,
                            resourceHashes = resourceHashes,
                            assetHashes = assetHashes,
                            nativeHashes = nativeHashes
                        )
                    }
                    if (assetVaultResult.encryptedCount > 0) {
                        zos.putNextEntry(ZipEntry(ResourceAssetVaultEngine.INDEX_ENTRY_NAME).apply { method = ZipEntry.DEFLATED })
                        zos.write(assetVaultResult.indexJsonBytes)
                        zos.closeEntry()
                    }

                    // Embed UTF-8 string vault backup & custom VM IR container if generated
                    obfResult?.takeIf { it.encryptedVaultBytes.isNotEmpty() }?.let { obf ->
                        zos.putNextEntry(ZipEntry("assets/n_protect_strings.enc").apply { method = ZipEntry.DEFLATED })
                        zos.write(obf.encryptedVaultBytes)
                        zos.closeEntry()
                    }
                    vmResult?.let { vm ->
                        zos.putNextEntry(ZipEntry("assets/n_protect_vm_programs.nvm").apply { method = ZipEntry.DEFLATED })
                        zos.write(vm.containerBytes)
                        zos.closeEntry()
                    }

                    // Embed real integrity manifest if enabled
                    if (settings.embedIntegrityManifest) {
                        val manifestObj = JSONObject()
                            .put("tool", "N Ultimate Protection Maker")
                            .put("engineVersion", "2.0.0-offline-defense")
                            .put("profile", profile.displayName)
                            .put("generatedAt", CryptoUtils.formatTimestamp(System.currentTimeMillis()))
                            .put("packageName", analysis.packageName)
                            .put("versionName", analysis.versionName)
                            .put("versionCode", analysis.versionCode)
                            .put("originalApkSha256", originalSha256)
                            .put("originalCertSha256", analysis.certificates.firstOrNull()?.sha256 ?: "UNSIGNED")
                            .put("targetCertSha256", keystore.certSha256)
                            .put("globalBytecodeMerkleRoot", deepDex.globalBytecodeMerkleRoot)
                            .put("dexFiles", dexHashes)
                            .put("vmCompiledMethods", vmResult?.compiledMethodsCount ?: 0)
                            .put("vmContainerSha256", vmResult?.containerSha256 ?: "NONE")
                            .put("dex2cTranspiledMethods", dex2cResult?.transpiledMethodsCount ?: 0)
                            .put("encryptedStringsVaultSha256", obfResult?.encryptedVaultSha256 ?: "NONE")
                            .put("resourcesSampleCount", resourceHashes.length())
                            .put("resources", resourceHashes)
                            .put("assets", assetHashes)
                            .put("nativeLibraries", nativeHashes)

                        if (profile == ProtectionProfile.MAXIMUM) {
                            val canonicalBytes = manifestObj.toString().toByteArray(Charsets.UTF_8)
                            val seal = CryptoUtils.hmacSha256(
                                keyBytes = (keystore.certSha256 + originalSha256).toByteArray(Charsets.UTF_8),
                                dataBytes = canonicalBytes
                            )
                            manifestObj.put("integritySealHmacSha256", seal)
                        }

                        val manifestBytes = manifestObj.toString(2).toByteArray(Charsets.UTF_8)
                        val mEntry = ZipEntry("assets/n_protect_manifest.json").apply {
                            method = ZipEntry.DEFLATED
                        }
                        zos.putNextEntry(mEntry)
                        zos.write(manifestBytes)
                        zos.closeEntry()
                    }
                }
            }

            val packDuration = System.currentTimeMillis() - mResStart
            moduleResults.add(
                ProtectionModuleResult(
                    id = "resource_asset_integrity",
                    category = "Step 5 — APK Rebuild",
                    name = "Modified APK Rebuild & Integrity Manifest",
                    description = "Rebuilds archive with rewritten DEX, encrypted assets, stripped old signatures & metadata",
                    status = ModuleStatus.APPLIED,
                    detail = "Preserved $copiedCount entries • replaced $replacedDexEntries DEX + encrypted $replacedAssetEntries asset(s) • stripped $strippedSigEntries sig + $strippedMetadataEntries metadata file(s)",
                    durationMs = packDuration
                )
            )

            // Module 6: Native Library & ABI Verification
            val badNative = analysis.nativeLibs.count { !it.isElfValid || !it.matchesAbiWidth }
            val nativeStatus = when {
                badNative > 0 -> ModuleStatus.WARNING
                !analysis.supportsCurrentDeviceAbi -> ModuleStatus.WARNING
                else -> ModuleStatus.APPLIED
            }
            moduleResults.add(
                ProtectionModuleResult(
                    id = "native_abi_check",
                    category = "Native Protection",
                    name = "Native Library ELF & ABI Verification",
                    description = "Validates ELF magic, 32/64-bit architecture width, and device ABI compatibility",
                    status = nativeStatus,
                    detail = if (analysis.nativeLibs.isEmpty()) {
                        "No native .so libraries present (pure managed DEX APK)"
                    } else {
                        "${analysis.nativeLibs.size} .so lib(s) across ${analysis.detectedAbis.joinToString()}${if (badNative > 0) " • $badNative anomaly" else ""}"
                    }
                )
            )

            if (profile == ProtectionProfile.MAXIMUM) {
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "tamper_seal_hmac",
                        category = "Runtime Integrity",
                        name = "HMAC-SHA256 Tamper-Evidence Seal",
                        description = "Cryptographically seals component hashes to original & target certificate identities",
                        status = if (settings.embedIntegrityManifest) ModuleStatus.APPLIED else ModuleStatus.SKIPPED,
                        detail = if (settings.embedIntegrityManifest) {
                            "Seal embedded in assets/n_protect_manifest.json"
                        } else {
                            "Manifest embedding disabled in Settings"
                        }
                    )
                )
            }

            // Module 7: Real V1/V2/V3 Signing via Google apksig
            emit(75, "Signing APK with V1/V2/V3 schemes (apksig)…")
            val mSignStart = System.currentTimeMillis()
            val signResult = signingEngine.signApk(
                inputUnsignedApk = unsignedWorkApk,
                outputSignedApk = signedWorkApk,
                keystoreFile = File(keystore.filePath),
                storeType = keystore.storeType,
                alias = keystore.alias,
                storePassword = keystoreStorePassword,
                keyPassword = keystoreKeyPassword,
                minSdkVersion = analysis.minSdk.takeIf { it > 0 } ?: 24,
                enableV1 = settings.signV1,
                enableV2 = settings.signV2,
                enableV3 = settings.signV3
            )
            val newCert = signResult.getOrElse { err ->
                throw IllegalStateException("APK signing failed: ${err.message}", err)
            }
            val origCertSha = analysis.certificates.firstOrNull()?.sha256
            val identityChanged = origCertSha != null && !origCertSha.equals(newCert.sha256, ignoreCase = true)
            if (identityChanged) {
                warnings.add("Signing certificate changed. This APK is NOT update-compatible with the originally installed app.")
            }

            moduleResults.add(
                ProtectionModuleResult(
                    id = "apk_signing",
                    category = "Signature Protection",
                    name = "APK Signature Generation (apksig)",
                    description = "Signs archive using selected keystore and V1/V2/V3 Android signature schemes",
                    status = ModuleStatus.APPLIED,
                    detail = buildString {
                        append("Schemes: ")
                        append(listOfNotNull("V1".takeIf { settings.signV1 }, "V2".takeIf { settings.signV2 }, "V3".takeIf { settings.signV3 }).joinToString("/"))
                        append(" • ")
                        append(CryptoUtils.shortFingerprint(newCert.sha256))
                    },
                    durationMs = System.currentTimeMillis() - mSignStart
                )
            )

            // Module 8: Cryptographic Verification
            emit(88, "Verifying generated APK signature & package integrity…")
            val mVerifyStart = System.currentTimeMillis()
            val verification = signingEngine.verifySignedApk(signedWorkApk)
            if (!verification.isVerified) {
                val errDetail = verification.errors.joinToString("; ").ifBlank { "Unknown verification failure" }
                throw IllegalStateException("Generated APK failed cryptographic verification: $errDetail")
            }
            warnings.addAll(verification.warnings)
            moduleResults.add(
                ProtectionModuleResult(
                    id = "apk_verification",
                    category = "Signature Protection",
                    name = "Post-Build Signature & Structure Verification",
                    description = "Runs apksig ApkVerifier + Android PackageManager archive parse validation",
                    status = ModuleStatus.APPLIED,
                    detail = buildString {
                        append("VERIFIED ")
                        append(
                            listOfNotNull(
                                "V1".takeIf { verification.v1Verified },
                                "V2".takeIf { verification.v2Verified },
                                "V3".takeIf { verification.v3Verified },
                                "V3.1".takeIf { verification.v31Verified }
                            ).joinToString("+")
                        )
                        if (verification.packageInfoReadable) append(" • OS parse OK")
                    },
                    durationMs = System.currentTimeMillis() - mVerifyStart
                )
            )

            // Module 8b: Trusted Cryptographic Build Fingerprint (computed on FINAL TRANSFORMED signed APK!)
            emit(92, "Verifying real binary changes & computing 10-Guard baseline…")
            val mFpStart = System.currentTimeMillis()
            val transformedDeepDex = DexDeepAnalyzer.analyzeApk(signedWorkApk)
            val outputSha256 = CryptoUtils.sha256File(signedWorkApk, bufSize)
            val realMutationsTotal = dexTransformResult.totalBinaryMutations +
                assetVaultResult.encryptedCount +
                strippedMetadataEntries
            if (realMutationsTotal == 0 || outputSha256 == originalSha256) {
                warnings.add("WARNING: Output APK matches original structure — zero real DEX, asset, or metadata transformations were applied.")
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "truth_gate_check",
                        category = "Verification Gate",
                        name = "Real Transformation Audit",
                        description = "Blocks false success reporting when zero binary changes occur",
                        status = ModuleStatus.WARNING,
                        detail = "No DEX bytecode, asset, or metadata bytes were transformed under current options."
                    )
                )
            } else {
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "truth_gate_check",
                        category = "Verification Gate",
                        name = "Real Transformation Audit (Verified)",
                        description = "Confirms final signed APK bytes genuinely differ from source",
                        status = ModuleStatus.APPLIED,
                        detail = "${dexTransformResult.dexFilesModifiedCount} DEX rewritten, ${assetVaultResult.encryptedCount} asset(s) AES-256-GCM encrypted, $strippedMetadataEntries metadata stripped"
                    )
                )
            }
            val buildFingerprint = antiTamperEngine.createBuildFingerprint(
                analysis = analysis,
                apkFile = signedWorkApk,
                deepDex = transformedDeepDex,
                signingCertSha256 = newCert.sha256,
                protectedVaultSha256 = obfResult?.encryptedVaultSha256 ?: "NONE"
            )
            moduleResults.add(
                ProtectionModuleResult(
                    id = "anti_tamper_fingerprint",
                    category = "Step 4 — Anti-Tamper Baseline",
                    name = "Cryptographic Build Fingerprint & HMAC Seal",
                    description = "Records trusted out-of-band baseline hashes on the FINAL transformed APK",
                    status = ModuleStatus.APPLIED,
                    detail = "Build ID: ${buildFingerprint.buildId} • Seal ${CryptoUtils.shortFingerprint(buildFingerprint.masterSealHmacSha256)}",
                    durationMs = System.currentTimeMillis() - mFpStart
                )
            )

            // Collect companion defense artifacts for export (real mapping reflects actual renames!)
            val realMappingText = buildString {
                if (dexTransformResult.actualMappingLines.isNotEmpty()) {
                    appendLine("# ACTUAL APPLIED DEX BINARY RENAME MAPPING (smali-dexlib2)")
                    appendLine("# Renamed: ${dexTransformResult.classesRenamedCount} classes, ${dexTransformResult.methodsRenamedCount} methods, ${dexTransformResult.fieldsRenamedCount} fields")
                    dexTransformResult.actualMappingLines.forEach { appendLine(it) }
                    appendLine()
                }
                obfResult?.let { append(it.mappingFileText) }
            }
            val extraArtifacts = buildMap<String, ByteArray> {
                dex2cResult?.let { put("Dex2C_Native_Source.zip", it.bundleZipBytes) }
                vmResult?.let { put("n_protect_vm_programs.nvm", it.containerBytes) }
                if (realMappingText.isNotBlank()) {
                    put("n_protect_obfuscation.map", realMappingText.toByteArray(Charsets.UTF_8))
                }
                obfResult?.let {
                    put("n_protect_proguard_rules.pro", it.proguardKeepRules.toByteArray(Charsets.UTF_8))
                }
                if (assetVaultResult.encryptedCount > 0) {
                    put("n_protect_assets_index.json", assetVaultResult.indexJsonBytes)
                }
            }

            // Generate full plain-text Protection_Report.txt
            val outputFileName = "${CryptoUtils.sanitizeFileName(analysis.appName)}_Protected.apk"
            val totalDurationMs = System.currentTimeMillis() - startMs
            val reportText = buildFullReportText(
                analysis = analysis,
                profile = profile,
                outputFileName = outputFileName,
                outputSize = signedWorkApk.length(),
                originalSha256 = originalSha256,
                outputSha256 = outputSha256,
                durationMs = totalDurationMs,
                modules = moduleResults,
                verification = verification,
                origCertSha = origCertSha,
                newCertSha = newCert.sha256,
                identityChanged = identityChanged,
                warnings = warnings,
                deepDex = transformedDeepDex,
                vmResult = vmResult,
                dex2cResult = dex2cResult,
                obfResult = obfResult,
                buildFingerprint = buildFingerprint,
                skippedBreakdown = skippedBreakdown,
                options = options,
                strippedMetadataEntries = strippedMetadataEntries,
                dexTransform = dexTransformResult,
                assetVault = assetVaultResult
            )

            // Module 9: Automatic Export & Backup
            emit(95, "Exporting Protected APK, Report, Defense Artifacts & Backup…")
            val exported = exportManager.exportBuildArtifacts(
                appName = analysis.appName,
                outputApkFileName = outputFileName,
                signedApkSource = signedWorkApk,
                originalApkSource = if (settings.autoBackupOriginal) srcFile else null,
                reportText = reportText,
                safTreeUriString = settings.outputTreeUri,
                extraArtifacts = extraArtifacts
            )

            val finalDurationMs = System.currentTimeMillis() - startMs
            moduleResults.add(
                ProtectionModuleResult(
                    id = "auto_export",
                    category = "Export & Backup",
                    name = "Protected APK & Defense Artifacts Export",
                    description = "Saves Protected APK, Protection_Report.txt, Original_Backup.apk, and generated VM/DEX2C/Obfuscation files",
                    status = ModuleStatus.APPLIED,
                    detail = "Saved ${3 + exported.extraArtifactPaths.size} artifact(s) to ${exported.displayFolder}"
                )
            )

            val coverageSummary = ProtectionCoverageSummary(
                dexCount = deepDex.consolidation.dexCount,
                totalClasses = deepDex.consolidation.totalClasses,
                totalMethods = deepDex.consolidation.totalMethodRefs,
                vmCompiledMethods = vmResult?.compiledMethodsCount ?: 0,
                vmValidatedMethods = vmResult?.validatedMethodsCount ?: 0,
                vmSelfTestPassed = vmResult?.selfTestPassed ?: false,
                dex2cTranspiledMethods = dex2cResult?.transpiledMethodsCount ?: 0,
                dex2cCompiledToSo = false,
                obfClassesEligible = dexTransformResult.classesRenamedCount,
                obfMethodsEligible = dexTransformResult.methodsRenamedCount,
                obfFieldsEligible = dexTransformResult.fieldsRenamedCount,
                debugClassesFound = dexTransformResult.debugClassesStripped,
                debugMethodsFound = dexTransformResult.debugMethodsStripped,
                encryptedStringsCount = dexTransformResult.stringsEncryptedCount + (obfResult?.sensitiveStringsEncryptedCount ?: 0),
                excludedStringsCount = dexTransformResult.stringsExcludedCount,
                metadataFilesStripped = strippedMetadataEntries,
                controlFlowOpaqueBlocksAdded = dexTransformResult.cfGuardsInjectedCount + (vmResult?.opaqueBlocksAdded ?: 0) + (dex2cResult?.opaqueBlocksAdded ?: 0),
                stringAlgorithm = if (dexTransformResult.stringsEncryptedCount > 0) "DEX-STRVAULT + ${obfResult?.stringAlgorithm ?: "KEYED"}" else (obfResult?.stringAlgorithm ?: "DISABLED"),
                activePresetName = options.preset.displayName,
                canConsolidateDex = deepDex.consolidation.canSafelyConsolidateToSingleDex,
                consolidationReason = deepDex.consolidation.reason,
                skippedBreakdown = skippedBreakdown,
                buildFingerprint = buildFingerprint,
                dex2cBundlePath = exported.extraArtifactPaths["Dex2C_Native_Source.zip"],
                vmContainerPath = exported.extraArtifactPaths["n_protect_vm_programs.nvm"],
                obfMapPath = exported.extraArtifactPaths["n_protect_obfuscation.map"]
            )

            onProgress(
                ProtectionProgress(
                    isRunning = false,
                    percent = 100,
                    currentStage = "Protection & Verification Completed",
                    elapsedMs = finalDurationMs,
                    modules = moduleResults.toList(),
                    warnings = warnings.toList()
                )
            )

            ProtectionBuildResult(
                recordId = 0L,
                projectId = projectId,
                appName = analysis.appName,
                packageName = analysis.packageName,
                profile = profile,
                outputApkName = outputFileName,
                outputApkPath = exported.privateApkPath,
                exportedApkUri = exported.exportedApkUri,
                exportedFolderUri = exported.exportedFolderUri,
                exportedFolderDisplay = exported.displayFolder,
                reportFilePath = exported.privateReportPath,
                backupApkPath = exported.privateBackupPath,
                originalSizeBytes = srcFile.length(),
                outputSizeBytes = signedWorkApk.length(),
                durationMs = finalDurationMs,
                modules = moduleResults.toList(),
                verification = verification,
                originalCertSha256 = origCertSha,
                newCertSha256 = newCert.sha256,
                identityChanged = identityChanged,
                warnings = warnings.toList(),
                fullReportText = reportText,
                createdAtMillis = System.currentTimeMillis(),
                coverage = coverageSummary
            )
        } catch (e: Exception) {
            val errMsg = e.message ?: "Unexpected APK protection failure."
            moduleResults.add(
                ProtectionModuleResult(
                    id = "pipeline_error",
                    category = "Error",
                    name = "Processing Interrupted",
                    description = "Original APK file remains untouched",
                    status = ModuleStatus.FAILED,
                    detail = errMsg
                )
            )
            onProgress(
                ProtectionProgress(
                    isRunning = false,
                    percent = 0,
                    currentStage = "Protection failed",
                    elapsedMs = System.currentTimeMillis() - startMs,
                    modules = moduleResults.toList(),
                    warnings = warnings.toList(),
                    errorMessage = errMsg
                )
            )
            throw e
            } finally {
                runCatching { unsignedWorkApk.delete() }
                runCatching { signedWorkApk.delete() }
            }
        }
    }

    private fun isOldSignatureEntry(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val upper = name.uppercase()
        return upper == "META-INF/MANIFEST.MF" ||
            upper.endsWith(".SF") ||
            upper.endsWith(".RSA") ||
            upper.endsWith(".DSA") ||
            upper.endsWith(".EC") ||
            upper.startsWith("META-INF/SIG-")
    }

    private fun isReducibleMetadataEntry(name: String): Boolean {
        return name == "DebugProbesKt.bin" ||
            name.endsWith(".kotlin_module") ||
            (name.startsWith("META-INF/") && (
                name.startsWith("META-INF/maven/") ||
                    name.startsWith("META-INF/com.android.tools/") ||
                    name.endsWith(".version")
                ))
    }

    private fun collectManifestComponentClasses(apkFile: File): Set<String> {
        return try {
            val pm = context.packageManager
            val flags = PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or
                PackageManager.GET_PROVIDERS
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
            } ?: return emptySet()
            buildSet {
                info.applicationInfo?.className?.takeIf { it.isNotBlank() }?.let(::add)
                info.activities?.forEach { it.name?.takeIf { n -> n.isNotBlank() }?.let(::add) }
                info.services?.forEach { it.name?.takeIf { n -> n.isNotBlank() }?.let(::add) }
                info.receivers?.forEach { it.name?.takeIf { n -> n.isNotBlank() }?.let(::add) }
                info.providers?.forEach { it.name?.takeIf { n -> n.isNotBlank() }?.let(::add) }
            }
        } catch (_: Exception) {
            emptySet()
        }
    }

    private fun recordComponentHash(
        name: String,
        size: Long,
        sha256: String,
        profile: ProtectionProfile,
        resourceHashes: JSONArray,
        assetHashes: JSONArray,
        nativeHashes: JSONArray
    ) {
        val maxResEntries = when (profile) {
            ProtectionProfile.STANDARD -> 40
            ProtectionProfile.ADVANCED -> 120
            ProtectionProfile.MAXIMUM -> 400
        }
        when {
            name == "resources.arsc" || (name.startsWith("res/") && resourceHashes.length() < maxResEntries) -> {
                resourceHashes.put(JSONObject().put("entry", name).put("size", size).put("sha256", sha256))
            }
            name.startsWith("assets/") && assetHashes.length() < 200 -> {
                assetHashes.put(JSONObject().put("entry", name).put("size", size).put("sha256", sha256))
            }
            name.startsWith("lib/") && name.endsWith(".so") -> {
                nativeHashes.put(JSONObject().put("entry", name).put("size", size).put("sha256", sha256))
            }
        }
    }

    private fun buildFullReportText(
        analysis: ApkAnalysisReport,
        profile: ProtectionProfile,
        outputFileName: String,
        outputSize: Long,
        originalSha256: String,
        outputSha256: String,
        durationMs: Long,
        modules: List<ProtectionModuleResult>,
        verification: com.example.model.ApkVerificationResult,
        origCertSha: String?,
        newCertSha: String,
        identityChanged: Boolean,
        warnings: List<String>,
        deepDex: DexDeepAnalyzer.ApkDeepDexResult,
        vmResult: VmVirtualizationEngine.VmBuildResult?,
        dex2cResult: Dex2CEngine.Dex2CBuildResult?,
        obfResult: ObfuscationEngine.ObfuscationResult?,
        buildFingerprint: BuildFingerprint,
        skippedBreakdown: Map<String, Int>,
        options: ProtectionOptions,
        strippedMetadataEntries: Int,
        dexTransform: DexBinaryTransformer.DexTransformResult,
        assetVault: ResourceAssetVaultEngine.AssetVaultResult
    ): String = buildString {
        appendLine("============================================================")
        appendLine("  N ULTIMATE PROTECTION MAKER — DEFENSE COVERAGE REPORT     ")
        appendLine("============================================================")
        appendLine("Generated       : ${CryptoUtils.formatTimestamp(System.currentTimeMillis())}")
        appendLine("Engine Mode     : Offline Native Android (No Cloud / No API)")
        appendLine("Preset / Profile: ${options.preset.displayName} (${profile.displayName})")
        appendLine("Processing Time : ${CryptoUtils.formatDuration(durationMs)}")
        appendLine("Build ID        : ${buildFingerprint.buildId}")
        appendLine("Master Seal HMAC: ${buildFingerprint.masterSealHmacSha256}")
        appendLine()
        appendLine("[ACTIVE PROTECTION OPTIONS]")
        appendLine("Code Obfuscation: ${options.enableCodeObfuscation} (Classes=${options.obfuscateClasses}, Methods=${options.obfuscateMethods}, Fields=${options.obfuscateFields}, Pkg=${options.obfuscatePackages}, CF=${options.controlFlowObfuscation}, Debug=${options.removeDebugInfo}, MetaReduce=${options.metadataReduction}, ResNames=${options.resourceNameObfuscation}, ReflectionKeep=${options.reflectionCompatibility})")
        appendLine("String Protect  : ${options.enableStringProtection && options.stringLiteralProtection} (Mode=${options.stringProtectionMode.displayName}, Exclusions=${StringVaultCodec.parseExclusions(options.stringExclusionsCsv).size})")
        appendLine("Integrity Guards: DEX=${options.enableDexIntegrity}, Resource=${options.enableResourceIntegrity}, Cert=${options.enableSigningCertVerification}, Native=${options.enableNativeLibIntegrity}, Runtime=${options.enableRuntimeIntegrity}, TamperResponse=${options.enableTamperResponse}")
        appendLine()
        appendLine("[APPLICATION METADATA]")
        appendLine("App Name        : ${analysis.appName}")
        appendLine("Package Name    : ${analysis.packageName}")
        appendLine("Version         : ${analysis.versionName} (${analysis.versionCode})")
        appendLine("SDK Range       : minSdk=${analysis.minSdk}, targetSdk=${analysis.targetSdk}")
        appendLine("Multi-DEX       : ${if (analysis.isMultiDex) "Yes (${analysis.dexFiles.size} files)" else "No (${analysis.dexFiles.size} file)"}")
        appendLine("Split APK       : ${if (analysis.isSplitApk) "Yes (${analysis.splitApkCount} split modules)" else "No"}")
        appendLine("Original Size   : ${CryptoUtils.formatBytes(analysis.fileSizeBytes)}")
        appendLine("Output APK      : $outputFileName (${CryptoUtils.formatBytes(outputSize)})")
        appendLine("Original SHA256 : $originalSha256")
        appendLine("Output SHA256   : $outputSha256")
        appendLine("Security Score  : ${analysis.securityScore}/100")
        appendLine()
        appendLine("[REAL BINARY TRANSFORMATIONS APPLIED INSIDE APK]")
        appendLine("DEX Files Modified : ${dexTransform.dexFilesModifiedCount} (${dexTransform.verifiedOutputDexCount} verified by dexlib2 parser)")
        appendLine("Classes Renamed    : ${dexTransform.classesRenamedCount} (${dexTransform.classesPreservedCount} preserved for Android/reflection)")
        appendLine("Methods Renamed    : ${dexTransform.methodsRenamedCount}")
        appendLine("Fields Renamed     : ${dexTransform.fieldsRenamedCount}")
        appendLine("Debug Stripped     : ${dexTransform.debugClassesStripped} source file(s), ${dexTransform.debugMethodsStripped} method debug table(s)")
        appendLine("DEX Strings Enc.   : ${dexTransform.stringsEncryptedCount} (${dexTransform.unicodeStringsEncryptedCount} Unicode, ${dexTransform.stringsExcludedCount} excluded) via StrVault")
        appendLine("CF Opaque Guards   : ${dexTransform.cfGuardsInjectedCount} injected into method bytecode")
        appendLine("Assets Encrypted   : ${assetVault.encryptedCount} file(s) AES-256-GCM (${CryptoUtils.formatBytes(assetVault.totalPlaintextBytesRemoved)} plaintext removed)")
        appendLine("Asset Hooks Patch  : ${dexTransform.assetOpenHooksPatched} AssetManager.open() call-site(s)")
        appendLine("TamperGuard Inject : ${dexTransform.tamperGuardInjected} (${dexTransform.tamperHooksPatched} onCreate hook(s))")
        appendLine("Runtime Classes    : ${dexTransform.runtimeClassesInjected.joinToString().ifBlank { "None" }}")
        if (dexTransform.dexFilesFailed.isNotEmpty()) {
            appendLine("FAILED DEX REWRITES:")
            dexTransform.dexFilesFailed.forEach { (d, reason) -> appendLine("  - $d: $reason") }
        }
        appendLine("Metadata Stripped  : $strippedMetadataEntries non-executable metadata file(s)")
        appendLine()
        appendLine("[DEX & COMPANION ARTIFACT SUMMARY]")
        appendLine("DEX Files       : ${deepDex.consolidation.dexCount}")
        appendLine("Total Classes   : ${deepDex.consolidation.totalClasses} (remaining source-debug: ${deepDex.totalClassesWithDebug})")
        appendLine("Total Methods   : ${deepDex.consolidation.totalMethodRefs} refs (${deepDex.consolidation.totalParsedMethods} parsed bodies, remaining debug-info: ${deepDex.totalMethodsWithDebug})")
        appendLine("Single-DEX Merge: ${if (deepDex.consolidation.canSafelyConsolidateToSingleDex) "ELIGIBLE (host d8 required)" else "NOT SAFE / N/A"}")
        appendLine("  Reason        : ${deepDex.consolidation.reason}")
        appendLine("Bytecode Merkle : ${deepDex.globalBytecodeMerkleRoot}")
        if (vmResult != null) {
            appendLine("VM Virtualized  : ${vmResult.compiledMethodsCount}/${vmResult.totalMethodsExamined} compiled (${vmResult.validatedMethodsCount} validated, ${vmResult.opaqueBlocksAdded} CF opaque blocks)")
            appendLine("VM Self-Test    : ${if (vmResult.selfTestPassed) "PASSED" else "FAILED"}")
            appendLine("VM Container    : assets/n_protect_vm_programs.nvm (${vmResult.containerSha256})")
        } else {
            appendLine("VM Virtualized  : Skipped (${options.preset.displayName} preset)")
        }
        if (dex2cResult != null) {
            appendLine("DEX2C Transpiled: ${dex2cResult.transpiledMethodsCount}/${dex2cResult.totalMethodsExamined} C11/JNI functions (${dex2cResult.opaqueBlocksAdded} CF guards) -> Dex2C_Native_Source.zip")
            appendLine("DEX2C .so Build : NOT COMPILED ON DEVICE (Android NDK + Clang/CMake required)")
        } else {
            appendLine("DEX2C Transpiled: Skipped (${options.preset.displayName} preset)")
        }
        if (obfResult != null) {
            appendLine("Obfuscation Plan: ${obfResult.classesEligibleForRename} classes, ${obfResult.methodsEligibleForRename} methods, ${obfResult.fieldsEligibleForRename} fields eligible (${obfResult.classesPreserved} preserved)")
            appendLine("String Vault    : ${obfResult.sensitiveStringsEncryptedCount} protected (${obfResult.unicodeStringsCount} Unicode/non-ASCII), ${obfResult.excludedStringsCount} excluded • Alg=${obfResult.stringAlgorithm}")
            if (obfResult.encryptedVaultSha256 != "NONE") {
                appendLine("Vault SHA-256   : ${obfResult.encryptedVaultSha256}")
            }
        }
        if (skippedBreakdown.isNotEmpty()) {
            appendLine("Unsupported / Skip Breakdown:")
            skippedBreakdown.entries.sortedByDescending { it.value }.forEach { (k, v) ->
                appendLine("  - $k: $v")
            }
        }
        appendLine()
        appendLine("[10-GUARD BUILD FINGERPRINT BASELINE]")
        appendLine("App Name        : ${buildFingerprint.appName}")
        appendLine("Icon SHA256     : ${buildFingerprint.appIconSha256}")
        appendLine("Crit Res SHA256 : ${buildFingerprint.criticalResourcesSha256}")
        appendLine("Vault SHA256    : ${buildFingerprint.protectedTextVaultSha256}")
        appendLine("DEX Inv SHA256  : ${buildFingerprint.dexInventorySha256}")
        appendLine("Bytecode Merkle : ${buildFingerprint.bytecodeMerkleRoot}")
        appendLine("Native SHA256   : ${buildFingerprint.nativeLibsSha256}")
        appendLine("Manifest SHA256 : ${buildFingerprint.manifestSha256}")
        appendLine("Cert SHA256     : ${buildFingerprint.signingCertSha256}")
        appendLine()
        appendLine("[SIGNING & VERIFICATION]")
        appendLine("Verified        : ${if (verification.isVerified) "PASSED" else "FAILED"}")
        appendLine("Schemes Verified: V1=${verification.v1Verified} | V2=${verification.v2Verified} | V3=${verification.v3Verified} | V3.1=${verification.v31Verified}")
        appendLine("OS Parse Check  : ${if (verification.packageInfoReadable) "PASSED" else "WARNING"}")
        appendLine("Original Cert   : ${origCertSha ?: "NONE/UNSIGNED"}")
        appendLine("New Cert SHA256 : $newCertSha")
        if (identityChanged) {
            appendLine("COMPATIBILITY   : WARNING — Signing identity changed; NOT update-compatible with original install.")
        }
        appendLine()
        appendLine("[MODULE EXECUTION SUMMARY]")
        modules.forEach { m ->
            appendLine("- [${m.status.name}] ${m.name} (${m.category})")
            appendLine("  ${m.detail}")
        }
        appendLine()
        appendLine("[DEX INVENTORY (${analysis.dexFiles.size})]")
        analysis.dexFiles.forEach { d ->
            val dm = deepDex.dexSummaries.find { it.dexName == d.entryName }
            appendLine("- ${d.entryName} | v${d.dexVersion} | ${CryptoUtils.formatBytes(d.uncompressedSize)} | classes=${dm?.totalClasses ?: d.classDefsCount} methods=${dm?.totalMethodIds ?: d.methodIdsCount} debug=${dm?.methodsWithDebugInfo ?: 0} | hits=${d.sensitiveStringHits}")
            appendLine("  SHA256: ${d.sha256}")
            d.sampleFindings.forEach { s -> appendLine("    * $s") }
        }
        appendLine()
        appendLine("[NATIVE LIBRARIES (${analysis.nativeLibs.size})]")
        if (analysis.nativeLibs.isEmpty()) {
            appendLine("- None")
        } else {
            analysis.nativeLibs.forEach { n ->
                appendLine("- ${n.entryName} | ELF=${n.elfBits}-bit valid=${n.isElfValid} abiMatch=${n.matchesAbiWidth} | ${CryptoUtils.formatBytes(n.uncompressedSize)}")
            }
        }
        appendLine()
        appendLine("[SECURITY FINDINGS (${analysis.findings.size})]")
        analysis.findings.forEach { f ->
            appendLine("- [${f.severity.label}] ${f.title} (${f.category})")
            appendLine("  Detail: ${f.detail}")
            appendLine("  Action: ${f.recommendation}")
        }
        if (warnings.isNotEmpty()) {
            appendLine()
            appendLine("[WARNINGS]")
            warnings.forEach { w -> appendLine("! $w") }
        }
        appendLine()
        appendLine("HONESTY NOTICE: Offline client-side integrity checks are NOT mathematically unbreakable.")
        appendLine("Android Runtime requires executable DEX bytecode to remain accessible. Binary class/method")
        appendLine("renaming requires source-level R8/ProGuard; resource name obfuscation requires AAPT2/")
        appendLine("AndResGuard; native .so compilation requires Android NDK/Clang on a build host.")
    }
}

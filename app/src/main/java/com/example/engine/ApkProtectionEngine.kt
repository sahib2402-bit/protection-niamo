package com.example.engine

import android.content.Context
import com.example.model.ApkAnalysisReport
import com.example.model.AppSettingsState
import com.example.model.KeystoreProfile
import com.example.model.ModuleStatus
import com.example.model.ProtectionBuildResult
import com.example.model.ProtectionModuleResult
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
 * Executes the real offline APK packaging, integrity hashing, tamper-evidence
 * manifest generation, V1/V2/V3 signing, verification, and export pipeline.
 *
 * Preserves all original executable DEX, manifest, resources, assets, and native
 * libraries intact. Transparently reports any technique (such as destructive
 * bytecode encryption or source-level symbol renaming) that cannot safely be
 * applied to arbitrary pre-compiled APKs.
 */
class ApkProtectionEngine(
    private val context: Context,
    private val signingEngine: ApkSigningEngine,
    private val exportManager: ApkExportManager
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

            // Module 3: DEX Integrity Verification & Multi-DEX Inventory
            val mDexStart = System.currentTimeMillis()
            val dexHashes = JSONArray()
            var invalidDexCount = 0
            analysis.dexFiles.forEach { dex ->
                if (!dex.isHeaderValid) invalidDexCount++
                dexHashes.put(
                    JSONObject()
                        .put("name", dex.entryName)
                        .put("size", dex.uncompressedSize)
                        .put("sha256", dex.sha256)
                        .put("crc32", dex.crc32Hex)
                        .put("version", dex.dexVersion)
                        .put("classes", dex.classDefsCount)
                        .put("methods", dex.methodIdsCount)
                        .put("sensitiveHits", dex.sensitiveStringHits)
                )
            }
            val dexStatus = if (invalidDexCount > 0) ModuleStatus.WARNING else ModuleStatus.APPLIED
            moduleResults.add(
                ProtectionModuleResult(
                    id = "dex_integrity",
                    category = "Code Integrity",
                    name = "Multi-DEX Header & Digest Binding",
                    description = "Computes SHA-256, CRC32 & Dalvik header snapshots for all classes*.dex files",
                    status = dexStatus,
                    detail = if (analysis.dexFiles.isEmpty()) {
                        "No classes*.dex files present in archive"
                    } else {
                        "${analysis.dexFiles.size} DEX file(s) hashed${if (invalidDexCount > 0) " ($invalidDexCount invalid header)" else ""}"
                    },
                    durationMs = System.currentTimeMillis() - mDexStart
                )
            )
            emit(24, "Auditing DEX string pool & sensitive patterns…")

            // Module 4: Bytecode Obfuscation / DEX Encryption honesty notice
            if (profile != ProtectionProfile.STANDARD) {
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "bytecode_obfuscation",
                        category = "Code Protection",
                        name = "Arbitrary Bytecode Rewriting / Obfuscation",
                        description = "Requires original source + R8/ProGuard mapping to safely preserve reflection & JNI",
                        status = ModuleStatus.SKIPPED,
                        detail = "Skipped safely to prevent runtime crashes. Android Runtime requires valid accessible DEX bytecode."
                    )
                )
                moduleResults.add(
                    ProtectionModuleResult(
                        id = "string_pool_audit",
                        category = "Code Protection",
                        name = "Sensitive String Pool Audit",
                        description = "Static inspection of DEX string pools for URLs, IPs, SQL & secret-like tokens",
                        status = if (analysis.sensitiveStringsTotal > 0) ModuleStatus.WARNING else ModuleStatus.APPLIED,
                        detail = "${analysis.sensitiveStringsTotal} pattern hit(s) across ${analysis.dexFiles.size} DEX file(s) documented in report"
                    )
                )
                if (analysis.sensitiveStringsTotal > 0) {
                    warnings.add("DEX audit flagged ${analysis.sensitiveStringsTotal} sensitive string pattern(s). Review Security Reports tab.")
                }
            }

            // Module 5: Resource Integrity Validation
            emit(35, "Building resource & asset integrity manifest…")
            val mResStart = System.currentTimeMillis()
            val resourceHashes = JSONArray()
            val assetHashes = JSONArray()
            val nativeHashes = JSONArray()
            var copiedCount = 0
            var strippedSigEntries = 0
            var totalUncompressedBytes = 0L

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

                        // Skip stale previous N-Protect manifests if re-processing an already processed APK
                        if (name == "assets/n_protect_manifest.json" || name == "META-INF/N_PROTECT.HASHES") {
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

                    // Embed real integrity manifest if enabled
                    if (settings.embedIntegrityManifest) {
                        val manifestObj = JSONObject()
                            .put("tool", "N Ultimate Protection Maker")
                            .put("engineVersion", "1.0.0-offline")
                            .put("profile", profile.displayName)
                            .put("generatedAt", CryptoUtils.formatTimestamp(System.currentTimeMillis()))
                            .put("packageName", analysis.packageName)
                            .put("versionName", analysis.versionName)
                            .put("versionCode", analysis.versionCode)
                            .put("originalApkSha256", originalSha256)
                            .put("originalCertSha256", analysis.certificates.firstOrNull()?.sha256 ?: "UNSIGNED")
                            .put("targetCertSha256", keystore.certSha256)
                            .put("dexFiles", dexHashes)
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
                    category = "Resource Protection",
                    name = "Resource & Asset Integrity Manifest",
                    description = "Validates and records SHA-256 digests of resources.arsc, res/ and assets/",
                    status = ModuleStatus.APPLIED,
                    detail = "Preserved $copiedCount entries (stripped $strippedSigEntries old sig files); embedded ${if (settings.embedIntegrityManifest) "manifest JSON" else "external report only"}",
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

            // Generate full plain-text Protection_Report.txt
            val outputFileName = "${CryptoUtils.sanitizeFileName(analysis.appName)}_Protected.apk"
            val totalDurationMs = System.currentTimeMillis() - startMs
            val reportText = buildFullReportText(
                analysis = analysis,
                profile = profile,
                outputFileName = outputFileName,
                outputSize = signedWorkApk.length(),
                originalSha256 = originalSha256,
                outputSha256 = CryptoUtils.sha256File(signedWorkApk, bufSize),
                durationMs = totalDurationMs,
                modules = moduleResults,
                verification = verification,
                origCertSha = origCertSha,
                newCertSha = newCert.sha256,
                identityChanged = identityChanged,
                warnings = warnings
            )

            // Module 9: Automatic Export & Backup
            emit(95, "Exporting Protected APK, Report & Original Backup…")
            val exported = exportManager.exportBuildArtifacts(
                appName = analysis.appName,
                outputApkFileName = outputFileName,
                signedApkSource = signedWorkApk,
                originalApkSource = if (settings.autoBackupOriginal) srcFile else null,
                reportText = reportText,
                safTreeUriString = settings.outputTreeUri
            )

            val finalDurationMs = System.currentTimeMillis() - startMs
            moduleResults.add(
                ProtectionModuleResult(
                    id = "auto_export",
                    category = "Export & Backup",
                    name = "Protected APK & Report Export",
                    description = "Saves Protected APK, Protection_Report.txt, and Original_Backup.apk without overwriting source",
                    status = ModuleStatus.APPLIED,
                    detail = "Saved to ${exported.displayFolder}"
                )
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
                createdAtMillis = System.currentTimeMillis()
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
        warnings: List<String>
    ): String = buildString {
        appendLine("============================================================")
        appendLine("       N ULTIMATE PROTECTION MAKER — PROTECTION REPORT      ")
        appendLine("============================================================")
        appendLine("Generated       : ${CryptoUtils.formatTimestamp(System.currentTimeMillis())}")
        appendLine("Engine Mode     : Offline Native Android (No Cloud / No API)")
        appendLine("Profile         : ${profile.displayName}")
        appendLine("Processing Time : ${CryptoUtils.formatDuration(durationMs)}")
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
            appendLine("- ${d.entryName} | v${d.dexVersion} | ${CryptoUtils.formatBytes(d.uncompressedSize)} | classes=${d.classDefsCount} methods=${d.methodIdsCount} | hits=${d.sensitiveStringHits}")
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
        appendLine("NOTE: Android Runtime requires executable DEX bytecode to remain accessible.")
        appendLine("This report reflects only protections genuinely applied and verified offline.")
    }
}

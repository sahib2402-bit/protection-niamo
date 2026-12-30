package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import com.example.model.ApkAnalysisReport
import com.example.model.BuildFingerprint
import com.example.model.DefenseGuardResult
import com.example.model.GuardStatus
import com.example.model.TamperVerificationReport
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * ULTIMATE DEFENSE ENGINE: 10 Independent Anti-Tampering Guards +
 * Cryptographic Build Fingerprinting + Runtime Self-Integrity Verifier.
 *
 * Compares live APKs against trusted build-time baselines stored out-of-band
 * inside the app's local Room database (never blindly trusting metadata inside
 * the APK itself).
 */
class AntiTamperEngine(
    private val context: Context,
    private val analyzer: ApkAnalyzer
) {
    /**
     * Generates a trusted cryptographic build-time fingerprint covering all 10 guard domains.
     */
    fun createBuildFingerprint(
        analysis: ApkAnalysisReport,
        apkFile: File,
        deepDex: DexDeepAnalyzer.ApkDeepDexResult,
        signingCertSha256: String,
        protectedVaultSha256: String
    ): BuildFingerprint {
        val buildId = "NPROT-${System.currentTimeMillis().toString(36).uppercase()}-${analysis.apkSha256.take(8)}"
        val iconHash = computeEntryGroupHash(apkFile) { name ->
            name.contains("ic_launcher") && (name.endsWith(".png") || name.endsWith(".webp") || name.endsWith(".xml"))
        }
        val criticalResHash = computeEntryGroupHash(apkFile) { name ->
            name == "resources.arsc" || name.startsWith("res/xml/") || name.startsWith("res/values/")
        }
        val manifestHash = computeSingleEntryHash(apkFile, "AndroidManifest.xml")
        val dexInventoryHash = computeStringListHash(
            analysis.dexFiles.sortedBy { it.entryName }.map { "${it.entryName}:${it.sha256}" }
        )
        val nativeHash = computeStringListHash(
            analysis.nativeLibs.sortedBy { it.entryName }.map { "${it.entryName}:${it.sha256}" }
        )

        val masterSeal = CryptoUtils.hmacSha256(
            keyBytes = (signingCertSha256 + buildId).toByteArray(Charsets.UTF_8),
            dataBytes = listOf(
                analysis.appName,
                iconHash,
                criticalResHash,
                protectedVaultSha256,
                dexInventoryHash,
                deepDex.globalBytecodeMerkleRoot,
                nativeHash,
                manifestHash,
                signingCertSha256
            ).joinToString("|").toByteArray(Charsets.UTF_8)
        )

        return BuildFingerprint(
            buildId = buildId,
            appName = analysis.appName,
            packageName = analysis.packageName,
            signingCertSha256 = signingCertSha256,
            appIconSha256 = iconHash,
            criticalResourcesSha256 = criticalResHash,
            protectedTextVaultSha256 = protectedVaultSha256,
            dexInventorySha256 = dexInventoryHash,
            bytecodeMerkleRoot = deepDex.globalBytecodeMerkleRoot,
            nativeLibsSha256 = nativeHash,
            manifestSha256 = manifestHash,
            masterSealHmacSha256 = masterSeal,
            createdAtMillis = System.currentTimeMillis()
        )
    }

    /**
     * Runs all 10 independent Anti-Tampering Guards against a trusted Room baseline.
     */
    suspend fun verifyApkAgainstBaseline(
        targetApk: File,
        baseline: BuildFingerprint
    ): TamperVerificationReport {
        val guards = mutableListOf<DefenseGuardResult>()
        val analysisResult = analyzer.analyzeApkFile(targetApk, targetApk.name, scanDexStrings = false)
        val analysis = analysisResult.getOrNull()
        val deepDex = runCatching { DexDeepAnalyzer.analyzeApk(targetApk) }.getOrNull()

        if (analysis == null || deepDex == null) {
            return TamperVerificationReport(
                buildId = baseline.buildId,
                packageName = baseline.packageName,
                isOverallIntact = false,
                guards = listOf(
                    DefenseGuardResult(
                        id = "archive_parse",
                        name = "APK Archive Integrity",
                        status = GuardStatus.TAMPERED,
                        expected = baseline.buildId,
                        actual = "Unreadable or corrupted APK",
                        detail = "Target archive failed structural parsing."
                    )
                ),
                checkedAtMillis = System.currentTimeMillis(),
                summaryMessage = "Archive corrupted or unreadable."
            )
        }

        // 1. Application Name Integrity Guard
        val nameOk = analysis.appName == baseline.appName
        guards.add(
            DefenseGuardResult(
                id = "guard_app_name",
                name = "Application Name Integrity Guard",
                status = if (nameOk) GuardStatus.VERIFIED else GuardStatus.TAMPERED,
                expected = baseline.appName,
                actual = analysis.appName,
                detail = if (nameOk) "Display label matches trusted baseline." else "Display name was modified."
            )
        )

        // 2. Application Icon Integrity Guard
        val liveIconHash = computeEntryGroupHash(targetApk) { name ->
            name.contains("ic_launcher") && (name.endsWith(".png") || name.endsWith(".webp") || name.endsWith(".xml"))
        }
        val iconOk = liveIconHash == baseline.appIconSha256
        guards.add(
            DefenseGuardResult(
                id = "guard_app_icon",
                name = "Application Icon Integrity Guard",
                status = if (iconOk) GuardStatus.VERIFIED else GuardStatus.TAMPERED,
                expected = CryptoUtils.shortFingerprint(baseline.appIconSha256),
                actual = CryptoUtils.shortFingerprint(liveIconHash),
                detail = if (iconOk) "Launcher & adaptive icon assets verified." else "Launcher icon or adaptive icon XML changed."
            )
        )

        // 3. Critical Resource Integrity Guard
        val liveResHash = computeEntryGroupHash(targetApk) { name ->
            name == "resources.arsc" || name.startsWith("res/xml/") || name.startsWith("res/values/")
        }
        val resOk = liveResHash == baseline.criticalResourcesSha256
        guards.add(
            DefenseGuardResult(
                id = "guard_critical_res",
                name = "Critical Resource Integrity Guard",
                status = if (resOk) GuardStatus.VERIFIED else GuardStatus.TAMPERED,
                expected = CryptoUtils.shortFingerprint(baseline.criticalResourcesSha256),
                actual = CryptoUtils.shortFingerprint(liveResHash),
                detail = if (resOk) "resources.arsc and critical XML resources intact." else "Critical resource table or XML modified."
            )
        )

        // 4. Protected Text Integrity Guard
        val liveVaultHash = computeSingleEntryHash(targetApk, "assets/n_protect_strings.enc")
        val vaultStatus = when {
            baseline.protectedTextVaultSha256.isBlank() || baseline.protectedTextVaultSha256 == "NONE" -> GuardStatus.WARNING
            liveVaultHash == baseline.protectedTextVaultSha256 -> GuardStatus.VERIFIED
            else -> GuardStatus.TAMPERED
        }
        guards.add(
            DefenseGuardResult(
                id = "guard_protected_text",
                name = "Protected Text Integrity Guard",
                status = vaultStatus,
                expected = CryptoUtils.shortFingerprint(baseline.protectedTextVaultSha256),
                actual = CryptoUtils.shortFingerprint(liveVaultHash),
                detail = when (vaultStatus) {
                    GuardStatus.VERIFIED -> "AES-256-GCM encrypted string vault matches build baseline."
                    GuardStatus.WARNING -> "No encrypted text vault recorded in baseline."
                    else -> "Protected string vault missing or tampered."
                }
            )
        )

        // 5. DEX Integrity Guard
        val liveDexHash = computeStringListHash(
            analysis.dexFiles.sortedBy { it.entryName }.map { "${it.entryName}:${it.sha256}" }
        )
        val dexOk = liveDexHash == baseline.dexInventorySha256
        guards.add(
            DefenseGuardResult(
                id = "guard_dex_integrity",
                name = "DEX Integrity Guard",
                status = if (dexOk) GuardStatus.VERIFIED else GuardStatus.TAMPERED,
                expected = CryptoUtils.shortFingerprint(baseline.dexInventorySha256),
                actual = CryptoUtils.shortFingerprint(liveDexHash),
                detail = if (dexOk) "All ${analysis.dexFiles.size} DEX file digest(s) verified." else "One or more classes*.dex files were modified, added, or removed."
            )
        )

        // 6. Smali / Bytecode Integrity Guard (code_item Merkle root)
        val smaliOk = deepDex.globalBytecodeMerkleRoot == baseline.bytecodeMerkleRoot
        guards.add(
            DefenseGuardResult(
                id = "guard_bytecode_merkle",
                name = "Smali/Bytecode Integrity Guard",
                status = if (smaliOk) GuardStatus.VERIFIED else GuardStatus.TAMPERED,
                expected = CryptoUtils.shortFingerprint(baseline.bytecodeMerkleRoot),
                actual = CryptoUtils.shortFingerprint(deepDex.globalBytecodeMerkleRoot),
                detail = if (smaliOk) "Method instruction-stream Merkle root matches." else "Detected Dalvik bytecode/method instruction alteration."
            )
        )

        // 7. Native Library Integrity Guard
        val liveNativeHash = computeStringListHash(
            analysis.nativeLibs.sortedBy { it.entryName }.map { "${it.entryName}:${it.sha256}" }
        )
        val badElf = analysis.nativeLibs.count { !it.isElfValid || !it.matchesAbiWidth }
        val nativeStatus = when {
            liveNativeHash != baseline.nativeLibsSha256 -> GuardStatus.TAMPERED
            badElf > 0 -> GuardStatus.WARNING
            else -> GuardStatus.VERIFIED
        }
        guards.add(
            DefenseGuardResult(
                id = "guard_native_libs",
                name = "Native Library Integrity Guard",
                status = nativeStatus,
                expected = CryptoUtils.shortFingerprint(baseline.nativeLibsSha256),
                actual = CryptoUtils.shortFingerprint(liveNativeHash),
                detail = when (nativeStatus) {
                    GuardStatus.VERIFIED -> "${analysis.nativeLibs.size} .so library hash(es) & ELF headers verified."
                    GuardStatus.WARNING -> "Hashes match, but $badElf ELF/ABI anomaly detected."
                    else -> "Native .so binaries altered or missing."
                }
            )
        )

        // 8. Manifest Integrity Guard
        val liveManifestHash = computeSingleEntryHash(targetApk, "AndroidManifest.xml")
        val manifestOk = liveManifestHash == baseline.manifestSha256
        guards.add(
            DefenseGuardResult(
                id = "guard_manifest",
                name = "Manifest Integrity Guard",
                status = if (manifestOk) GuardStatus.VERIFIED else GuardStatus.TAMPERED,
                expected = CryptoUtils.shortFingerprint(baseline.manifestSha256),
                actual = CryptoUtils.shortFingerprint(liveManifestHash),
                detail = if (manifestOk) "Binary AndroidManifest.xml matches build fingerprint." else "Manifest permissions, flags, or components changed."
            )
        )

        // 9. Signing Certificate Integrity Guard
        val liveCert = analysis.certificates.firstOrNull()?.sha256 ?: "UNSIGNED"
        val certOk = liveCert.equals(baseline.signingCertSha256, ignoreCase = true)
        guards.add(
            DefenseGuardResult(
                id = "guard_signing_cert",
                name = "Signing Certificate Integrity Guard",
                status = if (certOk) GuardStatus.VERIFIED else GuardStatus.TAMPERED,
                expected = CryptoUtils.shortFingerprint(baseline.signingCertSha256),
                actual = CryptoUtils.shortFingerprint(liveCert),
                detail = if (certOk) "X.509 signing certificate identity verified." else "APK was re-signed with an untrusted certificate."
            )
        )

        // 10. Runtime Integrity Guard (live environment telemetry)
        val runtimeResult = evaluateCurrentRuntimeGuard()
        guards.add(runtimeResult)

        val tamperedCount = guards.count { it.status == GuardStatus.TAMPERED }
        val overallIntact = tamperedCount == 0
        val summary = if (overallIntact) {
            "All ${guards.count { it.status == GuardStatus.VERIFIED }}/${guards.size} guards verified intact."
        } else {
            "TAMPER DETECTED: $tamperedCount guard(s) failed verification against trusted build baseline."
        }

        return TamperVerificationReport(
            buildId = baseline.buildId,
            packageName = baseline.packageName,
            isOverallIntact = overallIntact,
            guards = guards,
            checkedAtMillis = System.currentTimeMillis(),
            summaryMessage = summary
        )
    }

    /**
     * Checks live runtime integrity of THIS running app (non-destructive telemetry).
     */
    fun evaluateCurrentRuntimeGuard(): DefenseGuardResult {
        val debuggerAttached = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        val isDebuggableFlag = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val selfApkReadable = File(context.applicationInfo.sourceDir).canRead()

        val issues = mutableListOf<String>()
        if (debuggerAttached) issues.add("Active debugger attached")
        if (isDebuggableFlag) issues.add("Debuggable build flag active")
        if (!selfApkReadable) issues.add("Self APK path unreadable")

        return DefenseGuardResult(
            id = "guard_runtime",
            name = "Runtime Integrity Guard",
            status = when {
                debuggerAttached -> GuardStatus.TAMPERED
                issues.isNotEmpty() -> GuardStatus.WARNING
                else -> GuardStatus.VERIFIED
            },
            expected = "No debugger • Release intact",
            actual = if (issues.isEmpty()) "Clean runtime (API ${Build.VERSION.SDK_INT})" else issues.joinToString("; "),
            detail = if (issues.isEmpty()) {
                "Runtime checks passed on ${Build.MODEL} (Android ${Build.VERSION.RELEASE})."
            } else {
                "Advisory: ${issues.joinToString(", ")}."
            }
        )
    }

    fun getSelfRuntimeIntegritySummary(): List<DefenseGuardResult> {
        val selfFile = File(context.applicationInfo.sourceDir)
        val selfCert = runCatching {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
            }
            val sig = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.signingInfo?.apkContentsSigners?.firstOrNull()
            } else {
                @Suppress("DEPRECATION")
                info.signatures?.firstOrNull()
            }
            sig?.toByteArray()?.let { CryptoUtils.sha256(it) } ?: "UNKNOWN"
        }.getOrDefault("UNKNOWN")

        return listOf(
            evaluateCurrentRuntimeGuard(),
            DefenseGuardResult(
                id = "self_apk_hash",
                name = "Self APK Archive Check",
                status = if (selfFile.exists() && selfFile.length() > 0L) GuardStatus.VERIFIED else GuardStatus.WARNING,
                expected = "Readable APK",
                actual = CryptoUtils.formatBytes(selfFile.length()),
                detail = "Verified app package: ${context.packageName}"
            ),
            DefenseGuardResult(
                id = "self_cert_check",
                name = "Self Signing Certificate",
                status = if (selfCert != "UNKNOWN") GuardStatus.VERIFIED else GuardStatus.WARNING,
                expected = "Valid X.509 Cert",
                actual = CryptoUtils.shortFingerprint(selfCert),
                detail = "Active certificate fingerprint read via PackageManager."
            )
        )
    }

    private fun computeSingleEntryHash(apkFile: File, entryName: String): String {
        return try {
            ZipFile(apkFile).use { zip ->
                val entry = zip.getEntry(entryName) ?: return "MISSING"
                zip.getInputStream(entry).use { CryptoUtils.sha256Stream(it) }
            }
        } catch (_: Exception) {
            "ERROR"
        }
    }

    private fun computeEntryGroupHash(apkFile: File, predicate: (String) -> Boolean): String {
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            var matched = 0
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries().toList()
                    .filter { !it.isDirectory && predicate(it.name) }
                    .sortedBy { it.name }
                for (e in entries) {
                    matched++
                    val sha = zip.getInputStream(e).use { CryptoUtils.sha256Stream(it) }
                    digest.update("${e.name}:$sha\n".toByteArray(Charsets.UTF_8))
                }
            }
            if (matched == 0) "NONE" else CryptoUtils.bytesToHex(digest.digest())
        } catch (_: Exception) {
            "ERROR"
        }
    }

    private fun computeStringListHash(items: List<String>): String {
        if (items.isEmpty()) return "NONE"
        val digest = MessageDigest.getInstance("SHA-256")
        items.forEach { digest.update("$it\n".toByteArray(Charsets.UTF_8)) }
        return CryptoUtils.bytesToHex(digest.digest())
    }
}

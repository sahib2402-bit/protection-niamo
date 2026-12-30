package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.example.model.ApkAnalysisReport
import com.example.model.CertificateInfo
import com.example.model.DexFileInfo
import com.example.model.NativeLibInfo
import com.example.model.SecurityFinding
import com.example.model.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import java.util.zip.ZipFile

/**
 * Performs comprehensive offline analysis of an Android APK archive on disk.
 * Inspects ZIP structure, manifest metadata, DEX headers, resources, assets,
 * native ELF libraries, ABI compatibility, APK Signing Block (v2/v3/v3.1),
 * and X.509 certificates.
 */
class ApkAnalyzer(private val context: Context) {

    companion object {
        private val APK_SIG_BLOCK_MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
        private const val SIG_V2_ID = 0x7109871a
        private const val SIG_V3_ID = 0xf05368c0.toInt()
        private const val SIG_V31_ID = 0x1b93ad61
        private val SIXTY_FOUR_BIT_ABIS = setOf("arm64-v8a", "x86_64")
        private val THIRTY_TWO_BIT_ABIS = setOf("armeabi-v7a", "armeabi", "x86", "mips")
    }

    suspend fun analyzeApkFile(
        apkFile: File,
        sourceLabel: String,
        sourceUriString: String? = null,
        isFromInstalledApp: Boolean = false,
        splitApkPaths: List<String> = emptyList(),
        bufferSize: Int = 64 * 1024,
        scanDexStrings: Boolean = true,
        onStage: ((String, Int) -> Unit)? = null
    ): Result<ApkAnalysisReport> = withContext(Dispatchers.IO) {
        runCatching {
            if (!apkFile.exists() || !apkFile.canRead() || apkFile.length() == 0L) {
                throw IllegalArgumentException("APK file does not exist or cannot be read.")
            }

            onStage?.invoke("Computing APK SHA-256 fingerprint…", 10)
            val apkSha256 = CryptoUtils.sha256File(apkFile, bufferSize)

            onStage?.invoke("Parsing package metadata & certificates…", 25)
            val pm = context.packageManager
            val pkgInfo = loadArchivePackageInfo(pm, apkFile.absolutePath)
            val appInfo = pkgInfo?.applicationInfo

            val appName = try {
                if (appInfo != null) {
                    appInfo.sourceDir = apkFile.absolutePath
                    appInfo.publicSourceDir = apkFile.absolutePath
                    appInfo.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() }
                        ?: sourceLabel.removeSuffix(".apk")
                } else {
                    sourceLabel.removeSuffix(".apk")
                }
            } catch (_: Exception) {
                sourceLabel.removeSuffix(".apk")
            }

            val packageName = pkgInfo?.packageName ?: "unknown.package"
            val versionName = pkgInfo?.versionName ?: "Unknown"
            val versionCode = if (pkgInfo != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pkgInfo.longVersionCode
                else @Suppress("DEPRECATION") pkgInfo.versionCode.toLong()
            } else 0L

            val minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                appInfo?.minSdkVersion ?: 0
            } else 0
            val targetSdk = appInfo?.targetSdkVersion ?: 0
            val flags = appInfo?.flags ?: 0
            val isDebuggable = (flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val allowBackup = (flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
            val usesCleartextTraffic = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                (flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
            } else false

            val permissions = pkgInfo?.requestedPermissions?.toList()?.sorted() ?: emptyList()
            val activitiesCount = pkgInfo?.activities?.size ?: 0
            val servicesCount = pkgInfo?.services?.size ?: 0
            val receiversCount = pkgInfo?.receivers?.size ?: 0
            val providersCount = pkgInfo?.providers?.size ?: 0
            val exportedCount = countExportedComponents(pkgInfo)

            val certs = extractCertificates(pkgInfo)

            onStage?.invoke("Inspecting APK ZIP structure, DEX, resources & native libraries…", 50)
            val dexFiles = mutableListOf<DexFileInfo>()
            val nativeLibs = mutableListOf<NativeLibInfo>()
            val executableAssets = mutableListOf<String>()
            val warnings = mutableListOf<String>()
            val deviceAbis = Build.SUPPORTED_ABIS.toList()

            var totalZipEntries = 0
            var hasAndroidManifest = false
            var hasResourcesArsc = false
            var hasV1Signature = false
            var resourceCount = 0
            var resourceBytes = 0L
            var assetCount = 0
            var assetBytes = 0L

            ZipFile(apkFile).use { zip ->
                val entries = zip.entries().toList()
                totalZipEntries = entries.size
                val dexEntries = entries.filter { !it.isDirectory && isDexEntry(it.name) }
                var dexIndex = 0

                for (entry in entries) {
                    if (entry.isDirectory) continue
                    val name = entry.name

                    // Basic ZIP path traversal warning
                    if (name.contains("..") || name.startsWith("/")) {
                        warnings.add("Suspicious ZIP entry path detected: $name")
                    }

                    when {
                        name == "AndroidManifest.xml" -> hasAndroidManifest = true
                        name == "resources.arsc" -> {
                            hasResourcesArsc = true
                            resourceBytes += entry.size.coerceAtLeast(0L)
                        }
                        name.startsWith("META-INF/") && (
                            name.endsWith(".SF", true) ||
                            name.endsWith(".RSA", true) ||
                            name.endsWith(".DSA", true) ||
                            name.endsWith(".EC", true)
                        ) -> hasV1Signature = true
                        isDexEntry(name) -> {
                            dexIndex++
                            val pct = 50 + (30 * dexIndex / maxOf(dexEntries.size, 1))
                            onStage?.invoke("Analyzing $name ($dexIndex/${dexEntries.size})…", pct)
                            zip.getInputStream(entry).use { stream ->
                                dexFiles.add(
                                    DexInspector.inspectDexStream(
                                        entryName = name,
                                        compressedSize = entry.compressedSize.coerceAtLeast(0L),
                                        uncompressedSize = entry.size.coerceAtLeast(0L),
                                        stream = stream,
                                        bufferSize = bufferSize,
                                        scanStrings = scanDexStrings
                                    )
                                )
                            }
                        }
                        name.startsWith("res/") -> {
                            resourceCount++
                            resourceBytes += entry.size.coerceAtLeast(0L)
                        }
                        name.startsWith("assets/") -> {
                            assetCount++
                            assetBytes += entry.size.coerceAtLeast(0L)
                            if (name.endsWith(".dex", true) ||
                                name.endsWith(".jar", true) ||
                                name.endsWith(".apk", true) ||
                                name.endsWith(".so", true)
                            ) {
                                executableAssets.add(name)
                            }
                        }
                        name.startsWith("lib/") && name.endsWith(".so") -> {
                            val parts = name.split("/")
                            if (parts.size >= 3) {
                                val abi = parts[1]
                                val fileName = parts.last()
                                zip.getInputStream(entry).use { stream ->
                                    nativeLibs.add(
                                        inspectNativeLib(name, abi, fileName, entry.size, stream, deviceAbis, bufferSize)
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (!hasAndroidManifest) {
                throw IllegalArgumentException("Invalid APK: AndroidManifest.xml is missing from archive.")
            }

            onStage?.invoke("Inspecting APK Signing Block (V2/V3/V3.1)…", 88)
            val sigSchemes = detectApkSigningBlockSchemes(apkFile)
            val detectedAbis = nativeLibs.map { it.abi }.distinct().sorted()
            val supportsCurrentAbi = detectedAbis.isEmpty() || detectedAbis.any { it in deviceAbis }
            val isSplit = splitApkPaths.isNotEmpty() ||
                sourceLabel.startsWith("split_", ignoreCase = true) ||
                sourceLabel.contains("config.", ignoreCase = true)

            if (isSplit) {
                warnings.add("Split APK configuration detected (${splitApkPaths.size} split module(s)). Base APK alone may not install cleanly on another device without matching split modules.")
            }
            if (!supportsCurrentAbi) {
                warnings.add("Native libraries (${detectedAbis.joinToString()}) do not match this device's primary ABIs (${deviceAbis.joinToString()}).")
            }
            if (dexFiles.isEmpty()) {
                warnings.add("No classes*.dex entries were found inside this archive (possibly a resource-only split or uncompiled bundle).")
            }
            if (executableAssets.isNotEmpty()) {
                warnings.add("Found ${executableAssets.size} executable/archive file(s) inside assets/ (review recommended).")
            }

            val finalCerts = if (certs.isNotEmpty()) certs else readCertsFromV1Fallback(apkFile)
            val findings = buildSecurityFindings(
                isDebuggable = isDebuggable,
                allowBackup = allowBackup,
                usesCleartextTraffic = usesCleartextTraffic,
                hasV1 = hasV1Signature,
                hasV2 = sigSchemes.v2,
                hasV3 = sigSchemes.v3,
                hasV31 = sigSchemes.v31,
                certs = finalCerts,
                dexFiles = dexFiles,
                nativeLibs = nativeLibs,
                detectedAbis = detectedAbis,
                deviceAbis = deviceAbis,
                executableAssets = executableAssets,
                exportedCount = exportedCount,
                permissions = permissions,
                targetSdk = targetSdk,
                isSplitApk = isSplit
            )

            val score = computeSecurityScore(findings)
            onStage?.invoke("Analysis complete", 100)

            ApkAnalysisReport(
                sourceLabel = sourceLabel,
                localFilePath = apkFile.absolutePath,
                sourceUriString = sourceUriString,
                isFromInstalledApp = isFromInstalledApp,
                appName = appName,
                packageName = packageName,
                versionName = versionName,
                versionCode = versionCode,
                minSdk = minSdk,
                targetSdk = targetSdk,
                fileSizeBytes = apkFile.length(),
                apkSha256 = apkSha256,
                totalZipEntries = totalZipEntries,
                hasAndroidManifest = hasAndroidManifest,
                hasResourcesArsc = hasResourcesArsc,
                resourceFileCount = resourceCount,
                resourceTotalBytes = resourceBytes,
                assetFileCount = assetCount,
                assetTotalBytes = assetBytes,
                executableAssetWarnings = executableAssets,
                dexFiles = dexFiles.sortedBy { it.entryName },
                isMultiDex = dexFiles.size > 1,
                nativeLibs = nativeLibs.sortedBy { it.entryName },
                detectedAbis = detectedAbis,
                deviceAbis = deviceAbis,
                supportsCurrentDeviceAbi = supportsCurrentAbi,
                hasV1Signature = hasV1Signature,
                hasV2Signature = sigSchemes.v2,
                hasV3Signature = sigSchemes.v3,
                hasV31Signature = sigSchemes.v31,
                certificates = finalCerts,
                permissions = permissions,
                activitiesCount = activitiesCount,
                servicesCount = servicesCount,
                receiversCount = receiversCount,
                providersCount = providersCount,
                exportedComponentsCount = exportedCount,
                isDebuggable = isDebuggable,
                allowBackup = allowBackup,
                usesCleartextTraffic = usesCleartextTraffic,
                isSplitApk = isSplit,
                splitApkCount = splitApkPaths.size,
                splitApkPaths = splitApkPaths,
                findings = findings,
                securityScore = score,
                analyzedAtMillis = System.currentTimeMillis(),
                sensitiveStringsTotal = dexFiles.sumOf { it.sensitiveStringHits },
                warnings = warnings
            )
        }
    }

    private fun isDexEntry(name: String): Boolean {
        return !name.contains("/") && name.startsWith("classes") && name.endsWith(".dex")
    }

    @Suppress("DEPRECATION")
    private fun loadArchivePackageInfo(pm: PackageManager, path: String): PackageInfo? {
        val baseFlags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS
        val sigFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            baseFlags or PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            baseFlags or PackageManager.GET_SIGNATURES
        }
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(sigFlags.toLong()))
            } else {
                pm.getPackageArchiveInfo(path, sigFlags)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun countExportedComponents(pkgInfo: PackageInfo?): Int {
        if (pkgInfo == null) return 0
        val act = pkgInfo.activities?.count { it.exported } ?: 0
        val srv = pkgInfo.services?.count { it.exported } ?: 0
        val rcv = pkgInfo.receivers?.count { it.exported } ?: 0
        val prv = pkgInfo.providers?.count { it.exported } ?: 0
        return act + srv + rcv + prv
    }

    private fun extractCertificates(pkgInfo: PackageInfo?): List<CertificateInfo> {
        if (pkgInfo == null) return emptyList()
        val rawSigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = pkgInfo.signingInfo
            if (signingInfo != null) {
                if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners
                else signingInfo.signingCertificateHistory
            } else null
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.signatures
        } ?: return emptyList()

        val cf = CertificateFactory.getInstance("X.509")
        val now = Date()
        return rawSigs.mapNotNull { sig ->
            try {
                val cert = cf.generateCertificate(ByteArrayInputStream(sig.toByteArray())) as X509Certificate
                certToInfo(cert, now)
            } catch (_: Exception) {
                null
            }
        }
    }

    private fun readCertsFromV1Fallback(apkFile: File): List<CertificateInfo> {
        return try {
            val cf = CertificateFactory.getInstance("X.509")
            val now = Date()
            val result = mutableListOf<CertificateInfo>()
            ZipFile(apkFile).use { zip ->
                val sigEntries = zip.entries().toList().filter {
                    it.name.startsWith("META-INF/") && (
                        it.name.endsWith(".RSA", true) ||
                        it.name.endsWith(".DSA", true) ||
                        it.name.endsWith(".EC", true)
                    )
                }
                for (entry in sigEntries) {
                    zip.getInputStream(entry).use { stream ->
                        val certs = cf.generateCertificates(stream)
                        for (c in certs) {
                            if (c is X509Certificate) {
                                result.add(certToInfo(c, now))
                            }
                        }
                    }
                }
            }
            result.distinctBy { it.sha256 }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun certToInfo(cert: X509Certificate, now: Date = Date()): CertificateInfo {
        val encoded = cert.encoded
        val subject = cert.subjectX500Principal.name
        val issuer = cert.issuerX500Principal.name
        val isDebug = subject.contains("CN=Android Debug", ignoreCase = true)
        return CertificateInfo(
            subject = subject,
            issuer = issuer,
            serialHex = cert.serialNumber.toString(16).uppercase(),
            algorithm = cert.sigAlgName,
            validFrom = CryptoUtils.formatDateShort(cert.notBefore),
            validTo = CryptoUtils.formatDateShort(cert.notAfter),
            sha256 = CryptoUtils.sha256(encoded),
            sha1 = CryptoUtils.sha1(encoded),
            md5 = CryptoUtils.md5(encoded),
            isExpired = now.after(cert.notAfter),
            isSelfSigned = subject == issuer,
            isDebugCert = isDebug
        )
    }

    private fun inspectNativeLib(
        entryName: String,
        abi: String,
        fileName: String,
        uncompressedSize: Long,
        stream: java.io.InputStream,
        deviceAbis: List<String>,
        bufferSize: Int
    ): NativeLibInfo {
        val sha = java.security.MessageDigest.getInstance("SHA-256")
        val header = ByteArray(16)
        var headerFilled = 0
        val buffer = ByteArray(bufferSize)
        var totalRead = 0L
        while (true) {
            val read = stream.read(buffer)
            if (read <= 0) break
            sha.update(buffer, 0, read)
            if (headerFilled < 16) {
                val take = minOf(read, 16 - headerFilled)
                System.arraycopy(buffer, 0, header, headerFilled, take)
                headerFilled += take
            }
            totalRead += read
        }
        val isElf = headerFilled >= 5 &&
            header[0] == 0x7F.toByte() &&
            header[1] == 'E'.code.toByte() &&
            header[2] == 'L'.code.toByte() &&
            header[3] == 'F'.code.toByte()
        val elfBits = when {
            !isElf -> 0
            header[4].toInt() == 2 -> 64
            header[4].toInt() == 1 -> 32
            else -> 0
        }
        val matchesWidth = when {
            !isElf -> false
            abi in SIXTY_FOUR_BIT_ABIS -> elfBits == 64
            abi in THIRTY_TWO_BIT_ABIS -> elfBits == 32
            else -> true
        }
        return NativeLibInfo(
            entryName = entryName,
            abi = abi,
            fileName = fileName,
            uncompressedSize = if (uncompressedSize > 0) uncompressedSize else totalRead,
            sha256 = CryptoUtils.bytesToHex(sha.digest()),
            isElfValid = isElf,
            elfBits = elfBits,
            matchesAbiWidth = matchesWidth,
            isDeviceCompatible = abi in deviceAbis
        )
    }

    /**
     * Parses the real APK Signing Block located right before the ZIP Central Directory.
     */
    private fun detectApkSigningBlockSchemes(apkFile: File): SigBlockSchemes {
        var v2 = false
        var v3 = false
        var v31 = false
        try {
            RandomAccessFile(apkFile, "r").use { raf ->
                val fileSize = raf.length()
                if (fileSize < 32L) return SigBlockSchemes(false, false, false)

                // Find EOCD (End of Central Directory)
                val maxSearch = minOf(fileSize, 65536L + 22L).toInt()
                val tail = ByteArray(maxSearch)
                raf.seek(fileSize - maxSearch)
                raf.readFully(tail)

                var eocdOffsetInTail = -1
                for (i in maxSearch - 22 downTo 0) {
                    if (tail[i] == 0x50.toByte() &&
                        tail[i + 1] == 0x4B.toByte() &&
                        tail[i + 2] == 0x05.toByte() &&
                        tail[i + 3] == 0x06.toByte()
                    ) {
                        eocdOffsetInTail = i
                        break
                    }
                }
                if (eocdOffsetInTail < 0) return SigBlockSchemes(false, false, false)

                val cdOffset = ByteBuffer.wrap(tail, eocdOffsetInTail + 16, 4)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .int.toLong() and 0xFFFFFFFFL
                if (cdOffset < 32L || cdOffset > fileSize) return SigBlockSchemes(false, false, false)

                // Read footer of APK Signing Block (24 bytes immediately before Central Directory)
                val footer = ByteArray(24)
                raf.seek(cdOffset - 24L)
                raf.readFully(footer)

                val magic = footer.copyOfRange(8, 24)
                if (!magic.contentEquals(APK_SIG_BLOCK_MAGIC)) {
                    return SigBlockSchemes(false, false, false)
                }

                val blockSize = ByteBuffer.wrap(footer, 0, 8)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .long
                if (blockSize < 24L || blockSize > cdOffset || blockSize > 16 * 1024 * 1024L) {
                    return SigBlockSchemes(false, false, false)
                }

                val blockStart = cdOffset - blockSize - 8L
                if (blockStart < 0L) return SigBlockSchemes(false, false, false)

                val pairBytesLen = (blockSize - 24L).toInt()
                val pairs = ByteArray(pairBytesLen)
                raf.seek(blockStart + 8L)
                raf.readFully(pairs)

                val bb = ByteBuffer.wrap(pairs).order(ByteOrder.LITTLE_ENDIAN)
                while (bb.remaining() >= 12) {
                    val entryLen = bb.long
                    if (entryLen < 4L || entryLen > bb.remaining()) break
                    val id = bb.int
                    when (id) {
                        SIG_V2_ID -> v2 = true
                        SIG_V3_ID -> v3 = true
                        SIG_V31_ID -> v31 = true
                    }
                    val skip = (entryLen - 4L).toInt()
                    if (skip > bb.remaining()) break
                    bb.position(bb.position() + skip)
                }
            }
        } catch (_: Exception) {
            // Return whatever was safely parsed
        }
        return SigBlockSchemes(v2, v3, v31)
    }

    private fun buildSecurityFindings(
        isDebuggable: Boolean,
        allowBackup: Boolean,
        usesCleartextTraffic: Boolean,
        hasV1: Boolean,
        hasV2: Boolean,
        hasV3: Boolean,
        hasV31: Boolean,
        certs: List<CertificateInfo>,
        dexFiles: List<DexFileInfo>,
        nativeLibs: List<NativeLibInfo>,
        detectedAbis: List<String>,
        deviceAbis: List<String>,
        executableAssets: List<String>,
        exportedCount: Int,
        permissions: List<String>,
        targetSdk: Int,
        isSplitApk: Boolean
    ): List<SecurityFinding> {
        val findings = mutableListOf<SecurityFinding>()

        if (isDebuggable) {
            findings.add(
                SecurityFinding(
                    id = "debuggable_enabled",
                    title = "Application is Debuggable",
                    category = "Manifest",
                    severity = Severity.HIGH,
                    detail = "FLAG_DEBUGGABLE is active, allowing debugger attachment and easier runtime inspection.",
                    recommendation = "Disable android:debuggable in release builds before distributing."
                )
            )
        }
        if (allowBackup) {
            findings.add(
                SecurityFinding(
                    id = "allow_backup_enabled",
                    title = "Device Backup Allowed",
                    category = "Manifest",
                    severity = Severity.MEDIUM,
                    detail = "android:allowBackup is enabled, which may allow local data extraction via backup tools.",
                    recommendation = "Set android:allowBackup=\"false\" or define strict data_extraction_rules.xml."
                )
            )
        }
        if (usesCleartextTraffic) {
            findings.add(
                SecurityFinding(
                    id = "cleartext_traffic",
                    title = "Cleartext HTTP Traffic Permitted",
                    category = "Network",
                    severity = Severity.HIGH,
                    detail = "FLAG_USES_CLEARTEXT_TRAFFIC is enabled in manifest flags.",
                    recommendation = "Enforce HTTPS via network_security_config.xml."
                )
            )
        }
        if (!hasV1 && !hasV2 && !hasV3 && !hasV31) {
            findings.add(
                SecurityFinding(
                    id = "unsigned_apk",
                    title = "No APK Signature Detected",
                    category = "Signature",
                    severity = Severity.CRITICAL,
                    detail = "Archive lacks V1, V2, and V3 signatures and cannot be installed on Android.",
                    recommendation = "Sign with a valid RSA/EC keystore using V1/V2/V3 schemes."
                )
            )
        } else if (hasV1 && !hasV2 && !hasV3) {
            findings.add(
                SecurityFinding(
                    id = "v1_only_signing",
                    title = "Legacy V1-Only Signature",
                    category = "Signature",
                    severity = Severity.MEDIUM,
                    detail = "Only JAR signing (V1) was detected; V2/V3 whole-APK integrity blocks are absent.",
                    recommendation = "Re-sign with APK Signature Scheme V2 and V3 enabled."
                )
            )
        } else if (hasV2 && hasV3) {
            findings.add(
                SecurityFinding(
                    id = "modern_signing_ok",
                    title = "Modern V2/V3 Signing Active",
                    category = "Signature",
                    severity = Severity.INFO,
                    detail = "APK Signing Block contains both V2 and V3 whole-archive verification signatures.",
                    recommendation = "Maintain V2/V3 signing for all future releases."
                )
            )
        }

        certs.forEach { cert ->
            if (cert.isDebugCert) {
                findings.add(
                    SecurityFinding(
                        id = "debug_cert",
                        title = "Signed With Android Debug Key",
                        category = "Signature",
                        severity = Severity.HIGH,
                        detail = "Certificate subject matches CN=Android Debug (${CryptoUtils.shortFingerprint(cert.sha256)}).",
                        recommendation = "Use a dedicated release PKCS12/JKS keystore for distribution."
                    )
                )
            }
            if (cert.isExpired) {
                findings.add(
                    SecurityFinding(
                        id = "expired_cert",
                        title = "Signing Certificate Expired",
                        category = "Signature",
                        severity = Severity.HIGH,
                        detail = "Certificate expired on ${cert.validTo}.",
                        recommendation = "Rotate to a valid signing certificate."
                    )
                )
            }
        }

        val totalSensitiveStrings = dexFiles.sumOf { it.sensitiveStringHits }
        if (totalSensitiveStrings > 0) {
            findings.add(
                SecurityFinding(
                    id = "dex_sensitive_strings",
                    title = "$totalSensitiveStrings Sensitive String Pattern(s) in DEX",
                    category = "DEX Audit",
                    severity = Severity.MEDIUM,
                    detail = "Static string-pool inspection detected HTTP URLs, internal IPs, SQL patterns, or token-like literals.",
                    recommendation = "Move secrets server-side and enforce TLS endpoints in source builds."
                )
            )
        }

        val invalidDex = dexFiles.count { !it.isHeaderValid }
        if (invalidDex > 0) {
            findings.add(
                SecurityFinding(
                    id = "invalid_dex_header",
                    title = "$invalidDex Invalid DEX Header(s)",
                    category = "DEX Audit",
                    severity = Severity.CRITICAL,
                    detail = "One or more classes*.dex files failed Dalvik magic/header verification.",
                    recommendation = "Verify archive integrity before installation or signing."
                )
            )
        }

        val badElf = nativeLibs.count { !it.isElfValid || !it.matchesAbiWidth }
        if (badElf > 0) {
            findings.add(
                SecurityFinding(
                    id = "native_elf_mismatch",
                    title = "$badElf Native Library ELF Anomaly",
                    category = "Native",
                    severity = Severity.HIGH,
                    detail = "Detected .so libraries with invalid ELF headers or 32/64-bit ABI folder mismatch.",
                    recommendation = "Rebuild native libraries with matching ABI targets."
                )
            )
        }
        if (detectedAbis.isNotEmpty() && detectedAbis.none { it in SIXTY_FOUR_BIT_ABIS }) {
            findings.add(
                SecurityFinding(
                    id = "missing_64bit_abi",
                    title = "No 64-bit Native ABI (arm64-v8a / x86_64)",
                    category = "Native",
                    severity = Severity.MEDIUM,
                    detail = "Detected ABIs: ${detectedAbis.joinToString()}. Modern tablets (device: ${deviceAbis.firstOrNull() ?: "unknown"}) prefer arm64-v8a.",
                    recommendation = "Include arm64-v8a native binaries for optimal compatibility."
                )
            )
        }

        if (executableAssets.isNotEmpty()) {
            findings.add(
                SecurityFinding(
                    id = "executable_assets",
                    title = "${executableAssets.size} Executable/Archive File(s) in assets/",
                    category = "Assets",
                    severity = Severity.MEDIUM,
                    detail = "Found: ${executableAssets.take(4).joinToString()}${if (executableAssets.size > 4) "…" else ""}",
                    recommendation = "Ensure embedded binaries are intentional and integrity-checked."
                )
            )
        }

        if (targetSdk in 1..30) {
            findings.add(
                SecurityFinding(
                    id = "old_target_sdk",
                    title = "Outdated targetSdk ($targetSdk)",
                    category = "Manifest",
                    severity = Severity.LOW,
                    detail = "Older targetSdk levels opt out of modern Android runtime security protections.",
                    recommendation = "Target a recent Android API level in the app's source build."
                )
            )
        }

        if (exportedCount > 6) {
            findings.add(
                SecurityFinding(
                    id = "exported_surface",
                    title = "$exportedCount Exported Components",
                    category = "Manifest",
                    severity = Severity.LOW,
                    detail = "Multiple Activities, Services, Receivers, or Providers are exported to external apps.",
                    recommendation = "Audit exported components and guard sensitive endpoints with permissions."
                )
            )
        }

        val highRiskPerms = permissions.filter {
            it.endsWith("INSTALL_PACKAGES") ||
            it.endsWith("SYSTEM_ALERT_WINDOW") ||
            it.endsWith("MANAGE_EXTERNAL_STORAGE") ||
            it.endsWith("READ_SMS") ||
            it.endsWith("BIND_ACCESSIBILITY_SERVICE")
        }
        if (highRiskPerms.isNotEmpty()) {
            findings.add(
                SecurityFinding(
                    id = "privileged_perms",
                    title = "${highRiskPerms.size} Privileged Permission(s) Declared",
                    category = "Permissions",
                    severity = Severity.INFO,
                    detail = highRiskPerms.joinToString { it.substringAfterLast('.') },
                    recommendation = "Verify each elevated permission is strictly required for core functionality."
                )
            )
        }

        if (isSplitApk) {
            findings.add(
                SecurityFinding(
                    id = "split_apk_warning",
                    title = "Split APK Installation Detected",
                    category = "Packaging",
                    severity = Severity.MEDIUM,
                    detail = "Re-signing only the base APK breaks split bundle signature matching during installation.",
                    recommendation = "Use standalone single-APK builds for full re-signing compatibility."
                )
            )
        }

        if (findings.none { it.severity >= Severity.LOW }) {
            findings.add(
                SecurityFinding(
                    id = "baseline_clean",
                    title = "No Major Structural Issues Detected",
                    category = "Overview",
                    severity = Severity.INFO,
                    detail = "Static manifest, DEX headers, native ELF structures, and signature blocks passed baseline inspection.",
                    recommendation = "Proceed to generate integrity manifest and V1/V2/V3 signed output."
                )
            )
        }

        return findings.sortedByDescending { it.severity.weight }
    }

    private fun computeSecurityScore(findings: List<SecurityFinding>): Int {
        val penalty = findings.sumOf { it.severity.weight }
        return (100 - penalty).coerceIn(10, 100)
    }

    private data class SigBlockSchemes(val v2: Boolean, val v3: Boolean, val v31: Boolean)
}

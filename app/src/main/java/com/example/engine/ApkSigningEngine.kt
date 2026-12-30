package com.example.engine

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.android.apksig.ApkSigner
import com.android.apksig.ApkVerifier
import com.example.model.ApkVerificationResult
import com.example.model.CertificateInfo
import com.example.model.KeystoreProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Real Android APK signing and cryptographic verification engine backed by
 * Google's official com.android.apksig library (V1, V2, and V3 signature schemes).
 */
class ApkSigningEngine(
    private val context: Context,
    private val analyzer: ApkAnalyzer
) {
    companion object {
        const val DEFAULT_ALIAS = "nprotect_release"
        const val DEFAULT_PASS = "nprotect_offline_key"
    }

    private val keystoresDir: File
        get() = File(context.filesDir, "keystores").apply { mkdirs() }

    /**
     * Ensures a real offline RSA-2048 PKCS12 keystore exists for first-run signing.
     */
    suspend fun ensureDefaultKeystore(): KeystoreProfile = withContext(Dispatchers.IO) {
        val file = File(keystoresDir, "nprotect_default.p12")
        if (!file.exists() || file.length() == 0L) {
            createOfflineKeystore(
                displayName = "N-Protect Local RSA-2048",
                commonName = "N Ultimate Protection Maker Local",
                organization = "Offline Signing Vault",
                alias = DEFAULT_ALIAS,
                password = DEFAULT_PASS,
                isBuiltIn = true,
                targetFileName = "nprotect_default.p12"
            )
        } else {
            val loaded = loadSignerMaterial(file, DEFAULT_ALIAS, DEFAULT_PASS, DEFAULT_PASS, "PKCS12")
            val info = analyzer.certToInfo(loaded.certificate)
            KeystoreProfile(
                displayName = "N-Protect Local RSA-2048",
                filePath = file.absolutePath,
                alias = DEFAULT_ALIAS,
                storeType = "PKCS12",
                certSubject = info.subject,
                certSha256 = info.sha256,
                validUntil = info.validTo,
                isBuiltIn = true,
                createdAtMillis = file.lastModified()
            )
        }
    }

    suspend fun createOfflineKeystore(
        displayName: String,
        commonName: String,
        organization: String,
        alias: String,
        password: String,
        validityYears: Int = 25,
        isBuiltIn: Boolean = false,
        targetFileName: String? = null
    ): KeystoreProfile = withContext(Dispatchers.IO) {
        val safeAlias = alias.trim().ifBlank { DEFAULT_ALIAS }
        val pass = password.ifBlank { DEFAULT_PASS }
        val (keyPair, cert) = X509CertBuilder.generateRsaKeyPairAndCert(
            commonName = commonName.ifBlank { displayName },
            organization = organization.ifBlank { "N Ultimate Protection Maker" },
            validityYears = validityYears
        )
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry(safeAlias, keyPair.private, pass.toCharArray(), arrayOf(cert))

        val fileName = targetFileName ?: "ks_${System.currentTimeMillis()}_${CryptoUtils.sanitizeFileName(displayName)}.p12"
        val outFile = File(keystoresDir, fileName)
        FileOutputStream(outFile).use { fos ->
            ks.store(fos, pass.toCharArray())
        }

        val info = analyzer.certToInfo(cert)
        KeystoreProfile(
            displayName = displayName.ifBlank { "Custom Keystore" },
            filePath = outFile.absolutePath,
            alias = safeAlias,
            storeType = "PKCS12",
            certSubject = info.subject,
            certSha256 = info.sha256,
            validUntil = info.validTo,
            isBuiltIn = isBuiltIn,
            createdAtMillis = System.currentTimeMillis()
        )
    }

    suspend fun inspectAndCopyCustomKeystore(
        tempFile: File,
        displayName: String,
        alias: String,
        storePassword: String,
        keyPassword: String
    ): Result<KeystoreProfile> = withContext(Dispatchers.IO) {
        runCatching {
            val detected = detectAndLoadKeystore(tempFile, alias, storePassword, keyPassword)
            val savedFile = File(keystoresDir, "custom_${System.currentTimeMillis()}_${CryptoUtils.sanitizeFileName(displayName)}.ks")
            tempFile.copyTo(savedFile, overwrite = true)
            val info = analyzer.certToInfo(detected.certificate)
            KeystoreProfile(
                displayName = displayName.ifBlank { detected.resolvedAlias },
                filePath = savedFile.absolutePath,
                alias = detected.resolvedAlias,
                storeType = detected.storeType,
                certSubject = info.subject,
                certSha256 = info.sha256,
                validUntil = info.validTo,
                isBuiltIn = false,
                createdAtMillis = System.currentTimeMillis()
            )
        }
    }

    suspend fun signApk(
        inputUnsignedApk: File,
        outputSignedApk: File,
        keystoreFile: File,
        storeType: String,
        alias: String,
        storePassword: String,
        keyPassword: String,
        minSdkVersion: Int,
        enableV1: Boolean,
        enableV2: Boolean,
        enableV3: Boolean
    ): Result<CertificateInfo> = withContext(Dispatchers.IO) {
        runCatching {
            if (!inputUnsignedApk.exists() || inputUnsignedApk.length() == 0L) {
                throw IllegalArgumentException("Input APK for signing is missing or empty.")
            }
            val material = loadSignerMaterial(keystoreFile, alias, storePassword, keyPassword, storeType)
            val signerConfig = ApkSigner.SignerConfig.Builder(
                "CERT",
                material.privateKey,
                listOf(material.certificate)
            ).build()

            if (outputSignedApk.exists()) outputSignedApk.delete()

            val effectiveMinSdk = minSdkVersion.coerceIn(14, 34)
            val signer = ApkSigner.Builder(listOf(signerConfig))
                .setInputApk(inputUnsignedApk)
                .setOutputApk(outputSignedApk)
                .setMinSdkVersion(effectiveMinSdk)
                .setV1SigningEnabled(enableV1)
                .setV2SigningEnabled(enableV2)
                .setV3SigningEnabled(enableV3)
                .setOtherSignersSignaturesPreserved(false)
                .setAlignFileSize(true)
                .setCreatedBy("N Ultimate Protection Maker")
                .build()

            signer.sign()

            if (!outputSignedApk.exists() || outputSignedApk.length() == 0L) {
                throw IllegalStateException("Signing engine produced an empty output APK.")
            }
            analyzer.certToInfo(material.certificate)
        }
    }

    suspend fun verifySignedApk(apkFile: File): ApkVerificationResult = withContext(Dispatchers.IO) {
        try {
            val verifier = ApkVerifier.Builder(apkFile).build()
            val result = verifier.verify()

            val now = Date()
            val verifiedCerts = result.signerCertificates.map { analyzer.certToInfo(it, now) }
            val errors = result.errors.map { it.toString() }.toMutableList()
            val warnings = result.warnings.map { it.toString() }.toMutableList()

            // Cross-check with Android PackageManager parser
            val pkgReadable = try {
                val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    context.packageManager.getPackageArchiveInfo(
                        apkFile.absolutePath,
                        PackageManager.PackageInfoFlags.of(0L)
                    )
                } else {
                    @Suppress("DEPRECATION")
                    context.packageManager.getPackageArchiveInfo(apkFile.absolutePath, 0)
                }
                info != null && !info.packageName.isNullOrBlank()
            } catch (_: Exception) {
                false
            }
            if (!pkgReadable) {
                warnings.add("Android PackageManager could not fully parse archive info (may be a split APK or non-standalone bundle).")
            }

            ApkVerificationResult(
                isVerified = result.isVerified,
                v1Verified = result.isVerifiedUsingV1Scheme,
                v2Verified = result.isVerifiedUsingV2Scheme,
                v3Verified = result.isVerifiedUsingV3Scheme,
                v31Verified = result.isVerifiedUsingV31Scheme,
                packageInfoReadable = pkgReadable,
                verifiedCertificates = verifiedCerts,
                errors = errors,
                warnings = warnings
            )
        } catch (e: Exception) {
            ApkVerificationResult(
                isVerified = false,
                v1Verified = false,
                v2Verified = false,
                v3Verified = false,
                v31Verified = false,
                packageInfoReadable = false,
                verifiedCertificates = emptyList(),
                errors = listOf("Verification exception: ${e.message ?: e::class.java.simpleName}"),
                warnings = emptyList()
            )
        }
    }

    private fun detectAndLoadKeystore(
        file: File,
        alias: String,
        storePassword: String,
        keyPassword: String
    ): LoadedKeyMaterial {
        val candidateTypes = listOf("PKCS12", "JKS", "BKS")
        var lastError: Exception? = null
        for (type in candidateTypes) {
            try {
                return loadSignerMaterial(file, alias, storePassword, keyPassword, type)
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw IllegalArgumentException(
            "Unable to open keystore (tried PKCS12/JKS/BKS). Check password and alias. Cause: ${lastError?.message}"
        )
    }

    private fun loadSignerMaterial(
        file: File,
        alias: String,
        storePassword: String,
        keyPassword: String,
        storeType: String
    ): LoadedKeyMaterial {
        val ks = KeyStore.getInstance(storeType)
        FileInputStream(file).use { fis ->
            ks.load(fis, storePassword.toCharArray())
        }
        val resolvedAlias = if (alias.isNotBlank() && ks.containsAlias(alias)) {
            alias
        } else {
            ks.aliases().toList().firstOrNull { ks.isKeyEntry(it) }
                ?: throw IllegalArgumentException("No private key entry found in keystore.")
        }
        val key = ks.getKey(resolvedAlias, keyPassword.toCharArray()) as? PrivateKey
            ?: throw IllegalArgumentException("Key entry '$resolvedAlias' is not a valid PrivateKey.")
        val cert = ks.getCertificate(resolvedAlias) as? X509Certificate
            ?: throw IllegalArgumentException("Certificate for alias '$resolvedAlias' is not X.509.")
        return LoadedKeyMaterial(key, cert, resolvedAlias, storeType)
    }

    private data class LoadedKeyMaterial(
        val privateKey: PrivateKey,
        val certificate: X509Certificate,
        val resolvedAlias: String,
        val storeType: String
    )
}

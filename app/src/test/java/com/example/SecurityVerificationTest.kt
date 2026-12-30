package com.example

import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import com.android.apksig.ApkSigner
import com.example.engine.AntiTamperEngine
import com.example.engine.ApkAnalyzer
import com.example.engine.CryptoUtils
import com.example.engine.Dex2CEngine
import com.example.engine.DexDeepAnalyzer
import com.example.engine.StringVaultCodec
import com.example.engine.VmVirtualizationEngine
import com.example.engine.X509CertBuilder
import com.example.model.GuardStatus
import com.example.model.ProtectionOptions
import com.example.model.ProtectionPreset
import com.example.model.StringProtectionMode
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SecurityVerificationTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun buildMinimalDexBytes(seedByte: Byte = 0x01): ByteArray {
        val buf = ByteBuffer.allocate(112).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("dex\n035\u0000".toByteArray(Charsets.US_ASCII)) // magic (0..7)
        buf.putInt(0) // checksum placeholder (8..11)
        buf.put(ByteArray(20) { seedByte }) // signature (12..31)
        buf.putInt(112) // file_size (32..35)
        buf.putInt(0x70) // header_size (36..39)
        buf.putInt(0x12345678) // endian_tag (40..43)
        // remaining link/map/string/type/proto/field/method/class/data sizes & offsets = 0
        return buf.array()
    }

    private fun buildMinimalElf64Bytes(marker: Byte = 0x11): ByteArray {
        val elf = ByteArray(64)
        elf[0] = 0x7F
        elf[1] = 'E'.code.toByte()
        elf[2] = 'L'.code.toByte()
        elf[3] = 'F'.code.toByte()
        elf[4] = 2 // ELFCLASS64
        elf[5] = 1 // little-endian
        elf[16] = 3 // ET_DYN
        elf[18] = 0xB7.toByte() // EM_AARCH64
        elf[63] = marker
        return elf
    }

    private fun writeUnsignedSampleApk(
        target: File,
        dexBytes: ByteArray = buildMinimalDexBytes(0x01),
        resBytes: ByteArray = byteArrayOf(0x02, 0x00, 0x0C, 0x00, 0x10, 0x20, 0x30, 0x40),
        includeNativeLib: Boolean = true,
        vaultBytes: ByteArray = "TEST_VAULT_PAYLOAD".toByteArray(Charsets.UTF_8)
    ) {
        ZipOutputStream(FileOutputStream(target)).use { zos ->
            fun addEntry(name: String, bytes: ByteArray) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
            addEntry("AndroidManifest.xml", byteArrayOf(0x03, 0x00, 0x08, 0x00, 0x01, 0x02))
            addEntry("classes.dex", dexBytes)
            addEntry("resources.arsc", resBytes)
            addEntry("res/xml/config.xml", "<cfg>ok</cfg>".toByteArray(Charsets.UTF_8))
            addEntry("res/mipmap/ic_launcher.png", byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47))
            addEntry("assets/n_protect_strings.enc", vaultBytes)
            if (includeNativeLib) {
                addEntry("lib/arm64-v8a/libdemo.so", buildMinimalElf64Bytes(0x22))
            }
        }
    }

    private fun signSampleApk(
        unsignedApk: File,
        outputApk: File,
        privateKey: PrivateKey,
        cert: X509Certificate
    ) {
        val signerConfig = ApkSigner.SignerConfig.Builder("CERT", privateKey, listOf(cert)).build()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(unsignedApk)
            .setOutputApk(outputApk)
            .setMinSdkVersion(24)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()
    }

    private suspend fun createSignedFixtureAndBaseline(): Triple<File, AntiTamperEngine, com.example.model.BuildFingerprint> {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val analyzer = ApkAnalyzer(context)
        val antiTamper = AntiTamperEngine(context, analyzer)

        val unsigned = File(tempFolder.newFolder("orig"), "sample_app.apk")
        val signed = File(tempFolder.newFolder("orig_signed"), "sample_app.apk")
        val vaultBytes = "ENCRYPTED_VAULT_FIXTURE_V1".toByteArray(Charsets.UTF_8)
        writeUnsignedSampleApk(unsigned, vaultBytes = vaultBytes)

        val (keyPair, cert) = X509CertBuilder.generateRsaKeyPairAndCert("Fixture Primary", "Mr TK", validityYears = 10)
        signSampleApk(unsigned, signed, keyPair.private, cert)

        val analysis = analyzer.analyzeApkFile(signed, signed.name, scanDexStrings = false).getOrThrow()
        val deepDex = DexDeepAnalyzer.analyzeApk(signed)
        val certSha256 = CryptoUtils.sha256(cert.encoded)
        val vaultSha256 = CryptoUtils.sha256(vaultBytes)

        val baseline = antiTamper.createBuildFingerprint(
            analysis = analysis,
            apkFile = signed,
            deepDex = deepDex,
            signingCertSha256 = certSha256,
            protectedVaultSha256 = vaultSha256
        )
        return Triple(signed, antiTamper, baseline)
    }

    @Test
    fun scenario1_originalSignedApkPassesAllGuards() = runBlocking {
        val (signed, antiTamper, baseline) = createSignedFixtureAndBaseline()
        val report = antiTamper.verifyApkAgainstBaseline(signed, baseline)
        assertTrue("Original APK should pass all guards: ${report.summaryMessage}", report.isOverallIntact)
        assertTrue(report.guards.none { it.status == GuardStatus.TAMPERED })
        assertEquals(10, report.guards.size)
    }

    @Test
    fun scenario2_resignedApkFailsCertCheckAndPassesWithTrustedRotation() = runBlocking {
        val (_, antiTamper, baseline) = createSignedFixtureAndBaseline()

        val unsigned = File(tempFolder.newFolder("resign"), "sample_app.apk")
        val resigned = File(tempFolder.newFolder("resign_signed"), "sample_app.apk")
        writeUnsignedSampleApk(unsigned, vaultBytes = "ENCRYPTED_VAULT_FIXTURE_V1".toByteArray(Charsets.UTF_8))

        val (otherKeyPair, otherCert) = X509CertBuilder.generateRsaKeyPairAndCert("Untrusted Resigner", "External", validityYears = 10)
        signSampleApk(unsigned, resigned, otherKeyPair.private, otherCert)
        val otherCertSha = CryptoUtils.sha256(otherCert.encoded)

        val failReport = antiTamper.verifyApkAgainstBaseline(resigned, baseline)
        assertFalse("Re-signed APK must fail verification", failReport.isOverallIntact)
        val certGuard = failReport.guards.first { it.id == "guard_signing_cert" }
        assertEquals(GuardStatus.TAMPERED, certGuard.status)

        // Rotation lineage allows legitimate rotated signing key
        val rotatedReport = antiTamper.verifyApkAgainstBaseline(
            targetApk = resigned,
            baseline = baseline,
            trustedRotatedCertSha256s = setOf(otherCertSha)
        )
        val failedNames = rotatedReport.guards.filter { it.status == GuardStatus.TAMPERED }.map { "${it.id}:${it.detail}" }
        assertTrue("Trusted rotated cert should verify intact; failed=$failedNames", rotatedReport.isOverallIntact)
        assertEquals(GuardStatus.VERIFIED, rotatedReport.guards.first { it.id == "guard_signing_cert" }.status)
    }

    @Test
    fun scenario3_modifiedDexFailsDexIntegrityGuard() = runBlocking {
        val (_, antiTamper, baseline) = createSignedFixtureAndBaseline()

        val unsigned = File(tempFolder.newFolder("moddex"), "sample_app.apk")
        val signed = File(tempFolder.newFolder("moddex_signed"), "sample_app.apk")
        writeUnsignedSampleApk(
            target = unsigned,
            dexBytes = buildMinimalDexBytes(0x7F),
            vaultBytes = "ENCRYPTED_VAULT_FIXTURE_V1".toByteArray(Charsets.UTF_8)
        )
        val (kp, cert) = X509CertBuilder.generateRsaKeyPairAndCert("Tmp", "Mr TK", validityYears = 10)
        signSampleApk(unsigned, signed, kp.private, cert)

        val report = antiTamper.verifyApkAgainstBaseline(signed, baseline)
        assertFalse(report.isOverallIntact)
        assertEquals(GuardStatus.TAMPERED, report.guards.first { it.id == "guard_dex_integrity" }.status)
    }

    @Test
    fun scenario4_modifiedResourceFailsCriticalResourceGuard() = runBlocking {
        val (_, antiTamper, baseline) = createSignedFixtureAndBaseline()

        val unsigned = File(tempFolder.newFolder("modres"), "sample_app.apk")
        val signed = File(tempFolder.newFolder("modres_signed"), "sample_app.apk")
        writeUnsignedSampleApk(
            target = unsigned,
            resBytes = byteArrayOf(0x02, 0x00, 0x0C, 0x00, 0x99.toByte(), 0x88.toByte(), 0x77, 0x66),
            vaultBytes = "ENCRYPTED_VAULT_FIXTURE_V1".toByteArray(Charsets.UTF_8)
        )
        val (kp, cert) = X509CertBuilder.generateRsaKeyPairAndCert("Tmp2", "Mr TK", validityYears = 10)
        signSampleApk(unsigned, signed, kp.private, cert)

        val report = antiTamper.verifyApkAgainstBaseline(signed, baseline)
        assertFalse(report.isOverallIntact)
        assertEquals(GuardStatus.TAMPERED, report.guards.first { it.id == "guard_critical_res" }.status)
    }

    @Test
    fun scenario5_missingNativeLibraryProducesControlledTamperError() = runBlocking {
        val (_, antiTamper, baseline) = createSignedFixtureAndBaseline()

        val unsigned = File(tempFolder.newFolder("missinglib"), "sample_app.apk")
        val signed = File(tempFolder.newFolder("missinglib_signed"), "sample_app.apk")
        writeUnsignedSampleApk(
            target = unsigned,
            includeNativeLib = false,
            vaultBytes = "ENCRYPTED_VAULT_FIXTURE_V1".toByteArray(Charsets.UTF_8)
        )
        val (kp, cert) = X509CertBuilder.generateRsaKeyPairAndCert("Tmp3", "Mr TK", validityYears = 10)
        signSampleApk(unsigned, signed, kp.private, cert)

        val report = antiTamper.verifyApkAgainstBaseline(signed, baseline)
        assertFalse(report.isOverallIntact)
        val nativeGuard = report.guards.first { it.id == "guard_native_libs" }
        assertEquals(GuardStatus.TAMPERED, nativeGuard.status)
        assertEquals("MISSING", nativeGuard.actual)
    }

    @Test
    fun scenario6_tamperedBaselineHmacSealIsRejectedImmediately() = runBlocking {
        val (signed, antiTamper, baseline) = createSignedFixtureAndBaseline()
        val forgedBaseline = baseline.copy(masterSealHmacSha256 = "DEADBEEF".repeat(8))
        val report = antiTamper.verifyApkAgainstBaseline(signed, forgedBaseline)
        assertFalse(report.isOverallIntact)
        assertEquals("guard_baseline_seal", report.guards.first().id)
        assertEquals(GuardStatus.TAMPERED, report.guards.first().status)
    }

    @Test
    fun scenario7_disabledGuardTogglesMarkGuardsAsSkipped() = runBlocking {
        val (signed, antiTamper, baseline) = createSignedFixtureAndBaseline()
        val customOptions = ProtectionOptions(
            enableDexIntegrity = false,
            enableResourceIntegrity = false,
            enableStringProtection = false,
            enableNativeLibIntegrity = false,
            enableSigningCertVerification = false,
            enableRuntimeIntegrity = false
        )
        val report = antiTamper.verifyApkAgainstBaseline(signed, baseline, options = customOptions)
        assertEquals(GuardStatus.SKIPPED, report.guards.first { it.id == "guard_dex_integrity" }.status)
        assertEquals(GuardStatus.SKIPPED, report.guards.first { it.id == "guard_critical_res" }.status)
        assertEquals(GuardStatus.SKIPPED, report.guards.first { it.id == "guard_protected_text" }.status)
        assertEquals(GuardStatus.SKIPPED, report.guards.first { it.id == "guard_native_libs" }.status)
        assertEquals(GuardStatus.SKIPPED, report.guards.first { it.id == "guard_signing_cert" }.status)
        assertEquals(GuardStatus.SKIPPED, report.guards.first { it.id == "guard_runtime" }.status)
    }

    @Test
    fun unicodeAndBengaliStringVaultRoundTripAndExclusionRules() {
        val bengali = "নমস্কার বাংলা প্রোটেকশন"
        val english = "https://api.secure.example.com/v2/config"
        val excluded = "PUBLIC_APP_DISPLAY_NAME"
        val emoji = "Shield 🛡️ Ready — বাংলা"
        val inputs = listOf(bengali, english, excluded, emoji)
        val exclusions = StringVaultCodec.parseExclusions("PUBLIC_APP")

        for (mode in listOf(StringProtectionMode.STANDARD, StringProtectionMode.ADVANCED)) {
            val encoded = StringVaultCodec.encodeStrings("com.demo.unicode", inputs, mode, exclusions)
            assertEquals(1, encoded.excludedCount)
            assertEquals(3, encoded.protectedCount)
            assertEquals(2, encoded.unicodeStringsCount)

            val vaultText = String(encoded.vaultBytes, Charsets.UTF_8)
            assertFalse("Plaintext Bengali must not leak", vaultText.contains(bengali))
            assertFalse("Plaintext URL must not leak", vaultText.contains("api.secure.example.com"))

            val decoded = StringVaultCodec.decodeVault(encoded.vaultBytes, encoded.keyBytes).getOrThrow()
            assertEquals(listOf(bengali, english, emoji), decoded)

            val wrongKey = ByteArray(32) { 0x5A }
            assertTrue(StringVaultCodec.decodeVault(encoded.vaultBytes, wrongKey).isFailure)
        }

        // Selective mode keeps only sensitive URL/token-like entries
        val selective = StringVaultCodec.encodeStrings("com.demo.unicode", inputs, StringProtectionMode.SELECTIVE, emptyList())
        assertEquals(1, selective.protectedCount)
        val selDecoded = StringVaultCodec.decodeVault(selective.vaultBytes, selective.keyBytes).getOrThrow()
        assertEquals(listOf(english), selDecoded)
    }

    @Test
    fun controlFlowObfuscationPreservesVmAndDex2cSemantics() {
        val units = shortArrayOf(
            0x0090.toShort(), // add-int v0, v1, v2
            0x0201.toShort(),
            0x3312.toShort(), // const/4 v3, #3
            0x30B2.toShort(), // mul-int/2addr v0, v3
            0x000F.toShort()  // return v0
        )
        val method = DexDeepAnalyzer.ParsedMethod(
            dexName = "classes.dex",
            classDescriptor = "Lcom/demo/Math;",
            methodName = "calc",
            protoDescriptor = "(II)I",
            returnType = "I",
            paramTypes = listOf("I", "I"),
            accessFlags = DexDeepAnalyzer.ACC_PUBLIC or DexDeepAnalyzer.ACC_STATIC,
            hasDebugInfo = false,
            registersSize = 4,
            insSize = 2,
            triesSize = 0,
            codeUnits = units,
            codeSha256 = "sha"
        )

        val vm = VmVirtualizationEngine.compileEligibleMethods(listOf(method), enableControlFlowObfuscation = true)
        assertTrue(vm.selfTestPassed)
        assertTrue("Expected opaque predicate blocks > 0", vm.opaqueBlocksAdded > 0)
        val result = VmVirtualizationEngine.executeVmMethod(vm.sampleMethods.first().instructions, 6, intArrayOf(0, 7, 5))
        assertEquals((7 + 5) * 3, result)

        val d2c = Dex2CEngine.generateNativeBundle("com.demo", listOf(method), enableControlFlowObfuscation = true)
        assertEquals(1, d2c.opaqueBlocksAdded)
        assertTrue(d2c.cSourceCode.contains("_np_op"))
    }

    @Test
    fun presetsConfigureDistinctRealOptions() {
        val basic = ProtectionPreset.BASIC.toDefaultOptions()
        val adv = ProtectionPreset.ADVANCED.toDefaultOptions()
        val pro = ProtectionPreset.PRO.toDefaultOptions()
        val ext = ProtectionPreset.EXTREME.toDefaultOptions()

        assertFalse(basic.metadataReduction)
        assertEquals(StringProtectionMode.STANDARD, basic.stringProtectionMode)

        assertTrue(adv.metadataReduction)
        assertEquals(StringProtectionMode.ADVANCED, adv.stringProtectionMode)
        assertFalse(adv.obfuscatePackages)

        assertTrue(pro.obfuscatePackages)
        assertTrue(pro.enableRuntimeIntegrity)
        assertFalse(pro.controlFlowObfuscation)

        assertTrue(ext.controlFlowObfuscation)
        assertTrue(ext.resourceNameObfuscation)
        assertTrue(ext.enableTamperResponse)
    }

    @Test
    fun android15CompatibilityAndSelfIntegritySummary() {
        assertEquals(35, Build.VERSION.SDK_INT)
        val context = ApplicationProvider.getApplicationContext<Context>()
        val antiTamper = AntiTamperEngine(context, ApkAnalyzer(context))
        val selfSummary = antiTamper.getSelfRuntimeIntegritySummary()
        assertNotNull(selfSummary)
        assertEquals(3, selfSummary.size)
    }
}

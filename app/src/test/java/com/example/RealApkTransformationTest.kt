package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.android.apksig.ApkSigner
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction23x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.debug.DebugItem
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.debug.ImmutableLineNumber
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.example.engine.AntiTamperEngine
import com.example.engine.ApkAnalyzer
import com.example.engine.ApkExportManager
import com.example.engine.ApkProtectionEngine
import com.example.engine.ApkSigningEngine
import com.example.engine.CryptoUtils
import com.example.engine.DexBinaryTransformer
import com.example.engine.DexRuntimeInjector
import com.example.engine.ResourceAssetVaultEngine
import com.example.engine.X509CertBuilder
import com.example.model.AppSettingsState
import com.example.model.ModuleStatus
import com.example.model.ProtectionOptions
import com.example.model.ProtectionPreset
import com.example.model.ProtectionProfile
import com.example.model.StringProtectionMode
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.crypto.AEADBadTagException

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RealApkTransformationTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val pkg = "com.demo.app"
    private val secretUrl = "https://secret.example.com/api"
    private val secretBengali = "গোপন বাংলা বার্তা"
    private val excludedString = "PUBLIC_KEEP_ME"
    private val secretJson = """{"token":"REAL_ASSET_SECRET_123","env":"prod"}"""
    private val binaryAssetBytes = byteArrayOf(0x01, 0x02, 0x03, 0x7F, 0x44, 0x55)
    private val elfStub = ByteArray(64).apply {
        this[0] = 0x7F; this[1] = 'E'.code.toByte(); this[2] = 'L'.code.toByte(); this[3] = 'F'.code.toByte()
        this[4] = 2; this[5] = 1; this[16] = 3; this[18] = 0xB7.toByte()
    }

    /**
     * Builds a real, valid, dexlib2-parseable DEX with:
     * - `Lcom/demo/app/SecretLogic;` (sourceFile + LineNumber debug item, secretFactor field,
     *   computeSecret(II)I, getSecrets()String with English URL + Bengali + excluded string,
     *   openCfg(AssetManager)InputStream calling AssetManager.open("config.json"),
     *   virtual helper `overrideMe()I`)
     * - `Lcom/demo/app/SecretChild;` extending `SecretLogic` and overriding `overrideMe()I`
     * - `Lcom/demo/app/MainActivity;` extending `android.app.Activity` with `onCreate(Bundle)`
     *   calling `super.onCreate(Bundle)`
     */
    private fun buildRichSampleDex(): ByteArray {
        val opcodes = Opcodes.forApi(28)
        val pool = DexPool(opcodes)

        // SecretLogic.getSecrets(AssetManager):String
        val mGetSecrets = MutableMethodImplementation(4).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(secretUrl)))
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference(secretBengali)))
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference(excludedString)))
            addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }.withLineNumber(42)

        // SecretLogic.computeSecret(int, int):int (uses v0 as free local, safe for CF opaque predicate)
        val mCompute = MutableMethodImplementation(4).apply {
            addInstruction(BuilderInstruction23x(Opcode.ADD_INT, 0, 2, 3))
            addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        }.withLineNumber(77)

        // SecretLogic.openCfg(AssetManager):InputStream
        val mgrOpenRef = ImmutableMethodReference(
            "Landroid/content/res/AssetManager;",
            "open",
            listOf("Ljava/lang/String;"),
            "Ljava/io/InputStream;"
        )
        val mOpenCfg = MutableMethodImplementation(4).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("config.json")))
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 0, 0, 0, 0, mgrOpenRef))
            addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
            addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }

        val mOverrideParent = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("parent_val")))
            addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }

        val secretLogicClass = ImmutableClassDef(
            "Lcom/demo/app/SecretLogic;",
            AccessFlags.PUBLIC.value,
            "Ljava/lang/Object;",
            emptyList(),
            "SecretLogic.kt",
            emptySet(),
            listOf(
                ImmutableField("Lcom/demo/app/SecretLogic;", "secretFactor", "I", AccessFlags.PUBLIC.value, null, emptySet(), emptySet())
            ),
            listOf(
                ImmutableMethod("Lcom/demo/app/SecretLogic;", "getSecrets", emptyList(), "Ljava/lang/String;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, emptySet(), emptySet(), mGetSecrets),
                ImmutableMethod(
                    "Lcom/demo/app/SecretLogic;",
                    "computeSecret",
                    listOf(ImmutableMethodParameter("I", emptySet(), null), ImmutableMethodParameter("I", emptySet(), null)),
                    "I",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
                    emptySet(),
                    emptySet(),
                    mCompute
                ),
                ImmutableMethod(
                    "Lcom/demo/app/SecretLogic;",
                    "openCfg",
                    listOf(ImmutableMethodParameter("Landroid/content/res/AssetManager;", emptySet(), null)),
                    "Ljava/io/InputStream;",
                    AccessFlags.PUBLIC.value,
                    emptySet(),
                    emptySet(),
                    mOpenCfg
                ),
                ImmutableMethod(
                    "Lcom/demo/app/SecretLogic;",
                    "overrideMe",
                    emptyList(),
                    "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value,
                    emptySet(),
                    emptySet(),
                    mOverrideParent
                )
            )
        )

        val mOverrideChild = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("child_val")))
            addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))
        }
        val secretChildClass = ImmutableClassDef(
            "Lcom/demo/app/SecretChild;",
            AccessFlags.PUBLIC.value,
            "Lcom/demo/app/SecretLogic;",
            emptyList(),
            "SecretChild.kt",
            emptySet(),
            emptyList(),
            listOf(
                ImmutableMethod(
                    "Lcom/demo/app/SecretChild;",
                    "overrideMe",
                    emptyList(),
                    "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value,
                    emptySet(),
                    emptySet(),
                    mOverrideChild
                )
            )
        )

        // MainActivity.onCreate(Bundle) calling super.onCreate(Bundle)
        val superOnCreateRef = ImmutableMethodReference(
            "Landroid/app/Activity;",
            "onCreate",
            listOf("Landroid/os/Bundle;"),
            "V"
        )
        val mOnCreate = MutableMethodImplementation(2).apply {
            addInstruction(BuilderInstruction35c(Opcode.INVOKE_SUPER, 2, 0, 1, 0, 0, 0, superOnCreateRef))
            addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        }
        val mainActivityClass = ImmutableClassDef(
            "Lcom/demo/app/MainActivity;",
            AccessFlags.PUBLIC.value,
            "Landroid/app/Activity;",
            emptyList(),
            "MainActivity.kt",
            emptySet(),
            emptyList(),
            listOf(
                ImmutableMethod(
                    "Lcom/demo/app/MainActivity;",
                    "onCreate",
                    listOf(ImmutableMethodParameter("Landroid/os/Bundle;", emptySet(), null)),
                    "V",
                    AccessFlags.PROTECTED.value,
                    emptySet(),
                    emptySet(),
                    mOnCreate
                )
            )
        )

        pool.internClass(secretLogicClass)
        pool.internClass(secretChildClass)
        pool.internClass(mainActivityClass)

        val mem = MemoryDataStore()
        pool.writeTo(mem)
        return mem.data.copyOf(mem.size)
    }

    private fun MethodImplementation.withLineNumber(line: Int): MethodImplementation {
        val base = this
        return object : MethodImplementation {
            override fun getRegisterCount(): Int = base.registerCount
            override fun getInstructions(): Iterable<Instruction> = base.instructions
            override fun getTryBlocks(): List<TryBlock<out ExceptionHandler>> = base.tryBlocks
            override fun getDebugItems(): Iterable<DebugItem> = listOf(ImmutableLineNumber(0, line))
        }
    }

    private fun hexDecode(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun buildValidBinaryManifest(packageName: String, minSdk: Int = 24): ByteArray {
        val strings = listOf(
            "manifest",
            "uses-sdk",
            "minSdkVersion",
            "package",
            packageName,
            "http://schemas.android.com/apk/res/android",
            "android"
        )
        val idxManifest = 0
        val idxUsesSdk = 1
        val idxMinSdkAttr = 2
        val idxPkgAttr = 3
        val idxPkgVal = 4
        val idxNsUri = 5
        val idxNsPrefix = 6

        // 1. UTF-16LE String Pool chunk
        val strData = java.io.ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        strings.forEachIndexed { i, s ->
            offsets[i] = strData.size()
            val lenBuf = java.nio.ByteBuffer.allocate(2).order(java.nio.ByteOrder.LITTLE_ENDIAN)
            lenBuf.putShort(s.length.toShort())
            strData.write(lenBuf.array())
            strData.write(s.toByteArray(Charsets.UTF_16LE))
            strData.write(byteArrayOf(0, 0))
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val strPoolHeaderSize = 28
        val stringsStart = strPoolHeaderSize + strings.size * 4
        val strPoolSize = stringsStart + strData.size()
        val strPool = java.nio.ByteBuffer.allocate(strPoolSize).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0001) // RES_STRING_POOL_TYPE
            putShort(strPoolHeaderSize.toShort())
            putInt(strPoolSize)
            putInt(strings.size)
            putInt(0) // styleCount
            putInt(0) // flags (UTF-16)
            putInt(stringsStart)
            putInt(0) // stylesStart
            offsets.forEach { putInt(it) }
            put(strData.toByteArray())
        }.array()

        // 2. Resource Map chunk (maps string index 0..2 so index 2 = android:minSdkVersion)
        val resMapIds = intArrayOf(0, 0, 0x0101020C)
        val resMapSize = 8 + resMapIds.size * 4
        val resMap = java.nio.ByteBuffer.allocate(resMapSize).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0180) // RES_XML_RESOURCE_MAP_TYPE
            putShort(8)
            putInt(resMapSize)
            resMapIds.forEach { putInt(it) }
        }.array()

        fun nsChunk(type: Short, line: Int): ByteArray =
            java.nio.ByteBuffer.allocate(24).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
                putShort(type); putShort(16); putInt(24)
                putInt(line); putInt(-1)
                putInt(idxNsPrefix); putInt(idxNsUri)
            }.array()

        fun endTag(nameIdx: Int, line: Int): ByteArray =
            java.nio.ByteBuffer.allocate(24).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
                putShort(0x0103); putShort(16); putInt(24) // RES_XML_END_ELEMENT_TYPE
                putInt(line); putInt(-1)
                putInt(-1); putInt(nameIdx)
            }.array()

        // <manifest package="com.demo.app">
        val startManifest = java.nio.ByteBuffer.allocate(36 + 20).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0102); putShort(16); putInt(56) // RES_XML_START_ELEMENT_TYPE
            putInt(1); putInt(-1)
            putInt(-1); putInt(idxManifest)
            putShort(20); putShort(20); putShort(1); putShort(0); putShort(0); putShort(0)
            // attr: package = packageName
            putInt(-1); putInt(idxPkgAttr); putInt(idxPkgVal)
            putShort(8); put(0); put(0x03) // TYPE_STRING
            putInt(idxPkgVal)
        }.array()

        // <uses-sdk android:minSdkVersion="24">
        val startUsesSdk = java.nio.ByteBuffer.allocate(36 + 20).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0102); putShort(16); putInt(56)
            putInt(2); putInt(-1)
            putInt(-1); putInt(idxUsesSdk)
            putShort(20); putShort(20); putShort(1); putShort(0); putShort(0); putShort(0)
            // attr: android:minSdkVersion = minSdk
            putInt(idxNsUri); putInt(idxMinSdkAttr); putInt(-1)
            putShort(8); put(0); put(0x10) // TYPE_INT_DEC
            putInt(minSdk)
        }.array()

        val body = java.io.ByteArrayOutputStream().apply {
            write(strPool)
            write(resMap)
            write(nsChunk(0x0100, 1)) // START_NAMESPACE
            write(startManifest)
            write(startUsesSdk)
            write(endTag(idxUsesSdk, 2))
            write(endTag(idxManifest, 3))
            write(nsChunk(0x0101, 3)) // END_NAMESPACE
        }.toByteArray()

        return java.nio.ByteBuffer.allocate(8 + body.size).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0003) // RES_XML_TYPE
            putShort(8)
            putInt(8 + body.size)
            put(body)
        }.array()
    }

    private fun buildSignedRichApk(dirName: String): Pair<File, String> {
        val unsigned = File(tempFolder.newFolder("${dirName}_u"), "demo_app.apk")
        val signed = File(tempFolder.newFolder("${dirName}_s"), "demo_app.apk")
        val dexBytes = buildRichSampleDex()

        ZipOutputStream(FileOutputStream(unsigned)).use { zos ->
            fun add(name: String, bytes: ByteArray) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
            add("AndroidManifest.xml", buildValidBinaryManifest(pkg, minSdk = 24))
            add("classes.dex", dexBytes)
            add("resources.arsc", byteArrayOf(0x02, 0x00, 0x0C, 0x00, 0x10, 0x20, 0x30, 0x40))
            add("assets/config.json", secretJson.toByteArray(Charsets.UTF_8))
            add("assets/image.bin", binaryAssetBytes)
            add("DebugProbesKt.bin", "DEBUG_PROBES_METADATA".toByteArray(Charsets.UTF_8))
            add("lib/arm64-v8a/libdemo.so", elfStub)
        }

        val (kp, cert) = X509CertBuilder.generateRsaKeyPairAndCert("Demo Original", "DemoOrg", validityYears = 10)
        val sc = ApkSigner.SignerConfig.Builder("CERT", kp.private, listOf(cert)).build()
        ApkSigner.Builder(listOf(sc))
            .setInputApk(unsigned)
            .setOutputApk(signed)
            .setMinSdkVersion(24)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()

        return signed to CryptoUtils.sha256(cert.encoded)
    }

    @Test
    fun endToEndProtection_transformsRealDexEncryptsAssetsInjectsRuntimeAndVerifies() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val analyzer = ApkAnalyzer(context)
        val signingEngine = ApkSigningEngine(context, analyzer)
        val exportManager = ApkExportManager(context)
        val antiTamper = AntiTamperEngine(context, analyzer)
        val protectionEngine = ApkProtectionEngine(context, signingEngine, exportManager, antiTamper)

        val keystore = signingEngine.ensureDefaultKeystore()
        val (srcApk, _) = buildSignedRichApk("e2e_src")
        val originalSha256 = CryptoUtils.sha256File(srcApk)
        val parsedAnalysis = analyzer.analyzeApkFile(srcApk, srcApk.name, scanDexStrings = true).getOrThrow()
        // Override fallback package name since our synthetic manifest bytes don't encode AXML strings
        val analysis = parsedAnalysis.copy(packageName = pkg, appName = "DemoApp")

        val options = ProtectionOptions(
            preset = ProtectionPreset.EXTREME,
            enableCodeObfuscation = true,
            enableStringProtection = true,
            enableDexIntegrity = true,
            enableResourceIntegrity = true,
            enableSigningCertVerification = true,
            enableNativeLibIntegrity = true,
            enableRuntimeIntegrity = true,
            enableTamperResponse = true,
            obfuscateClasses = true,
            obfuscateMethods = true,
            obfuscateFields = true,
            obfuscatePackages = true,
            controlFlowObfuscation = true,
            removeDebugInfo = true,
            metadataReduction = true,
            stringLiteralProtection = true,
            reflectionCompatibility = true,
            stringProtectionMode = StringProtectionMode.ADVANCED,
            stringExclusionsCsv = excludedString
        )
        val settings = AppSettingsState(
            defaultProfile = ProtectionProfile.MAXIMUM,
            protectionOptions = options
        )

        val result = protectionEngine.runProtection(
            projectId = 1L,
            analysis = analysis,
            profile = ProtectionProfile.MAXIMUM,
            settings = settings,
            keystore = keystore,
            keystoreStorePassword = ApkSigningEngine.DEFAULT_PASS,
            keystoreKeyPassword = ApkSigningEngine.DEFAULT_PASS,
            onProgress = {}
        ).getOrThrow()

        val outputApk = File(result.outputApkPath)
        assertTrue("Output APK must exist", outputApk.exists() && outputApk.length() > 0L)

        // 1. Output APK bytes genuinely differ and apksig verification passes
        val outputSha256 = CryptoUtils.sha256File(outputApk)
        assertNotEquals("Output APK must not be a byte-for-byte copy", originalSha256, outputSha256)
        assertTrue("Output APK signature must verify", result.verification.isVerified)
        assertTrue("Truth gate must report APPLIED", result.modules.find { it.id == "truth_gate_check" }?.status == ModuleStatus.APPLIED)

        // 2. Inspect actual ZIP entries of output signed APK
        ZipFile(outputApk).use { zip ->
            assertNull("Plaintext assets/config.json MUST be removed", zip.getEntry("assets/config.json"))
            assertNull("DebugProbesKt.bin MUST be stripped by metadata reduction", zip.getEntry("DebugProbesKt.bin"))
            assertNotNull("Non-sensitive assets/image.bin must be preserved", zip.getEntry("assets/image.bin"))
            assertArrayEquals(binaryAssetBytes, zip.getInputStream(zip.getEntry("assets/image.bin")).use { it.readBytes() })
            assertNotNull("resources.arsc must be preserved", zip.getEntry("resources.arsc"))
            assertNotNull("AndroidManifest.xml must be preserved", zip.getEntry("AndroidManifest.xml"))
            assertNotNull("Native .so must be preserved", zip.getEntry("lib/arm64-v8a/libdemo.so"))

            val expectedEncEntry = ResourceAssetVaultEngine.assetRelativePathToEncryptedEntry("config.json")
            val encZipEntry = zip.getEntry(expectedEncEntry)
            assertNotNull("AES-256-GCM encrypted asset entry must exist: $expectedEncEntry", encZipEntry)
            val encBytes = zip.getInputStream(encZipEntry).use { it.readBytes() }
            assertFalse(
                "Encrypted asset payload must not expose plaintext secret",
                String(encBytes, Charsets.ISO_8859_1).contains("REAL_ASSET_SECRET_123")
            )

            // 3. Re-parse rewritten classes.dex directly from the signed output APK!
            val outDexBytes = zip.getInputStream(zip.getEntry("classes.dex")).use { it.readBytes() }
            val outDex = DexBackedDexFile.fromInputStream(Opcodes.forApi(28), ByteArrayInputStream(outDexBytes))
            val outTypes = outDex.classes.map { it.type }.toSet()

            // Class & package renaming happened while manifest/Activity subclass stayed preserved
            assertFalse("SecretLogic must be renamed", "Lcom/demo/app/SecretLogic;" in outTypes)
            assertFalse("SecretChild must be renamed", "Lcom/demo/app/SecretChild;" in outTypes)
            assertTrue("MainActivity (Activity subclass) must stay preserved", "Lcom/demo/app/MainActivity;" in outTypes)

            // Runtime classes injected directly into rebuilt DEX
            assertTrue("StrVault must be injected", DexRuntimeInjector.STR_VAULT_CLASS in outTypes)
            assertTrue("AssetVault must be injected", DexRuntimeInjector.ASSET_VAULT_CLASS in outTypes)
            assertTrue("TamperGuard must be injected", DexRuntimeInjector.TAMPER_GUARD_CLASS in outTypes)

            // TamperGuard.EXPECTED_CERT must equal actual output APK signing cert SHA-256
            val tamperClass = outDex.classes.first { it.type == DexRuntimeInjector.TAMPER_GUARD_CLASS }
            val certField = tamperClass.staticFields.first { it.name == "EXPECTED_CERT" }
            val certVal = (certField.initialValue as StringEncodedValue).value
            assertEquals("TamperGuard cert must match output APK cert", result.newCertSha256?.lowercase(), certVal)

            // Debug metadata stripped from ALL app classes
            val appClasses = outDex.classes.filter { it.type.startsWith("Lcom/demo/app/") }
            assertTrue(appClasses.isNotEmpty())
            for (c in appClasses) {
                assertNull("sourceFile must be stripped on ${c.type}", c.sourceFile)
                for (m in c.methods) {
                    val dbgCount = m.implementation?.debugItems?.count() ?: 0
                    assertEquals("Debug items must be stripped on ${c.type}->${m.name}", 0, dbgCount)
                }
            }

            // Virtual override consistency: parent and child renamed methods share the EXACT same new name
            val renamedParent = outDex.classes.first { it.superclass == "Ljava/lang/Object;" && it.type.startsWith("Lcom/demo/app/") }
            val renamedChild = outDex.classes.first { it.superclass == renamedParent.type }
            val parentOverrideMethod = renamedParent.virtualMethods.first { it.parameterTypes.isEmpty() && it.returnType == "Ljava/lang/String;" }
            val childOverrideMethod = renamedChild.virtualMethods.first { it.parameterTypes.isEmpty() && it.returnType == "Ljava/lang/String;" }
            assertNotEquals("Virtual method name must be obfuscated", "overrideMe", parentOverrideMethod.name)
            assertEquals("Parent & child override must share identical obfuscated name", parentOverrideMethod.name, childOverrideMethod.name)

            // Strings: plaintext URL and Bengali gone; excluded string kept; StrVault.d called
            val allConstStrings = mutableListOf<String>()
            var strDecCalls = 0
            var opaqueCalls = 0
            var assetVaultCalls = 0
            var tamperCallsInOnCreate = 0

            for (c in appClasses) {
                for (m in c.methods) {
                    val impl = m.implementation ?: continue
                    val insns = impl.instructions.toList()
                    for (ins in insns) {
                        if (ins is ReferenceInstruction) {
                            when (val ref = ins.reference) {
                                is StringReference -> allConstStrings.add(ref.string)
                                is MethodReference -> {
                                    if (ref.definingClass == DexRuntimeInjector.STR_VAULT_CLASS && ref.name == DexRuntimeInjector.STR_VAULT_DEC_NAME) strDecCalls++
                                    if (ref.definingClass == DexRuntimeInjector.STR_VAULT_CLASS && ref.name == DexRuntimeInjector.STR_VAULT_OPAQUE_NAME) opaqueCalls++
                                    if (ref.definingClass == DexRuntimeInjector.ASSET_VAULT_CLASS && ref.name == DexRuntimeInjector.ASSET_VAULT_OPEN_NAME) assetVaultCalls++
                                    if (c.type == "Lcom/demo/app/MainActivity;" && m.name == "onCreate" &&
                                        ref.definingClass == DexRuntimeInjector.TAMPER_GUARD_CLASS && ref.name == DexRuntimeInjector.TAMPER_GUARD_CHECK_NAME
                                    ) tamperCallsInOnCreate++
                                }
                            }
                        }
                    }
                }
            }

            assertFalse("Plaintext URL must NOT appear in app const-strings", secretUrl in allConstStrings)
            assertFalse("Plaintext Bengali string must NOT appear in app const-strings", secretBengali in allConstStrings)
            assertTrue("Excluded string must remain intact", excludedString in allConstStrings)
            assertTrue("StrVault.d must be called for encrypted strings", strDecCalls >= 2)
            assertTrue("StrVault.op opaque predicate must be injected", opaqueCalls >= 1)
            assertTrue("AssetManager.open must be redirected to AssetVault.open", assetVaultCalls == 1)
            assertTrue("TamperGuard.check must be hooked into MainActivity.onCreate", tamperCallsInOnCreate == 1)
        }

        // 4. Anti-tamper baseline built on FINAL transformed output MUST pass verification!
        val baseline = result.coverage?.buildFingerprint
        assertNotNull("Build fingerprint must be generated", baseline)
        val verifyCopy = File(tempFolder.newFolder("verify_pass"), "DemoApp.apk")
        outputApk.copyTo(verifyCopy, overwrite = true)
        val verifyPass = antiTamper.verifyApkAgainstBaseline(verifyCopy, baseline!!)
        val failedDetails = verifyPass.guards
            .filter { it.status == com.example.model.GuardStatus.TAMPERED }
            .joinToString { "${it.id}(exp=${it.expected},act=${it.actual})" }
        assertTrue(
            "Final protected APK must pass its own 10-guard baseline: ${verifyPass.summaryMessage} [$failedDetails]",
            verifyPass.isOverallIntact
        )

        // 5. Re-signing / tampering the protected APK MUST fail anti-tamper baseline!
        val tamperedApk = File(tempFolder.newFolder("tampered"), "demo_app.apk")
        val (evilKp, evilCert) = X509CertBuilder.generateRsaKeyPairAndCert("Attacker", "Evil", validityYears = 10)
        val evilCfg = ApkSigner.SignerConfig.Builder("CERT", evilKp.private, listOf(evilCert)).build()
        ApkSigner.Builder(listOf(evilCfg))
            .setInputApk(outputApk)
            .setOutputApk(tamperedApk)
            .setMinSdkVersion(24)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()
        val verifyFail = antiTamper.verifyApkAgainstBaseline(tamperedApk, baseline)
        assertFalse("Tampered/re-signed APK MUST fail anti-tamper verification", verifyFail.isOverallIntact)
    }

    @Test
    fun directTransformAndAssetVault_recoverExactEnglishBengaliAndRejectTamperedAsset() {
        val (srcApk, certSha) = buildSignedRichApk("direct_rt")

        val assetRes = ResourceAssetVaultEngine.encryptEligibleAssets(srcApk, enabled = true)
        assertEquals(1, assetRes.encryptedCount)
        val encEntry = ResourceAssetVaultEngine.assetRelativePathToEncryptedEntry("config.json")
        val packed = assetRes.encryptedPayloads.getValue(encEntry)

        // Exact recovery works
        val recovered = String(ResourceAssetVaultEngine.decryptPackedAsset(packed, assetRes.keyBytes), Charsets.UTF_8)
        assertEquals(secretJson, recovered)

        // Tampered byte fails AES-GCM authentication
        val flipped = packed.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 0x01).toByte() }
        try {
            ResourceAssetVaultEngine.decryptPackedAsset(flipped, assetRes.keyBytes)
            fail("Flipped AES-GCM ciphertext must throw AEADBadTagException")
        } catch (_: AEADBadTagException) {
            // Expected!
        }

        // Wrong key fails AES-GCM authentication
        try {
            ResourceAssetVaultEngine.decryptPackedAsset(packed, ByteArray(32) { 0x42 })
            fail("Wrong AES-256 key must throw AEADBadTagException")
        } catch (_: AEADBadTagException) {
            // Expected!
        }

        // Direct DEX transform recovers exact English & Bengali strings via StrVault key
        val tx = DexBinaryTransformer.transformApkDexFiles(
            srcApk = srcApk,
            packageName = pkg,
            options = ProtectionOptions(
                preset = ProtectionPreset.EXTREME,
                enableCodeObfuscation = true,
                enableStringProtection = true,
                obfuscateClasses = true,
                obfuscateMethods = true,
                obfuscateFields = true,
                obfuscatePackages = true,
                controlFlowObfuscation = true,
                removeDebugInfo = true,
                stringLiteralProtection = true,
                stringProtectionMode = StringProtectionMode.ADVANCED,
                stringExclusionsCsv = excludedString
            ),
            signingCertSha256 = certSha,
            assetVaultResult = assetRes,
            manifestProtectedClasses = setOf("com.demo.app.MainActivity")
        )

        assertEquals(1, tx.dexFilesModifiedCount)
        assertTrue(tx.dexFilesFailed.isEmpty())
        val key16 = hexDecode(tx.strVaultKeyHex)
        val outDex = DexBackedDexFile.fromInputStream(Opcodes.forApi(28), ByteArrayInputStream(tx.transformedDexBytes.getValue("classes.dex")))
        val recoveredStrings = mutableSetOf<String>()
        for (c in outDex.classes.filter { it.type.startsWith("Lcom/demo/app/") }) {
            for (m in c.methods) {
                val insns = m.implementation?.instructions?.toList() ?: continue
                for (i in 0 until insns.size - 1) {
                    val cur = insns[i]
                    val next = insns[i + 1]
                    if (cur is ReferenceInstruction && cur.reference is StringReference &&
                        next is ReferenceInstruction && (next.reference as? MethodReference)?.let {
                            it.definingClass == DexRuntimeInjector.STR_VAULT_CLASS && it.name == DexRuntimeInjector.STR_VAULT_DEC_NAME
                        } == true
                    ) {
                        val hex = (cur.reference as StringReference).string
                        recoveredStrings.add(DexRuntimeInjector.decryptStringForVault(hex, key16))
                    }
                }
            }
        }
        assertTrue("English URL must decrypt identically: $recoveredStrings", secretUrl in recoveredStrings)
        assertTrue("Bengali Unicode must decrypt identically: $recoveredStrings", secretBengali in recoveredStrings)
    }

    @Test
    fun truthGate_warnsWhenAllRealTransformationsDisabled() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val analyzer = ApkAnalyzer(context)
        val signingEngine = ApkSigningEngine(context, analyzer)
        val exportManager = ApkExportManager(context)
        val antiTamper = AntiTamperEngine(context, analyzer)
        val protectionEngine = ApkProtectionEngine(context, signingEngine, exportManager, antiTamper)

        val keystore = signingEngine.ensureDefaultKeystore()
        val (srcApk, _) = buildSignedRichApk("truth_gate")
        val analysis = analyzer.analyzeApkFile(srcApk, srcApk.name, scanDexStrings = false).getOrThrow()
            .copy(packageName = pkg, appName = "NoOpApp")

        val allOff = ProtectionOptions(
            preset = ProtectionPreset.BASIC,
            enableCodeObfuscation = false,
            enableStringProtection = false,
            enableDexIntegrity = false,
            enableResourceIntegrity = false,
            enableSigningCertVerification = false,
            enableNativeLibIntegrity = false,
            enableRuntimeIntegrity = false,
            enableTamperResponse = false,
            obfuscateClasses = false,
            obfuscateMethods = false,
            obfuscateFields = false,
            obfuscatePackages = false,
            controlFlowObfuscation = false,
            removeDebugInfo = false,
            metadataReduction = false,
            stringLiteralProtection = false
        )

        val result = protectionEngine.runProtection(
            projectId = 2L,
            analysis = analysis,
            profile = ProtectionProfile.STANDARD,
            settings = AppSettingsState(defaultProfile = ProtectionProfile.STANDARD, protectionOptions = allOff),
            keystore = keystore,
            keystoreStorePassword = ApkSigningEngine.DEFAULT_PASS,
            keystoreKeyPassword = ApkSigningEngine.DEFAULT_PASS,
            onProgress = {}
        ).getOrThrow()

        // Even though re-signing changes zip signature SHA, zero DEX/asset/metadata mutations happened
        val txModule = result.modules.find { it.id == "real_dex_transformation" }
        assertNotNull(txModule)
        assertTrue(
            "No binary mutations should be reported when all switches are off: ${txModule?.detail}",
            txModule!!.detail.contains("0c/0m/0f renamed") && txModule.detail.contains("0 strings encrypted")
        )
    }
}

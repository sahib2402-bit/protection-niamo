package com.example

import com.example.engine.Dex2CEngine
import com.example.engine.DexDeepAnalyzer
import com.example.engine.ObfuscationEngine
import com.example.engine.VmVirtualizationEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class DefenseEnginesTest {

    private fun sampleAddMulMethod(): DexDeepAnalyzer.ParsedMethod {
        // Dalvik bytecode:
        // 00: add-int v0, v1, v2   (0x0090, 0x0201)
        // 02: const/4 v3, #3       (0x3312)
        // 03: mul-int/2addr v0, v3 (0x30B2)
        // 04: return v0            (0x000F)
        val units = shortArrayOf(
            0x0090.toShort(),
            0x0201.toShort(),
            0x3312.toShort(),
            0x30B2.toShort(),
            0x000F.toShort()
        )
        return DexDeepAnalyzer.ParsedMethod(
            dexName = "classes.dex",
            classDescriptor = "Lcom/demo/SecretMath;",
            methodName = "computeScore",
            protoDescriptor = "(II)I",
            returnType = "I",
            paramTypes = listOf("I", "I"),
            accessFlags = DexDeepAnalyzer.ACC_PUBLIC or DexDeepAnalyzer.ACC_STATIC,
            hasDebugInfo = true,
            registersSize = 4,
            insSize = 2,
            triesSize = 0,
            codeUnits = units,
            codeSha256 = "abc123"
        )
    }

    @Test
    fun vmVirtualizationCompilesAndExecutesCorrectly() {
        val method = sampleAddMulMethod()
        val result = VmVirtualizationEngine.compileEligibleMethods(listOf(method))
        assertTrue("VM interpreter self-test must pass", result.selfTestPassed)
        assertEquals(1, result.compiledMethodsCount)
        assertEquals(1, result.validatedMethodsCount)
        assertTrue(result.containerBytes.isNotEmpty())

        // Execute compiled IR directly with args mapped into registers 1,2 (insSize=2, regs=4 => v2,v3; test direct instructions)
        val prog = result.sampleMethods.first().instructions
        val exec = VmVirtualizationEngine.executeVmMethod(prog, registersCount = 4, args = intArrayOf(0, 7, 5))
        assertEquals((7 + 5) * 3, exec)
    }

    @Test
    fun dex2cTranspilerEmitsValidCAndBundleZip() {
        val method = sampleAddMulMethod()
        val res = Dex2CEngine.generateNativeBundle("com.demo", listOf(method))
        assertEquals(1, res.transpiledMethodsCount)
        assertFalse("Should not claim on-device .so compilation", res.compiledToSoOnDevice)
        assertTrue(res.cSourceCode.contains("Java_com_demo_SecretMath_computeScore"))
        assertTrue(res.cSourceCode.contains("JNI_OnLoad"))
        assertTrue(res.cmakeLists.contains("add_library(nprotect_dex2c SHARED"))
        assertTrue(res.bundleZipBytes.isNotEmpty())
    }

    @Test
    fun obfuscationPlannerPreservesLifecycleAndEncryptsStrings() {
        val method = sampleAddMulMethod()
        val activityCls = DexDeepAnalyzer.ParsedClass(
            dexName = "classes.dex",
            descriptor = "Lcom/demo/MainActivity;",
            superDescriptor = "Landroid/app/Activity;",
            accessFlags = DexDeepAnalyzer.ACC_PUBLIC,
            hasSourceFileDebug = true,
            methodCount = 1,
            fieldCount = 0
        )
        val helperCls = DexDeepAnalyzer.ParsedClass(
            dexName = "classes.dex",
            descriptor = "Lcom/demo/SecretMath;",
            superDescriptor = "Ljava/lang/Object;",
            accessFlags = DexDeepAnalyzer.ACC_PUBLIC,
            hasSourceFileDebug = true,
            methodCount = 1,
            fieldCount = 1
        )
        val field = DexDeepAnalyzer.ParsedField("Lcom/demo/SecretMath;", "secretFactor", "I", 0)
        val summary = DexDeepAnalyzer.DexDeepSummary(
            dexName = "classes.dex",
            dexVersion = "039",
            fileSize = 1024L,
            sha256 = "00",
            totalStringIds = 2,
            totalTypeIds = 2,
            totalFieldIds = 1,
            totalMethodIds = 1,
            totalClasses = 2,
            classesWithSourceDebug = 2,
            methodsWithDebugInfo = 1,
            nativeMethodsCount = 0,
            abstractMethodsCount = 0,
            bytecodeMerkleRoot = "merkle",
            skippedDueToSize = false,
            parsedClasses = listOf(activityCls, helperCls),
            parsedMethods = listOf(method),
            parsedFields = listOf(field),
            sampleStrings = listOf("https://api.internal.example.com/v1/secret")
        )
        val deep = DexDeepAnalyzer.ApkDeepDexResult(
            dexSummaries = listOf(summary),
            consolidation = DexDeepAnalyzer.MultiDexConsolidationReport(
                dexCount = 1,
                totalMethodRefs = 1,
                totalFieldRefs = 1,
                totalTypeRefs = 2,
                totalStringRefs = 2,
                totalClasses = 2,
                totalParsedMethods = 1,
                canSafelyConsolidateToSingleDex = false,
                reason = "Single dex"
            ),
            allClasses = listOf(activityCls, helperCls),
            allMethods = listOf(method),
            allFields = listOf(field),
            globalBytecodeMerkleRoot = "merkle",
            totalClassesWithDebug = 2,
            totalMethodsWithDebug = 1
        )
        val obf = ObfuscationEngine.buildObfuscationPlanAndVault("com.demo", deep)
        assertEquals(1, obf.classesEligibleForRename)
        assertEquals(1, obf.classesPreserved)
        assertEquals(1, obf.methodsEligibleForRename)
        assertEquals(1, obf.fieldsEligibleForRename)
        assertEquals(1, obf.sensitiveStringsEncryptedCount)
        val vaultText = String(obf.encryptedVaultBytes, Charsets.UTF_8)
        assertTrue(vaultText.contains("AES-256-GCM"))
        assertFalse("Vault must not leak plaintext URL", vaultText.contains("api.internal.example.com"))
    }
}

package com.example.engine

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10t
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction12x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22b
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22t
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction23x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue

/**
 * Generates REAL, ART-compatible Dalvik bytecode runtime classes injected
 * directly into rebuilt `classes*.dex` archives via Google's `smali-dexlib2`:
 *
 * 1. `Lcom/nprotect/rt/StrVault;` — key-salted UTF-8 hex string decryptor `d(String):String`
 *    and runtime opaque predicate `op():boolean`.
 * 2. `Lcom/nprotect/rt/TamperGuard;` — verifies live APK signing certificate SHA-256
 *    via `PackageManager` and blocks execution with `SecurityException` on mismatch.
 * 3. `Lcom/nprotect/rt/AssetVault;` — transparent `AssetManager.open` wrapper that
 *    decrypts AES-256-GCM protected assets from `assets/n_protect_enc/<id>.enc` on demand.
 */
object DexRuntimeInjector {

    const val STR_VAULT_CLASS = "Lcom/nprotect/rt/StrVault;"
    const val STR_VAULT_DEC_NAME = "d"
    const val STR_VAULT_OPAQUE_NAME = "op"

    const val TAMPER_GUARD_CLASS = "Lcom/nprotect/rt/TamperGuard;"
    const val TAMPER_GUARD_VERIFY_NAME = "verify"
    const val TAMPER_GUARD_CHECK_NAME = "check"

    const val ASSET_VAULT_CLASS = "Lcom/nprotect/rt/AssetVault;"
    const val ASSET_VAULT_OPEN_NAME = "open"

    private const val PUBLIC_STATIC = 0x0009 // PUBLIC | STATIC
    private const val PUBLIC_STATIC_FINAL = 0x0019 // PUBLIC | STATIC | FINAL

    fun encryptStringForVault(plaintext: String, key16: ByteArray): String {
        val raw = plaintext.toByteArray(Charsets.UTF_8)
        val out = ByteArray(raw.size)
        for (i in raw.indices) {
            val k = (key16[i and 15].toInt() and 0xFF) xor ((i * 37 + 0x5A) and 0xFF)
            out[i] = ((raw[i].toInt() and 0xFF) xor k).toByte()
        }
        return CryptoUtils.bytesToHex(out)
    }

    fun decryptStringForVault(hex: String, key16: ByteArray): String {
        val len = hex.length / 2
        val out = ByteArray(len)
        for (i in 0 until len) {
            val enc = hex.substring(i * 2, i * 2 + 2).toInt(16)
            val k = (key16[i and 15].toInt() and 0xFF) xor ((i * 37 + 0x5A) and 0xFF)
            out[i] = (enc xor k).toByte()
        }
        return String(out, Charsets.UTF_8)
    }

    fun buildStrVaultClass(key16: ByteArray): ClassDef {
        require(key16.size == 16)
        val keyHex = CryptoUtils.bytesToHex(key16)
        return ImmutableClassDef(
            STR_VAULT_CLASS,
            AccessFlags.PUBLIC.value or AccessFlags.FINAL.value,
            "Ljava/lang/Object;",
            emptyList(),
            null,
            emptySet(),
            emptyList(),
            listOf(
                buildStrVaultDecryptMethod(keyHex),
                buildStrVaultOpaqueMethod()
            )
        )
    }

    private fun buildStrVaultDecryptMethod(keyHex: String): Method {
        // total regs = 13, ins = 1 => p0 = v12
        val m = MutableMethodImplementation(13)
        val strLenRef = ImmutableMethodReference("Ljava/lang/String;", "length", emptyList(), "I")
        val charAtRef = ImmutableMethodReference("Ljava/lang/String;", "charAt", listOf("I"), "C")
        val digitRef = ImmutableMethodReference("Ljava/lang/Character;", "digit", listOf("C", "I"), "I")
        val strInitRef = ImmutableMethodReference("Ljava/lang/String;", "<init>", listOf("[B", "Ljava/lang/String;"), "V")

        val idxIfNotNull = m.instructions.size
        m.addInstruction(BuilderInstruction21t(Opcode.IF_NEZ, 12, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 12))

        val idxNonNull = m.instructions.size
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(keyHex)))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 12, 0, 0, 0, 0, strLenRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 1))
        m.addInstruction(BuilderInstruction22b(Opcode.DIV_INT_LIT8, 1, 1, 2))
        m.addInstruction(BuilderInstruction22c(Opcode.NEW_ARRAY, 2, 1, ImmutableTypeReference("[B")))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 3, 0))

        val idxLoop = m.instructions.size
        m.addInstruction(BuilderInstruction22t(Opcode.IF_GE, 3, 1, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction21s(Opcode.CONST_16, 8, 16))
        m.addInstruction(BuilderInstruction22b(Opcode.MUL_INT_LIT8, 6, 3, 2))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 12, 6, 0, 0, 0, charAtRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 4))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 4, 8, 0, 0, 0, digitRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 4))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 6, 6, 1))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 12, 6, 0, 0, 0, charAtRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 5))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 5, 8, 0, 0, 0, digitRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 5))
        m.addInstruction(BuilderInstruction22b(Opcode.SHL_INT_LIT8, 4, 4, 4))
        m.addInstruction(BuilderInstruction12x(Opcode.OR_INT_2ADDR, 4, 5))
        m.addInstruction(BuilderInstruction22b(Opcode.AND_INT_LIT8, 6, 3, 15))
        m.addInstruction(BuilderInstruction22b(Opcode.MUL_INT_LIT8, 6, 6, 2))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 6, 0, 0, 0, charAtRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 5))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 5, 8, 0, 0, 0, digitRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 5))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 6, 6, 1))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 6, 0, 0, 0, charAtRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 7))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 7, 8, 0, 0, 0, digitRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 7))
        m.addInstruction(BuilderInstruction22b(Opcode.SHL_INT_LIT8, 5, 5, 4))
        m.addInstruction(BuilderInstruction12x(Opcode.OR_INT_2ADDR, 5, 7))
        m.addInstruction(BuilderInstruction22b(Opcode.MUL_INT_LIT8, 7, 3, 37))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 7, 7, 0x5A))
        m.addInstruction(BuilderInstruction22s(Opcode.AND_INT_LIT16, 7, 7, 0xFF))
        m.addInstruction(BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 5, 7))
        m.addInstruction(BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 4, 5))
        m.addInstruction(BuilderInstruction12x(Opcode.INT_TO_BYTE, 4, 4))
        m.addInstruction(BuilderInstruction23x(Opcode.APUT_BYTE, 4, 2, 3))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 3, 3, 1))
        val idxGotoLoop = m.instructions.size
        m.addInstruction(BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(0)))

        val idxDone = m.instructions.size
        m.addInstruction(BuilderInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Ljava/lang/String;")))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("UTF-8")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_DIRECT, 3, 4, 2, 5, 0, 0, strInitRef))
        m.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 4))

        m.replaceInstruction(idxIfNotNull, BuilderInstruction21t(Opcode.IF_NEZ, 12, m.newLabelForIndex(idxNonNull)))
        m.replaceInstruction(idxLoop, BuilderInstruction22t(Opcode.IF_GE, 3, 1, m.newLabelForIndex(idxDone)))
        m.replaceInstruction(idxGotoLoop, BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(idxLoop)))

        return ImmutableMethod(
            STR_VAULT_CLASS,
            STR_VAULT_DEC_NAME,
            listOf(ImmutableMethodParameter("Ljava/lang/String;", emptySet(), null)),
            "Ljava/lang/String;",
            PUBLIC_STATIC,
            emptySet(),
            emptySet(),
            m
        )
    }

    private fun buildStrVaultOpaqueMethod(): Method {
        val m = MutableMethodImplementation(4)
        val nanoRef = ImmutableMethodReference("Ljava/lang/System;", "nanoTime", emptyList(), "J")
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, nanoRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_WIDE, 0))
        m.addInstruction(BuilderInstruction12x(Opcode.LONG_TO_INT, 2, 0))
        m.addInstruction(BuilderInstruction22s(Opcode.AND_INT_LIT16, 2, 2, 0x7FFF))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 3, 2, 1))
        m.addInstruction(BuilderInstruction12x(Opcode.MUL_INT_2ADDR, 2, 3))
        m.addInstruction(BuilderInstruction22b(Opcode.AND_INT_LIT8, 2, 2, 1))
        val idxIfEqz = m.instructions.size
        m.addInstruction(BuilderInstruction21t(Opcode.IF_EQZ, 2, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
        m.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        val idxTrue = m.instructions.size
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 1))
        m.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))
        m.replaceInstruction(idxIfEqz, BuilderInstruction21t(Opcode.IF_EQZ, 2, m.newLabelForIndex(idxTrue)))

        return ImmutableMethod(
            STR_VAULT_CLASS,
            STR_VAULT_OPAQUE_NAME,
            emptyList(),
            "Z",
            PUBLIC_STATIC,
            emptySet(),
            emptySet(),
            m
        )
    }

    fun buildTamperGuardClass(expectedCertSha256Hex: String): ClassDef {
        val field = ImmutableField(
            TAMPER_GUARD_CLASS,
            "EXPECTED_CERT",
            "Ljava/lang/String;",
            PUBLIC_STATIC_FINAL,
            ImmutableStringEncodedValue(expectedCertSha256Hex.lowercase()),
            emptySet(),
            emptySet()
        )
        return ImmutableClassDef(
            TAMPER_GUARD_CLASS,
            AccessFlags.PUBLIC.value or AccessFlags.FINAL.value,
            "Ljava/lang/Object;",
            emptyList(),
            null,
            emptySet(),
            listOf(field),
            listOf(
                buildTamperVerifyMethod(expectedCertSha256Hex.lowercase()),
                buildTamperCheckMethod()
            )
        )
    }

    private fun buildTamperVerifyMethod(expectedCertSha256Lower: String): Method {
        // total regs = 10, ins = 1 => ctx = v9
        val m = MutableMethodImplementation(10)
        val getPm = ImmutableMethodReference("Landroid/content/Context;", "getPackageManager", emptyList(), "Landroid/content/pm/PackageManager;")
        val getPkg = ImmutableMethodReference("Landroid/content/Context;", "getPackageName", emptyList(), "Ljava/lang/String;")
        val getPkgInfo = ImmutableMethodReference("Landroid/content/pm/PackageManager;", "getPackageInfo", listOf("Ljava/lang/String;", "I"), "Landroid/content/pm/PackageInfo;")
        val sigField = ImmutableFieldReference("Landroid/content/pm/PackageInfo;", "signatures", "[Landroid/content/pm/Signature;")
        val toBytes = ImmutableMethodReference("Landroid/content/pm/Signature;", "toByteArray", emptyList(), "[B")
        val mdGet = ImmutableMethodReference("Ljava/security/MessageDigest;", "getInstance", listOf("Ljava/lang/String;"), "Ljava/security/MessageDigest;")
        val mdDigest = ImmutableMethodReference("Ljava/security/MessageDigest;", "digest", listOf("[B"), "[B")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", emptyList(), "V")
        val sbAppend = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("C"), "Ljava/lang/StringBuilder;")
        val sbToStr = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val charAt = ImmutableMethodReference("Ljava/lang/String;", "charAt", listOf("I"), "C")
        val eqIgnore = ImmutableMethodReference("Ljava/lang/String;", "equalsIgnoreCase", listOf("Ljava/lang/String;"), "Z")

        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 9, 0, 0, 0, 0, getPm))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 9, 0, 0, 0, 0, getPkg))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1))
        m.addInstruction(BuilderInstruction21s(Opcode.CONST_16, 2, 64)) // GET_SIGNATURES
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 2, 0, 0, getPkgInfo))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction22c(Opcode.IGET_OBJECT, 0, 0, sigField))
        val idxIfNull = m.instructions.size
        m.addInstruction(BuilderInstruction21t(Opcode.IF_EQZ, 0, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction12x(Opcode.ARRAY_LENGTH, 1, 0))
        val idxIfEmpty = m.instructions.size
        m.addInstruction(BuilderInstruction21t(Opcode.IF_EQZ, 1, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
        m.addInstruction(BuilderInstruction23x(Opcode.AGET_OBJECT, 0, 0, 1))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, toBytes))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("SHA-256")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, mdGet))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, mdDigest))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/lang/StringBuilder;")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, sbInit))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("0123456789abcdef")))
        m.addInstruction(BuilderInstruction12x(Opcode.ARRAY_LENGTH, 3, 0))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 4, 0))

        val idxLoop = m.instructions.size
        m.addInstruction(BuilderInstruction22t(Opcode.IF_GE, 4, 3, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction23x(Opcode.AGET_BYTE, 5, 0, 4))
        m.addInstruction(BuilderInstruction22s(Opcode.AND_INT_LIT16, 5, 5, 0xFF))
        m.addInstruction(BuilderInstruction22b(Opcode.USHR_INT_LIT8, 6, 5, 4))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 6, 0, 0, 0, charAt))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 6))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 6, 0, 0, 0, sbAppend))
        m.addInstruction(BuilderInstruction22b(Opcode.AND_INT_LIT8, 5, 5, 15))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 5, 0, 0, 0, charAt))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 5))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 5, 0, 0, 0, sbAppend))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 4, 4, 1))
        val idxGotoLoop = m.instructions.size
        m.addInstruction(BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(0)))

        val idxDone = m.instructions.size
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, sbToStr))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference(expectedCertSha256Lower)))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, eqIgnore))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
        m.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))

        val idxFail = m.instructions.size
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 0, 0))
        m.addInstruction(BuilderInstruction11x(Opcode.RETURN, 0))

        m.replaceInstruction(idxIfNull, BuilderInstruction21t(Opcode.IF_EQZ, 0, m.newLabelForIndex(idxFail)))
        m.replaceInstruction(idxIfEmpty, BuilderInstruction21t(Opcode.IF_EQZ, 1, m.newLabelForIndex(idxFail)))
        m.replaceInstruction(idxLoop, BuilderInstruction22t(Opcode.IF_GE, 4, 3, m.newLabelForIndex(idxDone)))
        m.replaceInstruction(idxGotoLoop, BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(idxLoop)))
        m.addCatch(
            ImmutableTypeReference("Ljava/lang/Throwable;"),
            m.newLabelForIndex(0),
            m.newLabelForIndex(idxFail),
            m.newLabelForIndex(idxFail)
        )

        return ImmutableMethod(
            TAMPER_GUARD_CLASS,
            TAMPER_GUARD_VERIFY_NAME,
            listOf(ImmutableMethodParameter("Landroid/content/Context;", emptySet(), null)),
            "Z",
            PUBLIC_STATIC,
            emptySet(),
            emptySet(),
            m
        )
    }

    private fun buildTamperCheckMethod(): Method {
        // total regs = 3, ins = 1 => ctx = v2
        val m = MutableMethodImplementation(3)
        val verifyRef = ImmutableMethodReference(TAMPER_GUARD_CLASS, TAMPER_GUARD_VERIFY_NAME, listOf("Landroid/content/Context;"), "Z")
        val secInit = ImmutableMethodReference("Ljava/lang/SecurityException;", "<init>", listOf("Ljava/lang/String;"), "V")

        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, verifyRef))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 0))
        val idxIfEqz = m.instructions.size
        m.addInstruction(BuilderInstruction21t(Opcode.IF_EQZ, 0, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction10x(Opcode.RETURN_VOID))
        val idxThrow = m.instructions.size
        m.addInstruction(BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/lang/SecurityException;")))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("APK integrity verification failed: unauthorized modification detected.")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, secInit))
        m.addInstruction(BuilderInstruction11x(Opcode.THROW, 0))

        m.replaceInstruction(idxIfEqz, BuilderInstruction21t(Opcode.IF_EQZ, 0, m.newLabelForIndex(idxThrow)))

        return ImmutableMethod(
            TAMPER_GUARD_CLASS,
            TAMPER_GUARD_CHECK_NAME,
            listOf(ImmutableMethodParameter("Landroid/content/Context;", emptySet(), null)),
            "V",
            PUBLIC_STATIC,
            emptySet(),
            emptySet(),
            m
        )
    }

    fun buildAssetVaultClass(aesKeyBytes: ByteArray, strVaultKey16: ByteArray): ClassDef {
        val maskedKeyHex = encryptStringForVault(CryptoUtils.bytesToHex(aesKeyBytes), strVaultKey16)
        return ImmutableClassDef(
            ASSET_VAULT_CLASS,
            AccessFlags.PUBLIC.value or AccessFlags.FINAL.value,
            "Ljava/lang/Object;",
            emptyList(),
            null,
            emptySet(),
            emptyList(),
            listOf(buildAssetOpenMethod(maskedKeyHex))
        )
    }

    private fun buildAssetOpenMethod(maskedKeyHex: String): Method {
        // total regs = 14, ins = 2 => mgr = v12, name = v13
        val m = MutableMethodImplementation(14)

        val getBytes = ImmutableMethodReference("Ljava/lang/String;", "getBytes", listOf("Ljava/lang/String;"), "[B")
        val mdGet = ImmutableMethodReference("Ljava/security/MessageDigest;", "getInstance", listOf("Ljava/lang/String;"), "Ljava/security/MessageDigest;")
        val mdDigest = ImmutableMethodReference("Ljava/security/MessageDigest;", "digest", listOf("[B"), "[B")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", emptyList(), "V")
        val sbAppStr = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("Ljava/lang/String;"), "Ljava/lang/StringBuilder;")
        val sbAppChar = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("C"), "Ljava/lang/StringBuilder;")
        val sbToStr = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val charAt = ImmutableMethodReference("Ljava/lang/String;", "charAt", listOf("I"), "C")
        val mgrOpen = ImmutableMethodReference("Landroid/content/res/AssetManager;", "open", listOf("Ljava/lang/String;"), "Ljava/io/InputStream;")
        val baosInit = ImmutableMethodReference("Ljava/io/ByteArrayOutputStream;", "<init>", emptyList(), "V")
        val isRead = ImmutableMethodReference("Ljava/io/InputStream;", "read", listOf("[B"), "I")
        val isClose = ImmutableMethodReference("Ljava/io/InputStream;", "close", emptyList(), "V")
        val baosWrite = ImmutableMethodReference("Ljava/io/ByteArrayOutputStream;", "write", listOf("[B", "I", "I"), "V")
        val baosToBytes = ImmutableMethodReference("Ljava/io/ByteArrayOutputStream;", "toByteArray", emptyList(), "[B")
        val sysCopy = ImmutableMethodReference("Ljava/lang/System;", "arraycopy", listOf("Ljava/lang/Object;", "I", "Ljava/lang/Object;", "I", "I"), "V")
        val strDec = ImmutableMethodReference(STR_VAULT_CLASS, STR_VAULT_DEC_NAME, listOf("Ljava/lang/String;"), "Ljava/lang/String;")
        val strLen = ImmutableMethodReference("Ljava/lang/String;", "length", emptyList(), "I")
        val charDigit = ImmutableMethodReference("Ljava/lang/Character;", "digit", listOf("C", "I"), "I")
        val cipherGet = ImmutableMethodReference("Ljavax/crypto/Cipher;", "getInstance", listOf("Ljava/lang/String;"), "Ljavax/crypto/Cipher;")
        val keySpecInit = ImmutableMethodReference("Ljavax/crypto/spec/SecretKeySpec;", "<init>", listOf("[B", "Ljava/lang/String;"), "V")
        val gcmInit = ImmutableMethodReference("Ljavax/crypto/spec/GCMParameterSpec;", "<init>", listOf("I", "[B"), "V")
        val cipherInit = ImmutableMethodReference("Ljavax/crypto/Cipher;", "init", listOf("I", "Ljava/security/Key;", "Ljava/security/spec/AlgorithmParameterSpec;"), "V")
        val cipherDoFinal = ImmutableMethodReference("Ljavax/crypto/Cipher;", "doFinal", listOf("[B"), "[B")
        val baisInit = ImmutableMethodReference("Ljava/io/ByteArrayInputStream;", "<init>", listOf("[B"), "V")

        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("SHA-256")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, mdGet))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("UTF-8")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 13, 1, 0, 0, 0, getBytes))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, mdDigest))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/lang/StringBuilder;")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, sbInit))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("n_protect_enc/")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, sbAppStr))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("0123456789abcdef")))
        m.addInstruction(BuilderInstruction21s(Opcode.CONST_16, 3, 16))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 4, 0))

        val idxHexLoop = m.instructions.size
        m.addInstruction(BuilderInstruction22t(Opcode.IF_GE, 4, 3, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction23x(Opcode.AGET_BYTE, 5, 0, 4))
        m.addInstruction(BuilderInstruction22s(Opcode.AND_INT_LIT16, 5, 5, 0xFF))
        m.addInstruction(BuilderInstruction22b(Opcode.USHR_INT_LIT8, 6, 5, 4))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 6, 0, 0, 0, charAt))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 6))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 6, 0, 0, 0, sbAppChar))
        m.addInstruction(BuilderInstruction22b(Opcode.AND_INT_LIT8, 5, 5, 15))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 5, 0, 0, 0, charAt))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 5))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 5, 0, 0, 0, sbAppChar))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 4, 4, 1))
        val idxGotoHexLoop = m.instructions.size
        m.addInstruction(BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(0)))

        val idxHexDone = m.instructions.size
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference(".enc")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, sbAppStr))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, sbToStr))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 12, 0, 0, 0, 0, mgrOpen))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/ByteArrayOutputStream;")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, baosInit))
        m.addInstruction(BuilderInstruction21s(Opcode.CONST_16, 2, 4096))
        m.addInstruction(BuilderInstruction22c(Opcode.NEW_ARRAY, 2, 2, ImmutableTypeReference("[B")))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 4, 0))

        val idxReadLoop = m.instructions.size
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, isRead))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 3))
        val idxIfReadDone = m.instructions.size
        m.addInstruction(BuilderInstruction21t(Opcode.IF_LTZ, 3, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 1, 2, 4, 3, 0, baosWrite))
        val idxGotoReadLoop = m.instructions.size
        m.addInstruction(BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(0)))

        val idxReadDone = m.instructions.size
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, isClose))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, baosToBytes))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction21s(Opcode.CONST_16, 3, 12))
        m.addInstruction(BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 3, ImmutableTypeReference("[B")))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 4, 0))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 5, 0, 4, 1, 4, 3, sysCopy))
        m.addInstruction(BuilderInstruction12x(Opcode.ARRAY_LENGTH, 5, 0))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 5, 5, -12))
        m.addInstruction(BuilderInstruction22c(Opcode.NEW_ARRAY, 2, 5, ImmutableTypeReference("[B")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 5, 0, 3, 2, 4, 5, sysCopy))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference(maskedKeyHex)))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 6, 0, 0, 0, 0, strDec))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 6))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 6, 0, 0, 0, 0, strLen))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 7))
        m.addInstruction(BuilderInstruction22b(Opcode.DIV_INT_LIT8, 7, 7, 2))
        m.addInstruction(BuilderInstruction22c(Opcode.NEW_ARRAY, 3, 7, ImmutableTypeReference("[B")))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 8, 0))
        m.addInstruction(BuilderInstruction21s(Opcode.CONST_16, 11, 16))

        val idxKeyLoop = m.instructions.size
        m.addInstruction(BuilderInstruction22t(Opcode.IF_GE, 8, 7, m.newLabelForIndex(0)))
        m.addInstruction(BuilderInstruction22b(Opcode.MUL_INT_LIT8, 9, 8, 2))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 9, 0, 0, 0, charAt))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 10))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 10, 11, 0, 0, 0, charDigit))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 10))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 9, 9, 1))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 9, 0, 0, 0, charAt))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 9))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 9, 11, 0, 0, 0, charDigit))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT, 9))
        m.addInstruction(BuilderInstruction22b(Opcode.SHL_INT_LIT8, 10, 10, 4))
        m.addInstruction(BuilderInstruction12x(Opcode.OR_INT_2ADDR, 10, 9))
        m.addInstruction(BuilderInstruction12x(Opcode.INT_TO_BYTE, 10, 10))
        m.addInstruction(BuilderInstruction23x(Opcode.APUT_BYTE, 10, 3, 8))
        m.addInstruction(BuilderInstruction22b(Opcode.ADD_INT_LIT8, 8, 8, 1))
        val idxGotoKeyLoop = m.instructions.size
        m.addInstruction(BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(0)))

        val idxKeyDone = m.instructions.size
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("AES/GCM/NoPadding")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 4, 0, 0, 0, 0, cipherGet))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4))
        m.addInstruction(BuilderInstruction21c(Opcode.NEW_INSTANCE, 5, ImmutableTypeReference("Ljavax/crypto/spec/SecretKeySpec;")))
        m.addInstruction(BuilderInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("AES")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_DIRECT, 3, 5, 3, 6, 0, 0, keySpecInit))
        m.addInstruction(BuilderInstruction21c(Opcode.NEW_INSTANCE, 6, ImmutableTypeReference("Ljavax/crypto/spec/GCMParameterSpec;")))
        m.addInstruction(BuilderInstruction21s(Opcode.CONST_16, 7, 128))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_DIRECT, 3, 6, 7, 1, 0, 0, gcmInit))
        m.addInstruction(BuilderInstruction11n(Opcode.CONST_4, 7, 2)) // Cipher.DECRYPT_MODE
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 4, 7, 5, 6, 0, cipherInit))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 2, 0, 0, 0, cipherDoFinal))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/ByteArrayInputStream;")))
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, baisInit))
        m.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 1))

        val idxFallback = m.instructions.size
        m.addInstruction(BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 12, 13, 0, 0, 0, mgrOpen))
        m.addInstruction(BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0))
        m.addInstruction(BuilderInstruction11x(Opcode.RETURN_OBJECT, 0))

        m.replaceInstruction(idxHexLoop, BuilderInstruction22t(Opcode.IF_GE, 4, 3, m.newLabelForIndex(idxHexDone)))
        m.replaceInstruction(idxGotoHexLoop, BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(idxHexLoop)))
        m.replaceInstruction(idxIfReadDone, BuilderInstruction21t(Opcode.IF_LTZ, 3, m.newLabelForIndex(idxReadDone)))
        m.replaceInstruction(idxGotoReadLoop, BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(idxReadLoop)))
        m.replaceInstruction(idxKeyLoop, BuilderInstruction22t(Opcode.IF_GE, 8, 7, m.newLabelForIndex(idxKeyDone)))
        m.replaceInstruction(idxGotoKeyLoop, BuilderInstruction10t(Opcode.GOTO, m.newLabelForIndex(idxKeyLoop)))

        m.addCatch(
            ImmutableTypeReference("Ljava/io/FileNotFoundException;"),
            m.newLabelForIndex(0),
            m.newLabelForIndex(idxFallback),
            m.newLabelForIndex(idxFallback)
        )

        return ImmutableMethod(
            ASSET_VAULT_CLASS,
            ASSET_VAULT_OPEN_NAME,
            listOf(
                ImmutableMethodParameter("Landroid/content/res/AssetManager;", emptySet(), null),
                ImmutableMethodParameter("Ljava/lang/String;", emptySet(), null)
            ),
            "Ljava/io/InputStream;",
            PUBLIC_STATIC,
            emptySet(),
            emptySet(),
            m
        )
    }
}

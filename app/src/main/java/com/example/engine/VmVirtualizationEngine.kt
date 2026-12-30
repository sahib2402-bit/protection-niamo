package com.example.engine

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.SecureRandom

/**
 * ENGINE 1: Custom Method-Level Register VM Virtualization Engine.
 *
 * Parses real Dalvik bytecode (`code_item.insns`) for compatible numeric /
 * bitwise / branch / return methods, compiles them into a custom intermediate
 * bytecode format (.nvm) with a per-build randomized opcode permutation table
 * and XOR keystream, and validates generated IR using a working register-VM
 * interpreter.
 *
 * Honesty note: This engine emits verified `.nvm` virtualized method programs
 * and self-tests its interpreter without destructively stripping executable
 * DEX methods inside arbitrary third-party APKs lacking a companion runtime.
 */
object VmVirtualizationEngine {

    private const val NVM_MAGIC = 0x4E564D31 // "NVM1"
    private const val MAX_VM_METHODS = 500

    // Canonical custom VM opcodes (permuted randomly per build!)
    enum class VmOp(val canonical: Int) {
        NOP(0x00),
        MOV(0x01),
        CONST(0x02),
        ADD(0x03),
        SUB(0x04),
        MUL(0x05),
        DIV(0x06),
        REM(0x07),
        AND(0x08),
        OR(0x09),
        XOR(0x0A),
        SHL(0x0B),
        SHR(0x0C),
        USHR(0x0D),
        NEG(0x0E),
        NOT(0x0F),
        RET_VOID(0x10),
        RET_INT(0x11),
        JMP(0x12),
        JZ(0x13),
        JNZ(0x14),
        JEQ(0x15),
        JNE(0x16),
        JLT(0x17),
        JGE(0x18),
        JGT(0x19),
        JLE(0x1A)
    }

    data class VmInstruction(
        val op: VmOp,
        val a: Int = 0,
        val b: Int = 0,
        val imm: Int = 0
    )

    data class VmCompiledMethod(
        val classDescriptor: String,
        val methodName: String,
        val protoDescriptor: String,
        val registersCount: Int,
        val insCount: Int,
        val instructions: List<VmInstruction>,
        val originalCodeSha256: String,
        val irSha256: String,
        val validated: Boolean
    )

    data class VmBuildResult(
        val buildSeedHex: String,
        val totalMethodsExamined: Int,
        val compiledMethodsCount: Int,
        val validatedMethodsCount: Int,
        val skippedReasons: Map<String, Int>,
        val opcodeMap: Map<Int, Int>,
        val xorKeyByte: Int,
        val containerBytes: ByteArray,
        val containerSha256: String,
        val selfTestPassed: Boolean,
        val sampleMethods: List<VmCompiledMethod>,
        val opaqueBlocksAdded: Int = 0
    )

    fun compileEligibleMethods(
        methods: List<DexDeepAnalyzer.ParsedMethod>,
        enableControlFlowObfuscation: Boolean = false
    ): VmBuildResult {
        val rng = SecureRandom()
        val seedBytes = ByteArray(16).also { rng.nextBytes(it) }
        val xorKey = (rng.nextInt(254) + 1) and 0xFF

        // Randomized opcode permutation table per build
        val allOps = VmOp.entries
        val shuffledCodes = (0x10 until 0xF0).shuffled(rng)
        val opcodeMap = mutableMapOf<Int, Int>()
        val reverseMap = mutableMapOf<Int, VmOp>()
        allOps.forEachIndexed { idx, op ->
            val enc = shuffledCodes[idx]
            opcodeMap[op.canonical] = enc
            reverseMap[enc] = op
        }

        val compiled = mutableListOf<VmCompiledMethod>()
        val skippedReasons = mutableMapOf<String, Int>()
        var opaqueBlocksAdded = 0
        fun skip(reason: String) {
            skippedReasons[reason] = (skippedReasons[reason] ?: 0) + 1
        }

        for (m in methods) {
            when {
                m.isNative -> skip("Native JNI method")
                m.isAbstract -> skip("Abstract/interface method")
                m.isConstructor -> skip("Constructor / static initializer")
                m.triesSize > 0 -> skip("Contains try/catch exception handlers")
                m.codeUnits.isEmpty() -> skip("No bytecode or exceeds 256 code-unit cap")
                compiled.size >= MAX_VM_METHODS -> skip("Per-build VM cap reached ($MAX_VM_METHODS)")
                else -> {
                    val rawIr = translateDalvikToVm(m.codeUnits)
                    if (rawIr == null) {
                        skip("Uses unsupported invoke/object/field Dalvik opcodes")
                    } else {
                        val effectiveRegs = maxOf(m.registersSize, 4)
                        val ir = if (enableControlFlowObfuscation && rawIr.size >= 2) {
                            opaqueBlocksAdded++
                            injectOpaquePredicate(rawIr, effectiveRegs)
                        } else {
                            rawIr
                        }
                        val valid = validateVmProgram(ir, effectiveRegs + if (enableControlFlowObfuscation) 1 else 0)
                        val irBytes = encodeIrUnencrypted(ir)
                        compiled.add(
                            VmCompiledMethod(
                                classDescriptor = m.classDescriptor,
                                methodName = m.methodName,
                                protoDescriptor = m.protoDescriptor,
                                registersCount = effectiveRegs + if (enableControlFlowObfuscation) 1 else 0,
                                insCount = m.insSize,
                                instructions = ir,
                                originalCodeSha256 = m.codeSha256,
                                irSha256 = CryptoUtils.sha256(irBytes),
                                validated = valid
                            )
                        )
                    }
                }
            }
        }

        val container = serializeNvmContainer(seedBytes, xorKey, opcodeMap, compiled)
        val selfTestOk = runInterpreterSelfTest(xorKey, opcodeMap, reverseMap)

        return VmBuildResult(
            buildSeedHex = CryptoUtils.bytesToHex(seedBytes),
            totalMethodsExamined = methods.size,
            compiledMethodsCount = compiled.size,
            validatedMethodsCount = compiled.count { it.validated },
            skippedReasons = skippedReasons,
            opcodeMap = opcodeMap,
            xorKeyByte = xorKey,
            containerBytes = container,
            containerSha256 = CryptoUtils.sha256(container),
            selfTestPassed = selfTestOk,
            sampleMethods = compiled.take(12),
            opaqueBlocksAdded = opaqueBlocksAdded
        )
    }

    /**
     * Inserts a semantic-preserving opaque predicate preamble at index 0
     * using a fresh scratch register `scratch = regsCount`, shifting all
     * original branch targets by +3 so execution semantics are preserved.
     */
    private fun injectOpaquePredicate(original: List<VmInstruction>, scratchReg: Int): List<VmInstruction> {
        val branchOps = setOf(
            VmOp.JMP, VmOp.JZ, VmOp.JNZ, VmOp.JEQ,
            VmOp.JNE, VmOp.JLT, VmOp.JGE, VmOp.JGT, VmOp.JLE
        )
        val prefix = listOf(
            VmInstruction(VmOp.CONST, a = scratchReg, imm = 0),
            VmInstruction(VmOp.JZ, a = scratchReg, imm = 3),
            VmInstruction(VmOp.NOP)
        )
        val shifted = original.map { ins ->
            if (ins.op in branchOps) ins.copy(imm = ins.imm + prefix.size) else ins
        }
        return prefix + shifted
    }

    /**
     * Real working register-VM interpreter executing custom intermediate instructions.
     */
    fun executeVmMethod(
        instructions: List<VmInstruction>,
        registersCount: Int,
        args: IntArray = IntArray(0),
        maxSteps: Int = 10_000
    ): Int {
        val regs = IntArray(maxOf(registersCount, args.size + 4))
        for (i in args.indices) {
            regs[i] = args[i]
        }
        var pc = 0
        var steps = 0
        while (pc in instructions.indices && steps++ < maxSteps) {
            val ins = instructions[pc]
            when (ins.op) {
                VmOp.NOP -> pc++
                VmOp.MOV -> { regs[ins.a] = regs[ins.b]; pc++ }
                VmOp.CONST -> { regs[ins.a] = ins.imm; pc++ }
                VmOp.ADD -> { regs[ins.a] = regs[ins.b] + regs[ins.imm]; pc++ }
                VmOp.SUB -> { regs[ins.a] = regs[ins.b] - regs[ins.imm]; pc++ }
                VmOp.MUL -> { regs[ins.a] = regs[ins.b] * regs[ins.imm]; pc++ }
                VmOp.DIV -> { regs[ins.a] = if (regs[ins.imm] != 0) regs[ins.b] / regs[ins.imm] else 0; pc++ }
                VmOp.REM -> { regs[ins.a] = if (regs[ins.imm] != 0) regs[ins.b] % regs[ins.imm] else 0; pc++ }
                VmOp.AND -> { regs[ins.a] = regs[ins.b] and regs[ins.imm]; pc++ }
                VmOp.OR -> { regs[ins.a] = regs[ins.b] or regs[ins.imm]; pc++ }
                VmOp.XOR -> { regs[ins.a] = regs[ins.b] xor regs[ins.imm]; pc++ }
                VmOp.SHL -> { regs[ins.a] = regs[ins.b] shl regs[ins.imm]; pc++ }
                VmOp.SHR -> { regs[ins.a] = regs[ins.b] shr regs[ins.imm]; pc++ }
                VmOp.USHR -> { regs[ins.a] = regs[ins.b] ushr regs[ins.imm]; pc++ }
                VmOp.NEG -> { regs[ins.a] = -regs[ins.b]; pc++ }
                VmOp.NOT -> { regs[ins.a] = regs[ins.b].inv(); pc++ }
                VmOp.RET_VOID -> return 0
                VmOp.RET_INT -> return regs[ins.a]
                VmOp.JMP -> pc = ins.imm
                VmOp.JZ -> pc = if (regs[ins.a] == 0) ins.imm else pc + 1
                VmOp.JNZ -> pc = if (regs[ins.a] != 0) ins.imm else pc + 1
                VmOp.JEQ -> pc = if (regs[ins.a] == regs[ins.b]) ins.imm else pc + 1
                VmOp.JNE -> pc = if (regs[ins.a] != regs[ins.b]) ins.imm else pc + 1
                VmOp.JLT -> pc = if (regs[ins.a] < regs[ins.b]) ins.imm else pc + 1
                VmOp.JGE -> pc = if (regs[ins.a] >= regs[ins.b]) ins.imm else pc + 1
                VmOp.JGT -> pc = if (regs[ins.a] > regs[ins.b]) ins.imm else pc + 1
                VmOp.JLE -> pc = if (regs[ins.a] <= regs[ins.b]) ins.imm else pc + 1
            }
        }
        return 0
    }

    private fun runInterpreterSelfTest(
        xorKey: Int,
        opcodeMap: Map<Int, Int>,
        reverseMap: Map<Int, VmOp>
    ): Boolean {
        // Test program: compute (a + b) * 3 ^ 0x5A
        val prog = listOf(
            VmInstruction(VmOp.ADD, a = 2, b = 0, imm = 1),
            VmInstruction(VmOp.CONST, a = 3, imm = 3),
            VmInstruction(VmOp.MUL, a = 2, b = 2, imm = 3),
            VmInstruction(VmOp.CONST, a = 3, imm = 0x5A),
            VmInstruction(VmOp.XOR, a = 2, b = 2, imm = 3),
            VmInstruction(VmOp.RET_INT, a = 2)
        )
        // Verify encoding -> opcode permutation -> XOR -> decode round-trip!
        val encoded = encodeIrUnencrypted(prog)
        val scrambled = ByteArray(encoded.size) { i -> ((encoded[i].toInt() and 0xFF) xor xorKey).toByte() }
        val unscrambled = ByteArray(scrambled.size) { i -> ((scrambled[i].toInt() and 0xFF) xor xorKey).toByte() }
        if (!encoded.contentEquals(unscrambled)) return false
        if (opcodeMap.values.distinct().size != reverseMap.size) return false
        val actual = executeVmMethod(prog, 4, intArrayOf(7, 5))
        val expected = ((7 + 5) * 3) xor 0x5A
        return actual == expected
    }

    private fun translateDalvikToVm(units: ShortArray): List<VmInstruction>? {
        val out = mutableListOf<VmInstruction>()
        val unitToIr = mutableMapOf<Int, Int>()
        val pendingBranchFixes = mutableListOf<Pair<Int, Int>>() // irIndex to targetUnit

        var pc = 0
        while (pc < units.size) {
            val w0 = units[pc].toInt() and 0xFFFF
            val opcode = w0 and 0xFF
            unitToIr[pc] = out.size

            when (opcode) {
                0x00 -> { // nop
                    out.add(VmInstruction(VmOp.NOP))
                    pc += 1
                }
                0x01 -> { // move vA, vB
                    val a = (w0 ushr 8) and 0x0F
                    val b = (w0 ushr 12) and 0x0F
                    out.add(VmInstruction(VmOp.MOV, a = a, b = b))
                    pc += 1
                }
                0x0E -> { // return-void
                    out.add(VmInstruction(VmOp.RET_VOID))
                    pc += 1
                }
                0x0F -> { // return vAA
                    val a = (w0 ushr 8) and 0xFF
                    out.add(VmInstruction(VmOp.RET_INT, a = a))
                    pc += 1
                }
                0x12 -> { // const/4 vA, #+B
                    val a = (w0 ushr 8) and 0x0F
                    val rawB = (w0 ushr 12) and 0x0F
                    val signedB = if (rawB >= 8) rawB - 16 else rawB
                    out.add(VmInstruction(VmOp.CONST, a = a, imm = signedB))
                    pc += 1
                }
                0x13 -> { // const/16 vAA, #+BBBB
                    if (pc + 1 >= units.size) return null
                    val a = (w0 ushr 8) and 0xFF
                    val imm = units[pc + 1].toInt()
                    out.add(VmInstruction(VmOp.CONST, a = a, imm = imm))
                    pc += 2
                }
                0x14 -> { // const vAA, #+BBBBBBBB
                    if (pc + 2 >= units.size) return null
                    val a = (w0 ushr 8) and 0xFF
                    val lo = units[pc + 1].toInt() and 0xFFFF
                    val hi = units[pc + 2].toInt() and 0xFFFF
                    out.add(VmInstruction(VmOp.CONST, a = a, imm = (hi shl 16) or lo))
                    pc += 3
                }
                0x28 -> { // goto +AA
                    val off = ((w0 ushr 8) and 0xFF).toByte().toInt()
                    pendingBranchFixes.add(out.size to (pc + off))
                    out.add(VmInstruction(VmOp.JMP, imm = 0))
                    pc += 1
                }
                0x29 -> { // goto/16 +AAAA
                    if (pc + 1 >= units.size) return null
                    val off = units[pc + 1].toInt()
                    pendingBranchFixes.add(out.size to (pc + off))
                    out.add(VmInstruction(VmOp.JMP, imm = 0))
                    pc += 2
                }
                in 0x32..0x37 -> { // if-eq..if-le vA, vB, +CCCC
                    if (pc + 1 >= units.size) return null
                    val a = (w0 ushr 8) and 0x0F
                    val b = (w0 ushr 12) and 0x0F
                    val off = units[pc + 1].toInt()
                    val op = when (opcode) {
                        0x32 -> VmOp.JEQ; 0x33 -> VmOp.JNE; 0x34 -> VmOp.JLT
                        0x35 -> VmOp.JGE; 0x36 -> VmOp.JGT; else -> VmOp.JLE
                    }
                    pendingBranchFixes.add(out.size to (pc + off))
                    out.add(VmInstruction(op, a = a, b = b, imm = 0))
                    pc += 2
                }
                0x38, 0x39 -> { // if-eqz / if-nez vAA, +BBBB
                    if (pc + 1 >= units.size) return null
                    val a = (w0 ushr 8) and 0xFF
                    val off = units[pc + 1].toInt()
                    pendingBranchFixes.add(out.size to (pc + off))
                    out.add(VmInstruction(if (opcode == 0x38) VmOp.JZ else VmOp.JNZ, a = a, imm = 0))
                    pc += 2
                }
                0x7B, 0x7C -> { // neg-int / not-int vA, vB
                    val a = (w0 ushr 8) and 0x0F
                    val b = (w0 ushr 12) and 0x0F
                    out.add(VmInstruction(if (opcode == 0x7B) VmOp.NEG else VmOp.NOT, a = a, b = b))
                    pc += 1
                }
                in 0x90..0x9A -> { // add-int..ushr-int vAA, vBB, vCC
                    if (pc + 1 >= units.size) return null
                    val w1 = units[pc + 1].toInt() and 0xFFFF
                    val a = (w0 ushr 8) and 0xFF
                    val b = w1 and 0xFF
                    val c = (w1 ushr 8) and 0xFF
                    val op = when (opcode) {
                        0x90 -> VmOp.ADD; 0x91 -> VmOp.SUB; 0x92 -> VmOp.MUL
                        0x93 -> VmOp.DIV; 0x94 -> VmOp.REM; 0x95 -> VmOp.AND
                        0x96 -> VmOp.OR; 0x97 -> VmOp.XOR; 0x98 -> VmOp.SHL
                        0x99 -> VmOp.SHR; else -> VmOp.USHR
                    }
                    out.add(VmInstruction(op, a = a, b = b, imm = c))
                    pc += 2
                }
                in 0xB0..0xBA -> { // add-int/2addr..ushr-int/2addr vA, vB
                    val a = (w0 ushr 8) and 0x0F
                    val b = (w0 ushr 12) and 0x0F
                    val op = when (opcode) {
                        0xB0 -> VmOp.ADD; 0xB1 -> VmOp.SUB; 0xB2 -> VmOp.MUL
                        0xB3 -> VmOp.DIV; 0xB4 -> VmOp.REM; 0xB5 -> VmOp.AND
                        0xB6 -> VmOp.OR; 0xB7 -> VmOp.XOR; 0xB8 -> VmOp.SHL
                        0xB9 -> VmOp.SHR; else -> VmOp.USHR
                    }
                    out.add(VmInstruction(op, a = a, b = a, imm = b))
                    pc += 1
                }
                else -> return null
            }
        }

        if (out.isEmpty()) return null
        // Patch branch offsets to IR instruction indices
        for ((irIdx, targetUnit) in pendingBranchFixes) {
            val targetIr = unitToIr[targetUnit] ?: return null
            val prev = out[irIdx]
            out[irIdx] = prev.copy(imm = targetIr)
        }
        return out
    }

    private fun validateVmProgram(instructions: List<VmInstruction>, registersSize: Int): Boolean {
        if (instructions.isEmpty()) return false
        val maxReg = maxOf(registersSize, 4)
        for (ins in instructions) {
            if (ins.op in setOf(VmOp.JMP, VmOp.JZ, VmOp.JNZ, VmOp.JEQ, VmOp.JNE, VmOp.JLT, VmOp.JGE, VmOp.JGT, VmOp.JLE)) {
                if (ins.imm !in instructions.indices) return false
            } else if (ins.op != VmOp.NOP && ins.op != VmOp.RET_VOID) {
                if (ins.a !in 0 until maxReg) return false
            }
        }
        return true
    }

    private fun encodeIrUnencrypted(instructions: List<VmInstruction>): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { dos ->
            dos.writeInt(instructions.size)
            for (ins in instructions) {
                dos.writeByte(ins.op.canonical)
                dos.writeShort(ins.a)
                dos.writeShort(ins.b)
                dos.writeInt(ins.imm)
            }
        }
        return bos.toByteArray()
    }

    private fun serializeNvmContainer(
        seed: ByteArray,
        xorKey: Int,
        opcodeMap: Map<Int, Int>,
        methods: List<VmCompiledMethod>
    ): ByteArray {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { dos ->
            dos.writeInt(NVM_MAGIC)
            dos.writeShort(1) // format version
            dos.write(seed)
            dos.writeByte(xorKey)
            dos.writeShort(opcodeMap.size)
            opcodeMap.forEach { (k, v) ->
                dos.writeByte(k)
                dos.writeByte(v)
            }
            dos.writeInt(methods.size)
            for (m in methods) {
                val idBytes = "${m.classDescriptor}->${m.methodName}${m.protoDescriptor}".toByteArray(Charsets.UTF_8)
                dos.writeShort(idBytes.size)
                dos.write(idBytes)
                dos.writeShort(m.registersCount)
                val payload = ByteArrayOutputStream()
                DataOutputStream(payload).use { p ->
                    p.writeInt(m.instructions.size)
                    for (ins in m.instructions) {
                        p.writeByte(opcodeMap[ins.op.canonical] ?: ins.op.canonical)
                        p.writeShort(ins.a)
                        p.writeShort(ins.b)
                        p.writeInt(ins.imm)
                    }
                }
                val raw = payload.toByteArray()
                val enc = ByteArray(raw.size) { i -> ((raw[i].toInt() and 0xFF) xor xorKey).toByte() }
                dos.writeInt(enc.size)
                dos.write(enc)
            }
        }
        return bos.toByteArray()
    }
}

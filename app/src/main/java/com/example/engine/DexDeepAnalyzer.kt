package com.example.engine

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * Full binary Dalvik Executable (DEX) parser supporting Multi-DEX archives.
 * Extracts real class_defs, direct/virtual methods, fields, code_item bytecode
 * instructions, debug metadata counts, method-level Merkle fingerprints, and
 * evaluates whether safe Multi-DEX consolidation fits within Android's 65,536
 * method/field/type reference limits.
 */
object DexDeepAnalyzer {

    private const val NO_INDEX = -1
    private const val DEX_HEADER_SIZE = 112
    private const val MAX_DEX_PARSE_BYTES = 28 * 1024 * 1024L // Safe RAM cap for tablet/Android 15
    private const val MAX_METHODS_DETAILED_PER_DEX = 4000
    private const val DEX_REF_LIMIT = 65_536

    // Dalvik access flags
    const val ACC_NATIVE = 0x0100
    const val ACC_ABSTRACT = 0x0400
    const val ACC_STATIC = 0x0008
    const val ACC_PRIVATE = 0x0002
    const val ACC_PUBLIC = 0x0001
    const val ACC_CONSTRUCTOR = 0x10000

    data class ParsedMethod(
        val dexName: String,
        val classDescriptor: String,
        val methodName: String,
        val protoDescriptor: String,
        val returnType: String,
        val paramTypes: List<String>,
        val accessFlags: Int,
        val hasDebugInfo: Boolean,
        val registersSize: Int,
        val insSize: Int,
        val triesSize: Int,
        val codeUnits: ShortArray,
        val codeSha256: String
    ) {
        val isStatic: Boolean get() = (accessFlags and ACC_STATIC) != 0
        val isNative: Boolean get() = (accessFlags and ACC_NATIVE) != 0
        val isAbstract: Boolean get() = (accessFlags and ACC_ABSTRACT) != 0
        val isConstructor: Boolean get() = (accessFlags and ACC_CONSTRUCTOR) != 0 ||
            methodName == "<init>" || methodName == "<clinit>"
    }

    data class ParsedField(
        val classDescriptor: String,
        val fieldName: String,
        val fieldType: String,
        val accessFlags: Int
    )

    data class ParsedClass(
        val dexName: String,
        val descriptor: String,
        val superDescriptor: String?,
        val accessFlags: Int,
        val hasSourceFileDebug: Boolean,
        val methodCount: Int,
        val fieldCount: Int
    )

    data class DexDeepSummary(
        val dexName: String,
        val dexVersion: String,
        val fileSize: Long,
        val sha256: String,
        val totalStringIds: Int,
        val totalTypeIds: Int,
        val totalFieldIds: Int,
        val totalMethodIds: Int,
        val totalClasses: Int,
        val classesWithSourceDebug: Int,
        val methodsWithDebugInfo: Int,
        val nativeMethodsCount: Int,
        val abstractMethodsCount: Int,
        val bytecodeMerkleRoot: String,
        val skippedDueToSize: Boolean,
        val parsedClasses: List<ParsedClass>,
        val parsedMethods: List<ParsedMethod>,
        val parsedFields: List<ParsedField>,
        val sampleStrings: List<String>
    )

    data class MultiDexConsolidationReport(
        val dexCount: Int,
        val totalMethodRefs: Int,
        val totalFieldRefs: Int,
        val totalTypeRefs: Int,
        val totalStringRefs: Int,
        val totalClasses: Int,
        val totalParsedMethods: Int,
        val canSafelyConsolidateToSingleDex: Boolean,
        val reason: String
    )

    data class ApkDeepDexResult(
        val dexSummaries: List<DexDeepSummary>,
        val consolidation: MultiDexConsolidationReport,
        val allClasses: List<ParsedClass>,
        val allMethods: List<ParsedMethod>,
        val allFields: List<ParsedField>,
        val globalBytecodeMerkleRoot: String,
        val totalClassesWithDebug: Int,
        val totalMethodsWithDebug: Int
    )

    fun analyzeApk(apkFile: File): ApkDeepDexResult {
        val summaries = mutableListOf<DexDeepSummary>()
        val allClasses = mutableListOf<ParsedClass>()
        val allMethods = mutableListOf<ParsedMethod>()
        val allFields = mutableListOf<ParsedField>()

        ZipFile(apkFile).use { zip ->
            val dexEntries = zip.entries().toList()
                .filter { !it.isDirectory && !it.name.contains("/") && it.name.startsWith("classes") && it.name.endsWith(".dex") }
                .sortedBy { dexSortOrder(it.name) }

            for (entry in dexEntries) {
                val estSize = entry.size
                if (estSize > MAX_DEX_PARSE_BYTES) {
                    val sha = zip.getInputStream(entry).use { CryptoUtils.sha256Stream(it) }
                    summaries.add(
                        DexDeepSummary(
                            dexName = entry.name,
                            dexVersion = "Large",
                            fileSize = estSize,
                            sha256 = sha,
                            totalStringIds = 0,
                            totalTypeIds = 0,
                            totalFieldIds = 0,
                            totalMethodIds = 0,
                            totalClasses = 0,
                            classesWithSourceDebug = 0,
                            methodsWithDebugInfo = 0,
                            nativeMethodsCount = 0,
                            abstractMethodsCount = 0,
                            bytecodeMerkleRoot = sha,
                            skippedDueToSize = true,
                            parsedClasses = emptyList(),
                            parsedMethods = emptyList(),
                            parsedFields = emptyList(),
                            sampleStrings = emptyList()
                        )
                    )
                    continue
                }

                val rawBytes = zip.getInputStream(entry).use { it.readBytes() }
                val summary = parseDexBytes(entry.name, rawBytes)
                summaries.add(summary)
                allClasses.addAll(summary.parsedClasses)
                allMethods.addAll(summary.parsedMethods)
                allFields.addAll(summary.parsedFields)
            }
        }

        val totalMethodRefs = summaries.sumOf { it.totalMethodIds }
        val totalFieldRefs = summaries.sumOf { it.totalFieldIds }
        val totalTypeRefs = summaries.sumOf { it.totalTypeIds }
        val totalStringRefs = summaries.sumOf { it.totalStringIds }
        val totalClasses = summaries.sumOf { it.totalClasses }
        val hasLargeSkipped = summaries.any { it.skippedDueToSize }

        val canMerge = when {
            summaries.size <= 1 -> false
            hasLargeSkipped -> false
            totalMethodRefs >= DEX_REF_LIMIT -> false
            totalFieldRefs >= DEX_REF_LIMIT -> false
            totalTypeRefs >= DEX_REF_LIMIT -> false
            else -> true
        }
        val mergeReason = when {
            summaries.isEmpty() -> "No DEX files present in archive."
            summaries.size == 1 -> "Already a single classes.dex archive."
            hasLargeSkipped -> "One or more DEX files exceeded safe on-device RAM cap (${CryptoUtils.formatBytes(MAX_DEX_PARSE_BYTES)}); keeping multidex intact."
            totalMethodRefs >= DEX_REF_LIMIT -> "Cannot merge safely: combined method refs ($totalMethodRefs) exceed Android 65,536 single-DEX limit."
            totalFieldRefs >= DEX_REF_LIMIT -> "Cannot merge safely: combined field refs ($totalFieldRefs) exceed Android 65,536 single-DEX limit."
            totalTypeRefs >= DEX_REF_LIMIT -> "Cannot merge safely: combined type refs ($totalTypeRefs) exceed Android 65,536 single-DEX limit."
            else -> "Reference counts fit under 65,536 ($totalMethodRefs methods, $totalFieldRefs fields). Full safe DEX merging requires dx/d8 bytecode relinker on build host; multidex preserved intact for runtime stability."
        }

        val globalDigest = MessageDigest.getInstance("SHA-256")
        summaries.forEach {
            globalDigest.update(it.dexName.toByteArray(Charsets.UTF_8))
            globalDigest.update(it.bytecodeMerkleRoot.toByteArray(Charsets.UTF_8))
        }

        return ApkDeepDexResult(
            dexSummaries = summaries,
            consolidation = MultiDexConsolidationReport(
                dexCount = summaries.size,
                totalMethodRefs = totalMethodRefs,
                totalFieldRefs = totalFieldRefs,
                totalTypeRefs = totalTypeRefs,
                totalStringRefs = totalStringRefs,
                totalClasses = totalClasses,
                totalParsedMethods = allMethods.size,
                canSafelyConsolidateToSingleDex = canMerge,
                reason = mergeReason
            ),
            allClasses = allClasses,
            allMethods = allMethods,
            allFields = allFields,
            globalBytecodeMerkleRoot = CryptoUtils.bytesToHex(globalDigest.digest()),
            totalClassesWithDebug = summaries.sumOf { it.classesWithSourceDebug },
            totalMethodsWithDebug = summaries.sumOf { it.methodsWithDebugInfo }
        )
    }

    private fun dexSortOrder(name: String): Int {
        if (name == "classes.dex") return 1
        return name.removePrefix("classes").removeSuffix(".dex").toIntOrNull() ?: 999
    }

    private fun parseDexBytes(dexName: String, data: ByteArray): DexDeepSummary {
        val sha256 = CryptoUtils.sha256(data)
        if (data.size < DEX_HEADER_SIZE ||
            data[0] != 'd'.code.toByte() ||
            data[1] != 'e'.code.toByte() ||
            data[2] != 'x'.code.toByte() ||
            data[3] != '\n'.code.toByte()
        ) {
            return DexDeepSummary(
                dexName = dexName,
                dexVersion = "Invalid",
                fileSize = data.size.toLong(),
                sha256 = sha256,
                totalStringIds = 0,
                totalTypeIds = 0,
                totalFieldIds = 0,
                totalMethodIds = 0,
                totalClasses = 0,
                classesWithSourceDebug = 0,
                methodsWithDebugInfo = 0,
                nativeMethodsCount = 0,
                abstractMethodsCount = 0,
                bytecodeMerkleRoot = sha256,
                skippedDueToSize = false,
                parsedClasses = emptyList(),
                parsedMethods = emptyList(),
                parsedFields = emptyList(),
                sampleStrings = emptyList()
            )
        }

        val version = String(data, 4, 3, Charsets.US_ASCII)
        val bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)

        val stringIdsSize = bb.getInt(56).coerceAtLeast(0)
        val stringIdsOff = bb.getInt(60)
        val typeIdsSize = bb.getInt(64).coerceAtLeast(0)
        val typeIdsOff = bb.getInt(68)
        val protoIdsSize = bb.getInt(72).coerceAtLeast(0)
        val protoIdsOff = bb.getInt(76)
        val fieldIdsSize = bb.getInt(80).coerceAtLeast(0)
        val fieldIdsOff = bb.getInt(84)
        val methodIdsSize = bb.getInt(88).coerceAtLeast(0)
        val methodIdsOff = bb.getInt(92)
        val classDefsSize = bb.getInt(96).coerceAtLeast(0)
        val classDefsOff = bb.getInt(100)

        fun readString(idx: Int): String {
            if (idx < 0 || idx >= stringIdsSize) return ""
            val pos = stringIdsOff + idx * 4
            if (pos < 0 || pos + 4 > data.size) return ""
            val strOff = bb.getInt(pos)
            if (strOff <= 0 || strOff >= data.size) return ""
            var p = strOff
            var shift = 0
            while (p < data.size && shift < 35) {
                val b = data[p++].toInt() and 0xFF
                if ((b and 0x80) == 0) break
                shift += 7
            }
            val start = p
            while (p < data.size && data[p] != 0.toByte()) {
                if (p - start > 512) break
                p++
            }
            return try {
                String(data, start, (p - start).coerceAtLeast(0), Charsets.UTF_8)
            } catch (_: Exception) { "" }
        }

        fun readType(idx: Int): String {
            if (idx < 0 || idx >= typeIdsSize) return ""
            val pos = typeIdsOff + idx * 4
            if (pos < 0 || pos + 4 > data.size) return ""
            return readString(bb.getInt(pos))
        }

        fun readProto(idx: Int): Pair<String, List<String>> {
            if (idx < 0 || idx >= protoIdsSize) return "V" to emptyList()
            val pos = protoIdsOff + idx * 12
            if (pos < 0 || pos + 12 > data.size) return "V" to emptyList()
            val returnType = readType(bb.getInt(pos + 4))
            val paramsOff = bb.getInt(pos + 8)
            val params = mutableListOf<String>()
            if (paramsOff > 0 && paramsOff + 4 <= data.size) {
                val count = bb.getInt(paramsOff).coerceIn(0, 64)
                for (i in 0 until count) {
                    val tp = paramsOff + 4 + i * 2
                    if (tp + 2 > data.size) break
                    params.add(readType(bb.getShort(tp).toInt() and 0xFFFF))
                }
            }
            return returnType to params
        }

        val parsedClasses = mutableListOf<ParsedClass>()
        val parsedMethods = mutableListOf<ParsedMethod>()
        val parsedFields = mutableListOf<ParsedField>()
        var classesWithSourceDebug = 0
        var methodsWithDebugInfo = 0
        var nativeMethodsCount = 0
        var abstractMethodsCount = 0

        val merkle = MessageDigest.getInstance("SHA-256")
        val reader = Cursor(data)

        for (i in 0 until classDefsSize) {
            val defOff = classDefsOff + i * 32
            if (defOff < 0 || defOff + 32 > data.size) break
            val classIdx = bb.getInt(defOff)
            val accessFlags = bb.getInt(defOff + 4)
            val superIdx = bb.getInt(defOff + 8)
            val sourceFileIdx = bb.getInt(defOff + 16)
            val classDataOff = bb.getInt(defOff + 24)

            val classDesc = readType(classIdx)
            val superDesc = if (superIdx != NO_INDEX) readType(superIdx) else null
            val hasSourceDebug = sourceFileIdx != NO_INDEX
            if (hasSourceDebug) classesWithSourceDebug++

            var classMethodCount = 0
            var classFieldCount = 0

            if (classDataOff > 0 && classDataOff < data.size) {
                reader.pos = classDataOff
                val staticFieldsSize = reader.readUleb128().coerceIn(0, 5000)
                val instanceFieldsSize = reader.readUleb128().coerceIn(0, 5000)
                val directMethodsSize = reader.readUleb128().coerceIn(0, 10000)
                val virtualMethodsSize = reader.readUleb128().coerceIn(0, 10000)

                classFieldCount = staticFieldsSize + instanceFieldsSize
                classMethodCount = directMethodsSize + virtualMethodsSize

                var fIdx = 0
                repeat(staticFieldsSize + instanceFieldsSize) {
                    fIdx += reader.readUleb128()
                    val fFlags = reader.readUleb128()
                    if (parsedFields.size < 3000) {
                        val fPos = fieldIdsOff + fIdx * 8
                        if (fPos in 0..(data.size - 8)) {
                            val typeDesc = readType(bb.getShort(fPos + 2).toInt() and 0xFFFF)
                            val fName = readString(bb.getInt(fPos + 4))
                            parsedFields.add(ParsedField(classDesc, fName, typeDesc, fFlags))
                        }
                    }
                }

                var mIdx = 0
                val parseMethodGroup = { count: Int ->
                    mIdx = 0
                    repeat(count) {
                        mIdx += reader.readUleb128()
                        val mFlags = reader.readUleb128()
                        val codeOff = reader.readUleb128()

                        if ((mFlags and ACC_NATIVE) != 0) nativeMethodsCount++
                        if ((mFlags and ACC_ABSTRACT) != 0) abstractMethodsCount++

                        var regs = 0
                        var ins = 0
                        var tries = 0
                        var hasDebug = false
                        var insns = ShortArray(0)
                        var codeSha = ""

                        if (codeOff > 0 && codeOff + 16 <= data.size) {
                            regs = bb.getShort(codeOff).toInt() and 0xFFFF
                            ins = bb.getShort(codeOff + 2).toInt() and 0xFFFF
                            tries = bb.getShort(codeOff + 6).toInt() and 0xFFFF
                            val debugOff = bb.getInt(codeOff + 8)
                            if (debugOff != 0) {
                                hasDebug = true
                                methodsWithDebugInfo++
                            }
                            val insnsSize = bb.getInt(codeOff + 12).coerceAtLeast(0)
                            val insnsByteLen = insnsSize * 2
                            if (insnsSize > 0 && codeOff + 16 + insnsByteLen <= data.size) {
                                val rawCode = ByteArray(insnsByteLen)
                                System.arraycopy(data, codeOff + 16, rawCode, 0, insnsByteLen)
                                codeSha = CryptoUtils.sha256(rawCode)
                                merkle.update(rawCode)

                                if (insnsSize <= 256 && parsedMethods.size < MAX_METHODS_DETAILED_PER_DEX) {
                                    insns = ShortArray(insnsSize)
                                    val cbb = ByteBuffer.wrap(rawCode).order(ByteOrder.LITTLE_ENDIAN)
                                    for (u in 0 until insnsSize) {
                                        insns[u] = cbb.getShort(u * 2)
                                    }
                                }
                            }
                        }

                        if (parsedMethods.size < MAX_METHODS_DETAILED_PER_DEX) {
                            val mPos = methodIdsOff + mIdx * 8
                            if (mPos in 0..(data.size - 8)) {
                                val protoIdx = bb.getShort(mPos + 2).toInt() and 0xFFFF
                                val mName = readString(bb.getInt(mPos + 4))
                                val (retType, params) = readProto(protoIdx)
                                val protoDesc = "(${params.joinToString("")})$retType"
                                parsedMethods.add(
                                    ParsedMethod(
                                        dexName = dexName,
                                        classDescriptor = classDesc,
                                        methodName = mName,
                                        protoDescriptor = protoDesc,
                                        returnType = retType,
                                        paramTypes = params,
                                        accessFlags = mFlags,
                                        hasDebugInfo = hasDebug,
                                        registersSize = regs,
                                        insSize = ins,
                                        triesSize = tries,
                                        codeUnits = insns,
                                        codeSha256 = codeSha
                                    )
                                )
                            }
                        }
                    }
                }
                parseMethodGroup(directMethodsSize)
                parseMethodGroup(virtualMethodsSize)
            }

            if (parsedClasses.size < 3000) {
                parsedClasses.add(
                    ParsedClass(
                        dexName = dexName,
                        descriptor = classDesc,
                        superDescriptor = superDesc,
                        accessFlags = accessFlags,
                        hasSourceFileDebug = hasSourceDebug,
                        methodCount = classMethodCount,
                        fieldCount = classFieldCount
                    )
                )
            }
        }

        val sampleStrings = (0 until minOf(stringIdsSize, 4000))
            .map { readString(it) }
            .filter { it.length in 6..200 }

        return DexDeepSummary(
            dexName = dexName,
            dexVersion = version,
            fileSize = data.size.toLong(),
            sha256 = sha256,
            totalStringIds = stringIdsSize,
            totalTypeIds = typeIdsSize,
            totalFieldIds = fieldIdsSize,
            totalMethodIds = methodIdsSize,
            totalClasses = classDefsSize,
            classesWithSourceDebug = classesWithSourceDebug,
            methodsWithDebugInfo = methodsWithDebugInfo,
            nativeMethodsCount = nativeMethodsCount,
            abstractMethodsCount = abstractMethodsCount,
            bytecodeMerkleRoot = CryptoUtils.bytesToHex(merkle.digest()),
            skippedDueToSize = false,
            parsedClasses = parsedClasses,
            parsedMethods = parsedMethods,
            parsedFields = parsedFields,
            sampleStrings = sampleStrings
        )
    }

    private class Cursor(private val data: ByteArray, var pos: Int = 0) {
        fun readUleb128(): Int {
            var result = 0
            var shift = 0
            while (pos < data.size && shift < 35) {
                val b = data[pos++].toInt() and 0xFF
                result = result or ((b and 0x7F) shl shift)
                if ((b and 0x80) == 0) break
                shift += 7
            }
            return result
        }
    }
}

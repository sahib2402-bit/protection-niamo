package com.example.engine

import com.example.model.DexFileInfo
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.CRC32

/**
 * Memory-safe binary DEX header inspector and string-pool security auditor.
 * Reads real Dalvik Executable headers (magic, version, checksum, ID counts)
 * and scans a bounded subset of UTF-8 strings for potential secret/endpoint patterns
 * without mutating executable bytecode.
 */
object DexInspector {

    private const val DEX_HEADER_SIZE = 112
    private const val MAX_STRINGS_TO_SCAN = 20_000
    private const val MAX_STRING_BYTES_IN_MEMORY = 18 * 1024 * 1024 // 18 MB cap for safe tablet memory
    private const val MAX_SAMPLE_FINDINGS = 8

    private val httpUrlRegex = Regex("""^http://[a-zA-Z0-9.-]+(?::\d+)?(?:/.*)?$""")
    private val secretPrefixRegex = Regex("""(AIza[0-9A-Za-z\-_]{20,}|sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|-----BEGIN (RSA |EC |PRIVATE )?KEY-----)""")
    private val privateIpRegex = Regex("""\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b""")
    private val sqlLikeRegex = Regex("""(?i)\b(SELECT\s+.+\s+FROM\s+|DROP\s+TABLE\s+|INSERT\s+INTO\s+)""")

    fun inspectDexStream(
        entryName: String,
        compressedSize: Long,
        uncompressedSize: Long,
        stream: InputStream,
        bufferSize: Int = 64 * 1024,
        scanStrings: Boolean = true
    ): DexFileInfo {
        val sha = MessageDigest.getInstance("SHA-256")
        val crc = CRC32()
        val header = ByteArray(DEX_HEADER_SIZE)
        var headerFilled = 0

        val captureForStrings = scanStrings && uncompressedSize in 1L..MAX_STRING_BYTES_IN_MEMORY.toLong()
        val rawBytes = if (captureForStrings) ByteArray(uncompressedSize.toInt()) else null
        var rawOffset = 0

        val buffer = ByteArray(bufferSize)
        var readTotal = 0L
        while (true) {
            val read = stream.read(buffer)
            if (read <= 0) break
            sha.update(buffer, 0, read)
            crc.update(buffer, 0, read)
            if (headerFilled < DEX_HEADER_SIZE) {
                val copyLen = minOf(read, DEX_HEADER_SIZE - headerFilled)
                System.arraycopy(buffer, 0, header, headerFilled, copyLen)
                headerFilled += copyLen
            }
            if (rawBytes != null && rawOffset + read <= rawBytes.size) {
                System.arraycopy(buffer, 0, rawBytes, rawOffset, read)
                rawOffset += read
            }
            readTotal += read
        }

        val sha256Hex = CryptoUtils.bytesToHex(sha.digest())
        val crcHex = "%08X".format(crc.value)

        val isMagicValid = headerFilled >= 8 &&
            header[0] == 'd'.code.toByte() &&
            header[1] == 'e'.code.toByte() &&
            header[2] == 'x'.code.toByte() &&
            header[3] == '\n'.code.toByte() &&
            header[7] == 0.toByte()

        if (!isMagicValid || headerFilled < DEX_HEADER_SIZE) {
            return DexFileInfo(
                entryName = entryName,
                uncompressedSize = if (uncompressedSize > 0) uncompressedSize else readTotal,
                compressedSize = compressedSize,
                sha256 = sha256Hex,
                crc32Hex = crcHex,
                dexVersion = "Unknown",
                headerChecksumHex = "N/A",
                stringIdsCount = 0,
                typeIdsCount = 0,
                fieldIdsCount = 0,
                methodIdsCount = 0,
                classDefsCount = 0,
                sensitiveStringHits = 0,
                sampleFindings = emptyList(),
                isHeaderValid = false
            )
        }

        val version = String(header, 4, 3, Charsets.US_ASCII)
        val bb = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        val checksum = bb.getInt(8)
        val stringIdsSize = bb.getInt(56)
        val stringIdsOff = bb.getInt(60)
        val typeIdsSize = bb.getInt(64)
        val fieldIdsSize = bb.getInt(80)
        val methodIdsSize = bb.getInt(88)
        val classDefsSize = bb.getInt(96)

        var hits = 0
        val samples = mutableListOf<String>()

        if (rawBytes != null && rawOffset >= DEX_HEADER_SIZE && stringIdsSize > 0 && stringIdsOff > 0) {
            val scanResult = scanDexStringPool(rawBytes, rawOffset, stringIdsSize, stringIdsOff)
            hits = scanResult.first
            samples.addAll(scanResult.second)
        }

        return DexFileInfo(
            entryName = entryName,
            uncompressedSize = if (uncompressedSize > 0) uncompressedSize else readTotal,
            compressedSize = compressedSize,
            sha256 = sha256Hex,
            crc32Hex = crcHex,
            dexVersion = version,
            headerChecksumHex = "%08X".format(checksum),
            stringIdsCount = stringIdsSize.coerceAtLeast(0),
            typeIdsCount = typeIdsSize.coerceAtLeast(0),
            fieldIdsCount = fieldIdsSize.coerceAtLeast(0),
            methodIdsCount = methodIdsSize.coerceAtLeast(0),
            classDefsCount = classDefsSize.coerceAtLeast(0),
            sensitiveStringHits = hits,
            sampleFindings = samples,
            isHeaderValid = true
        )
    }

    private fun scanDexStringPool(
        data: ByteArray,
        limit: Int,
        stringIdsSize: Int,
        stringIdsOff: Int
    ): Pair<Int, List<String>> {
        var totalHits = 0
        val samples = mutableListOf<String>()
        val count = minOf(stringIdsSize, MAX_STRINGS_TO_SCAN)
        val bb = ByteBuffer.wrap(data, 0, limit).order(ByteOrder.LITTLE_ENDIAN)

        for (i in 0 until count) {
            val idPos = stringIdsOff + (i * 4)
            if (idPos < 0 || idPos + 4 > limit) break
            val strDataOff = bb.getInt(idPos)
            if (strDataOff <= 0 || strDataOff >= limit) continue
            val decoded = readDexMutf8String(data, strDataOff, limit) ?: continue
            if (decoded.length < 6 || decoded.length > 300) continue

            val category = classifySensitiveString(decoded) ?: continue
            totalHits++
            if (samples.size < MAX_SAMPLE_FINDINGS) {
                val redacted = redactSample(decoded, category)
                samples.add("[$category] $redacted")
            }
        }
        return totalHits to samples
    }

    private fun classifySensitiveString(value: String): String? {
        if (secretPrefixRegex.containsMatchIn(value)) return "Potential Key/Token"
        if (httpUrlRegex.matches(value) &&
            !value.contains("schemas.android.com") &&
            !value.contains("www.w3.org") &&
            !value.contains("apache.org") &&
            !value.contains("localhost")
        ) {
            return "Plaintext HTTP URL"
        }
        if (privateIpRegex.containsMatchIn(value)) return "Internal IP Literal"
        if (sqlLikeRegex.containsMatchIn(value)) return "Raw SQL Pattern"
        return null
    }

    private fun redactSample(value: String, category: String): String {
        return when {
            category == "Potential Key/Token" && value.length > 12 ->
                "${value.take(6)}***${value.takeLast(3)} (redacted)"
            value.length > 68 -> "${value.take(65)}…"
            else -> value
        }
    }

    private fun readDexMutf8String(data: ByteArray, startOffset: Int, limit: Int): String? {
        var pos = startOffset
        // Skip ULEB128 utf16_size (up to 5 bytes)
        var shift = 0
        while (pos < limit && shift < 35) {
            val b = data[pos++].toInt() and 0xFF
            if ((b and 0x80) == 0) break
            shift += 7
        }
        val strStart = pos
        while (pos < limit && data[pos] != 0.toByte()) {
            if (pos - strStart > 320) return null
            pos++
        }
        val len = pos - strStart
        if (len <= 0) return null
        return try {
            String(data, strStart, len, Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }
}

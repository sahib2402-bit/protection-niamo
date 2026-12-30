package com.example.engine

import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.Adler32
import java.util.zip.CRC32
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object CryptoUtils {

    private val HEX_CHARS = "0123456789ABCDEF".toCharArray()

    fun bytesToHex(bytes: ByteArray, separator: String = ""): String {
        val sb = StringBuilder(bytes.size * (2 + separator.length))
        for (i in bytes.indices) {
            if (i > 0 && separator.isNotEmpty()) sb.append(separator)
            val v = bytes[i].toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    fun shortFingerprint(hex: String): String {
        val clean = hex.replace(":", "")
        if (clean.length <= 20) return hex
        return "${clean.take(12)}…${clean.takeLast(8)}"
    }

    fun sha256(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return bytesToHex(digest.digest(bytes))
    }

    fun sha1(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-1")
        return bytesToHex(digest.digest(bytes))
    }

    fun md5(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("MD5")
        return bytesToHex(digest.digest(bytes))
    }

    fun sha256File(file: File, bufferSize: Int = 64 * 1024): String {
        FileInputStream(file).use { input ->
            return sha256Stream(input, bufferSize)
        }
    }

    fun sha256Stream(input: InputStream, bufferSize: Int = 64 * 1024): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(bufferSize)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            digest.update(buffer, 0, read)
        }
        return bytesToHex(digest.digest())
    }

    fun hashStreamMultiple(input: InputStream, bufferSize: Int = 64 * 1024): StreamHashes {
        val sha = MessageDigest.getInstance("SHA-256")
        val crc = CRC32()
        val adler = Adler32()
        val buffer = ByteArray(bufferSize)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            sha.update(buffer, 0, read)
            crc.update(buffer, 0, read)
            adler.update(buffer, 0, read)
            total += read
        }
        return StreamHashes(
            sizeBytes = total,
            sha256 = bytesToHex(sha.digest()),
            crc32Hex = "%08X".format(crc.value),
            adler32Hex = "%08X".format(adler.value)
        )
    }

    fun hmacSha256(keyBytes: ByteArray, dataBytes: ByteArray): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
        return bytesToHex(mac.doFinal(dataBytes))
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb)
        val gb = mb / 1024.0
        return String.format(Locale.US, "%.2f GB", gb)
    }

    fun formatDuration(ms: Long): String {
        return when {
            ms < 1000L -> "${ms}ms"
            ms < 60_000L -> String.format(Locale.US, "%.2fs", ms / 1000.0)
            else -> {
                val mins = ms / 60_000L
                val secs = (ms % 60_000L) / 1000L
                "${mins}m ${secs}s"
            }
        }
    }

    fun formatTimestamp(millis: Long): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return sdf.format(Date(millis))
    }

    fun formatDateShort(date: Date): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        return sdf.format(date)
    }

    fun sanitizeFileName(raw: String): String {
        return raw.replace(Regex("[^A-Za-z0-9._-]+"), "_")
            .trim('_')
            .take(60)
            .ifBlank { "App" }
    }

    data class StreamHashes(
        val sizeBytes: Long,
        val sha256: String,
        val crc32Hex: String,
        val adler32Hex: String
    )
}

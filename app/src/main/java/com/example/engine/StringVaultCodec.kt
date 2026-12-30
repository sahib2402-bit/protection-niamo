package com.example.engine

import android.util.Base64
import com.example.model.StringProtectionMode
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Real UTF-8 String Protection Vault supporting Bengali, English, Arabic, CJK,
 * and arbitrary Unicode literals.
 *
 * - STANDARD: Salted stream XOR + Base64 + HMAC-SHA256 integrity tag
 * - ADVANCED: AES-256-GCM (random 256-bit key, 96-bit IV, 128-bit auth tag)
 * - SELECTIVE: AES-256-GCM applied only to sensitive/config-like strings
 *
 * Always respects user-defined exclusion rules (substring or prefix match).
 * Plaintext strings are never stored inside the vault output; runtime recovery
 * requires the corresponding key bytes and verifies integrity tags first.
 */
object StringVaultCodec {

    private val SENSITIVE_REGEX = Regex(
        """(https?://[^\s"'<>]{6,}|AIza[0-9A-Za-z\-_]{12,}|sk-[0-9A-Za-z]{12,}|AKIA[0-9A-Z]{12,}|ghp_[0-9A-Za-z]{12,}|Bearer\s+[A-Za-z0-9\-_.]{8,}|(?:api[_-]?key|secret|token|password|auth)[=:\s]+[A-Za-z0-9\-_.]{4,}|\b(?:10\.\d{1,3}|192\.168)\.\d{1,3}\.\d{1,3}\b)""",
        RegexOption.IGNORE_CASE
    )

    data class EncodedVault(
        val mode: StringProtectionMode,
        val algorithm: String,
        val protectedCount: Int,
        val excludedCount: Int,
        val unicodeStringsCount: Int,
        val vaultBytes: ByteArray,
        val vaultSha256: String,
        val keyBytes: ByteArray,
        val keyFingerprintSha256: String
    )

    fun parseExclusions(raw: String): List<String> = raw
        .split(",", "\n", ";")
        .map { it.trim() }
        .filter { it.isNotEmpty() }

    fun encodeStrings(
        packageName: String,
        candidates: List<String>,
        mode: StringProtectionMode,
        exclusions: List<String>,
        maxEntries: Int = 250
    ): EncodedVault {
        val unique = candidates.distinct().filter { it.isNotBlank() }
        var excluded = 0
        val selected = mutableListOf<String>()

        for (item in unique) {
            if (exclusions.any { rule -> item.contains(rule, ignoreCase = true) }) {
                excluded++
                continue
            }
            val keep = when (mode) {
                StringProtectionMode.STANDARD -> true
                StringProtectionMode.ADVANCED -> true
                StringProtectionMode.SELECTIVE -> SENSITIVE_REGEX.containsMatchIn(item)
            }
            if (keep && selected.size < maxEntries) {
                selected.add(item)
            }
        }

        val unicodeCount = selected.count { s -> s.any { it.code > 127 } }
        val rng = SecureRandom()
        val keyBytes = ByteArray(32).also { rng.nextBytes(it) }
        val plainBytes = JSONObject()
            .put("package", packageName)
            .put("count", selected.size)
            .put("unicodeCount", unicodeCount)
            .put("items", JSONArray(selected))
            .toString()
            .toByteArray(Charsets.UTF_8)

        val vaultJson = when (mode) {
            StringProtectionMode.STANDARD -> {
                val salt = ByteArray(16).also { rng.nextBytes(it) }
                val xored = xorWithKey(plainBytes, keyBytes, salt)
                val b64 = Base64.encodeToString(xored, Base64.NO_WRAP)
                val tag = CryptoUtils.hmacSha256(keyBytes, xored)
                JSONObject()
                    .put("alg", "XOR-SHA256-HMAC-UTF8")
                    .put("mode", mode.name)
                    .put("saltHex", CryptoUtils.bytesToHex(salt))
                    .put("keySha256", CryptoUtils.sha256(keyBytes))
                    .put("tagHmacSha256", tag)
                    .put("entryCount", selected.size)
                    .put("unicodeCount", unicodeCount)
                    .put("payloadB64", b64)
            }
            StringProtectionMode.ADVANCED, StringProtectionMode.SELECTIVE -> {
                val iv = ByteArray(12).also { rng.nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
                val ciphertext = cipher.doFinal(plainBytes)
                JSONObject()
                    .put("alg", "AES-256-GCM")
                    .put("mode", mode.name)
                    .put("ivHex", CryptoUtils.bytesToHex(iv))
                    .put("keySha256", CryptoUtils.sha256(keyBytes))
                    .put("entryCount", selected.size)
                    .put("unicodeCount", unicodeCount)
                    .put("ciphertextHex", CryptoUtils.bytesToHex(ciphertext))
            }
        }

        val vaultBytes = vaultJson.toString(2).toByteArray(Charsets.UTF_8)
        return EncodedVault(
            mode = mode,
            algorithm = vaultJson.getString("alg"),
            protectedCount = selected.size,
            excludedCount = excluded,
            unicodeStringsCount = unicodeCount,
            vaultBytes = vaultBytes,
            vaultSha256 = CryptoUtils.sha256(vaultBytes),
            keyBytes = keyBytes,
            keyFingerprintSha256 = CryptoUtils.sha256(keyBytes)
        )
    }

    /**
     * Runtime recovery helper: verifies authentication tag / GCM integrity and
     * restores exact UTF-8 strings (including Bengali, English, emoji, etc.).
     */
    fun decodeVault(vaultBytes: ByteArray, keyBytes: ByteArray): Result<List<String>> = runCatching {
        val json = JSONObject(String(vaultBytes, Charsets.UTF_8))
        val expectedKeySha = json.getString("keySha256")
        if (!CryptoUtils.sha256(keyBytes).equals(expectedKeySha, ignoreCase = true)) {
            throw SecurityException("Invalid string vault decryption key.")
        }
        val alg = json.getString("alg")
        val plainBytes = when (alg) {
            "AES-256-GCM" -> {
                val iv = hexToBytes(json.getString("ivHex"))
                val ciphertext = hexToBytes(json.getString("ciphertextHex"))
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
                cipher.doFinal(ciphertext)
            }
            "XOR-SHA256-HMAC-UTF8" -> {
                val salt = hexToBytes(json.getString("saltHex"))
                val xored = Base64.decode(json.getString("payloadB64"), Base64.NO_WRAP)
                val expectedTag = json.getString("tagHmacSha256")
                val actualTag = CryptoUtils.hmacSha256(keyBytes, xored)
                if (!actualTag.equals(expectedTag, ignoreCase = true)) {
                    throw SecurityException("String vault HMAC verification failed (tampered).")
                }
                xorWithKey(xored, keyBytes, salt)
            }
            else -> throw IllegalArgumentException("Unsupported string vault algorithm: $alg")
        }
        val inner = JSONObject(String(plainBytes, Charsets.UTF_8))
        val arr = inner.getJSONArray("items")
        List(arr.length()) { idx -> arr.getString(idx) }
    }

    private fun xorWithKey(input: ByteArray, key: ByteArray, salt: ByteArray): ByteArray {
        val out = ByteArray(input.size)
        for (i in input.indices) {
            val k = key[i % key.size].toInt() and 0xFF
            val s = salt[i % salt.size].toInt() and 0xFF
            out[i] = ((input[i].toInt() and 0xFF) xor k xor s xor (i and 0xFF)).toByte()
        }
        return out
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        val out = ByteArray(clean.length / 2)
        var i = 0
        while (i < out.size) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            i++
        }
        return out
    }
}

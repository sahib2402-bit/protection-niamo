package com.example.engine

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import java.util.zip.ZipFile
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Real AES-256-GCM authenticated encryption engine for eligible sensitive APK assets.
 *
 * - Encrypts eligible files under `assets/` into `assets/n_protect_enc/<id>.enc`
 *   with format: [12-byte random GCM IV] || [AES-256-GCM ciphertext + 128-bit auth tag].
 * - `<id>` is the lowercase hex prefix (first 16 bytes / 32 hex chars) of SHA-256(assetRelativePath),
 *   so original filenames are not exposed and runtime recovery (`AssetVault.open`) is O(1).
 * - Strips the original plaintext asset entry from the rebuilt APK when encrypted.
 * - Preserves `resources.arsc`, `AndroidManifest.xml`, binary XML `res/` files, and native `.so`
 *   libraries so Android's normal resource loading and installation stay intact.
 */
object ResourceAssetVaultEngine {

    const val ENCRYPTED_DIR_PREFIX = "assets/n_protect_enc/"
    const val INDEX_ENTRY_NAME = "assets/n_protect_assets_index.json"
    private const val MAX_SINGLE_ASSET_BYTES = 2 * 1024 * 1024L // 2 MB per asset safe RAM limit

    private val ELIGIBLE_EXTENSIONS = setOf(
        "json", "xml", "txt", "cfg", "conf", "properties", "ini",
        "yaml", "yml", "csv", "sql", "pem", "key", "env"
    )

    data class EncryptedAssetRecord(
        val originalEntryName: String,
        val assetRelativePath: String,
        val encryptedEntryName: String,
        val originalSize: Long,
        val encryptedSize: Long,
        val plaintextSha256: String,
        val ciphertextSha256: String,
        val ivHex: String
    )

    data class AssetVaultResult(
        val keyBytes: ByteArray,
        val keyHex: String,
        val keyFingerprintSha256: String,
        val encryptedEntriesByOriginal: Map<String, EncryptedAssetRecord>,
        val encryptedPayloads: Map<String, ByteArray>, // zip entry name -> [iv || ciphertext+tag]
        val skippedAssets: Map<String, String>, // original entry -> reason
        val indexJsonBytes: ByteArray,
        val indexSha256: String,
        val totalPlaintextBytesRemoved: Long,
        val totalEncryptedBytesWritten: Long
    ) {
        val encryptedCount: Int get() = encryptedEntriesByOriginal.size
    }

    fun assetRelativePathToId(relativePath: String): String {
        val normalized = relativePath.removePrefix("assets/").trimStart('/')
        return CryptoUtils.sha256(normalized.toByteArray(Charsets.UTF_8)).take(32)
    }

    fun assetRelativePathToEncryptedEntry(relativePath: String): String {
        return "$ENCRYPTED_DIR_PREFIX${assetRelativePathToId(relativePath)}.enc"
    }

    fun encryptEligibleAssets(
        srcApk: File,
        enabled: Boolean,
        exclusions: List<String> = emptyList()
    ): AssetVaultResult {
        val rng = SecureRandom()
        val keyBytes = ByteArray(32).also { rng.nextBytes(it) }
        val keyHex = CryptoUtils.bytesToHex(keyBytes)

        if (!enabled) {
            val emptyIndex = JSONObject()
                .put("algorithm", "AES-256-GCM")
                .put("enabled", false)
                .put("count", 0)
                .put("items", JSONArray())
                .toString(2)
                .toByteArray(Charsets.UTF_8)
            return AssetVaultResult(
                keyBytes = keyBytes,
                keyHex = keyHex,
                keyFingerprintSha256 = CryptoUtils.sha256(keyBytes),
                encryptedEntriesByOriginal = emptyMap(),
                encryptedPayloads = emptyMap(),
                skippedAssets = emptyMap(),
                indexJsonBytes = emptyIndex,
                indexSha256 = CryptoUtils.sha256(emptyIndex),
                totalPlaintextBytesRemoved = 0L,
                totalEncryptedBytesWritten = 0L
            )
        }

        val records = linkedMapOf<String, EncryptedAssetRecord>()
        val payloads = linkedMapOf<String, ByteArray>()
        val skipped = linkedMapOf<String, String>()
        var totalRemoved = 0L
        var totalWritten = 0L

        ZipFile(srcApk).use { zip ->
            val assetEntries = zip.entries().toList()
                .filter { !it.isDirectory && it.name.startsWith("assets/") }
                .sortedBy { it.name }

            for (entry in assetEntries) {
                val name = entry.name
                val relPath = name.removePrefix("assets/")

                if (name.startsWith("assets/n_protect_") || name.startsWith("assets/dexopt/")) {
                    continue
                }
                if (exclusions.any { rule -> name.contains(rule, ignoreCase = true) }) {
                    skipped[name] = "Excluded by user rule"
                    continue
                }
                val ext = relPath.substringAfterLast('.', "").lowercase()
                if (ext !in ELIGIBLE_EXTENSIONS) {
                    skipped[name] = "Non-sensitive/binary asset type (.$ext) preserved for normal loading"
                    continue
                }
                if (entry.size > MAX_SINGLE_ASSET_BYTES) {
                    skipped[name] = "Exceeds 2 MB per-asset encryption cap"
                    continue
                }

                val plainBytes = zip.getInputStream(entry).use { it.readBytes() }
                if (plainBytes.isEmpty()) {
                    skipped[name] = "Empty asset file"
                    continue
                }
                if (plainBytes.size.toLong() > MAX_SINGLE_ASSET_BYTES) {
                    skipped[name] = "Exceeds 2 MB per-asset encryption cap"
                    continue
                }

                val iv = ByteArray(12).also { rng.nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
                val ciphertext = cipher.doFinal(plainBytes)

                val packed = ByteArray(iv.size + ciphertext.size)
                System.arraycopy(iv, 0, packed, 0, iv.size)
                System.arraycopy(ciphertext, 0, packed, iv.size, ciphertext.size)

                val encEntryName = assetRelativePathToEncryptedEntry(relPath)
                val record = EncryptedAssetRecord(
                    originalEntryName = name,
                    assetRelativePath = relPath,
                    encryptedEntryName = encEntryName,
                    originalSize = plainBytes.size.toLong(),
                    encryptedSize = packed.size.toLong(),
                    plaintextSha256 = CryptoUtils.sha256(plainBytes),
                    ciphertextSha256 = CryptoUtils.sha256(packed),
                    ivHex = CryptoUtils.bytesToHex(iv)
                )
                records[name] = record
                payloads[encEntryName] = packed
                totalRemoved += plainBytes.size.toLong()
                totalWritten += packed.size.toLong()
            }
        }

        val arr = JSONArray()
        records.values.forEach { r ->
            arr.put(
                JSONObject()
                    .put("id", r.encryptedEntryName.removePrefix(ENCRYPTED_DIR_PREFIX).removeSuffix(".enc"))
                    .put("encryptedEntry", r.encryptedEntryName)
                    .put("originalSize", r.originalSize)
                    .put("encryptedSize", r.encryptedSize)
                    .put("plaintextSha256", r.plaintextSha256)
                    .put("ciphertextSha256", r.ciphertextSha256)
                    .put("ivHex", r.ivHex)
            )
        }
        val indexBytes = JSONObject()
            .put("algorithm", "AES-256-GCM")
            .put("ivLengthBytes", 12)
            .put("tagLengthBits", 128)
            .put("keySha256", CryptoUtils.sha256(keyBytes))
            .put("count", records.size)
            .put("items", arr)
            .toString(2)
            .toByteArray(Charsets.UTF_8)

        return AssetVaultResult(
            keyBytes = keyBytes,
            keyHex = keyHex,
            keyFingerprintSha256 = CryptoUtils.sha256(keyBytes),
            encryptedEntriesByOriginal = records,
            encryptedPayloads = payloads,
            skippedAssets = skipped,
            indexJsonBytes = indexBytes,
            indexSha256 = CryptoUtils.sha256(indexBytes),
            totalPlaintextBytesRemoved = totalRemoved,
            totalEncryptedBytesWritten = totalWritten
        )
    }

    /**
     * Verified runtime/test recovery helper matching the injected `AssetVault.open` Dalvik class.
     */
    fun decryptPackedAsset(packedBytes: ByteArray, keyBytes: ByteArray): ByteArray {
        require(packedBytes.size > 12 + 16) { "Encrypted asset payload is too short." }
        val iv = packedBytes.copyOfRange(0, 12)
        val ciphertext = packedBytes.copyOfRange(12, packedBytes.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }
}

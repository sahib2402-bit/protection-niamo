package com.example.engine

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.Settings
import androidx.core.content.FileProvider
import androidx.core.net.toUri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Handles automatic export of Protected APK, Protection_Report.txt, and Original_Backup.apk
 * using persisted SAF folder URIs when granted, or zero-permission MediaStore Downloads on
 * Android 10+ (HyperOS/Redmi Pad SE compatible), while keeping verified private copies for
 * reliable FileProvider package installation.
 */
class ApkExportManager(private val context: Context) {

    data class ExportArtifacts(
        val privateApkPath: String,
        val privateReportPath: String,
        val privateBackupPath: String?,
        val exportedApkUri: String?,
        val exportedFolderUri: String?,
        val displayFolder: String,
        val extraArtifactPaths: Map<String, String> = emptyMap()
    )

    private val privateExportsRoot: File
        get() = File(context.filesDir, "exports").apply { mkdirs() }

    suspend fun exportBuildArtifacts(
        appName: String,
        outputApkFileName: String,
        signedApkSource: File,
        originalApkSource: File?,
        reportText: String,
        safTreeUriString: String?,
        extraArtifacts: Map<String, ByteArray> = emptyMap()
    ): ExportArtifacts = withContext(Dispatchers.IO) {
        val folderStamp = "${CryptoUtils.sanitizeFileName(appName)}_${System.currentTimeMillis()}"
        val privateFolder = File(privateExportsRoot, folderStamp).apply { mkdirs() }

        // Always keep verified private copies for FileProvider INSTALL APK & offline report viewing
        val privateApk = File(privateFolder, outputApkFileName)
        signedApkSource.copyTo(privateApk, overwrite = true)

        val privateReport = File(privateFolder, "Protection_Report.txt")
        privateReport.writeText(reportText, Charsets.UTF_8)

        val privateBackup = if (originalApkSource != null && originalApkSource.exists()) {
            val backupFile = File(privateFolder, "Original_Backup.apk")
            originalApkSource.copyTo(backupFile, overwrite = true)
            backupFile
        } else null

        val extraPaths = mutableMapOf<String, String>()
        val extraFiles = mutableMapOf<String, File>()
        extraArtifacts.forEach { (fileName, bytes) ->
            val f = File(privateFolder, fileName)
            f.writeBytes(bytes)
            extraPaths[fileName] = f.absolutePath
            extraFiles[fileName] = f
        }

        // Try user-chosen SAF Output Tree first
        if (!safTreeUriString.isNullOrBlank()) {
            val safResult = runCatching {
                exportToSafTree(
                    treeUri = safTreeUriString.toUri(),
                    subFolderName = folderStamp,
                    apkFileName = outputApkFileName,
                    apkFile = privateApk,
                    reportText = reportText,
                    backupFile = privateBackup,
                    extraFiles = extraFiles
                )
            }.getOrNull()
            if (safResult != null) {
                return@withContext ExportArtifacts(
                    privateApkPath = privateApk.absolutePath,
                    privateReportPath = privateReport.absolutePath,
                    privateBackupPath = privateBackup?.absolutePath,
                    exportedApkUri = safResult.apkUri,
                    exportedFolderUri = safResult.folderUri,
                    displayFolder = safResult.displayPath,
                    extraArtifactPaths = extraPaths
                )
            }
        }

        // Default: Zero-permission MediaStore Downloads on API 29+ (Android 10 - HyperOS)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val relPath = "Download/N Ultimate Protection Maker/Protected APK/$folderStamp/"
            val apkUri = writeToMediaStoreDownloads(
                fileName = outputApkFileName,
                mimeType = "application/vnd.android.package-archive",
                relativePath = relPath,
                sourceFile = privateApk
            )
            writeTextToMediaStoreDownloads(
                fileName = "Protection_Report.txt",
                mimeType = "text/plain",
                relativePath = relPath,
                text = reportText
            )
            if (privateBackup != null) {
                writeToMediaStoreDownloads(
                    fileName = "Original_Backup.apk",
                    mimeType = "application/vnd.android.package-archive",
                    relativePath = relPath,
                    sourceFile = privateBackup
                )
            }
            extraFiles.forEach { (name, file) ->
                writeToMediaStoreDownloads(
                    fileName = name,
                    mimeType = mimeTypeForExtra(name),
                    relativePath = relPath,
                    sourceFile = file
                )
            }
            return@withContext ExportArtifacts(
                privateApkPath = privateApk.absolutePath,
                privateReportPath = privateReport.absolutePath,
                privateBackupPath = privateBackup?.absolutePath,
                exportedApkUri = apkUri?.toString(),
                exportedFolderUri = null,
                displayFolder = "/storage/emulated/0/$relPath",
                extraArtifactPaths = extraPaths
            )
        }

        // Legacy fallback for API <= 28
        @Suppress("DEPRECATION")
        val legacyDir = File(
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
            "N Ultimate Protection Maker/Protected APK/$folderStamp"
        ).apply { mkdirs() }

        val outApk = File(legacyDir, outputApkFileName)
        privateApk.copyTo(outApk, overwrite = true)
        File(legacyDir, "Protection_Report.txt").writeText(reportText, Charsets.UTF_8)
        privateBackup?.copyTo(File(legacyDir, "Original_Backup.apk"), overwrite = true)
        extraFiles.forEach { (name, file) -> file.copyTo(File(legacyDir, name), overwrite = true) }

        ExportArtifacts(
            privateApkPath = privateApk.absolutePath,
            privateReportPath = privateReport.absolutePath,
            privateBackupPath = privateBackup?.absolutePath,
            exportedApkUri = getFileProviderUri(privateApk).toString(),
            exportedFolderUri = null,
            displayFolder = legacyDir.absolutePath,
            extraArtifactPaths = extraPaths
        )
    }

    private fun mimeTypeForExtra(name: String): String = when {
        name.endsWith(".zip") -> "application/zip"
        name.endsWith(".txt") || name.endsWith(".map") || name.endsWith(".pro") -> "text/plain"
        else -> "application/octet-stream"
    }

    private fun exportToSafTree(
        treeUri: Uri,
        subFolderName: String,
        apkFileName: String,
        apkFile: File,
        reportText: String,
        backupFile: File?,
        extraFiles: Map<String, File>
    ): SafExportResult {
        val resolver = context.contentResolver
        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val rootDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, rootDocId)

        val appFolderUri = findOrCreateDir(treeUri, rootDocUri, "N Ultimate Protection Maker")
        val protectedRootUri = findOrCreateDir(treeUri, appFolderUri, "Protected APK")
        val runFolderUri = findOrCreateDir(treeUri, protectedRootUri, subFolderName)

        val apkUri = createSafFile(
            runFolderUri,
            "application/vnd.android.package-archive",
            apkFileName
        ) ?: error("Could not create APK document in selected folder.")
        resolver.openOutputStream(apkUri)?.use { out ->
            FileInputStream(apkFile).use { input -> input.copyTo(out) }
        }

        val reportUri = createSafFile(runFolderUri, "text/plain", "Protection_Report.txt")
        if (reportUri != null) {
            resolver.openOutputStream(reportUri)?.use { out ->
                out.write(reportText.toByteArray(Charsets.UTF_8))
            }
        }

        if (backupFile != null) {
            val backupUri = createSafFile(
                runFolderUri,
                "application/vnd.android.package-archive",
                "Original_Backup.apk"
            )
            if (backupUri != null) {
                resolver.openOutputStream(backupUri)?.use { out ->
                    FileInputStream(backupFile).use { input -> input.copyTo(out) }
                }
            }
        }

        extraFiles.forEach { (name, file) ->
            val uri = createSafFile(runFolderUri, mimeTypeForExtra(name), name)
            if (uri != null) {
                resolver.openOutputStream(uri)?.use { out ->
                    FileInputStream(file).use { input -> input.copyTo(out) }
                }
            }
        }

        return SafExportResult(
            apkUri = apkUri.toString(),
            folderUri = runFolderUri.toString(),
            displayPath = "SAF:/N Ultimate Protection Maker/Protected APK/$subFolderName/"
        )
    }

    private fun findOrCreateDir(treeUri: Uri, parentDocUri: Uri, name: String): Uri {
        val resolver = context.contentResolver
        val parentDocId = DocumentsContract.getDocumentId(parentDocUri)
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        resolver.query(
            childrenUri,
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE
            ),
            null,
            null,
            null
        )?.use { cursor ->
            while (cursor.moveToNext()) {
                val docName = cursor.getString(1)
                val mime = cursor.getString(2)
                if (docName == name && mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                    val childId = cursor.getString(0)
                    return DocumentsContract.buildDocumentUriUsingTree(treeUri, childId)
                }
            }
        }
        return DocumentsContract.createDocument(
            resolver,
            parentDocUri,
            DocumentsContract.Document.MIME_TYPE_DIR,
            name
        ) ?: error("Failed to create folder '$name' in SAF directory.")
    }

    private fun createSafFile(parentDocUri: Uri, mimeType: String, displayName: String): Uri? {
        return DocumentsContract.createDocument(context.contentResolver, parentDocUri, mimeType, displayName)
    }

    private fun writeToMediaStoreDownloads(
        fileName: String,
        mimeType: String,
        relativePath: String,
        sourceFile: File
    ): Uri? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, fileName)
            put(MediaStore.Downloads.MIME_TYPE, mimeType)
            put(MediaStore.Downloads.RELATIVE_PATH, relativePath)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = context.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: return null
        context.contentResolver.openOutputStream(uri)?.use { out ->
            FileInputStream(sourceFile).use { input -> input.copyTo(out) }
        }
        values.clear()
        values.put(MediaStore.Downloads.IS_PENDING, 0)
        context.contentResolver.update(uri, values, null, null)
        return uri
    }

    private fun writeTextToMediaStoreDownloads(
        fileName: String,
        mimeType: String,
        relativePath: String,
        text: String
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, fileName)
            put(MediaStore.Downloads.MIME_TYPE, mimeType)
            put(MediaStore.Downloads.RELATIVE_PATH, relativePath)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = context.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return
        context.contentResolver.openOutputStream(uri)?.use { out ->
            out.write(text.toByteArray(Charsets.UTF_8))
        }
        values.clear()
        values.put(MediaStore.Downloads.IS_PENDING, 0)
        context.contentResolver.update(uri, values, null, null)
    }

    fun getFileProviderUri(file: File): Uri {
        return FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
    }

    fun launchApkInstaller(apkPath: String): InstallLaunchOutcome {
        val file = File(apkPath)
        if (!file.exists() || file.length() == 0L) {
            return InstallLaunchOutcome.Error("Protected APK file could not be found on device.")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                "package:${context.packageName}".toUri()
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            return InstallLaunchOutcome.NeedsPermission(settingsIntent)
        }
        val uri = getFileProviderUri(file)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return try {
            context.startActivity(intent)
            InstallLaunchOutcome.Launched
        } catch (e: Exception) {
            InstallLaunchOutcome.Error("Unable to open package installer: ${e.message}")
        }
    }

    fun openOutputFolder(exportedFolderUri: String?, displayFolder: String): Boolean {
        val attempts = buildList<Intent> {
            if (!exportedFolderUri.isNullOrBlank()) {
                add(
                    Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(exportedFolderUri.toUri(), DocumentsContract.Document.MIME_TYPE_DIR)
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                )
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                add(
                    Intent(android.app.DownloadManager.ACTION_VIEW_DOWNLOADS).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                )
            }
            add(
                Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            )
        }
        for (intent in attempts) {
            try {
                context.startActivity(intent)
                return true
            } catch (_: Exception) {
                // try next supported folder navigation intent
            }
        }
        return false
    }

    fun shareReport(reportPath: String, appName: String) {
        val file = File(reportPath)
        if (!file.exists()) return
        val uri = getFileProviderUri(file)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Protection Report - $appName")
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val chooser = Intent.createChooser(intent, "Share Protection Report")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(chooser)
    }

    suspend fun copyUriToWorkFile(uri: Uri, prefix: String): Result<Pair<File, String>> =
        withContext(Dispatchers.IO) {
            runCatching {
                val resolver = context.contentResolver
                val displayName = queryDisplayName(uri) ?: "${prefix}_${System.currentTimeMillis()}.apk"
                val destDir = File(context.filesDir, "imported_apks").apply { mkdirs() }
                val destFile = File(destDir, "${System.currentTimeMillis()}_${CryptoUtils.sanitizeFileName(displayName)}")
                val stream = resolver.openInputStream(uri)
                    ?: throw IllegalArgumentException("Could not open selected file. Permission may have been revoked.")
                stream.use { input ->
                    FileOutputStream(destFile).use { output ->
                        input.copyTo(output, 64 * 1024)
                    }
                }
                if (destFile.length() == 0L) {
                    destFile.delete()
                    throw IllegalArgumentException("Selected file is empty.")
                }
                destFile to displayName
            }
        }

    private fun queryDisplayName(uri: Uri): String? {
        return try {
            context.contentResolver.query(
                uri,
                arrayOf(android.provider.OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
        } catch (_: Exception) {
            null
        }
    }

    private data class SafExportResult(
        val apkUri: String,
        val folderUri: String,
        val displayPath: String
    )

    sealed class InstallLaunchOutcome {
        data object Launched : InstallLaunchOutcome()
        data class NeedsPermission(val settingsIntent: Intent) : InstallLaunchOutcome()
        data class Error(val message: String) : InstallLaunchOutcome()
    }
}

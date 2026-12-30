package com.example.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Build
import com.example.model.InstalledAppInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Queries accessible installed applications via Android PackageManager without
 * accessing any other app's private data directory. Detects split APK bundles.
 */
class InstalledAppsRepository(private val context: Context) {

    suspend fun loadInstalledApps(): List<InstalledAppInfo> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val packages = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(0)
            }
        } catch (_: Exception) {
            emptyList()
        }

        packages.mapNotNull { pkg ->
            val appInfo = pkg.applicationInfo ?: return@mapNotNull null
            val sourceDir = appInfo.sourceDir ?: return@mapNotNull null
            val baseFile = File(sourceDir)
            if (!baseFile.exists() || !baseFile.canRead()) return@mapNotNull null

            val splits = appInfo.splitSourceDirs?.filter { File(it).exists() } ?: emptyList()
            val totalSize = baseFile.length() + splits.sumOf { File(it).length() }
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkg.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                pkg.versionCode.toLong()
            }
            val label = try {
                appInfo.loadLabel(pm).toString().ifBlank { pkg.packageName }
            } catch (_: Exception) {
                pkg.packageName
            }
            val minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo.minSdkVersion else 0

            InstalledAppInfo(
                appName = label,
                packageName = pkg.packageName,
                versionName = pkg.versionName ?: "1.0",
                versionCode = versionCode,
                sourceDir = sourceDir,
                splitSourceDirs = splits,
                isSystemApp = isSystem,
                isSplitApk = splits.isNotEmpty(),
                totalApkSizeBytes = totalSize,
                minSdk = minSdk,
                targetSdk = appInfo.targetSdkVersion
            )
        }.sortedWith(compareBy<InstalledAppInfo> { it.isSystemApp }.thenBy { it.appName.lowercase() })
    }

    fun loadAppIcon(packageName: String): Drawable? {
        return try {
            context.packageManager.getApplicationIcon(packageName)
        } catch (_: Exception) {
            null
        }
    }
}

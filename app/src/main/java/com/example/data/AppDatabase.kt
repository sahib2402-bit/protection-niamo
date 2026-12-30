package com.example.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import com.example.model.BuildFingerprint
import com.example.model.KeystoreProfile
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "projects")
data class ProjectEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val appName: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val localApkPath: String,
    val sourceUriString: String?,
    val isFromInstalledApp: Boolean,
    val fileSizeBytes: Long,
    val apkSha256: String,
    val securityScore: Int,
    val dexCount: Int,
    val nativeAbiSummary: String,
    val isSplitApk: Boolean,
    val splitApkCount: Int,
    val splitPathsJoined: String,
    val certSha256: String?,
    val analyzedAtMillis: Long
)

@Entity(tableName = "protection_records")
data class ProtectionRecordEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val projectId: Long,
    val appName: String,
    val packageName: String,
    val profileName: String,
    val outputApkName: String,
    val outputApkPath: String,
    val exportedApkUri: String?,
    val exportedFolderUri: String?,
    val exportedFolderDisplay: String,
    val reportFilePath: String,
    val backupApkPath: String?,
    val originalSizeBytes: Long,
    val outputSizeBytes: Long,
    val durationMs: Long,
    val verifiedPassed: Boolean,
    val v1Verified: Boolean,
    val v2Verified: Boolean,
    val v3Verified: Boolean,
    val identityChanged: Boolean,
    val newCertSha256: String?,
    val appliedCount: Int,
    val warningCount: Int,
    val skippedCount: Int,
    val reportText: String,
    val createdAtMillis: Long
)

@Entity(tableName = "keystores")
data class KeystoreEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val displayName: String,
    val filePath: String,
    val alias: String,
    val storeType: String,
    val storePassword: String,
    val keyPassword: String,
    val certSubject: String,
    val certSha256: String,
    val validUntil: String,
    val isBuiltIn: Boolean,
    val createdAtMillis: Long
) {
    fun toProfile(): KeystoreProfile = KeystoreProfile(
        id = id,
        displayName = displayName,
        filePath = filePath,
        alias = alias,
        storeType = storeType,
        certSubject = certSubject,
        certSha256 = certSha256,
        validUntil = validUntil,
        isBuiltIn = isBuiltIn,
        createdAtMillis = createdAtMillis
    )
}

@Dao
interface ProjectDao {
    @Query("SELECT * FROM projects ORDER BY analyzedAtMillis DESC")
    fun observeProjects(): Flow<List<ProjectEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertProject(entity: ProjectEntity): Long

    @Query("DELETE FROM projects WHERE id = :id")
    suspend fun deleteProjectById(id: Long)

    @Query("DELETE FROM projects")
    suspend fun clearProjects()
}

@Dao
interface ProtectionRecordDao {
    @Query("SELECT * FROM protection_records ORDER BY createdAtMillis DESC")
    fun observeRecords(): Flow<List<ProtectionRecordEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertRecord(entity: ProtectionRecordEntity): Long

    @Query("DELETE FROM protection_records WHERE id = :id")
    suspend fun deleteRecordById(id: Long)

    @Query("DELETE FROM protection_records")
    suspend fun clearRecords()
}

@Dao
interface KeystoreDao {
    @Query("SELECT * FROM keystores ORDER BY isBuiltIn DESC, createdAtMillis DESC")
    fun observeKeystores(): Flow<List<KeystoreEntity>>

    @Query("SELECT * FROM keystores WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): KeystoreEntity?

    @Query("SELECT * FROM keystores WHERE isBuiltIn = 1 LIMIT 1")
    suspend fun getBuiltIn(): KeystoreEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertKeystore(entity: KeystoreEntity): Long

    @Query("DELETE FROM keystores WHERE id = :id AND isBuiltIn = 0")
    suspend fun deleteCustomById(id: Long)
}

@Entity(tableName = "build_baselines")
data class BuildBaselineEntity(
    @PrimaryKey val buildId: String,
    val appName: String,
    val packageName: String,
    val signingCertSha256: String,
    val appIconSha256: String,
    val criticalResourcesSha256: String,
    val protectedTextVaultSha256: String,
    val dexInventorySha256: String,
    val bytecodeMerkleRoot: String,
    val nativeLibsSha256: String,
    val manifestSha256: String,
    val masterSealHmacSha256: String,
    val createdAtMillis: Long
) {
    fun toModel(): BuildFingerprint = BuildFingerprint(
        buildId = buildId,
        appName = appName,
        packageName = packageName,
        signingCertSha256 = signingCertSha256,
        appIconSha256 = appIconSha256,
        criticalResourcesSha256 = criticalResourcesSha256,
        protectedTextVaultSha256 = protectedTextVaultSha256,
        dexInventorySha256 = dexInventorySha256,
        bytecodeMerkleRoot = bytecodeMerkleRoot,
        nativeLibsSha256 = nativeLibsSha256,
        manifestSha256 = manifestSha256,
        masterSealHmacSha256 = masterSealHmacSha256,
        createdAtMillis = createdAtMillis
    )

    companion object {
        fun fromModel(fp: BuildFingerprint): BuildBaselineEntity = BuildBaselineEntity(
            buildId = fp.buildId,
            appName = fp.appName,
            packageName = fp.packageName,
            signingCertSha256 = fp.signingCertSha256,
            appIconSha256 = fp.appIconSha256,
            criticalResourcesSha256 = fp.criticalResourcesSha256,
            protectedTextVaultSha256 = fp.protectedTextVaultSha256,
            dexInventorySha256 = fp.dexInventorySha256,
            bytecodeMerkleRoot = fp.bytecodeMerkleRoot,
            nativeLibsSha256 = fp.nativeLibsSha256,
            manifestSha256 = fp.manifestSha256,
            masterSealHmacSha256 = fp.masterSealHmacSha256,
            createdAtMillis = fp.createdAtMillis
        )
    }
}

@Entity(tableName = "security_events")
data class SecurityEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val buildId: String,
    val appName: String,
    val packageName: String,
    val failedGuards: String,
    val summaryMessage: String,
    val severity: String,
    val createdAtMillis: Long
)

@Dao
interface BuildBaselineDao {
    @Query("SELECT * FROM build_baselines ORDER BY createdAtMillis DESC")
    fun observeBaselines(): Flow<List<BuildBaselineEntity>>

    @Query("SELECT * FROM build_baselines WHERE buildId = :buildId LIMIT 1")
    suspend fun getByBuildId(buildId: String): BuildBaselineEntity?

    @Query("SELECT * FROM build_baselines WHERE packageName = :packageName ORDER BY createdAtMillis DESC LIMIT 1")
    suspend fun getLatestForPackage(packageName: String): BuildBaselineEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertBaseline(entity: BuildBaselineEntity)

    @Query("DELETE FROM build_baselines WHERE buildId = :buildId")
    suspend fun deleteByBuildId(buildId: String)
}

@Dao
interface SecurityEventDao {
    @Query("SELECT * FROM security_events ORDER BY createdAtMillis DESC")
    fun observeEvents(): Flow<List<SecurityEventEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertEvent(entity: SecurityEventEntity): Long

    @Query("DELETE FROM security_events WHERE id = :id")
    suspend fun deleteEventById(id: Long)

    @Query("DELETE FROM security_events")
    suspend fun clearEvents()
}

@Database(
    entities = [
        ProjectEntity::class,
        ProtectionRecordEntity::class,
        KeystoreEntity::class,
        BuildBaselineEntity::class,
        SecurityEventEntity::class
    ],
    version = 2,
    exportSchema = false
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun projectDao(): ProjectDao
    abstract fun protectionRecordDao(): ProtectionRecordDao
    abstract fun keystoreDao(): KeystoreDao
    abstract fun buildBaselineDao(): BuildBaselineDao
    abstract fun securityEventDao(): SecurityEventDao

    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null

        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "n_ultimate_protection.db"
                ).fallbackToDestructiveMigration(dropAllTables = true)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}

class OfflineDataRepository(private val db: AppDatabase) {
    val projects: Flow<List<ProjectEntity>> = db.projectDao().observeProjects()
    val records: Flow<List<ProtectionRecordEntity>> = db.protectionRecordDao().observeRecords()
    val keystores: Flow<List<KeystoreEntity>> = db.keystoreDao().observeKeystores()
    val baselines: Flow<List<BuildBaselineEntity>> = db.buildBaselineDao().observeBaselines()
    val securityEvents: Flow<List<SecurityEventEntity>> = db.securityEventDao().observeEvents()

    suspend fun saveProject(entity: ProjectEntity): Long = db.projectDao().insertProject(entity)
    suspend fun deleteProject(id: Long) = db.projectDao().deleteProjectById(id)

    suspend fun saveRecord(entity: ProtectionRecordEntity): Long = db.protectionRecordDao().insertRecord(entity)
    suspend fun deleteRecord(id: Long) = db.protectionRecordDao().deleteRecordById(id)

    suspend fun saveKeystore(entity: KeystoreEntity): Long = db.keystoreDao().insertKeystore(entity)
    suspend fun getKeystoreById(id: Long): KeystoreEntity? = db.keystoreDao().getById(id)
    suspend fun getBuiltInKeystore(): KeystoreEntity? = db.keystoreDao().getBuiltIn()
    suspend fun deleteCustomKeystore(id: Long) = db.keystoreDao().deleteCustomById(id)

    suspend fun saveBaseline(entity: BuildBaselineEntity) = db.buildBaselineDao().insertBaseline(entity)
    suspend fun getBaselineByBuildId(buildId: String): BuildBaselineEntity? = db.buildBaselineDao().getByBuildId(buildId)
    suspend fun getLatestBaselineForPackage(packageName: String): BuildBaselineEntity? =
        db.buildBaselineDao().getLatestForPackage(packageName)

    suspend fun saveSecurityEvent(entity: SecurityEventEntity): Long = db.securityEventDao().insertEvent(entity)
    suspend fun deleteSecurityEvent(id: Long) = db.securityEventDao().deleteEventById(id)
    suspend fun clearSecurityEvents() = db.securityEventDao().clearEvents()
}

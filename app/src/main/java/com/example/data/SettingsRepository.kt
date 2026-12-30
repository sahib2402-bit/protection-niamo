package com.example.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.AppSettingsState
import com.example.model.ProcessingMode
import com.example.model.ProtectionProfile
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.protectionDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "n_protect_settings"
)

class SettingsRepository(private val context: Context) {

    private object Keys {
        val DEFAULT_PROFILE = stringPreferencesKey("default_profile")
        val SIGN_V1 = booleanPreferencesKey("sign_v1")
        val SIGN_V2 = booleanPreferencesKey("sign_v2")
        val SIGN_V3 = booleanPreferencesKey("sign_v3")
        val ALIGN_4096 = booleanPreferencesKey("align_4096")
        val AUTO_BACKUP = booleanPreferencesKey("auto_backup")
        val EMBED_MANIFEST = booleanPreferencesKey("embed_manifest")
        val PROCESSING_MODE = stringPreferencesKey("processing_mode")
        val OUTPUT_TREE_URI = stringPreferencesKey("output_tree_uri")
        val OUTPUT_TREE_LABEL = stringPreferencesKey("output_tree_label")
        val ACTIVE_KEYSTORE_ID = longPreferencesKey("active_keystore_id")
        val LAST_IMPORT_URI = stringPreferencesKey("last_import_uri")
    }

    val settingsFlow: Flow<AppSettingsState> = context.protectionDataStore.data.map { prefs ->
        val profile = prefs[Keys.DEFAULT_PROFILE]
            ?.let { runCatching { ProtectionProfile.valueOf(it) }.getOrNull() }
            ?: ProtectionProfile.ADVANCED
        val mode = prefs[Keys.PROCESSING_MODE]
            ?.let { runCatching { ProcessingMode.valueOf(it) }.getOrNull() }
            ?: ProcessingMode.BALANCED
        AppSettingsState(
            defaultProfile = profile,
            signV1 = prefs[Keys.SIGN_V1] ?: true,
            signV2 = prefs[Keys.SIGN_V2] ?: true,
            signV3 = prefs[Keys.SIGN_V3] ?: true,
            alignPage4096 = prefs[Keys.ALIGN_4096] ?: true,
            autoBackupOriginal = prefs[Keys.AUTO_BACKUP] ?: true,
            embedIntegrityManifest = prefs[Keys.EMBED_MANIFEST] ?: true,
            processingMode = mode,
            outputTreeUri = prefs[Keys.OUTPUT_TREE_URI],
            outputTreeDisplayName = prefs[Keys.OUTPUT_TREE_LABEL],
            activeKeystoreId = prefs[Keys.ACTIVE_KEYSTORE_ID],
            lastImportUri = prefs[Keys.LAST_IMPORT_URI]
        )
    }

    suspend fun updateProfile(profile: ProtectionProfile) {
        context.protectionDataStore.edit { it[Keys.DEFAULT_PROFILE] = profile.name }
    }

    suspend fun updateSignSchemes(v1: Boolean, v2: Boolean, v3: Boolean) {
        context.protectionDataStore.edit {
            it[Keys.SIGN_V1] = v1
            it[Keys.SIGN_V2] = v2
            it[Keys.SIGN_V3] = v3
        }
    }

    suspend fun updateAlignPage(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.ALIGN_4096] = enabled }
    }

    suspend fun updateAutoBackup(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.AUTO_BACKUP] = enabled }
    }

    suspend fun updateEmbedManifest(enabled: Boolean) {
        context.protectionDataStore.edit { it[Keys.EMBED_MANIFEST] = enabled }
    }

    suspend fun updateProcessingMode(mode: ProcessingMode) {
        context.protectionDataStore.edit { it[Keys.PROCESSING_MODE] = mode.name }
    }

    suspend fun updateOutputTree(uri: String?, label: String?) {
        context.protectionDataStore.edit {
            if (uri == null) it.remove(Keys.OUTPUT_TREE_URI) else it[Keys.OUTPUT_TREE_URI] = uri
            if (label == null) it.remove(Keys.OUTPUT_TREE_LABEL) else it[Keys.OUTPUT_TREE_LABEL] = label
        }
    }

    suspend fun updateActiveKeystoreId(id: Long) {
        context.protectionDataStore.edit { it[Keys.ACTIVE_KEYSTORE_ID] = id }
    }

    suspend fun updateLastImportUri(uri: String?) {
        context.protectionDataStore.edit {
            if (uri == null) it.remove(Keys.LAST_IMPORT_URI) else it[Keys.LAST_IMPORT_URI] = uri
        }
    }
}

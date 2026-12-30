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
import com.example.model.ProtectionOptions
import com.example.model.ProtectionPreset
import com.example.model.ProtectionProfile
import com.example.model.StringProtectionMode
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
        // Protection Presets & Granular Options
        val PRESET = stringPreferencesKey("protection_preset")
        val EN_CODE_OBF = booleanPreferencesKey("en_code_obf")
        val EN_STRING_PROT = booleanPreferencesKey("en_string_prot")
        val EN_DEX_INT = booleanPreferencesKey("en_dex_int")
        val EN_RES_INT = booleanPreferencesKey("en_res_int")
        val EN_CERT_VERIFY = booleanPreferencesKey("en_cert_verify")
        val EN_NATIVE_INT = booleanPreferencesKey("en_native_int")
        val EN_RUNTIME_INT = booleanPreferencesKey("en_runtime_int")
        val EN_TAMPER_RESP = booleanPreferencesKey("en_tamper_resp")
        val SAFE_CLOSE_TAMPER = booleanPreferencesKey("safe_close_tamper")
        val OBF_CLASSES = booleanPreferencesKey("obf_classes")
        val OBF_METHODS = booleanPreferencesKey("obf_methods")
        val OBF_FIELDS = booleanPreferencesKey("obf_fields")
        val OBF_PACKAGES = booleanPreferencesKey("obf_packages")
        val OBF_CONTROL_FLOW = booleanPreferencesKey("obf_control_flow")
        val OBF_REMOVE_DEBUG = booleanPreferencesKey("obf_remove_debug")
        val OBF_META_REDUCE = booleanPreferencesKey("obf_meta_reduce")
        val OBF_STR_LITERAL = booleanPreferencesKey("obf_str_literal")
        val OBF_RES_NAMES = booleanPreferencesKey("obf_res_names")
        val OBF_REFLECTION_KEEP = booleanPreferencesKey("obf_reflection_keep")
        val STR_PROT_MODE = stringPreferencesKey("str_prot_mode")
        val STR_EXCLUSIONS = stringPreferencesKey("str_exclusions")
        val CLS_EXCLUSIONS = stringPreferencesKey("cls_exclusions")
    }

    val settingsFlow: Flow<AppSettingsState> = context.protectionDataStore.data.map { prefs ->
        val profile = prefs[Keys.DEFAULT_PROFILE]
            ?.let { runCatching { ProtectionProfile.valueOf(it) }.getOrNull() }
            ?: ProtectionProfile.ADVANCED
        val mode = prefs[Keys.PROCESSING_MODE]
            ?.let { runCatching { ProcessingMode.valueOf(it) }.getOrNull() }
            ?: ProcessingMode.BALANCED
        val preset = prefs[Keys.PRESET]
            ?.let { runCatching { ProtectionPreset.valueOf(it) }.getOrNull() }
            ?: ProtectionPreset.ADVANCED
        val strMode = prefs[Keys.STR_PROT_MODE]
            ?.let { runCatching { StringProtectionMode.valueOf(it) }.getOrNull() }
            ?: StringProtectionMode.ADVANCED
        val options = ProtectionOptions(
            preset = preset,
            enableCodeObfuscation = prefs[Keys.EN_CODE_OBF] ?: true,
            enableStringProtection = prefs[Keys.EN_STRING_PROT] ?: true,
            enableDexIntegrity = prefs[Keys.EN_DEX_INT] ?: true,
            enableResourceIntegrity = prefs[Keys.EN_RES_INT] ?: true,
            enableSigningCertVerification = prefs[Keys.EN_CERT_VERIFY] ?: true,
            enableNativeLibIntegrity = prefs[Keys.EN_NATIVE_INT] ?: true,
            enableRuntimeIntegrity = prefs[Keys.EN_RUNTIME_INT] ?: true,
            enableTamperResponse = prefs[Keys.EN_TAMPER_RESP] ?: true,
            safeCloseOnTamper = prefs[Keys.SAFE_CLOSE_TAMPER] ?: false,
            obfuscateClasses = prefs[Keys.OBF_CLASSES] ?: true,
            obfuscateMethods = prefs[Keys.OBF_METHODS] ?: true,
            obfuscateFields = prefs[Keys.OBF_FIELDS] ?: true,
            obfuscatePackages = prefs[Keys.OBF_PACKAGES] ?: false,
            controlFlowObfuscation = prefs[Keys.OBF_CONTROL_FLOW] ?: false,
            removeDebugInfo = prefs[Keys.OBF_REMOVE_DEBUG] ?: true,
            metadataReduction = prefs[Keys.OBF_META_REDUCE] ?: true,
            stringLiteralProtection = prefs[Keys.OBF_STR_LITERAL] ?: true,
            resourceNameObfuscation = prefs[Keys.OBF_RES_NAMES] ?: false,
            reflectionCompatibility = prefs[Keys.OBF_REFLECTION_KEEP] ?: true,
            stringProtectionMode = strMode,
            stringExclusionsCsv = prefs[Keys.STR_EXCLUSIONS] ?: "",
            classExclusionsCsv = prefs[Keys.CLS_EXCLUSIONS] ?: ""
        )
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
            lastImportUri = prefs[Keys.LAST_IMPORT_URI],
            protectionOptions = options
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

    suspend fun updateProtectionOptions(opts: ProtectionOptions) {
        context.protectionDataStore.edit {
            it[Keys.PRESET] = opts.preset.name
            it[Keys.DEFAULT_PROFILE] = opts.preset.toProfile().name
            it[Keys.EN_CODE_OBF] = opts.enableCodeObfuscation
            it[Keys.EN_STRING_PROT] = opts.enableStringProtection
            it[Keys.EN_DEX_INT] = opts.enableDexIntegrity
            it[Keys.EN_RES_INT] = opts.enableResourceIntegrity
            it[Keys.EN_CERT_VERIFY] = opts.enableSigningCertVerification
            it[Keys.EN_NATIVE_INT] = opts.enableNativeLibIntegrity
            it[Keys.EN_RUNTIME_INT] = opts.enableRuntimeIntegrity
            it[Keys.EN_TAMPER_RESP] = opts.enableTamperResponse
            it[Keys.SAFE_CLOSE_TAMPER] = opts.safeCloseOnTamper
            it[Keys.OBF_CLASSES] = opts.obfuscateClasses
            it[Keys.OBF_METHODS] = opts.obfuscateMethods
            it[Keys.OBF_FIELDS] = opts.obfuscateFields
            it[Keys.OBF_PACKAGES] = opts.obfuscatePackages
            it[Keys.OBF_CONTROL_FLOW] = opts.controlFlowObfuscation
            it[Keys.OBF_REMOVE_DEBUG] = opts.removeDebugInfo
            it[Keys.OBF_META_REDUCE] = opts.metadataReduction
            it[Keys.OBF_STR_LITERAL] = opts.stringLiteralProtection
            it[Keys.OBF_RES_NAMES] = opts.resourceNameObfuscation
            it[Keys.OBF_REFLECTION_KEEP] = opts.reflectionCompatibility
            it[Keys.STR_PROT_MODE] = opts.stringProtectionMode.name
            it[Keys.STR_EXCLUSIONS] = opts.stringExclusionsCsv
            it[Keys.CLS_EXCLUSIONS] = opts.classExclusionsCsv
        }
    }
}

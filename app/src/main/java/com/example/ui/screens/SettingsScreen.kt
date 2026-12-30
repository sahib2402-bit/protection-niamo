package com.example.ui.screens

import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.outlined.CleaningServices
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.KeystoreEntity
import com.example.engine.CryptoUtils
import com.example.model.AppSettingsState
import com.example.model.ProcessingMode
import com.example.ui.components.CyberCard
import com.example.ui.components.InfoBanner
import com.example.ui.components.MonoValueRow
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.CoolSlate
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.DeepViolet
import com.example.ui.theme.ElectricIris
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldVerified
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.ObsidianBlack
import com.example.ui.theme.VividVioletContainer

@Composable
fun SettingsScreen(
    settings: AppSettingsState,
    keystores: List<KeystoreEntity>,
    pendingKeystoreImportUri: Uri?,
    isWideScreen: Boolean,
    onPickOutputFolder: () -> Unit,
    onResetOutputFolder: () -> Unit,
    onUpdateSignSchemes: (Boolean, Boolean, Boolean) -> Unit,
    onUpdateAlignPage: (Boolean) -> Unit,
    onUpdateAutoBackup: (Boolean) -> Unit,
    onUpdateEmbedManifest: (Boolean) -> Unit,
    onUpdateProcessingMode: (ProcessingMode) -> Unit,
    onSelectKeystore: (Long) -> Unit,
    onDeleteKeystore: (Long) -> Unit,
    onGenerateKeystore: (displayName: String, cn: String, org: String, alias: String, pass: String) -> Unit,
    onTriggerImportKeystoreFile: () -> Unit,
    onSubmitImportKeystore: (uri: Uri, displayName: String, alias: String, storePass: String, keyPass: String) -> Unit,
    onCancelImportKeystore: () -> Unit,
    onClearCache: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showGenerateDialog by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = if (isWideScreen) 24.dp else 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            SectionHeader(
                title = "Settings",
                subtitle = "Offline signing keystores, SAF export destination, and Redmi Pad SE optimization"
            )
        }

        // Signing Keystore Manager
        item {
            CyberCard(highlightBorder = true) {
                SectionHeader(
                    title = "Signing Keystore Vault",
                    subtitle = "Real RSA-2048 PKCS12/JKS/BKS keystores stored offline inside app private storage"
                )
                Spacer(Modifier.height(12.dp))
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    keystores.forEach { ks ->
                        val isSelected = ks.id == settings.activeKeystoreId ||
                            (settings.activeKeystoreId == null && ks.isBuiltIn)
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = if (isSelected) VividVioletContainer.copy(alpha = 0.5f) else ObsidianBlack.copy(alpha = 0.6f),
                            border = BorderStroke(1.dp, if (isSelected) DeepViolet else HairlineBorder),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .clickable { onSelectKeystore(ks.id) }
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                RadioButton(
                                    selected = isSelected,
                                    onClick = { onSelectKeystore(ks.id) }
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Text(
                                            text = ks.displayName,
                                            style = MaterialTheme.typography.titleSmall,
                                            color = Color.White,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f, fill = false)
                                        )
                                        StatusPill(
                                            text = if (ks.isBuiltIn) "LOCAL" else ks.storeType,
                                            textColor = if (isSelected) EmeraldVerified else ElectricIris,
                                            backgroundColor = if (isSelected) EmeraldContainer else VividVioletContainer
                                        )
                                    }
                                    Text(
                                        text = "Alias: ${ks.alias} • Exp: ${ks.validUntil}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = CoolSlate
                                    )
                                    Text(
                                        text = CryptoUtils.shortFingerprint(ks.certSha256),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = ElectricIris
                                    )
                                }
                                if (!ks.isBuiltIn) {
                                    IconButton(onClick = { onDeleteKeystore(ks.id) }) {
                                        Icon(
                                            Icons.Filled.DeleteOutline,
                                            contentDescription = "Remove custom keystore",
                                            tint = CrimsonAlert.copy(alpha = 0.85f)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = { showGenerateDialog = true },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = DeepViolet),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("settings_generate_keystore_button")
                    ) {
                        Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Generate Keystore")
                    }
                    OutlinedButton(
                        onClick = onTriggerImportKeystoreFile,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("settings_import_keystore_button")
                    ) {
                        Icon(Icons.Filled.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Import .p12/.jks")
                    }
                }
            }
        }

        // Export Folder (SAF)
        item {
            CyberCard {
                SectionHeader(
                    title = "Automatic Export Folder",
                    subtitle = "Saves Protected APK, Protection_Report.txt, and Original_Backup.apk without overwriting source"
                )
                Spacer(Modifier.height(10.dp))
                MonoValueRow(
                    "Destination",
                    settings.outputTreeDisplayName?.let { "SAF:/$it/N Ultimate Protection Maker/Protected APK/" }
                        ?: "/storage/emulated/0/Download/N Ultimate Protection Maker/Protected APK/",
                    valueColor = ElectricIris
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(
                        onClick = onPickOutputFolder,
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = DeepViolet),
                        modifier = Modifier
                            .height(48.dp)
                            .testTag("settings_pick_output_folder")
                    ) {
                        Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Choose Folder (SAF)")
                    }
                    if (settings.outputTreeUri != null) {
                        OutlinedButton(
                            onClick = onResetOutputFolder,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.height(48.dp)
                        ) {
                            Text("Reset to Downloads")
                        }
                    }
                }
            }
        }

        // Signature Schemes & Packaging Options
        item {
            CyberCard {
                Text("APK Signing & Packaging", style = MaterialTheme.typography.titleLarge, color = Color.White)
                Spacer(Modifier.height(8.dp))
                ToggleSettingRow(
                    title = "APK Signature Scheme V1 (JAR)",
                    subtitle = "Legacy compatibility for Android 7.0 and older installers",
                    checked = settings.signV1,
                    onCheckedChange = { onUpdateSignSchemes(it, settings.signV2, settings.signV3) }
                )
                HorizontalDivider(color = HairlineBorder.copy(alpha = 0.5f))
                ToggleSettingRow(
                    title = "APK Signature Scheme V2 (Whole-APK)",
                    subtitle = "Protects entire archive bytes against unauthorized modification",
                    checked = settings.signV2,
                    onCheckedChange = { onUpdateSignSchemes(settings.signV1, it, settings.signV3) }
                )
                HorizontalDivider(color = HairlineBorder.copy(alpha = 0.5f))
                ToggleSettingRow(
                    title = "APK Signature Scheme V3 (Rotation-Aware)",
                    subtitle = "Recommended modern Android 9+ / HyperOS verification block",
                    checked = settings.signV3,
                    onCheckedChange = { onUpdateSignSchemes(settings.signV1, settings.signV2, it) }
                )
                HorizontalDivider(color = HairlineBorder.copy(alpha = 0.5f))
                ToggleSettingRow(
                    title = "Preserve Page Alignment for Native .so",
                    subtitle = "Keeps uncompressed .so libraries aligned for Android 11+ memory mapping",
                    checked = settings.alignPage4096,
                    onCheckedChange = onUpdateAlignPage
                )
                HorizontalDivider(color = HairlineBorder.copy(alpha = 0.5f))
                ToggleSettingRow(
                    title = "Embed Tamper-Evidence Integrity Manifest",
                    subtitle = "Writes assets/n_protect_manifest.json with component SHA-256 digests",
                    checked = settings.embedIntegrityManifest,
                    onCheckedChange = onUpdateEmbedManifest
                )
                HorizontalDivider(color = HairlineBorder.copy(alpha = 0.5f))
                ToggleSettingRow(
                    title = "Auto-Backup Original APK",
                    subtitle = "Saves unmodified Original_Backup.apk alongside each protected build",
                    checked = settings.autoBackupOriginal,
                    onCheckedChange = onUpdateAutoBackup
                )
            }
        }

        // Performance & Memory Optimization (Redmi Pad SE 8GB RAM)
        item {
            CyberCard {
                Text("Device Memory Optimization", style = MaterialTheme.typography.titleLarge, color = Color.White)
                Spacer(Modifier.height(6.dp))
                ProcessingMode.entries.forEach { mode ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .clickable { onUpdateProcessingMode(mode) }
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = settings.processingMode == mode,
                            onClick = { onUpdateProcessingMode(mode) }
                        )
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(mode.label, style = MaterialTheme.typography.titleSmall, color = Color.White)
                            Text(mode.description, style = MaterialTheme.typography.bodySmall, color = CoolSlate)
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onClearCache,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .height(48.dp)
                        .testTag("settings_clear_cache_button")
                ) {
                    Icon(Icons.Outlined.CleaningServices, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Clear Temporary Work Cache")
                }
            }
        }

        // About & Transparency
        item {
            InfoBanner(
                text = "N Ultimate Protection Maker v1.0 (Offline Engine) • Powered by Android SDK, Room, DataStore, and Google apksig. Zero cloud servers, zero telemetry, zero internet permissions.",
                accent = ElectricIris,
                icon = Icons.Outlined.Info
            )
        }
    }

    if (showGenerateDialog) {
        GenerateKeystoreDialog(
            onDismiss = { showGenerateDialog = false },
            onCreate = { name, cn, org, alias, pass ->
                showGenerateDialog = false
                onGenerateKeystore(name, cn, org, alias, pass)
            }
        )
    }

    if (pendingKeystoreImportUri != null) {
        ImportKeystoreDialog(
            uri = pendingKeystoreImportUri,
            onDismiss = onCancelImportKeystore,
            onImport = { name, alias, storePass, keyPass ->
                onSubmitImportKeystore(pendingKeystoreImportUri, name, alias, storePass, keyPass)
            }
        )
    }
}

@Composable
private fun ToggleSettingRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = Color.White)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = CoolSlate)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun GenerateKeystoreDialog(
    onDismiss: () -> Unit,
    onCreate: (name: String, cn: String, org: String, alias: String, pass: String) -> Unit
) {
    var displayName by remember { mutableStateOf("My Release Key") }
    var commonName by remember { mutableStateOf("App Owner") }
    var org by remember { mutableStateOf("Independent Developer") }
    var alias by remember { mutableStateOf("release_key") }
    var password by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Filled.Key, contentDescription = null, tint = ElectricIris) },
        title = { Text("Generate Offline RSA-2048 Keystore") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = displayName,
                    onValueChange = { displayName = it },
                    label = { Text("Display Name") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = commonName,
                    onValueChange = { commonName = it },
                    label = { Text("Certificate CN") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = org,
                    onValueChange = { org = it },
                    label = { Text("Organization") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = alias,
                    onValueChange = { alias = it },
                    label = { Text("Key Alias") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Password (min 6 chars recommended)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onCreate(displayName, commonName, org, alias, password) },
                enabled = displayName.isNotBlank() && alias.isNotBlank()
            ) {
                Text("Generate")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun ImportKeystoreDialog(
    uri: Uri,
    onDismiss: () -> Unit,
    onImport: (displayName: String, alias: String, storePass: String, keyPass: String) -> Unit
) {
    var displayName by remember { mutableStateOf("Imported Keystore") }
    var alias by remember { mutableStateOf("") }
    var storePass by remember { mutableStateOf("") }
    var keyPass by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Filled.UploadFile, contentDescription = null, tint = ElectricIris) },
        title = { Text("Unlock Imported Keystore") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = uri.lastPathSegment ?: uri.toString(),
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = CoolSlate,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                OutlinedTextField(
                    value = displayName,
                    onValueChange = { displayName = it },
                    label = { Text("Display Name") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = alias,
                    onValueChange = { alias = it },
                    label = { Text("Key Alias (optional auto-detect)") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = storePass,
                    onValueChange = { storePass = it },
                    label = { Text("Keystore Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
                OutlinedTextField(
                    value = keyPass,
                    onValueChange = { keyPass = it },
                    label = { Text("Key Password (blank = same)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onImport(displayName, alias, storePass, keyPass) },
                enabled = storePass.isNotEmpty()
            ) {
                Text("Import")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

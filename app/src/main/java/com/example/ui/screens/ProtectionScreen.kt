package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.InstallMobile
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.engine.CryptoUtils
import com.example.model.ApkAnalysisReport
import com.example.model.KeystoreProfile
import com.example.model.ModuleStatus
import com.example.model.ProtectionBuildResult
import com.example.model.ProtectionOptions
import com.example.model.ProtectionPreset
import com.example.model.ProtectionProfile
import com.example.model.ProtectionProgress
import com.example.ui.components.CyberCard
import com.example.ui.components.InfoBanner
import com.example.ui.components.ModuleStatusPill
import com.example.ui.components.MonoValueRow
import com.example.ui.components.ProtectionCoverageCard
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.VaultEmptyState
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.CoolSlate
import com.example.ui.theme.DeepViolet
import com.example.ui.theme.ElectricIris
import com.example.ui.theme.ElevatedCardHigh
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldVerified
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.ObsidianBlack
import com.example.ui.theme.VividVioletContainer

@Composable
fun ProtectionScreen(
    isAnalyzing: Boolean,
    analysisStage: String,
    analysisPercent: Int,
    analysis: ApkAnalysisReport?,
    selectedProfile: ProtectionProfile,
    activeKeystore: KeystoreProfile?,
    progress: ProtectionProgress,
    buildResult: ProtectionBuildResult?,
    isWideScreen: Boolean,
    onSelectApkClick: () -> Unit,
    onInstalledAppsClick: () -> Unit,
    onSelectProfile: (ProtectionProfile) -> Unit,
    onStartProtection: () -> Unit,
    onBackToAnalysis: () -> Unit,
    onInstallApk: (String) -> Unit,
    onOpenFolder: (String?, String) -> Unit,
    onShareReport: (String, String) -> Unit,
    onViewReport: (Long) -> Unit,
    isVerifyingTamper: Boolean = false,
    onVerifyBuildIntegrity: () -> Unit = {},
    activeOptions: ProtectionOptions = ProtectionOptions(),
    onSelectPreset: (ProtectionPreset) -> Unit = {},
    onCustomizeOptions: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = if (isWideScreen) 24.dp else 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        if (isAnalyzing) {
            item {
                CyberCard(highlightBorder = true) {
                    Text(
                        text = "Analyzing APK Structure",
                        style = MaterialTheme.typography.headlineSmall,
                        color = Color.White
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = analysisStage.ifBlank { "Inspecting archive entries…" },
                        style = MaterialTheme.typography.bodyMedium,
                        color = CoolSlate
                    )
                    Spacer(Modifier.height(14.dp))
                    LinearProgressIndicator(
                        progress = { analysisPercent / 100f },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(8.dp)
                            .clip(RoundedCornerShape(4.dp)),
                        color = DeepViolet,
                        trackColor = VividVioletContainer
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "$analysisPercent%",
                        style = MaterialTheme.typography.labelSmall,
                        color = ElectricIris
                    )
                }
            }
            return@LazyColumn
        }

        if (analysis == null) {
            item {
                VaultEmptyState(
                    title = "No APK Loaded",
                    subtitle = "Import an APK file from device storage or select an installed application to inspect its structure, apply integrity protection, and sign it.",
                    action = {
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Button(
                                onClick = onSelectApkClick,
                                shape = RoundedCornerShape(14.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = DeepViolet),
                                modifier = Modifier
                                    .height(48.dp)
                                    .testTag("protect_select_apk_button")
                            ) {
                                Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("SELECT APK FILE")
                            }
                            OutlinedButton(
                                onClick = onInstalledAppsClick,
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier
                                    .height(48.dp)
                                    .testTag("protect_installed_apps_button")
                            ) {
                                Icon(Icons.Filled.Apps, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("INSTALLED APPS")
                            }
                        }
                    }
                )
            }
            return@LazyColumn
        }

        // BUILD COMPLETE SCREEN
        if (buildResult != null && !progress.isRunning) {
            item {
                ProtectionCompletedCard(
                    result = buildResult,
                    isVerifyingTamper = isVerifyingTamper,
                    onVerifyBuildIntegrity = onVerifyBuildIntegrity,
                    onInstallApk = { onInstallApk(buildResult.outputApkPath) },
                    onOpenFolder = { onOpenFolder(buildResult.exportedFolderUri, buildResult.exportedFolderDisplay) },
                    onShareReport = { onShareReport(buildResult.reportFilePath, buildResult.appName) },
                    onViewReport = { onViewReport(buildResult.recordId) },
                    onProtectAnother = onBackToAnalysis
                )
            }
            return@LazyColumn
        }

        // LIVE PROCESSING SCREEN
        if (progress.isRunning) {
            item {
                LiveProcessingCard(analysis = analysis, profile = selectedProfile, progress = progress)
            }
            return@LazyColumn
        }

        // Selected APK Summary Header + Profile & START ENCRYPTION
        item {
            CyberCard(highlightBorder = true) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.Top
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        StatusPill(
                            text = if (analysis.isSplitApk) "SPLIT APK BASE" else "READY TO PROTECT",
                            textColor = if (analysis.isSplitApk) AmberWarning else EmeraldVerified,
                            backgroundColor = if (analysis.isSplitApk) AmberContainer else EmeraldContainer,
                            dotColor = if (analysis.isSplitApk) AmberWarning else EmeraldVerified
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = analysis.appName,
                            style = MaterialTheme.typography.headlineMedium,
                            color = Color.White
                        )
                        Text(
                            text = analysis.packageName,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = ElectricIris
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = if (analysis.securityScore >= 75) EmeraldContainer else AmberContainer,
                        border = BorderStroke(
                            1.dp,
                            (if (analysis.securityScore >= 75) EmeraldVerified else AmberWarning).copy(alpha = 0.45f)
                        )
                    ) {
                        Column(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Text(
                                text = "${analysis.securityScore}",
                                style = MaterialTheme.typography.headlineMedium,
                                color = if (analysis.securityScore >= 75) EmeraldVerified else AmberWarning
                            )
                            Text(
                                text = "SCORE",
                                style = MaterialTheme.typography.labelSmall,
                                color = CoolSlate
                            )
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    StatusPill(
                        text = CryptoUtils.formatBytes(analysis.fileSizeBytes),
                        textColor = Color.White,
                        backgroundColor = VividVioletContainer.copy(alpha = 0.55f)
                    )
                    StatusPill(
                        text = "v${analysis.versionName}",
                        textColor = CoolSlate,
                        backgroundColor = ObsidianBlack
                    )
                    StatusPill(
                        text = "${analysis.dexFiles.size} DEX",
                        textColor = CoolSlate,
                        backgroundColor = ObsidianBlack
                    )
                    StatusPill(
                        text = if (analysis.detectedAbis.isEmpty()) "Pure DEX" else analysis.detectedAbis.first(),
                        textColor = CoolSlate,
                        backgroundColor = ObsidianBlack
                    )
                }

                if (analysis.warnings.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    analysis.warnings.forEach { w ->
                        InfoBanner(
                            text = w,
                            accent = AmberWarning,
                            bgColor = AmberContainer.copy(alpha = 0.65f),
                            icon = Icons.Filled.Warning,
                            modifier = Modifier.padding(bottom = 6.dp)
                        )
                    }
                }
            }
        }

        // Protection Preset Selector & START ENCRYPTION CTA
        item {
            CyberCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Protection Preset", style = MaterialTheme.typography.titleLarge, color = Color.White)
                        Text(
                            text = "Keystore: ${activeKeystore?.displayName ?: "Local RSA-2048"} • Cipher: ${activeOptions.stringProtectionMode.displayName}",
                            style = MaterialTheme.typography.bodySmall,
                            color = CoolSlate
                        )
                    }
                    OutlinedButton(
                        onClick = onCustomizeOptions,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .height(48.dp)
                            .testTag("protect_customize_options_button")
                    ) {
                        Text("Options")
                    }
                }
                Spacer(Modifier.height(12.dp))
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    ProtectionPreset.entries.chunked(if (isWideScreen) 2 else 1).forEach { rowPresets ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            rowPresets.forEach { preset ->
                                PresetOptionCard(
                                    preset = preset,
                                    selected = preset == activeOptions.preset,
                                    onClick = { onSelectPreset(preset) },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }
                }

                Spacer(Modifier.height(14.dp))
                InfoBanner(
                    text = "Active: ${activeOptions.preset.displayName} • Strings: ${if (activeOptions.enableStringProtection) activeOptions.stringProtectionMode.displayName else "OFF"} • Metadata Reduction: ${if (activeOptions.metadataReduction) "ON" else "OFF"} • CF IR: ${if (activeOptions.controlFlowObfuscation) "ON" else "OFF"}. Host tools required for binary R8, AndResGuard & NDK .so builds.",
                    accent = ElectricIris,
                    icon = Icons.Outlined.Security
                )
                Spacer(Modifier.height(14.dp))
                Button(
                    onClick = onStartProtection,
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = DeepViolet,
                        contentColor = Color.White
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(54.dp)
                        .testTag("start_encryption_button")
                ) {
                    Icon(Icons.Filled.Lock, contentDescription = null, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "START PROTECTION  (${activeOptions.preset.displayName.uppercase()})",
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }

        // Detailed Analysis Report Tabs
        item {
            var activeTab by remember { mutableIntStateOf(0) }
            val tabs = listOf("Overview", "DEX (${analysis.dexFiles.size})", "Resources", "Native (${analysis.nativeLibs.size})", "Signatures", "Findings (${analysis.findings.size})")

            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = "Detailed Analysis Report",
                    style = MaterialTheme.typography.titleLarge,
                    color = Color.White
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    tabs.forEachIndexed { idx, label ->
                        FilterChip(
                            selected = activeTab == idx,
                            onClick = { activeTab = idx },
                            label = { Text(label) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = VividVioletContainer,
                                selectedLabelColor = Color.White
                            ),
                            modifier = Modifier
                                .height(48.dp)
                                .testTag("analysis_tab_$idx")
                        )
                    }
                }
                when (activeTab) {
                    0 -> AnalysisOverviewTab(analysis)
                    1 -> AnalysisDexTab(analysis)
                    2 -> AnalysisResourcesTab(analysis)
                    3 -> AnalysisNativeTab(analysis)
                    4 -> AnalysisSignaturesTab(analysis)
                    5 -> AnalysisFindingsTab(analysis)
                }
            }
        }
    }
}

@Composable
private fun PresetOptionCard(
    preset: ProtectionPreset,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .testTag("preset_${preset.name.lowercase()}"),
        shape = RoundedCornerShape(14.dp),
        color = if (selected) VividVioletContainer.copy(alpha = 0.6f) else ObsidianBlack.copy(alpha = 0.6f),
        border = BorderStroke(
            width = if (selected) 1.5.dp else 1.dp,
            color = if (selected) DeepViolet else HairlineBorder
        )
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = preset.displayName,
                    style = MaterialTheme.typography.titleSmall,
                    color = if (selected) Color.White else CoolSlate
                )
                StatusPill(
                    text = preset.badge,
                    textColor = if (selected) ElectricIris else CoolSlate,
                    backgroundColor = if (selected) DeepViolet.copy(alpha = 0.25f) else ElevatedCardHigh
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = preset.subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = CoolSlate,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun LiveProcessingCard(
    analysis: ApkAnalysisReport,
    profile: ProtectionProfile,
    progress: ProtectionProgress
) {
    val applied = progress.modules.count { it.status == ModuleStatus.APPLIED }
    val skipped = progress.modules.count { it.status == ModuleStatus.SKIPPED }
    val warnCount = progress.modules.count { it.status == ModuleStatus.WARNING } + progress.warnings.size

    CyberCard(highlightBorder = true) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Protecting ${analysis.appName}", style = MaterialTheme.typography.headlineSmall, color = Color.White)
                Text(
                    text = "${profile.displayName} • Elapsed ${CryptoUtils.formatDuration(progress.elapsedMs)}",
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = ElectricIris
                )
            }
            Text(
                text = "${progress.percent}%",
                style = MaterialTheme.typography.displaySmall,
                color = ElectricIris
            )
        }
        Spacer(Modifier.height(12.dp))
        LinearProgressIndicator(
            progress = { progress.percent / 100f },
            modifier = Modifier
                .fillMaxWidth()
                .height(10.dp)
                .clip(RoundedCornerShape(5.dp)),
            color = DeepViolet,
            trackColor = VividVioletContainer
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = progress.currentStage,
            style = MaterialTheme.typography.bodyMedium,
            color = CoolSlate
        )
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusPill("APPLIED $applied", EmeraldVerified, EmeraldContainer)
            StatusPill("SKIPPED $skipped", CoolSlate, ElevatedCardHigh)
            StatusPill("WARNINGS $warnCount", AmberWarning, AmberContainer)
        }
        Spacer(Modifier.height(14.dp))
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            progress.modules.forEach { mod ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(ObsidianBlack.copy(alpha = 0.6f))
                        .padding(12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(mod.name, style = MaterialTheme.typography.titleSmall, color = Color.White)
                        Text(mod.detail, style = MaterialTheme.typography.bodySmall, color = CoolSlate)
                    }
                    Spacer(Modifier.width(8.dp))
                    ModuleStatusPill(mod.status)
                }
            }
        }
    }
}

@Composable
private fun ProtectionCompletedCard(
    result: ProtectionBuildResult,
    isVerifyingTamper: Boolean,
    onVerifyBuildIntegrity: () -> Unit,
    onInstallApk: () -> Unit,
    onOpenFolder: () -> Unit,
    onShareReport: () -> Unit,
    onViewReport: () -> Unit,
    onProtectAnother: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Surface(
            shape = RoundedCornerShape(22.dp),
            border = BorderStroke(1.dp, Brush.linearGradient(listOf(EmeraldVerified, DeepViolet))),
            color = EmeraldContainer.copy(alpha = 0.32f),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(20.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.CheckCircle,
                        contentDescription = "Protection completed",
                        tint = EmeraldVerified,
                        modifier = Modifier.size(34.dp)
                    )
                    Column {
                        Text(
                            text = "PROTECTION COMPLETED",
                            style = MaterialTheme.typography.headlineSmall,
                            color = EmeraldVerified
                        )
                        Text(
                            text = "Signed, verified, and exported offline in ${CryptoUtils.formatDuration(result.durationMs)}",
                            style = MaterialTheme.typography.bodySmall,
                            color = CoolSlate
                        )
                    }
                }
                Spacer(Modifier.height(16.dp))
                MonoValueRow("Output APK", result.outputApkName, valueColor = Color.White)
                MonoValueRow(
                    "File Size",
                    "${CryptoUtils.formatBytes(result.outputSizeBytes)} (original: ${CryptoUtils.formatBytes(result.originalSizeBytes)})"
                )
                MonoValueRow(
                    "Verification",
                    buildString {
                        append(if (result.verification.isVerified) "PASSED (" else "FAILED (")
                        append(
                            listOfNotNull(
                                "V1".takeIf { result.verification.v1Verified },
                                "V2".takeIf { result.verification.v2Verified },
                                "V3".takeIf { result.verification.v3Verified }
                            ).joinToString("+")
                        )
                        append(")")
                    },
                    valueColor = if (result.verification.isVerified) EmeraldVerified else AmberWarning
                )
                MonoValueRow("New Cert SHA-256", result.newCertSha256?.let { CryptoUtils.shortFingerprint(it) } ?: "N/A", valueColor = ElectricIris)
                MonoValueRow("Output Folder", result.exportedFolderDisplay)

                if (result.identityChanged) {
                    Spacer(Modifier.height(10.dp))
                    InfoBanner(
                        text = "Signing identity differs from the original APK. Uninstall the original app before installing this re-signed build (not update-compatible).",
                        accent = AmberWarning,
                        bgColor = AmberContainer.copy(alpha = 0.7f),
                        icon = Icons.Filled.Warning
                    )
                }

                Spacer(Modifier.height(16.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Button(
                        onClick = onInstallApk,
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = DeepViolet),
                        modifier = Modifier
                            .weight(1f)
                            .height(52.dp)
                            .testTag("completed_install_apk_button")
                    ) {
                        Icon(Icons.Filled.InstallMobile, contentDescription = null, modifier = Modifier.size(19.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("INSTALL APK", style = MaterialTheme.typography.labelLarge)
                    }
                    OutlinedButton(
                        onClick = onOpenFolder,
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, EmeraldVerified.copy(alpha = 0.65f)),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White),
                        modifier = Modifier
                            .weight(1f)
                            .height(52.dp)
                            .testTag("completed_open_folder_button")
                    ) {
                        Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(19.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("OPEN FOLDER", style = MaterialTheme.typography.labelLarge)
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(
                        onClick = onViewReport,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("completed_view_report_button")
                    ) {
                        Icon(Icons.Outlined.Description, contentDescription = null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("View Report")
                    }
                    OutlinedButton(
                        onClick = onShareReport,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Icon(Icons.Filled.Share, contentDescription = null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Share")
                    }
                    OutlinedButton(
                        onClick = onProtectAnother,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.height(48.dp)
                    ) {
                        Icon(Icons.Outlined.Refresh, contentDescription = "Back to analysis", modifier = Modifier.size(17.dp))
                    }
                }
            }
        }

        result.coverage?.let { cov ->
            ProtectionCoverageCard(
                coverage = cov,
                isVerifying = isVerifyingTamper,
                onVerifyTamper = onVerifyBuildIntegrity
            )
        }

        CyberCard {
            Text(
                text = "Module Execution Summary (${result.modules.size})",
                style = MaterialTheme.typography.titleMedium,
                color = Color.White
            )
            Spacer(Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                result.modules.forEach { mod ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(ObsidianBlack.copy(alpha = 0.55f))
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(mod.name, style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold), color = Color.White)
                            Text(mod.detail, style = MaterialTheme.typography.bodySmall, color = CoolSlate)
                        }
                        Spacer(Modifier.width(8.dp))
                        ModuleStatusPill(mod.status)
                    }
                }
            }
        }
    }
}

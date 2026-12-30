package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.engine.CryptoUtils
import com.example.model.GuardStatus
import com.example.model.IntegrityLockState
import com.example.model.ProtectionCoverageSummary
import com.example.model.TamperVerificationReport
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.CoolSlate
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.DeepViolet
import com.example.ui.theme.ElectricIris
import com.example.ui.theme.ElevatedCardHigh
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldVerified
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.ObsidianBlack

@Composable
fun GuardStatusBadge(status: GuardStatus, modifier: Modifier = Modifier) {
    val (label, fg, bg) = when (status) {
        GuardStatus.VERIFIED -> Triple("VERIFIED", EmeraldVerified, EmeraldContainer)
        GuardStatus.WARNING -> Triple("WARN", AmberWarning, AmberContainer)
        GuardStatus.TAMPERED -> Triple("TAMPERED", CrimsonAlert, CrimsonContainer)
        GuardStatus.SKIPPED -> Triple("SKIPPED", CoolSlate, ElevatedCardHigh)
    }
    StatusPill(text = label, textColor = fg, backgroundColor = bg, dotColor = fg, modifier = modifier)
}

@Composable
fun ProtectionCoverageCard(
    coverage: ProtectionCoverageSummary,
    isVerifying: Boolean,
    onVerifyTamper: () -> Unit,
    modifier: Modifier = Modifier
) {
    CyberCard(highlightBorder = true, modifier = modifier) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Protection Coverage Dashboard",
                    style = MaterialTheme.typography.titleMedium,
                    color = Color.White
                )
                Text(
                    text = "Preset: ${coverage.activePresetName} • Measured from parsed DEX & artifacts",
                    style = MaterialTheme.typography.bodySmall,
                    color = CoolSlate
                )
            }
            if (coverage.buildFingerprint != null) {
                StatusPill(
                    text = coverage.activePresetName,
                    textColor = ElectricIris,
                    backgroundColor = DeepViolet.copy(alpha = 0.25f)
                )
            }
        }

        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            MiniStatBox(
                label = "DEX / Classes",
                value = "${coverage.dexCount} / ${coverage.totalClasses}",
                accent = ElectricIris,
                modifier = Modifier.weight(1f)
            )
            MiniStatBox(
                label = "VM (.nvm)",
                value = "${coverage.vmCompiledMethods}",
                accent = if (coverage.vmSelfTestPassed) EmeraldVerified else CoolSlate,
                modifier = Modifier.weight(1f)
            )
            MiniStatBox(
                label = "DEX2C (C11)",
                value = "${coverage.dex2cTranspiledMethods}",
                accent = AmberWarning,
                modifier = Modifier.weight(1f)
            )
        }
        Spacer(Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            MiniStatBox(
                label = "Obf. Eligible",
                value = "${coverage.obfClassesEligible}c/${coverage.obfMethodsEligible}m",
                accent = ElectricIris,
                modifier = Modifier.weight(1f)
            )
            MiniStatBox(
                label = "Debug Meta",
                value = "${coverage.debugClassesFound}c/${coverage.debugMethodsFound}m",
                accent = CoolSlate,
                modifier = Modifier.weight(1f)
            )
            MiniStatBox(
                label = "Protected Str",
                value = "${coverage.encryptedStringsCount}",
                accent = EmeraldVerified,
                modifier = Modifier.weight(1f)
            )
        }

        Spacer(Modifier.height(12.dp))
        MonoValueRow("Method Refs", "${coverage.totalMethods}")
        MonoValueRow("String Cipher", "${coverage.stringAlgorithm} (${coverage.excludedStringsCount} excluded)", valueColor = EmeraldVerified)
        MonoValueRow("Metadata Stripped", "${coverage.metadataFilesStripped} files")
        MonoValueRow("CF Opaque Blocks", "${coverage.controlFlowOpaqueBlocksAdded} IR guards")
        MonoValueRow(
            "VM Self-Test",
            if (coverage.vmCompiledMethods == 0 && !coverage.vmSelfTestPassed) "Skipped" else if (coverage.vmSelfTestPassed) "PASS (${coverage.vmValidatedMethods} validated)" else "WARN",
            valueColor = if (coverage.vmSelfTestPassed) EmeraldVerified else CoolSlate
        )
        MonoValueRow(
            "DEX2C .so Build",
            "NDK/Clang required on host (source zip exported)",
            valueColor = AmberWarning
        )
        MonoValueRow(
            "Single-DEX Merge",
            if (coverage.canConsolidateDex) "Eligible (host d8 needed)" else "Preserved multidex"
        )
        coverage.buildFingerprint?.let { fp ->
            MonoValueRow("Build ID", fp.buildId, valueColor = ElectricIris)
            MonoValueRow("HMAC Seal", CryptoUtils.shortFingerprint(fp.masterSealHmacSha256), valueColor = EmeraldVerified)
        }

        Spacer(Modifier.height(8.dp))
        InfoBanner(
            text = coverage.consolidationReason,
            accent = ElectricIris,
            icon = Icons.Filled.Shield
        )

        if (coverage.buildFingerprint != null) {
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = onVerifyTamper,
                enabled = !isVerifying,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, EmeraldVerified.copy(alpha = 0.65f)),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("verify_10_guards_button")
            ) {
                if (isVerifying) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = EmeraldVerified)
                } else {
                    Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = EmeraldVerified, modifier = Modifier.size(18.dp))
                }
                Spacer(Modifier.width(8.dp))
                Text(if (isVerifying) "VERIFYING 10 GUARDS…" else "RUN 10-GUARD TAMPER VERIFICATION")
            }
        }
    }
}

@Composable
private fun MiniStatBox(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = ObsidianBlack.copy(alpha = 0.72f),
        border = BorderStroke(1.dp, HairlineBorder)
    ) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp)) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium.copy(
                    fontFamily = JetBrainsMonoFontFamily,
                    fontWeight = FontWeight.Bold
                ),
                color = accent,
                maxLines = 1
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = CoolSlate,
                maxLines = 1
            )
        }
    }
}

@Composable
fun TamperVerificationDialog(
    report: TamperVerificationReport,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = {
            Icon(
                imageVector = if (report.isOverallIntact) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                contentDescription = null,
                tint = if (report.isOverallIntact) EmeraldVerified else CrimsonAlert,
                modifier = Modifier.size(30.dp)
            )
        },
        title = {
            Text(
                text = if (report.isOverallIntact) "10-Guard Verification Passed" else "Tamper Alert Detected",
                color = if (report.isOverallIntact) EmeraldVerified else CrimsonAlert
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 380.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = report.summaryMessage,
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color.White
                )
                Text(
                    text = "Build ID: ${report.buildId}",
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = ElectricIris
                )
                Spacer(Modifier.height(4.dp))
                report.guards.forEach { guard ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(ObsidianBlack.copy(alpha = 0.7f))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = guard.name,
                                style = MaterialTheme.typography.labelLarge,
                                color = Color.White,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(Modifier.width(6.dp))
                            GuardStatusBadge(guard.status)
                        }
                        Text(
                            text = guard.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = CoolSlate
                        )
                        Text(
                            text = "exp: ${guard.expected} • live: ${guard.actual}",
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = CoolSlate
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onDismiss,
                colors = ButtonDefaults.buttonColors(containerColor = DeepViolet),
                modifier = Modifier.testTag("dismiss_tamper_dialog_button")
            ) {
                Text("Close")
            }
        }
    )
}

@Composable
fun IntegrityLockOverlayDialog(
    lockState: IntegrityLockState,
    safeCloseEnabled: Boolean,
    onViewReports: () -> Unit,
    onUnlockSafeMode: () -> Unit,
    onCloseSafely: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onUnlockSafeMode,
        icon = {
            Icon(
                imageVector = Icons.Filled.Warning,
                contentDescription = "Integrity verification failed",
                tint = CrimsonAlert,
                modifier = Modifier.size(32.dp)
            )
        },
        title = {
            Text(
                text = "Integrity Check Failed — Safe Lock Active",
                color = CrimsonAlert
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 320.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = lockState.summaryMessage.ifBlank {
                        "Tampering or unexpected modifications were detected. Protected operations are paused without deleting original APKs or user data."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color.White
                )
                if (lockState.appName.isNotBlank() || lockState.buildId.isNotBlank()) {
                    Text(
                        text = "Target: ${lockState.appName.ifBlank { "APK" }} • Build ID: ${lockState.buildId}",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = ElectricIris
                    )
                }
                if (lockState.failedGuards.isNotEmpty()) {
                    Spacer(Modifier.height(2.dp))
                    Text("Failed Guards:", style = MaterialTheme.typography.labelLarge, color = AmberWarning)
                    lockState.failedGuards.forEach { guardName ->
                        Text(
                            text = "• $guardName",
                            style = MaterialTheme.typography.bodySmall,
                            color = CoolSlate
                        )
                    }
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Non-destructive response: this event was recorded locally in Security Reports. No original APKs or stored data were removed.",
                    style = MaterialTheme.typography.labelSmall,
                    color = CoolSlate
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onViewReports,
                colors = ButtonDefaults.buttonColors(containerColor = DeepViolet),
                modifier = Modifier.testTag("integrity_lock_view_reports_button")
            ) {
                Text("View Report")
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (safeCloseEnabled) {
                    OutlinedButton(
                        onClick = onCloseSafely,
                        border = BorderStroke(1.dp, CrimsonAlert.copy(alpha = 0.7f)),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = CrimsonAlert),
                        modifier = Modifier.testTag("integrity_lock_close_app_button")
                    ) {
                        Text("Close App")
                    }
                }
                OutlinedButton(
                    onClick = onUnlockSafeMode,
                    modifier = Modifier.testTag("integrity_lock_unlock_button")
                ) {
                    Text("Reset Lock")
                }
            }
        }
    )
}


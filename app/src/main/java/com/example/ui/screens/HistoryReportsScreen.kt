package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.InstallMobile
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.ProtectionRecordEntity
import com.example.data.SecurityEventEntity
import com.example.engine.CryptoUtils
import com.example.model.DefenseGuardResult
import com.example.ui.components.CyberCard
import com.example.ui.components.GuardStatusBadge
import com.example.ui.components.MonoValueRow
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.VaultEmptyState
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.CoolSlate
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.DeepViolet
import com.example.ui.theme.ElectricIris
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldVerified
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.ObsidianBlack
import com.example.ui.theme.VividVioletContainer

@Composable
fun ProtectionHistoryScreen(
    records: List<ProtectionRecordEntity>,
    isWideScreen: Boolean,
    onInstallApk: (String) -> Unit,
    onOpenFolder: (String?, String) -> Unit,
    onViewReport: (Long) -> Unit,
    onShareReport: (String, String) -> Unit,
    onDeleteRecord: (Long) -> Unit,
    onVerifyRecord: (ProtectionRecordEntity) -> Unit = {},
    onVerifyExternalRecord: ((ProtectionRecordEntity) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = if (isWideScreen) 24.dp else 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionHeader(
                title = "Protection History",
                subtitle = "${records.size} completed protection run(s) logged offline"
            )
        }

        if (records.isEmpty()) {
            item {
                VaultEmptyState(
                    title = "No Protection History Yet",
                    subtitle = "Every verified APK protection build, checksum, and export folder will be logged here."
                )
            }
        } else {
            items(records, key = { it.id }) { rec ->
                CyberCard(modifier = Modifier.testTag("history_card_${rec.id}")) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.Top
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = rec.outputApkName,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = Color.White,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                StatusPill(
                                    text = if (rec.verifiedPassed) "VERIFIED" else "FAILED",
                                    textColor = if (rec.verifiedPassed) EmeraldVerified else CrimsonAlert,
                                    backgroundColor = if (rec.verifiedPassed) EmeraldContainer else CrimsonContainer
                                )
                            }
                            Text(
                                text = "${rec.packageName} • ${rec.profileName}",
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = ElectricIris,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        IconButton(
                            onClick = { onDeleteRecord(rec.id) },
                            modifier = Modifier.testTag("delete_record_${rec.id}")
                        ) {
                            Icon(
                                Icons.Filled.DeleteOutline,
                                contentDescription = "Delete record",
                                tint = CrimsonAlert.copy(alpha = 0.85f)
                            )
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    MonoValueRow(
                        "Output Size",
                        "${CryptoUtils.formatBytes(rec.outputSizeBytes)} (orig ${CryptoUtils.formatBytes(rec.originalSizeBytes)})"
                    )
                    MonoValueRow(
                        "Schemes / Time",
                        "${listOfNotNull("V1".takeIf { rec.v1Verified }, "V2".takeIf { rec.v2Verified }, "V3".takeIf { rec.v3Verified }).joinToString("+")} • ${CryptoUtils.formatDuration(rec.durationMs)}"
                    )
                    MonoValueRow(
                        "Modules",
                        "${rec.appliedCount} applied • ${rec.skippedCount} skipped • ${rec.warningCount} warning(s)"
                    )
                    MonoValueRow("Date", CryptoUtils.formatTimestamp(rec.createdAtMillis))

                    if (rec.identityChanged) {
                        Spacer(Modifier.height(6.dp))
                        StatusPill(
                            text = "CERT CHANGED — NOT UPDATE-COMPATIBLE",
                            textColor = AmberWarning,
                            backgroundColor = AmberContainer
                        )
                    }

                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = { onInstallApk(rec.outputApkPath) },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = DeepViolet),
                            modifier = Modifier.height(48.dp)
                        ) {
                            Icon(Icons.Filled.InstallMobile, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Install")
                        }
                        OutlinedButton(
                            onClick = { onOpenFolder(rec.exportedFolderUri, rec.exportedFolderDisplay) },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.height(48.dp)
                        ) {
                            Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Folder")
                        }
                        OutlinedButton(
                            onClick = { onViewReport(rec.id) },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.height(48.dp)
                        ) {
                            Icon(Icons.Outlined.Description, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Report")
                        }
                        OutlinedButton(
                            onClick = { onVerifyRecord(rec) },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .height(48.dp)
                                .testTag("verify_record_${rec.id}")
                        ) {
                            Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = EmeraldVerified, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Verify")
                        }
                        if (onVerifyExternalRecord != null) {
                            OutlinedButton(
                                onClick = { onVerifyExternalRecord(rec) },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.height(48.dp)
                            ) {
                                Text("Check File")
                            }
                        }
                        OutlinedButton(
                            onClick = { onShareReport(rec.reportFilePath, rec.appName) },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.height(48.dp)
                        ) {
                            Icon(Icons.Filled.Share, contentDescription = "Share report", modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun SecurityReportsScreen(
    records: List<ProtectionRecordEntity>,
    selectedRecordId: Long?,
    isWideScreen: Boolean,
    onSelectRecord: (Long) -> Unit,
    onShareReport: (String, String) -> Unit,
    onCopiedNotice: () -> Unit,
    selfRuntimeGuards: List<DefenseGuardResult> = emptyList(),
    securityEvents: List<SecurityEventEntity> = emptyList(),
    onRefreshSelfIntegrity: () -> Unit = {},
    onDeleteSecurityEvent: (Long) -> Unit = {},
    onClearSecurityEvents: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val clipboard = LocalClipboardManager.current
    val activeRecord = records.firstOrNull { it.id == selectedRecordId } ?: records.firstOrNull()

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = if (isWideScreen) 24.dp else 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            SectionHeader(
                title = "Security Reports",
                subtitle = "Defense reports, live self-integrity & tamper event log"
            )
        }

        if (selfRuntimeGuards.isNotEmpty()) {
            item {
                CyberCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Live Self-Runtime Integrity",
                                style = MaterialTheme.typography.titleMedium,
                                color = Color.White
                            )
                            Text(
                                text = "Non-destructive runtime diagnostics for this app",
                                style = MaterialTheme.typography.bodySmall,
                                color = CoolSlate
                            )
                        }
                        IconButton(
                            onClick = onRefreshSelfIntegrity,
                            modifier = Modifier.testTag("refresh_self_integrity_button")
                        ) {
                            Icon(Icons.Outlined.Refresh, contentDescription = "Refresh integrity", tint = ElectricIris)
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        selfRuntimeGuards.forEach { guard ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(ObsidianBlack.copy(alpha = 0.6f))
                                    .padding(10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(guard.name, style = MaterialTheme.typography.titleSmall, color = Color.White)
                                    Text(guard.actual, style = MaterialTheme.typography.bodySmall, color = CoolSlate)
                                }
                                Spacer(Modifier.width(8.dp))
                                GuardStatusBadge(guard.status)
                            }
                        }
                    }
                }
            }
        }

        item {
            CyberCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Security Events (${securityEvents.size})",
                            style = MaterialTheme.typography.titleMedium,
                            color = Color.White
                        )
                        Text(
                            text = "Tamper alerts recorded during 10-Guard verification",
                            style = MaterialTheme.typography.bodySmall,
                            color = CoolSlate
                        )
                    }
                    if (securityEvents.isNotEmpty()) {
                        OutlinedButton(
                            onClick = onClearSecurityEvents,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.height(48.dp)
                        ) {
                            Text("Clear")
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                if (securityEvents.isEmpty()) {
                    Text(
                        text = "No tamper events recorded. Run Verify on any protected APK build to check all 10 guards.",
                        style = MaterialTheme.typography.bodySmall,
                        color = CoolSlate
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        securityEvents.forEach { ev ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(CrimsonContainer.copy(alpha = 0.4f))
                                    .padding(10.dp),
                                verticalAlignment = Alignment.Top,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "${ev.appName} • ${ev.severity}",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = CrimsonAlert
                                    )
                                    Text(ev.failedGuards, style = MaterialTheme.typography.bodySmall, color = Color.White)
                                    Text(
                                        text = "${ev.buildId} • ${CryptoUtils.formatTimestamp(ev.createdAtMillis)}",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                        color = CoolSlate
                                    )
                                }
                                IconButton(onClick = { onDeleteSecurityEvent(ev.id) }) {
                                    Icon(Icons.Filled.DeleteOutline, contentDescription = "Delete event", tint = CrimsonAlert)
                                }
                            }
                        }
                    }
                }
            }
        }

        if (activeRecord == null) {
            item {
                VaultEmptyState(
                    title = "No Security Reports Available",
                    subtitle = "Complete an APK protection run to generate a verifiable Protection_Report.txt archive."
                )
            }
        } else {
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    records.forEach { rec ->
                        FilterChip(
                            selected = rec.id == activeRecord.id,
                            onClick = { onSelectRecord(rec.id) },
                            label = { Text(rec.appName) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = VividVioletContainer,
                                selectedLabelColor = Color.White
                            ),
                            modifier = Modifier.height(48.dp)
                        )
                    }
                }
            }

            item {
                CyberCard(highlightBorder = true) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${activeRecord.appName} — Protection_Report.txt",
                                style = MaterialTheme.typography.titleMedium,
                                color = Color.White
                            )
                            Text(
                                text = "${activeRecord.profileName} • ${CryptoUtils.formatTimestamp(activeRecord.createdAtMillis)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = CoolSlate
                            )
                        }
                        Row {
                            IconButton(
                                onClick = {
                                    clipboard.setText(AnnotatedString(activeRecord.reportText))
                                    onCopiedNotice()
                                },
                                modifier = Modifier.testTag("copy_report_button")
                            ) {
                                Icon(Icons.Filled.ContentCopy, contentDescription = "Copy report text", tint = ElectricIris)
                            }
                            IconButton(
                                onClick = { onShareReport(activeRecord.reportFilePath, activeRecord.appName) },
                                modifier = Modifier.testTag("share_report_button")
                            ) {
                                Icon(Icons.Filled.Share, contentDescription = "Share report file", tint = ElectricIris)
                            }
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(ObsidianBlack)
                            .horizontalScroll(rememberScrollState())
                            .padding(14.dp)
                    ) {
                        Text(
                            text = activeRecord.reportText,
                            style = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = JetBrainsMonoFontFamily,
                                color = Color(0xFFE2E8F0)
                            )
                        )
                    }
                }
            }
        }
    }
}

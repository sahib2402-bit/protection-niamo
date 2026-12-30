package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalInspectionMode
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import coil.compose.AsyncImage
import com.example.R
import com.example.data.ProjectEntity
import com.example.data.ProtectionRecordEntity
import com.example.engine.CryptoUtils
import com.example.model.AppSettingsState
import com.example.model.DefenseGuardResult
import com.example.model.GuardStatus
import com.example.model.KeystoreProfile
import com.example.model.NavDestination
import com.example.ui.components.CyberCard
import com.example.ui.components.InfoBanner
import com.example.ui.components.MetricTile
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.CoolSlate
import com.example.ui.theme.CyanAccent
import com.example.ui.theme.DeepViolet
import com.example.ui.theme.ElectricIris
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldVerified
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.ObsidianBlack
import com.example.ui.theme.VividVioletContainer

@Composable
fun HomeScreen(
    projects: List<ProjectEntity>,
    records: List<ProtectionRecordEntity>,
    settings: AppSettingsState,
    activeKeystore: KeystoreProfile?,
    isWideScreen: Boolean,
    onSelectApkClick: () -> Unit,
    onInstalledAppsClick: () -> Unit,
    onNavigate: (NavDestination) -> Unit,
    onOpenProject: (ProjectEntity) -> Unit,
    onOpenReport: (Long) -> Unit,
    selfRuntimeGuards: List<DefenseGuardResult> = emptyList(),
    modifier: Modifier = Modifier
) {
    val previewPainter = if (LocalInspectionMode.current) {
        painterResource(R.drawable.img_shield_hero)
    } else null

    val verifiedCount = records.count { it.verifiedPassed }
    val avgScore = if (projects.isNotEmpty()) projects.map { it.securityScore }.average().toInt() else 0

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = if (isWideScreen) 24.dp else 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        // Hero Banner with real generated artwork
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                border = BorderStroke(
                    1.dp,
                    Brush.linearGradient(listOf(DeepViolet.copy(alpha = 0.7f), HairlineBorder))
                ),
                color = ObsidianBlack
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(if (isWideScreen) 256.dp else 290.dp)
                ) {
                    AsyncImage(
                        model = R.drawable.img_shield_hero,
                        contentDescription = "N Ultimate Protection Maker security shield banner",
                        placeholder = previewPainter,
                        error = previewPainter,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize()
                    )
                    // Dark gradient scrim on left side for crisp readable typography
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(
                                Brush.horizontalGradient(
                                    0f to ObsidianBlack.copy(alpha = 0.94f),
                                    0.58f to ObsidianBlack.copy(alpha = 0.78f),
                                    1f to ObsidianBlack.copy(alpha = 0.25f)
                                )
                            )
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(if (isWideScreen) 28.dp else 20.dp),
                        verticalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            StatusPill(
                                text = "OFFLINE ENGINE READY",
                                textColor = EmeraldVerified,
                                backgroundColor = EmeraldContainer.copy(alpha = 0.85f),
                                dotColor = EmeraldVerified
                            )
                            Text(
                                text = "N Ultimate\nProtection Maker",
                                style = if (isWideScreen) MaterialTheme.typography.displaySmall else MaterialTheme.typography.headlineLarge,
                                color = Color.White
                            )
                            Text(
                                text = "Analyze APK structure, verify DEX & native ELF integrity, sign with real V1/V2/V3 schemes, and export locally.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = CoolSlate,
                                modifier = Modifier.fillMaxWidth(if (isWideScreen) 0.62f else 0.96f)
                            )
                        }

                        // Primary Two Import Options
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Button(
                                onClick = onSelectApkClick,
                                shape = RoundedCornerShape(14.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = DeepViolet,
                                    contentColor = Color.White
                                ),
                                contentPadding = PaddingValues(horizontal = 18.dp, vertical = 14.dp),
                                modifier = Modifier
                                    .then(if (!isWideScreen) Modifier.weight(1f) else Modifier)
                                    .height(50.dp)
                                    .testTag("home_select_apk_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.FolderOpen,
                                    contentDescription = null,
                                    modifier = Modifier.size(19.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "SELECT APK FILE",
                                    style = MaterialTheme.typography.labelLarge,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            OutlinedButton(
                                onClick = onInstalledAppsClick,
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, ElectricIris.copy(alpha = 0.7f)),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = VividVioletContainer.copy(alpha = 0.55f),
                                    contentColor = Color.White
                                ),
                                contentPadding = PaddingValues(horizontal = 18.dp, vertical = 14.dp),
                                modifier = Modifier
                                    .then(if (!isWideScreen) Modifier.weight(1f) else Modifier)
                                    .height(50.dp)
                                    .testTag("home_installed_apps_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Apps,
                                    contentDescription = null,
                                    modifier = Modifier.size(19.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "INSTALLED APPS",
                                    style = MaterialTheme.typography.labelLarge,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        }

        // Metrics Grid (4 across on tablet, 2x2 on compact)
        item {
            if (isWideScreen) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    MetricTile(
                        label = "Saved Projects",
                        value = projects.size.toString(),
                        subtitle = "Local offline vault",
                        icon = Icons.Outlined.Storage,
                        accent = ElectricIris,
                        modifier = Modifier.weight(1f)
                    )
                    MetricTile(
                        label = "Verified Builds",
                        value = verifiedCount.toString(),
                        subtitle = "${records.size} total run(s)",
                        icon = Icons.Filled.VerifiedUser,
                        accent = EmeraldVerified,
                        modifier = Modifier.weight(1f)
                    )
                    MetricTile(
                        label = "Avg Posture",
                        value = if (projects.isEmpty()) "—" else "$avgScore/100",
                        subtitle = "Static analysis score",
                        icon = Icons.Outlined.Security,
                        accent = CyanAccent,
                        modifier = Modifier.weight(1f)
                    )
                    MetricTile(
                        label = "Active Profile",
                        value = settings.defaultProfile.displayName,
                        subtitle = settings.processingMode.label,
                        icon = Icons.Outlined.Memory,
                        accent = DeepViolet,
                        modifier = Modifier.weight(1f)
                    )
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        MetricTile(
                            label = "Projects",
                            value = projects.size.toString(),
                            subtitle = "Local vault",
                            icon = Icons.Outlined.Storage,
                            accent = ElectricIris,
                            modifier = Modifier.weight(1f)
                        )
                        MetricTile(
                            label = "Verified Builds",
                            value = verifiedCount.toString(),
                            subtitle = "${records.size} total",
                            icon = Icons.Filled.VerifiedUser,
                            accent = EmeraldVerified,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        MetricTile(
                            label = "Avg Score",
                            value = if (projects.isEmpty()) "—" else "$avgScore/100",
                            subtitle = "Security posture",
                            icon = Icons.Outlined.Security,
                            accent = CyanAccent,
                            modifier = Modifier.weight(1f)
                        )
                        MetricTile(
                            label = "Profile",
                            value = settings.defaultProfile.displayName,
                            subtitle = "V1/V2/V3 active",
                            icon = Icons.Outlined.Memory,
                            accent = DeepViolet,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        // Signing Vault Status + Output Folder summary
        item {
            CyberCard(highlightBorder = true) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(13.dp))
                            .background(VividVioletContainer),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Key,
                            contentDescription = null,
                            tint = ElectricIris,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = activeKeystore?.displayName ?: "Initializing Local RSA-2048 Keystore…",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = activeKeystore?.let {
                                "SHA-256: ${CryptoUtils.shortFingerprint(it.certSha256)} • Exp ${it.validUntil}"
                            } ?: "Generated completely offline inside private app vault",
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = CoolSlate,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    OutlinedButton(
                        onClick = { onNavigate(NavDestination.SETTINGS) },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .height(48.dp)
                            .testTag("home_manage_keystore_button")
                    ) {
                        Text("Manage")
                    }
                }
                if (selfRuntimeGuards.isNotEmpty()) {
                    val hasTamper = selfRuntimeGuards.any { it.status == GuardStatus.TAMPERED }
                    val hasWarn = selfRuntimeGuards.any { it.status == GuardStatus.WARNING }
                    val okCount = selfRuntimeGuards.count { it.status == GuardStatus.VERIFIED }
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        StatusPill(
                            text = if (hasTamper) "RUNTIME ALERT" else if (hasWarn) "RUNTIME ADVISORY ($okCount/${selfRuntimeGuards.size})" else "RUNTIME GUARDS OK ($okCount/${selfRuntimeGuards.size})",
                            textColor = if (hasTamper) Color(0xFFEF4444) else if (hasWarn) Color(0xFFF59E0B) else EmeraldVerified,
                            backgroundColor = if (hasTamper) Color(0xFF361216) else if (hasWarn) Color(0xFF33260F) else EmeraldContainer,
                            dotColor = if (hasTamper) Color(0xFFEF4444) else if (hasWarn) Color(0xFFF59E0B) else EmeraldVerified
                        )
                        StatusPill(
                            text = "10-GUARD DEFENSE v2",
                            textColor = ElectricIris,
                            backgroundColor = VividVioletContainer.copy(alpha = 0.5f)
                        )
                    }
                }
            }
        }

        // Recent Activity & Reports Split Row on tablet
        item {
            if (isWideScreen) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    RecentProjectsCard(
                        projects = projects.take(4),
                        onViewAll = { onNavigate(NavDestination.PROJECTS) },
                        onOpenProject = onOpenProject,
                        modifier = Modifier.weight(1f)
                    )
                    RecentBuildsCard(
                        records = records.take(4),
                        onViewAll = { onNavigate(NavDestination.HISTORY) },
                        onOpenReport = onOpenReport,
                        modifier = Modifier.weight(1f)
                    )
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    RecentProjectsCard(
                        projects = projects.take(3),
                        onViewAll = { onNavigate(NavDestination.PROJECTS) },
                        onOpenProject = onOpenProject
                    )
                    RecentBuildsCard(
                        records = records.take(3),
                        onViewAll = { onNavigate(NavDestination.HISTORY) },
                        onOpenReport = onOpenReport
                    )
                }
            }
        }

        item {
            InfoBanner(
                text = "100% Offline Architecture • Zero Firebase, zero cloud servers, zero internet dependency. Use only on APKs you own or are authorized to analyze and re-sign.",
                accent = ElectricIris,
                icon = Icons.Filled.Shield
            )
        }
    }
}

@Composable
private fun RecentProjectsCard(
    projects: List<ProjectEntity>,
    onViewAll: () -> Unit,
    onOpenProject: (ProjectEntity) -> Unit,
    modifier: Modifier = Modifier
) {
    CyberCard(modifier = modifier) {
        SectionHeader(
            title = "Recent Projects",
            subtitle = "Imported APKs ready for analysis",
            trailing = {
                Surface(
                    onClick = onViewAll,
                    shape = RoundedCornerShape(10.dp),
                    color = VividVioletContainer.copy(alpha = 0.6f),
                    modifier = Modifier.height(48.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("All", style = MaterialTheme.typography.labelMedium, color = ElectricIris)
                        Spacer(Modifier.width(4.dp))
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowForward,
                            contentDescription = "View all projects",
                            tint = ElectricIris,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        )
        Spacer(Modifier.height(12.dp))
        if (projects.isEmpty()) {
            Text(
                text = "No APKs imported yet. Tap SELECT APK FILE or INSTALLED APPS above to run your first analysis.",
                style = MaterialTheme.typography.bodySmall,
                color = CoolSlate
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                projects.forEach { project ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(ObsidianBlack.copy(alpha = 0.55f))
                            .clickable { onOpenProject(project) }
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            Icons.Filled.Shield,
                            contentDescription = null,
                            tint = ElectricIris,
                            modifier = Modifier.size(20.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = project.appName,
                                style = MaterialTheme.typography.titleSmall,
                                color = Color.White,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${project.packageName} • ${CryptoUtils.formatBytes(project.fileSizeBytes)}",
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = CoolSlate,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        StatusPill(
                            text = "${project.securityScore}",
                            textColor = if (project.securityScore >= 75) EmeraldVerified else ElectricIris,
                            backgroundColor = if (project.securityScore >= 75) EmeraldContainer else VividVioletContainer
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun RecentBuildsCard(
    records: List<ProtectionRecordEntity>,
    onViewAll: () -> Unit,
    onOpenReport: (Long) -> Unit,
    modifier: Modifier = Modifier
) {
    CyberCard(modifier = modifier) {
        SectionHeader(
            title = "Recent Protections",
            subtitle = "Signed & verified APK exports",
            trailing = {
                Surface(
                    onClick = onViewAll,
                    shape = RoundedCornerShape(10.dp),
                    color = VividVioletContainer.copy(alpha = 0.6f),
                    modifier = Modifier.height(48.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("History", style = MaterialTheme.typography.labelMedium, color = ElectricIris)
                        Spacer(Modifier.width(4.dp))
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowForward,
                            contentDescription = "View protection history",
                            tint = ElectricIris,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        )
        Spacer(Modifier.height(12.dp))
        if (records.isEmpty()) {
            Text(
                text = "Completed builds and generated Protection_Report.txt files will appear here automatically.",
                style = MaterialTheme.typography.bodySmall,
                color = CoolSlate
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                records.forEach { rec ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(ObsidianBlack.copy(alpha = 0.55f))
                            .clickable { onOpenReport(rec.id) }
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            Icons.Outlined.Assessment,
                            contentDescription = null,
                            tint = if (rec.verifiedPassed) EmeraldVerified else CoolSlate,
                            modifier = Modifier.size(20.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = rec.outputApkName,
                                style = MaterialTheme.typography.titleSmall,
                                color = Color.White,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${rec.profileName} • ${CryptoUtils.formatDuration(rec.durationMs)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = CoolSlate,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        StatusPill(
                            text = if (rec.verifiedPassed) "VERIFIED" else "FAILED",
                            textColor = if (rec.verifiedPassed) EmeraldVerified else Color(0xFFEF4444),
                            backgroundColor = if (rec.verifiedPassed) EmeraldContainer else Color(0xFF361216)
                        )
                    }
                }
            }
        }
    }
}

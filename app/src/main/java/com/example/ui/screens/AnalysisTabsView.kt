package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.engine.CryptoUtils
import com.example.model.ApkAnalysisReport
import com.example.ui.components.CyberCard
import com.example.ui.components.MonoValueRow
import com.example.ui.components.SeverityPill
import com.example.ui.components.StatusPill
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberWarning
import com.example.ui.theme.CoolSlate
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.ElectricIris
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldVerified
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.ObsidianBlack
import com.example.ui.theme.VividVioletContainer

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AnalysisOverviewTab(analysis: ApkAnalysisReport) {
    CyberCard {
        Text("Package & Structure", style = MaterialTheme.typography.titleMedium, color = Color.White)
        Spacer(Modifier.height(8.dp))
        MonoValueRow("App Name", analysis.appName)
        MonoValueRow("Package", analysis.packageName, valueColor = ElectricIris)
        MonoValueRow("Version", "${analysis.versionName} (${analysis.versionCode})")
        MonoValueRow("SDK Targets", "minSdk ${analysis.minSdk}  •  targetSdk ${analysis.targetSdk}")
        MonoValueRow("Archive Size", CryptoUtils.formatBytes(analysis.fileSizeBytes))
        MonoValueRow("Total ZIP Entries", analysis.totalZipEntries.toString())
        MonoValueRow("APK SHA-256", CryptoUtils.shortFingerprint(analysis.apkSha256))
        MonoValueRow("Manifest Flags", buildString {
            append(if (analysis.isDebuggable) "debuggable=true " else "debuggable=false ")
            append(if (analysis.allowBackup) "• backup=true" else "• backup=false")
            if (analysis.usesCleartextTraffic) append(" • cleartext=true")
        })
        MonoValueRow(
            "Components",
            "${analysis.activitiesCount} Act • ${analysis.servicesCount} Srv • ${analysis.receiversCount} Rcv • ${analysis.providersCount} Prv (${analysis.exportedComponentsCount} exported)"
        )
        HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp), color = HairlineBorder)
        Text("Permissions (${analysis.permissions.size})", style = MaterialTheme.typography.titleSmall, color = CoolSlate)
        Spacer(Modifier.height(6.dp))
        if (analysis.permissions.isEmpty()) {
            Text("No permissions declared.", style = MaterialTheme.typography.bodySmall, color = CoolSlate)
        } else {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                analysis.permissions.take(24).forEach { perm ->
                    StatusPill(
                        text = perm.substringAfterLast('.'),
                        textColor = CoolSlate,
                        backgroundColor = VividVioletContainer.copy(alpha = 0.45f)
                    )
                }
                if (analysis.permissions.size > 24) {
                    StatusPill(
                        text = "+${analysis.permissions.size - 24} more",
                        textColor = ElectricIris,
                        backgroundColor = VividVioletContainer
                    )
                }
            }
        }
    }
}

@Composable
fun AnalysisDexTab(analysis: ApkAnalysisReport) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        CyberCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (analysis.isMultiDex) "Multi-DEX Archive (${analysis.dexFiles.size} files)"
                    else "DEX Inventory (${analysis.dexFiles.size} file)",
                    style = MaterialTheme.typography.titleMedium,
                    color = Color.White
                )
                StatusPill(
                    text = "${analysis.sensitiveStringsTotal} audit hit(s)",
                    textColor = if (analysis.sensitiveStringsTotal > 0) AmberWarning else EmeraldVerified,
                    backgroundColor = if (analysis.sensitiveStringsTotal > 0) AmberContainer else EmeraldContainer
                )
            }
            if (analysis.dexFiles.isEmpty()) {
                Spacer(Modifier.height(8.dp))
                Text("No classes*.dex entries detected in this archive.", style = MaterialTheme.typography.bodySmall, color = CoolSlate)
            }
        }

        analysis.dexFiles.forEach { dex ->
            CyberCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = dex.entryName,
                        style = MaterialTheme.typography.titleMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = ElectricIris
                    )
                    StatusPill(
                        text = if (dex.isHeaderValid) "DEX v${dex.dexVersion}" else "INVALID",
                        textColor = if (dex.isHeaderValid) EmeraldVerified else CrimsonAlert,
                        backgroundColor = if (dex.isHeaderValid) EmeraldContainer else CrimsonContainer
                    )
                }
                Spacer(Modifier.height(6.dp))
                MonoValueRow("Size", "${CryptoUtils.formatBytes(dex.uncompressedSize)} (zip: ${CryptoUtils.formatBytes(dex.compressedSize)})")
                MonoValueRow("SHA-256", CryptoUtils.shortFingerprint(dex.sha256))
                MonoValueRow("CRC32 / Adler", "${dex.crc32Hex} / ${dex.headerChecksumHex}")
                MonoValueRow("Classes / Methods", "${dex.classDefsCount} classes • ${dex.methodIdsCount} methods • ${dex.stringIdsCount} strings")
                if (dex.sampleFindings.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text("Sample String Audit Hits:", style = MaterialTheme.typography.labelMedium, color = AmberWarning)
                    Spacer(Modifier.height(4.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(ObsidianBlack.copy(alpha = 0.65f))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        dex.sampleFindings.forEach { hit ->
                            Text(
                                text = "• $hit",
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = CoolSlate
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun AnalysisResourcesTab(analysis: ApkAnalysisReport) {
    CyberCard {
        Text("Resources & Assets Inspection", style = MaterialTheme.typography.titleMedium, color = Color.White)
        Spacer(Modifier.height(8.dp))
        MonoValueRow(
            "resources.arsc",
            if (analysis.hasResourcesArsc) "Present" else "Missing",
            valueColor = if (analysis.hasResourcesArsc) EmeraldVerified else AmberWarning
        )
        MonoValueRow("res/ Entries", "${analysis.resourceFileCount} file(s)")
        MonoValueRow("Total Resource Size", CryptoUtils.formatBytes(analysis.resourceTotalBytes))
        MonoValueRow("assets/ Entries", "${analysis.assetFileCount} file(s)")
        MonoValueRow("Total Asset Size", CryptoUtils.formatBytes(analysis.assetTotalBytes))
        if (analysis.executableAssetWarnings.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Text("Embedded Executable/Archive Assets", style = MaterialTheme.typography.labelMedium, color = AmberWarning)
            Spacer(Modifier.height(4.dp))
            analysis.executableAssetWarnings.forEach { path ->
                Text(
                    text = "• $path",
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = AmberWarning
                )
            }
        } else {
            Spacer(Modifier.height(8.dp))
            Text(
                text = "No unexpected executable binaries (.dex, .jar, .apk, .so) detected inside assets/.",
                style = MaterialTheme.typography.bodySmall,
                color = EmeraldVerified
            )
        }
    }
}

@Composable
fun AnalysisNativeTab(analysis: ApkAnalysisReport) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        CyberCard {
            Text("ABI Compatibility Matrix", style = MaterialTheme.typography.titleMedium, color = Color.White)
            Spacer(Modifier.height(8.dp))
            MonoValueRow("Device ABIs", analysis.deviceAbis.joinToString(", "))
            MonoValueRow(
                "APK ABIs",
                if (analysis.detectedAbis.isEmpty()) "None (Pure managed DEX)" else analysis.detectedAbis.joinToString(", ")
            )
            MonoValueRow(
                "Compatibility",
                if (analysis.supportsCurrentDeviceAbi) "Compatible with this device" else "ABI mismatch detected",
                valueColor = if (analysis.supportsCurrentDeviceAbi) EmeraldVerified else CrimsonAlert
            )
        }

        if (analysis.nativeLibs.isNotEmpty()) {
            CyberCard {
                Text("Native ELF Libraries (${analysis.nativeLibs.size})", style = MaterialTheme.typography.titleMedium, color = Color.White)
                Spacer(Modifier.height(8.dp))
                analysis.nativeLibs.take(25).forEach { lib ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${lib.abi}/${lib.fileName}",
                                style = MaterialTheme.typography.bodySmall.copy(
                                    fontFamily = JetBrainsMonoFontFamily,
                                    fontWeight = FontWeight.Medium
                                ),
                                color = Color.White
                            )
                            Text(
                                text = "${CryptoUtils.formatBytes(lib.uncompressedSize)} • ELF ${lib.elfBits}-bit • ${CryptoUtils.shortFingerprint(lib.sha256)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = CoolSlate
                            )
                        }
                        StatusPill(
                            text = if (lib.isElfValid && lib.matchesAbiWidth) "ELF OK" else "CHECK",
                            textColor = if (lib.isElfValid && lib.matchesAbiWidth) EmeraldVerified else AmberWarning,
                            backgroundColor = if (lib.isElfValid && lib.matchesAbiWidth) EmeraldContainer else AmberContainer
                        )
                    }
                    HorizontalDivider(color = HairlineBorder.copy(alpha = 0.5f))
                }
                if (analysis.nativeLibs.size > 25) {
                    Spacer(Modifier.height(6.dp))
                    Text("+${analysis.nativeLibs.size - 25} more native libraries hashed in full report.", style = MaterialTheme.typography.bodySmall, color = CoolSlate)
                }
            }
        }
    }
}

@Composable
fun AnalysisSignaturesTab(analysis: ApkAnalysisReport) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        CyberCard {
            Text("Detected Signature Schemes", style = MaterialTheme.typography.titleMedium, color = Color.White)
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SchemeChip("V1 JAR", analysis.hasV1Signature)
                SchemeChip("V2 Block", analysis.hasV2Signature)
                SchemeChip("V3 Block", analysis.hasV3Signature)
                SchemeChip("V3.1", analysis.hasV31Signature)
            }
        }

        if (analysis.certificates.isEmpty()) {
            CyberCard {
                Text("No X.509 signing certificate could be extracted (APK may be unsigned).", style = MaterialTheme.typography.bodySmall, color = AmberWarning)
            }
        } else {
            analysis.certificates.forEachIndexed { idx, cert ->
                CyberCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Certificate #${idx + 1}", style = MaterialTheme.typography.titleMedium, color = Color.White)
                        if (cert.isDebugCert) {
                            StatusPill("DEBUG KEY", AmberWarning, AmberContainer)
                        } else if (cert.isExpired) {
                            StatusPill("EXPIRED", CrimsonAlert, CrimsonContainer)
                        } else {
                            StatusPill("VALID", EmeraldVerified, EmeraldContainer)
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    MonoValueRow("Subject", cert.subject)
                    MonoValueRow("Issuer", cert.issuer)
                    MonoValueRow("Algorithm", cert.algorithm)
                    MonoValueRow("Validity", "${cert.validFrom} → ${cert.validTo}")
                    MonoValueRow("Serial", cert.serialHex)
                    MonoValueRow("SHA-256", cert.sha256, valueColor = ElectricIris)
                    MonoValueRow("SHA-1", cert.sha1)
                }
            }
        }
    }
}

@Composable
private fun SchemeChip(label: String, active: Boolean) {
    StatusPill(
        text = if (active) "$label ✓" else "$label —",
        textColor = if (active) EmeraldVerified else CoolSlate,
        backgroundColor = if (active) EmeraldContainer else ObsidianBlack
    )
}

@Composable
fun AnalysisFindingsTab(analysis: ApkAnalysisReport) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        analysis.findings.forEach { finding ->
            CyberCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = finding.title,
                        style = MaterialTheme.typography.titleMedium,
                        color = Color.White,
                        modifier = Modifier.weight(1f)
                    )
                    SeverityPill(finding.severity)
                }
                Spacer(Modifier.height(6.dp))
                Text(finding.detail, style = MaterialTheme.typography.bodySmall, color = CoolSlate)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Recommendation: ${finding.recommendation}",
                    style = MaterialTheme.typography.bodySmall,
                    color = ElectricIris
                )
            }
        }
    }
}

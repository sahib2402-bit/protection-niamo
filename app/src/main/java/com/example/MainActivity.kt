package com.example

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.NavigationDrawerItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.model.NavDestination
import com.example.ui.MainViewModel
import com.example.ui.components.IntegrityLockOverlayDialog
import com.example.ui.components.TamperVerificationDialog
import com.example.ui.screens.HomeScreen
import com.example.ui.screens.InstalledAppsScreen
import com.example.ui.screens.ProjectsScreen
import com.example.ui.screens.ProtectionHistoryScreen
import com.example.ui.screens.ProtectionScreen
import com.example.ui.screens.SecurityReportsScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.theme.CarbonSurface
import com.example.ui.theme.CoolSlate
import com.example.ui.theme.CrimsonAlert
import com.example.ui.theme.DeepViolet
import com.example.ui.theme.ElectricIris
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.NProtectionTheme
import com.example.ui.theme.ObsidianBlack
import com.example.ui.theme.VividVioletContainer
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            NProtectionTheme {
                NProtectionAppShell()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NProtectionAppShell(viewModel: MainViewModel = viewModel()) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val drawerState = rememberDrawerState(DrawerValue.Closed)

    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val projects by viewModel.projects.collectAsStateWithLifecycle()
    val records by viewModel.records.collectAsStateWithLifecycle()
    val keystores by viewModel.keystores.collectAsStateWithLifecycle()
    val baselines by viewModel.baselines.collectAsStateWithLifecycle()
    val securityEvents by viewModel.securityEvents.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()

    var pendingKeystoreImportUri by remember { mutableStateOf<Uri?>(null) }

    // SAF APK File Picker with persisted read URI permission
    val apkPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            runCatching {
                context.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
            }
            viewModel.importApkUri(uri)
        }
    }

    // SAF Output Folder Picker with persisted R/W URI permission
    val outputFolderLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri != null) {
            runCatching {
                val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                context.contentResolver.takePersistableUriPermission(uri, flags)
            }
            viewModel.setOutputFolderUri(uri)
        }
    }

    // SAF Custom Keystore Picker (.jks / .p12 / .keystore / .pfx)
    val keystorePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            pendingKeystoreImportUri = uri
        }
    }

    // SAF External APK Picker for 10-Guard Tamper Verification against trusted Room baseline
    val verifyApkPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.verifyExternalApkUri(uri)
        } else {
            viewModel.clearPendingTamperBaseline()
        }
    }

    val openApkPicker = {
        apkPickerLauncher.launch(
            arrayOf("application/vnd.android.package-archive", "application/octet-stream", "*/*")
        )
    }

    LaunchedEffect(uiState.statusBannerMessage) {
        val msg = uiState.statusBannerMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearBanner()
        }
    }

    BackHandler(enabled = drawerState.isOpen || uiState.currentDestination != NavDestination.HOME) {
        if (drawerState.isOpen) {
            scope.launch { drawerState.close() }
        } else {
            viewModel.navigateBack()
        }
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(ObsidianBlack)
    ) {
        val isWideScreen = maxWidth >= 600.dp

        val mainContent: @Composable (Modifier) -> Unit = { contentMod ->
            AnimatedContent(
                targetState = uiState.currentDestination,
                transitionSpec = { fadeIn(tween(180)) togetherWith fadeOut(tween(140)) },
                label = "screen_transition",
                modifier = contentMod
            ) { destination ->
                when (destination) {
                    NavDestination.HOME -> HomeScreen(
                        projects = projects,
                        records = records,
                        settings = settings,
                        activeKeystore = uiState.activeKeystore,
                        isWideScreen = isWideScreen,
                        onSelectApkClick = openApkPicker,
                        onInstalledAppsClick = { viewModel.navigateTo(NavDestination.INSTALLED_APPS) },
                        onNavigate = viewModel::navigateTo,
                        onOpenProject = viewModel::openSavedProject,
                        onOpenReport = viewModel::viewReportForRecord,
                        selfRuntimeGuards = uiState.selfRuntimeGuards
                    )
                    NavDestination.PROJECTS -> ProjectsScreen(
                        projects = projects,
                        isWideScreen = isWideScreen,
                        onSelectApkClick = openApkPicker,
                        onOpenProject = viewModel::openSavedProject,
                        onDeleteProject = viewModel::deleteProject
                    )
                    NavDestination.PROTECTION -> ProtectionScreen(
                        isAnalyzing = uiState.isAnalyzing,
                        analysisStage = uiState.analysisStage,
                        analysisPercent = uiState.analysisPercent,
                        analysis = uiState.activeAnalysis,
                        selectedProfile = uiState.selectedProfile,
                        activeKeystore = uiState.activeKeystore,
                        progress = uiState.protectionProgress,
                        buildResult = uiState.latestBuildResult,
                        isWideScreen = isWideScreen,
                        onSelectApkClick = openApkPicker,
                        onInstalledAppsClick = { viewModel.navigateTo(NavDestination.INSTALLED_APPS) },
                        onSelectProfile = viewModel::selectProfile,
                        onStartProtection = viewModel::startProtection,
                        onBackToAnalysis = viewModel::clearActiveBuild,
                        onInstallApk = viewModel::installApk,
                        onOpenFolder = viewModel::openOutputFolder,
                        onShareReport = viewModel::shareReport,
                        onViewReport = viewModel::viewReportForRecord,
                        isVerifyingTamper = uiState.isVerifyingTamper,
                        onVerifyBuildIntegrity = viewModel::verifyLatestBuildIntegrity,
                        activeOptions = settings.protectionOptions,
                        onSelectPreset = viewModel::selectPreset,
                        onCustomizeOptions = { viewModel.navigateTo(NavDestination.SETTINGS) }
                    )
                    NavDestination.INSTALLED_APPS -> InstalledAppsScreen(
                        apps = uiState.installedApps,
                        isLoading = uiState.isLoadingInstalledApps,
                        installedAppsRepo = viewModel.installedAppsRepo,
                        isWideScreen = isWideScreen,
                        onRefresh = { viewModel.loadInstalledApps(forceRefresh = true) },
                        onSelectApp = viewModel::selectInstalledApp
                    )
                    NavDestination.HISTORY -> ProtectionHistoryScreen(
                        records = records,
                        isWideScreen = isWideScreen,
                        onInstallApk = viewModel::installApk,
                        onOpenFolder = viewModel::openOutputFolder,
                        onViewReport = viewModel::viewReportForRecord,
                        onShareReport = viewModel::shareReport,
                        onDeleteRecord = viewModel::deleteRecord,
                        onVerifyRecord = viewModel::verifySavedRecordIntegrity,
                        onVerifyExternalRecord = { rec ->
                            val match = baselines.firstOrNull { it.packageName == rec.packageName }
                            if (match != null) {
                                viewModel.prepareExternalTamperVerify(match.toModel())
                                verifyApkPickerLauncher.launch(
                                    arrayOf("application/vnd.android.package-archive", "application/octet-stream", "*/*")
                                )
                            } else {
                                scope.launch {
                                    snackbarHostState.showSnackbar("No trusted baseline for ${rec.appName}. Rebuild with v2 engine first.")
                                }
                            }
                        }
                    )
                    NavDestination.REPORTS -> SecurityReportsScreen(
                        records = records,
                        selectedRecordId = uiState.selectedReportRecordId,
                        isWideScreen = isWideScreen,
                        onSelectRecord = { viewModel.viewReportForRecord(it) },
                        onShareReport = viewModel::shareReport,
                        onCopiedNotice = {
                            scope.launch { snackbarHostState.showSnackbar("Report copied to clipboard.") }
                        },
                        selfRuntimeGuards = uiState.selfRuntimeGuards,
                        securityEvents = securityEvents,
                        onRefreshSelfIntegrity = viewModel::refreshSelfIntegrity,
                        onDeleteSecurityEvent = viewModel::deleteSecurityEvent,
                        onClearSecurityEvents = viewModel::clearSecurityEvents
                    )
                    NavDestination.SETTINGS -> SettingsScreen(
                        settings = settings,
                        keystores = keystores,
                        pendingKeystoreImportUri = pendingKeystoreImportUri,
                        isWideScreen = isWideScreen,
                        onPickOutputFolder = { outputFolderLauncher.launch(null) },
                        onResetOutputFolder = { viewModel.setOutputFolderUri(null) },
                        onUpdateSignSchemes = viewModel::updateSignSchemes,
                        onUpdateAlignPage = viewModel::updateAlignPage,
                        onUpdateAutoBackup = viewModel::updateAutoBackup,
                        onUpdateEmbedManifest = viewModel::updateEmbedManifest,
                        onUpdateProcessingMode = viewModel::updateProcessingMode,
                        onSelectKeystore = viewModel::setActiveKeystore,
                        onDeleteKeystore = viewModel::deleteCustomKeystore,
                        onGenerateKeystore = viewModel::generateCustomKeystore,
                        onTriggerImportKeystoreFile = { keystorePickerLauncher.launch(arrayOf("*/*")) },
                        onSubmitImportKeystore = { uri, name, alias, storePass, keyPass ->
                            pendingKeystoreImportUri = null
                            viewModel.importCustomKeystore(uri, name, alias, storePass, keyPass)
                        },
                        onCancelImportKeystore = { pendingKeystoreImportUri = null },
                        onClearCache = viewModel::clearTempCache,
                        onSelectPreset = viewModel::selectPreset,
                        onUpdateProtectionOptions = viewModel::updateProtectionOptions
                    )
                }
            }
        }

        if (isWideScreen) {
            // Tablet / Redmi Pad SE Canonical NavigationRail Layout (all 7 sections visible)
            Scaffold(
                containerColor = ObsidianBlack,
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(snackbarHostState) }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    NavigationRail(
                        containerColor = CarbonSurface,
                        contentColor = Color.White,
                        header = {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier.padding(top = 12.dp, bottom = 10.dp)
                            ) {
                                Image(
                                    painter = painterResource(R.drawable.ic_app_logo),
                                    contentDescription = "N Ultimate Protection Maker logo",
                                    modifier = Modifier
                                        .size(42.dp)
                                        .clip(RoundedCornerShape(12.dp))
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "N-PROT",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = ElectricIris
                                )
                            }
                        },
                        modifier = Modifier
                            .fillMaxHeight()
                            .verticalScroll(rememberScrollState())
                            .width(88.dp)
                    ) {
                        NavDestination.entries.forEach { dest ->
                            val selected = uiState.currentDestination == dest
                            NavigationRailItem(
                                selected = selected,
                                onClick = { viewModel.navigateTo(dest) },
                                icon = {
                                    Icon(
                                        imageVector = navIcon(dest, selected),
                                        contentDescription = dest.label
                                    )
                                },
                                label = {
                                    Text(
                                        text = dest.shortLabel,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = Color.White,
                                    selectedTextColor = ElectricIris,
                                    indicatorColor = VividVioletContainer,
                                    unselectedIconColor = CoolSlate,
                                    unselectedTextColor = CoolSlate
                                ),
                                modifier = Modifier.testTag("nav_${dest.name.lowercase()}")
                            )
                        }
                    }

                    Box(
                        modifier = Modifier
                            .fillMaxHeight()
                            .width(1.dp)
                            .background(HairlineBorder)
                    )

                    mainContent(Modifier.weight(1f).fillMaxHeight())
                }
            }
        } else {
            // Compact Phone Layout with ModalNavigationDrawer accessing all 7 destinations
            ModalNavigationDrawer(
                drawerState = drawerState,
                drawerContent = {
                    ModalDrawerSheet(
                        drawerContainerColor = CarbonSurface,
                        modifier = Modifier.width(292.dp)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxHeight()
                                .statusBarsPadding()
                                .navigationBarsPadding()
                                .padding(horizontal = 12.dp, vertical = 14.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 10.dp)
                            ) {
                                Image(
                                    painter = painterResource(R.drawable.ic_app_logo),
                                    contentDescription = "App Logo",
                                    modifier = Modifier
                                        .size(44.dp)
                                        .clip(RoundedCornerShape(12.dp))
                                )
                                Column {
                                    Text(
                                        text = "N Ultimate",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = Color.White
                                    )
                                    Text(
                                        text = "Protection Maker",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = ElectricIris
                                    )
                                }
                            }
                            HorizontalDivider(
                                color = HairlineBorder,
                                modifier = Modifier.padding(vertical = 8.dp)
                            )
                            NavDestination.entries.forEach { dest ->
                                val selected = uiState.currentDestination == dest
                                NavigationDrawerItem(
                                    label = { Text(dest.label) },
                                    selected = selected,
                                    onClick = {
                                        viewModel.navigateTo(dest)
                                        scope.launch { drawerState.close() }
                                    },
                                    icon = { Icon(navIcon(dest, selected), contentDescription = null) },
                                    colors = NavigationDrawerItemDefaults.colors(
                                        selectedContainerColor = VividVioletContainer,
                                        selectedIconColor = Color.White,
                                        selectedTextColor = Color.White,
                                        unselectedIconColor = CoolSlate,
                                        unselectedTextColor = CoolSlate
                                    ),
                                    modifier = Modifier
                                        .padding(vertical = 2.dp)
                                        .testTag("drawer_${dest.name.lowercase()}")
                                )
                            }
                        }
                    }
                }
            ) {
                Scaffold(
                    containerColor = ObsidianBlack,
                    contentWindowInsets = WindowInsets.safeDrawing,
                    snackbarHost = { SnackbarHost(snackbarHostState) },
                    topBar = {
                        TopAppBar(
                            title = {
                                Text(
                                    text = uiState.currentDestination.label,
                                    style = MaterialTheme.typography.titleLarge,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            },
                            navigationIcon = {
                                IconButton(
                                    onClick = { scope.launch { drawerState.open() } },
                                    modifier = Modifier.testTag("open_drawer_button")
                                ) {
                                    Icon(Icons.Filled.Menu, contentDescription = "Open navigation menu")
                                }
                            },
                            colors = TopAppBarDefaults.topAppBarColors(
                                containerColor = CarbonSurface,
                                titleContentColor = Color.White,
                                navigationIconContentColor = ElectricIris
                            )
                        )
                    }
                ) { innerPadding ->
                    mainContent(
                        Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                    )
                }
            }
        }
    }

    // Error Dialog (graceful, clear, preserves original APK)
    uiState.errorDialogMessage?.let { message ->
        AlertDialog(
            onDismissRequest = viewModel::dismissError,
            icon = { Icon(Icons.Filled.ErrorOutline, contentDescription = null, tint = CrimsonAlert) },
            title = { Text("Operation Notice") },
            text = { Text(message, style = MaterialTheme.typography.bodyMedium) },
            confirmButton = {
                Button(
                    onClick = viewModel::dismissError,
                    colors = androidx.compose.material3.ButtonDefaults.buttonColors(containerColor = DeepViolet)
                ) {
                    Text("OK")
                }
            }
        )
    }

    // Unknown App Sources Install Permission Dialog (Android 8+)
    uiState.pendingInstallPermissionIntent?.let { settingsIntent ->
        AlertDialog(
            onDismissRequest = viewModel::dismissPendingPermissionIntent,
            icon = { Icon(Icons.Filled.Shield, contentDescription = null, tint = ElectricIris) },
            title = { Text("Allow App Installation") },
            text = {
                Text(
                    "To launch the Android Package Installer for your protected APK, enable \"Install unknown apps\" for N Ultimate Protection Maker in system settings."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        viewModel.dismissPendingPermissionIntent()
                        runCatching { context.startActivity(settingsIntent) }
                    }
                ) {
                    Text("Open Settings")
                }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissPendingPermissionIntent) {
                    Text("Cancel")
                }
            }
        )
    }

    // 10-Guard Tamper Verification Results Dialog
    uiState.latestTamperReport?.let { report ->
        TamperVerificationDialog(
            report = report,
            onDismiss = viewModel::dismissTamperReport
        )
    }

    // Controlled Non-Destructive Tamper Response Lock Dialog
    if (uiState.integrityLockState.isLocked && uiState.currentDestination != NavDestination.REPORTS && uiState.latestTamperReport == null) {
        IntegrityLockOverlayDialog(
            lockState = uiState.integrityLockState,
            safeCloseEnabled = settings.protectionOptions.safeCloseOnTamper,
            onViewReports = { viewModel.navigateTo(NavDestination.REPORTS) },
            onUnlockSafeMode = viewModel::unlockIntegrityLock,
            onCloseSafely = { (context as? Activity)?.finishAffinity() }
        )
    }
}

private fun navIcon(dest: NavDestination, selected: Boolean): ImageVector {
    return when (dest) {
        NavDestination.HOME -> if (selected) Icons.Filled.Home else Icons.Outlined.Home
        NavDestination.PROJECTS -> if (selected) Icons.Filled.Folder else Icons.Outlined.Folder
        NavDestination.PROTECTION -> if (selected) Icons.Filled.Shield else Icons.Outlined.Shield
        NavDestination.INSTALLED_APPS -> if (selected) Icons.Filled.Apps else Icons.Outlined.Apps
        NavDestination.HISTORY -> if (selected) Icons.Filled.History else Icons.Outlined.History
        NavDestination.REPORTS -> if (selected) Icons.Filled.Assessment else Icons.Outlined.Assessment
        NavDestination.SETTINGS -> if (selected) Icons.Filled.Settings else Icons.Outlined.Settings
    }
}

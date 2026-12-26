package com.appshield.scanner.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.basicMarquee
import androidx.compose.foundation.border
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.CloudSync
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.OfflineBolt
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.appshield.scanner.R
import com.appshield.scanner.model.ActionSeverity
import com.appshield.scanner.model.AppSegment
import com.appshield.scanner.model.AppSummary
import com.appshield.scanner.model.RiskFilter
import com.appshield.scanner.model.ScanMode
import com.appshield.scanner.model.SortDirection
import com.appshield.scanner.model.SortOption
import com.appshield.scanner.scanner.ApkAnalyzer
import com.appshield.scanner.viewmodel.MissingVtAction
import com.appshield.scanner.ui.components.AppIconSquircle
import com.appshield.scanner.ui.components.StatusPill
import com.appshield.scanner.ui.components.TelemetryCircle
import com.appshield.scanner.ui.theme.AppShieldTextStyles
import com.appshield.scanner.ui.theme.ErrorColor
import com.appshield.scanner.ui.theme.ErrorContainer
import com.appshield.scanner.ui.theme.OnError
import com.appshield.scanner.ui.theme.OnErrorContainer
import com.appshield.scanner.ui.theme.OnPrimary
import com.appshield.scanner.ui.theme.OnPrimaryContainer
import com.appshield.scanner.ui.theme.OnSecondary
import com.appshield.scanner.ui.theme.OnSecondaryContainer
import com.appshield.scanner.ui.theme.OnSurface
import com.appshield.scanner.ui.theme.OnSurfaceVariant
import com.appshield.scanner.ui.theme.OnTertiary
import com.appshield.scanner.ui.theme.OnTertiaryContainer
import com.appshield.scanner.ui.theme.OutlineVariant
import com.appshield.scanner.ui.theme.Primary
import com.appshield.scanner.ui.theme.PrimaryContainer
import com.appshield.scanner.ui.theme.Secondary
import com.appshield.scanner.ui.theme.SecondaryContainer
import com.appshield.scanner.ui.theme.Surface
import com.appshield.scanner.ui.theme.SurfaceCard
import com.appshield.scanner.ui.theme.SurfaceElevated
import com.appshield.scanner.ui.theme.SurfacePill
import com.appshield.scanner.ui.theme.SurfaceTonal
import com.appshield.scanner.ui.theme.Tertiary
import com.appshield.scanner.ui.theme.TertiaryContainer
import com.appshield.scanner.viewmodel.MainUiState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val UnscannedCircleBg = Color(0xFF22262E)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppShieldHomeScreen(
    uiState: MainUiState,
    onToggleSearch: () -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onOpenSettings: () -> Unit,
    onOpenActions: () -> Unit,
    onScanNow: () -> Unit,
    onScanModeChange: (ScanMode) -> Unit = {},
    onPickExternalApk: (Uri) -> Unit,
    onSegmentChange: (AppSegment) -> Unit,
    onSortChange: (SortOption) -> Unit,
    onToggleSortDirection: () -> Unit,
    onRiskFilterChange: (RiskFilter) -> Unit,
    onResetFilters: () -> Unit,
    onMissingVtDecision: (MissingVtAction) -> Unit,
    onAppClick: (AppSummary) -> Unit
) {
    var showSortSheet by remember { mutableStateOf(false) }
    var showScanModeSheet by remember { mutableStateOf(false) }
    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onPickExternalApk(uri)
    }

    val installedCount = remember(uiState.apps) { uiState.apps.count { !it.isSystemApp } }
    val systemCount = remember(uiState.apps) { uiState.apps.count { it.isSystemApp } }
    val activeApps = remember(uiState.apps, uiState.segment) {
        uiState.apps.filter { if (uiState.segment == AppSegment.INSTALLED) !it.isSystemApp else it.isSystemApp }
    }
    val activeVtCount = remember(activeApps) { activeApps.count { it.hasVtResult } }
    val activeVtMissing = remember(activeApps, activeVtCount) { (activeApps.size - activeVtCount).coerceAtLeast(0) }
    val allActiveLocallyScanned = remember(activeApps) {
        activeApps.isNotEmpty() && activeApps.all { it.isScanned }
    }
    val scannedCount = remember(activeApps) { activeApps.count { it.isScanned } }
    val actionBadgeCount = remember(uiState.recommendedActions) {
        uiState.recommendedActions.count {
            it.severity == ActionSeverity.CRITICAL || it.severity == ActionSeverity.WARNING
        }
    }
    val attentionCount = remember(activeApps, actionBadgeCount) {
        if (actionBadgeCount > 0) actionBadgeCount
        else activeApps.count { it.isScanned && it.needsAttention }
    }
    val highRiskCount = remember(activeApps) { activeApps.count { it.riskBucket == RiskFilter.HIGH } }
    val medRiskCount = remember(activeApps) { activeApps.count { it.riskBucket == RiskFilter.MEDIUM } }
    val lowRiskCount = remember(activeApps) { activeApps.count { it.riskBucket == RiskFilter.LOW } }
    val vulnIpcCount = remember(activeApps) { activeApps.count { it.hasIpcIssues } }
    val cveAppsCount = remember(activeApps) { activeApps.count { it.hasCves } }
    val unscannedCount = remember(activeApps) { activeApps.count { !it.isScanned } }

    val filteredApps = remember(
        activeApps,
        uiState.sortOption,
        uiState.sortDirection,
        uiState.riskFilter,
        uiState.searchQuery
    ) {
        val q = uiState.searchQuery.trim().lowercase()
        val base = activeApps.filter { app ->
            val searchMatch = q.isEmpty() ||
                app.appName.lowercase().contains(q) ||
                app.packageName.lowercase().contains(q)
            val filterMatch = when (uiState.riskFilter) {
                RiskFilter.ALL -> true
                RiskFilter.HIGH -> app.riskBucket == RiskFilter.HIGH
                RiskFilter.MEDIUM -> app.riskBucket == RiskFilter.MEDIUM
                RiskFilter.LOW -> app.riskBucket == RiskFilter.LOW
                RiskFilter.VULN_IPC -> app.hasIpcIssues
                RiskFilter.CVE -> app.hasCves
                RiskFilter.UNSCANNED -> !app.isScanned
            }
            searchMatch && filterMatch
        }
        val asc = uiState.sortDirection == SortDirection.ASC
        when (uiState.sortOption) {
            SortOption.DETECTIONS -> if (asc) {
                base.sortedWith(
                    compareBy<AppSummary> { it.localRiskCount }
                        .thenBy { it.vtMalicious ?: -1 }
                        .thenBy { it.appName.lowercase() }
                )
            } else {
                base.sortedWith(
                    compareByDescending<AppSummary> { it.localRiskCount }
                        .thenByDescending { it.vtMalicious ?: -1 }
                        .thenBy { it.appName.lowercase() }
                )
            }
            SortOption.VT -> if (asc) {
                base.sortedWith(
                    compareBy<AppSummary> { it.vtMalicious ?: Int.MAX_VALUE }
                        .thenBy { it.appName.lowercase() }
                )
            } else {
                base.sortedWith(
                    compareByDescending<AppSummary> { it.vtMalicious ?: -1 }
                        .thenByDescending { it.vtTotal ?: -1 }
                        .thenBy { it.appName.lowercase() }
                )
            }
            SortOption.IPC -> if (asc) {
                base.sortedWith(
                    compareBy<AppSummary> { if (it.hasVulnCheck) it.ipcSortScore else Int.MAX_VALUE }
                        .thenBy { it.appName.lowercase() }
                )
            } else {
                base.sortedWith(
                    compareByDescending<AppSummary> { if (it.hasVulnCheck) it.ipcSortScore else -1 }
                        .thenBy { it.appName.lowercase() }
                )
            }
            SortOption.CVE -> if (asc) {
                base.sortedWith(
                    compareBy<AppSummary> { it.cveCount }
                        .thenBy { it.appName.lowercase() }
                )
            } else {
                base.sortedWith(
                    compareByDescending<AppSummary> { it.cveCount }
                        .thenBy { it.appName.lowercase() }
                )
            }
            SortOption.TRACKERS -> if (asc) {
                base.sortedWith(
                    compareBy<AppSummary> { it.trackerCount }
                        .thenBy { it.localRiskCount }
                        .thenBy { it.appName.lowercase() }
                )
            } else {
                base.sortedWith(
                    compareByDescending<AppSummary> { it.trackerCount }
                        .thenByDescending { it.localRiskCount }
                        .thenBy { it.appName.lowercase() }
                )
            }
            SortOption.PERMISSIONS -> if (asc) {
                base.sortedWith(
                    compareBy<AppSummary> { it.dangerousPermissionCount }
                        .thenBy { it.permissionCount }
                        .thenBy { it.appName.lowercase() }
                )
            } else {
                base.sortedWith(
                    compareByDescending<AppSummary> { it.dangerousPermissionCount }
                        .thenByDescending { it.permissionCount }
                        .thenBy { it.appName.lowercase() }
                )
            }
            SortOption.VERIFIED -> if (asc) {
                base.sortedWith(
                    compareBy<AppSummary> { it.isVerifiedSource }
                        .thenBy { it.appName.lowercase() }
                )
            } else {
                base.sortedWith(
                    compareByDescending<AppSummary> { it.isVerifiedSource }
                        .thenBy { it.appName.lowercase() }
                )
            }
        }
    }

    val lastScanLabel = remember(
        uiState.prefs.lastScanEpochMs,
        uiState.prefs.hasVtKey,
        uiState.isScanning,
        uiState.scanDoneCount,
        uiState.scanTotalCount,
        uiState.scanningAppName,
        uiState.scanStatusDetail,
        activeVtCount,
        activeApps.size
    ) {
        if (uiState.isScanning) {
            val counter = if (uiState.scanTotalCount > 0) " (${uiState.scanDoneCount}/${uiState.scanTotalCount})" else ""
            val detail = uiState.scanStatusDetail?.let { " · $it" }.orEmpty()
            "Scanning$counter: ${uiState.scanningAppName.ifBlank { "packages" }}$detail"
        } else {
            val vtInfo = if (uiState.prefs.hasVtKey && activeApps.isNotEmpty()) {
                " · VT: $activeVtCount/${activeApps.size}"
            } else ""
            if (uiState.prefs.lastScanEpochMs <= 0L) {
                "Last scan: Not scanned yet$vtInfo"
            } else {
                val fmt = SimpleDateFormat("MMM d, h:mm a", Locale.US)
                "Last scan: ${fmt.format(Date(uiState.prefs.lastScanEpochMs))}$vtInfo"
            }
        }
    }

    val missingPrompt = uiState.missingVtPrompt
    if (missingPrompt != null) {
        AlertDialog(
            onDismissRequest = { onMissingVtDecision(MissingVtAction.IGNORE_ONE) },
            containerColor = SurfaceElevated,
            titleContentColor = OnSurface,
            textContentColor = OnSurfaceVariant,
            shape = RoundedCornerShape(28.dp),
            title = {
                Text(
                    text = "Not in VirusTotal",
                    style = AppShieldTextStyles.HeadlineMd,
                    color = OnSurface
                )
            },
            text = {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "${missingPrompt.app.appName} (${ApkAnalyzer.formatBytes(missingPrompt.apkSizeBytes)}) hasn't been analyzed on VirusTotal yet.",
                        style = AppShieldTextStyles.BodyMd,
                        color = OnSurface
                    )
                    Text(
                        text = missingPrompt.app.packageName,
                        style = AppShieldTextStyles.MonoSm,
                        color = OnSurfaceVariant
                    )
                    Text(
                        text = "Upload this APK to scan it across 65+ engines, or ignore it and continue scanning the other apps.",
                        style = AppShieldTextStyles.BodySm,
                        color = OnSurfaceVariant
                    )
                }
            },
            confirmButton = {
    Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(9999.dp))
                            .background(Secondary)
                            .clickable { onMissingVtDecision(MissingVtAction.UPLOAD) }
                            .padding(vertical = 12.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = "Upload & Scan in VirusTotal",
                            style = AppShieldTextStyles.LabelLg,
                            color = OnSecondary
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(9999.dp))
                                .background(PrimaryContainer)
                                .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                                .clickable { onMissingVtDecision(MissingVtAction.IGNORE_ONE) }
                                .padding(vertical = 10.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Ignore & Scan",
                                style = AppShieldTextStyles.LabelSm,
                                color = OnPrimaryContainer
                            )
                        }
                        if (missingPrompt.remainingCount > 0) {
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(9999.dp))
                                    .background(SurfacePill)
                                    .clickable { onMissingVtDecision(MissingVtAction.IGNORE_ALL) }
                                    .padding(vertical = 10.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = "Ignore All",
                                    style = AppShieldTextStyles.LabelSm,
                                    color = OnSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        )
    }

    val sortShortLabel = "Sort by: ${uiState.sortOption.label}"
    val sortArrowIcon = if (uiState.sortDirection == SortDirection.ASC) {
        Icons.Rounded.ArrowUpward
    } else {
        Icons.Rounded.ArrowDownward
    }

    if (showSortSheet) {
        ModalBottomSheet(
            onDismissRequest = { showSortSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = SurfaceElevated,
            contentColor = OnSurface
        ) {
    Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Sort apps by",
                        style = AppShieldTextStyles.HeadlineMd,
                        color = OnSurface
                    )
                    Row(
                        modifier = Modifier
                            .clip(RoundedCornerShape(9999.dp))
                            .background(PrimaryContainer)
                            .border(1.dp, Primary, RoundedCornerShape(9999.dp))
                            .clickable(onClick = onToggleSortDirection)
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Icon(
                            imageVector = sortArrowIcon,
                            contentDescription = "Toggle sort order",
                            tint = OnPrimaryContainer,
                            modifier = Modifier.size(16.dp)
                        )
                        Text(
                            text = if (uiState.sortDirection == SortDirection.DESC) "Descending" else "Ascending",
                            style = AppShieldTextStyles.LabelSm,
                            color = OnPrimaryContainer
                        )
                    }
                }
                SortSheetRow(
                    title = "Local Risks",
                    subtitle = "Static risk flags (debuggable, sideloaded, dangerous perms)",
                    icon = Icons.Outlined.BugReport,
                    selected = uiState.sortOption == SortOption.DETECTIONS,
                    onClick = { onSortChange(SortOption.DETECTIONS); showSortSheet = false }
                )
                SortSheetRow(
                    title = "VirusTotal (VT)",
                    subtitle = "65-engine malware detections",
                    icon = Icons.Rounded.Shield,
                    selected = uiState.sortOption == SortOption.VT,
                    onClick = { onSortChange(SortOption.VT); showSortSheet = false }
                )
                SortSheetRow(
                    title = "Security Audit (IPC + OWASP)",
                    subtitle = "Failed & warned checks across 18 Android & OWASP rules",
                    icon = Icons.Outlined.AdminPanelSettings,
                    selected = uiState.sortOption == SortOption.IPC,
                    onClick = { onSortChange(SortOption.IPC); showSortSheet = false }
                )
                SortSheetRow(
                    title = "Known CVEs",
                    subtitle = "OSV.dev & NVD NIST vulnerability advisories",
                    icon = Icons.Outlined.BugReport,
                    selected = uiState.sortOption == SortOption.CVE,
                    onClick = { onSortChange(SortOption.CVE); showSortSheet = false }
                )
                SortSheetRow(
                    title = "Trackers",
                    subtitle = "Embedded Exodus tracking SDKs",
                    icon = Icons.Outlined.Radar,
                    selected = uiState.sortOption == SortOption.TRACKERS,
                    onClick = { onSortChange(SortOption.TRACKERS); showSortSheet = false }
                )
                SortSheetRow(
                    title = "Permissions",
                    subtitle = "Dangerous & total requested permissions",
                    icon = Icons.Outlined.AdminPanelSettings,
                    selected = uiState.sortOption == SortOption.PERMISSIONS,
                    onClick = { onSortChange(SortOption.PERMISSIONS); showSortSheet = false }
                )
                SortSheetRow(
                    title = "Verified Source",
                    subtitle = "Play Store & system packages vs unverified",
                    icon = Icons.Outlined.VerifiedUser,
                    selected = uiState.sortOption == SortOption.VERIFIED,
                    onClick = { onSortChange(SortOption.VERIFIED); showSortSheet = false }
                )
            }
        }
    }

    if (showScanModeSheet) {
        ModalBottomSheet(
            onDismissRequest = { showScanModeSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = SurfaceElevated,
            contentColor = OnSurface
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Select Scan Mode",
                    style = AppShieldTextStyles.HeadlineMd,
                    color = OnSurface,
                    modifier = Modifier.padding(bottom = 4.dp)
                )
                SortSheetRow(
                    title = "${ScanMode.FULL_VT.title} (Default)",
                    subtitle = if (uiState.prefs.hasVtKey) {
                        ScanMode.FULL_VT.subtitle
                    } else {
                        "${ScanMode.FULL_VT.subtitle} No VT key set, runs Cloud Sync Scan instead."
                    },
                    icon = Icons.Rounded.Shield,
                    selected = uiState.scanMode == ScanMode.FULL_VT,
                    onClick = {
                        onScanModeChange(ScanMode.FULL_VT)
                        showScanModeSheet = false
                    }
                )
                SortSheetRow(
                    title = ScanMode.HASH_VT.title,
                    subtitle = if (uiState.prefs.hasVtKey) {
                        ScanMode.HASH_VT.subtitle
                    } else {
                        "${ScanMode.HASH_VT.subtitle} No VT key set, runs Offline Scan instead."
                    },
                    icon = Icons.Rounded.Radar,
                    selected = uiState.scanMode == ScanMode.HASH_VT,
                    onClick = {
                        onScanModeChange(ScanMode.HASH_VT)
                        showScanModeSheet = false
                    }
                )
                SortSheetRow(
                    title = ScanMode.ONLINE_NO_VT.title,
                    subtitle = ScanMode.ONLINE_NO_VT.subtitle,
                    icon = Icons.Outlined.CloudSync,
                    selected = uiState.scanMode == ScanMode.ONLINE_NO_VT,
                    onClick = {
                        onScanModeChange(ScanMode.ONLINE_NO_VT)
                        showScanModeSheet = false
                    }
                )
                SortSheetRow(
                    title = ScanMode.OFFLINE.title,
                    subtitle = ScanMode.OFFLINE.subtitle,
                    icon = Icons.Outlined.OfflineBolt,
                    selected = uiState.scanMode == ScanMode.OFFLINE,
                    onClick = {
                        onScanModeChange(ScanMode.OFFLINE)
                        showScanModeSheet = false
                    }
                )
            }
        }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Surface)
    ) {
        // 1. Top App Bar (20dp horizontal padding for generous bezel breathing room)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Image(
                    painter = painterResource(id = R.drawable.ic_app_warden_logo),
                    contentDescription = "App Warden",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.size(38.dp)
                )
                Text(
                    text = "App Warden",
                    style = AppShieldTextStyles.HeadlineLg,
                    color = OnSurface
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(SurfaceTonal)
                        .border(1.dp, OutlineVariant, CircleShape)
                        .clickable(onClick = onToggleSearch),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Search,
                        contentDescription = "Search installed apps",
                        tint = OnSurface,
                        modifier = Modifier.size(20.dp)
                    )
                }
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(SurfaceTonal)
                        .border(1.dp, OutlineVariant, CircleShape)
                        .clickable(onClick = onOpenSettings),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Settings,
                        contentDescription = "Open settings",
                        tint = OnSurface,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(bottom = 100.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Optional Search Bar
            item(key = "search_bar") {
                AnimatedVisibility(visible = uiState.isSearchVisible) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp)
                            .clip(RoundedCornerShape(9999.dp))
                            .background(SurfaceTonal)
                            .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Search,
                            contentDescription = null,
                            tint = OnSurfaceVariant,
                            modifier = Modifier.size(18.dp)
                        )
                        BasicTextField(
                            value = uiState.searchQuery,
                            onValueChange = onSearchQueryChange,
                            singleLine = true,
                            textStyle = AppShieldTextStyles.BodyMd.copy(color = OnSurface),
                            cursorBrush = SolidColor(Primary),
                            modifier = Modifier.weight(1f),
                            decorationBox = { inner ->
                                if (uiState.searchQuery.isEmpty()) {
                                    Text(
                                        text = "Filter by app or package...",
                                        style = AppShieldTextStyles.BodyMd,
                                        color = OnSurfaceVariant
                                    )
                                }
                                inner()
                            }
                        )
                        if (uiState.searchQuery.isNotEmpty()) {
                            Icon(
                                imageVector = Icons.Outlined.Close,
                                contentDescription = "Clear search",
                                tint = OnSurfaceVariant,
                                modifier = Modifier
                                    .size(18.dp)
                                    .clip(CircleShape)
                                    .clickable { onSearchQueryChange("") }
                            )
                        }
                    }
                }
            }

            // 2. Hero Scan Summary Card (28dp rounded container, #1A1D24)
            item(key = "hero_card") {
    Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp)
                        .clip(RoundedCornerShape(28.dp))
                        .background(SurfaceElevated)
                        .border(1.dp, OutlineVariant, RoundedCornerShape(28.dp))
                        .padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = when {
                                scannedCount == 1 -> "1 App Scanned"
                                scannedCount > 1 -> "$scannedCount Apps Scanned"
                                installedCount == 1 -> "1 App Found"
                                else -> "$installedCount Apps Found"
                            },
                            style = AppShieldTextStyles.HeadlineMd,
                            color = OnSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        StatusPill(
                            text = "$attentionCount Need Attention",
                            bgColor = ErrorContainer,
                            textColor = OnErrorContainer,
                            modifier = Modifier
                                .clip(RoundedCornerShape(9999.dp))
                                .clickable(onClick = onOpenActions)
                        )
                    }

                    Text(
                        text = lastScanLabel,
                        style = AppShieldTextStyles.BodyMd,
                        color = OnSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )

                    if (uiState.isScanning) {
                        LinearProgressIndicator(
                            progress = { uiState.scanProgress },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp)
                                .clip(RoundedCornerShape(9999.dp)),
                            color = Secondary,
                            trackColor = SurfacePill
                        )
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (uiState.isScanning) {
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(9999.dp))
                                    .background(ErrorContainer)
                                    .clickable(onClick = onScanNow)
                                    .padding(vertical = 12.dp, horizontal = 14.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Radar,
                                    contentDescription = null,
                                    tint = OnErrorContainer,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(modifier = Modifier.size(6.dp))
                                Text(
                                    text = "Stop Scan",
                                    style = AppShieldTextStyles.LabelLg,
                                    color = OnErrorContainer,
                                    maxLines = 1
                                )
                            }
                        } else {
                            // Split Emerald-Green Stadium Pill: [ (o) Mode Scan | v ]
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(9999.dp))
                                    .background(Secondary),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clickable(onClick = onScanNow)
                                        .padding(start = 12.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
                                    horizontalArrangement = Arrangement.Center,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Radar,
                                        contentDescription = null,
                                        tint = OnSecondary,
                                        modifier = Modifier.size(17.dp)
                                    )
                                    Spacer(modifier = Modifier.size(5.dp))
                                    Text(
                                        text = uiState.scanMode.buttonLabel,
                                        style = AppShieldTextStyles.LabelLg,
                                        color = OnSecondary,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Box(
                                    modifier = Modifier
                                        .size(width = 1.dp, height = 22.dp)
                                        .background(OnSecondary.copy(alpha = 0.25f))
                                )
                                Box(
                                    modifier = Modifier
                                        .clickable { showScanModeSheet = true }
                                        .padding(start = 8.dp, end = 12.dp, top = 12.dp, bottom = 12.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.KeyboardArrowDown,
                                        contentDescription = "Select scan mode",
                                        tint = OnSecondary,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }
                        }

                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(9999.dp))
                                .background(PrimaryContainer)
                                .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                                .clickable {
                                    apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
                                }
                                .padding(vertical = 12.dp, horizontal = 14.dp),
                            horizontalArrangement = Arrangement.Center,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.FileOpen,
                                contentDescription = null,
                                tint = OnPrimaryContainer,
                                modifier = Modifier.size(17.dp)
                            )
                            Spacer(modifier = Modifier.size(6.dp))
                            Text(
                                text = "Scan APK File",
                                style = AppShieldTextStyles.LabelLg,
                                color = OnPrimaryContainer,
                                maxLines = 1
                            )
                        }
                    }

                    // Compact auto-scrolling marquee describing the active scan mode
                    val activeModeDesc = when {
                        uiState.scanMode == ScanMode.FULL_VT && !uiState.prefs.hasVtKey ->
                            "${ScanMode.FULL_VT.subtitle} No VT key set, runs Cloud Sync Scan instead."
                        uiState.scanMode == ScanMode.HASH_VT && !uiState.prefs.hasVtKey ->
                            "${ScanMode.HASH_VT.subtitle} No VT key set, runs Offline Scan instead."
                        else -> uiState.scanMode.subtitle
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 2.dp)
                    ) {
                        Text(
                            text = "${uiState.scanMode.title}: $activeModeDesc",
                            style = AppShieldTextStyles.BodySm,
                            color = OnSurfaceVariant.copy(alpha = 0.85f),
                            maxLines = 1,
                            softWrap = false,
                            modifier = Modifier
                                .fillMaxWidth()
                                .basicMarquee(
                                    iterations = Int.MAX_VALUE,
                                    initialDelayMillis = 1200,
                                    repeatDelayMillis = 1200,
                                    velocity = 30.dp
                                )
                                .padding(end = 14.dp)
                        )
                        Box(
                            modifier = Modifier
                                .align(Alignment.CenterEnd)
                                .size(width = 18.dp, height = 18.dp)
                                .background(
                                    Brush.horizontalGradient(
                                        colors = listOf(Color.Transparent, SurfaceElevated)
                                    )
                                )
                        )
                    }
                }
            }

            // 3. Segmented Pill Bar + Unified Single Scrollable Sort & Risk Filter LazyRow
            item(key = "controls") {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp)
                            .clip(RoundedCornerShape(9999.dp))
                            .background(SurfaceTonal)
                            .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        SegmentPill(
                            text = "Installed Apps ($installedCount)",
                            selected = uiState.segment == AppSegment.INSTALLED,
                            onClick = { onSegmentChange(AppSegment.INSTALLED) },
                            modifier = Modifier.weight(1f)
                        )
                        SegmentPill(
                            text = "System Apps ($systemCount)",
                            selected = uiState.segment == AppSegment.SYSTEM,
                            onClick = { onSegmentChange(AppSegment.SYSTEM) },
                            modifier = Modifier.weight(1f)
                        )
                    }

                    // 3-part bar: Fixed Split Sort Pill | 1dp Vertical Divider | Scrollable Risk Filter Pills
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 16.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        // 1. Sort By Pill (Left, fixed)
                        Row(
                            modifier = Modifier
                                .clip(RoundedCornerShape(9999.dp))
                                .background(PrimaryContainer)
                                .border(1.dp, Primary, RoundedCornerShape(9999.dp)),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                modifier = Modifier
                                    .clickable { showSortSheet = true }
                                    .padding(start = 12.dp, end = 6.dp, top = 8.dp, bottom = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    text = sortShortLabel,
                                    style = AppShieldTextStyles.LabelSm,
                                    color = OnPrimaryContainer,
                                    maxLines = 1,
                                    softWrap = false
                                )
                                Icon(
                                    imageVector = Icons.Rounded.KeyboardArrowDown,
                                    contentDescription = "Choose sort field",
                                    tint = OnPrimaryContainer,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .size(width = 1.dp, height = 20.dp)
                                    .background(Primary.copy(alpha = 0.45f))
                            )
                            Box(
                                modifier = Modifier
                                    .clickable(onClick = onToggleSortDirection)
                                    .padding(start = 8.dp, end = 10.dp, top = 8.dp, bottom = 8.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = sortArrowIcon,
                                    contentDescription = if (uiState.sortDirection == SortDirection.DESC) {
                                        "Descending order, tap for ascending"
                                    } else {
                                        "Ascending order, tap for descending"
                                    },
                                    tint = OnPrimaryContainer,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                        }

                        // 2. Vertical Divider
                        Box(
                            modifier = Modifier
                                .padding(horizontal = 10.dp)
                                .size(width = 1.dp, height = 24.dp)
                                .background(OutlineVariant)
                        )

                        // 3. Scrollable Filter Pills Section (Right)
                        LazyRow(
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(end = 16.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            item(key = "risk_all") {
                                RiskFilterChip(
                                    text = "All (${activeApps.size})",
                                    selected = uiState.riskFilter == RiskFilter.ALL,
                                    selectedBg = PrimaryContainer,
                                    selectedBorder = Primary,
                                    selectedFg = OnPrimaryContainer,
                                    onClick = { onRiskFilterChange(RiskFilter.ALL) }
                                )
                            }
                            item(key = "risk_high") {
                                RiskFilterChip(
                                    text = "High ($highRiskCount)",
                                    selected = uiState.riskFilter == RiskFilter.HIGH,
                                    selectedBg = ErrorContainer,
                                    selectedBorder = ErrorColor,
                                    selectedFg = OnErrorContainer,
                                    dotColor = ErrorColor,
                                    onClick = {
                                        onRiskFilterChange(
                                            if (uiState.riskFilter == RiskFilter.HIGH) RiskFilter.ALL else RiskFilter.HIGH
                                        )
                                    }
                                )
                            }
                            item(key = "risk_med") {
                                RiskFilterChip(
                                    text = "Medium ($medRiskCount)",
                                    selected = uiState.riskFilter == RiskFilter.MEDIUM,
                                    selectedBg = TertiaryContainer,
                                    selectedBorder = Tertiary,
                                    selectedFg = OnTertiaryContainer,
                                    dotColor = Tertiary,
                                    onClick = {
                                        onRiskFilterChange(
                                            if (uiState.riskFilter == RiskFilter.MEDIUM) RiskFilter.ALL else RiskFilter.MEDIUM
                                        )
                                    }
                                )
                            }
                            item(key = "risk_low") {
                                RiskFilterChip(
                                    text = "Low ($lowRiskCount)",
                                    selected = uiState.riskFilter == RiskFilter.LOW,
                                    selectedBg = SecondaryContainer,
                                    selectedBorder = Secondary,
                                    selectedFg = OnSecondaryContainer,
                                    dotColor = Secondary,
                                    onClick = {
                                        onRiskFilterChange(
                                            if (uiState.riskFilter == RiskFilter.LOW) RiskFilter.ALL else RiskFilter.LOW
                                        )
                                    }
                                )
                            }
                            item(key = "filter_vuln_ipc") {
                                RiskFilterChip(
                                    text = "Audit ($vulnIpcCount)",
                                    selected = uiState.riskFilter == RiskFilter.VULN_IPC,
                                    selectedBg = TertiaryContainer,
                                    selectedBorder = Tertiary,
                                    selectedFg = OnTertiaryContainer,
                                    dotColor = Tertiary,
                                    onClick = {
                                        onRiskFilterChange(
                                            if (uiState.riskFilter == RiskFilter.VULN_IPC) RiskFilter.ALL else RiskFilter.VULN_IPC
                                        )
                                    }
                                )
                            }
                            item(key = "filter_cve") {
                                RiskFilterChip(
                                    text = "CVE ($cveAppsCount)",
                                    selected = uiState.riskFilter == RiskFilter.CVE,
                                    selectedBg = ErrorContainer,
                                    selectedBorder = ErrorColor,
                                    selectedFg = OnErrorContainer,
                                    dotColor = ErrorColor,
                                    onClick = {
                                        onRiskFilterChange(
                                            if (uiState.riskFilter == RiskFilter.CVE) RiskFilter.ALL else RiskFilter.CVE
                                        )
                                    }
                                )
                            }
                            if (unscannedCount > 0) {
                                item(key = "filter_unscanned") {
                                    RiskFilterChip(
                                        text = "Unscanned ($unscannedCount)",
                                        selected = uiState.riskFilter == RiskFilter.UNSCANNED,
                                        selectedBg = PrimaryContainer,
                                        selectedBorder = Primary,
                                        selectedFg = OnPrimaryContainer,
                                        dotColor = OnSurfaceVariant,
                                        onClick = {
                                            onRiskFilterChange(
                                                if (uiState.riskFilter == RiskFilter.UNSCANNED) RiskFilter.ALL else RiskFilter.UNSCANNED
                                            )
                                        }
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (uiState.isLoadingApps) {
                item(key = "loading") {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 40.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        CircularProgressIndicator(color = Primary)
                    }
                }
            } else if (filteredApps.isEmpty()) {
                item(key = "empty") {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp)
                            .clip(RoundedCornerShape(24.dp))
                            .background(SurfaceCard)
                            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
                            .padding(24.dp),
                        contentAlignment = Alignment.Center
                    ) {
    Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = Secondary,
                                modifier = Modifier.size(32.dp)
                            )
                            Text(
                                text = "No matching apps",
                                style = AppShieldTextStyles.TitleMd,
                                color = OnSurface
                            )
                            Text(
                                text = "Try clearing your search or filter.",
                                style = AppShieldTextStyles.BodySm,
                                color = OnSurfaceVariant
                            )
                            Box(
                                modifier = Modifier
                                    .padding(top = 6.dp)
                                    .clip(RoundedCornerShape(9999.dp))
                                    .background(PrimaryContainer)
                                    .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                                    .clickable(onClick = onResetFilters)
                                    .padding(horizontal = 14.dp, vertical = 8.dp)
                            ) {
                                Text(
                                    text = "Reset Filters",
                                    style = AppShieldTextStyles.LabelSm,
                                    color = OnPrimaryContainer
                                )
                            }
                        }
                    }
                }
            } else {
                items(
                    items = filteredApps,
                    key = { it.packageName }
                ) { app ->
                    AppSummaryCard(
                        app = app,
                        onClick = { onAppClick(app) },
                        modifier = Modifier.padding(horizontal = 16.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun SortSheetRow(
    title: String,
    subtitle: String,
    icon: ImageVector,
    selected: Boolean,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(if (selected) PrimaryContainer else SurfaceCard)
            .border(1.dp, if (selected) Primary else OutlineVariant, RoundedCornerShape(18.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (selected) OnPrimaryContainer else OnSurfaceVariant,
            modifier = Modifier.size(20.dp)
        )
    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                style = AppShieldTextStyles.TitleMd,
                color = if (selected) OnPrimaryContainer else OnSurface
            )
            Text(
                text = subtitle,
                style = AppShieldTextStyles.BodySm,
                color = OnSurfaceVariant
            )
        }
        if (selected) {
            Icon(
                imageVector = Icons.Rounded.Check,
                contentDescription = "Selected",
                tint = Primary,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}

@Composable
private fun SegmentPill(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(9999.dp))
            .background(if (selected) Primary else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp, horizontal = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            style = AppShieldTextStyles.LabelSm,
            color = if (selected) OnPrimary else OnSurfaceVariant,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun RiskFilterChip(
    text: String,
    selected: Boolean,
    selectedBg: Color,
    selectedBorder: Color,
    selectedFg: Color,
    dotColor: Color? = null,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(9999.dp))
            .background(if (selected) selectedBg else SurfaceTonal)
            .border(1.dp, if (selected) selectedBorder else OutlineVariant, RoundedCornerShape(9999.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        if (dotColor != null) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(dotColor)
            )
        }
        Text(
            text = text,
            style = AppShieldTextStyles.LabelSm,
            color = if (selected) selectedFg else OnSurfaceVariant,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
private fun AppSummaryCard(
    app: AppSummary,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val (vtBg, vtFg) = when {
        !app.hasVtResult -> UnscannedCircleBg to OnSurfaceVariant
        (app.vtMalicious ?: 0) >= 3 -> ErrorColor to OnError
        (app.vtMalicious ?: 0) in 1..2 -> Tertiary to OnTertiary
        else -> Secondary to OnSecondary
    }
    val (ipcValue, ipcBg, ipcFg) = when {
        !app.hasVulnCheck -> Triple("—", UnscannedCircleBg, OnSurfaceVariant)
        app.vulnFailCount > 0 -> Triple("${app.vulnFailCount}F", ErrorColor, OnError)
        app.vulnWarnCount > 0 -> Triple("${app.vulnWarnCount}W", Tertiary, OnTertiary)
        else -> Triple("PASS", Secondary, OnSecondary)
    }
    val (cveValue, cveBg, cveFg) = when {
        app.cveCount > 0 -> Triple(app.cveCount.toString(), ErrorColor, OnError)
        app.hasVulnCheck || app.isScanned -> Triple("0", Secondary, OnSecondary)
        else -> Triple("—", UnscannedCircleBg, OnSurfaceVariant)
    }
    val (trkBg, trkFg) = when {
        !app.isScanned -> UnscannedCircleBg to OnSurfaceVariant
        app.trackerCount >= 10 -> ErrorColor to OnError
        app.trackerCount >= 3 -> Tertiary to OnTertiary
        else -> Secondary to OnSecondary
    }
    val (permBg, permFg) = when {
        !app.isScanned && !app.hasVulnCheck -> UnscannedCircleBg to OnSurfaceVariant
        app.dangerousPermissionCount >= 10 -> ErrorColor to OnError
        app.dangerousPermissionCount >= 1 -> Tertiary to OnTertiary
        else -> Secondary to OnSecondary
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(22.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(22.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Row 1: App Icon + Full-Width Marquee Name/Package + Source/Risk Pills
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            AppIconSquircle(
                drawable = app.icon,
                contentDescription = app.appName,
                size = 42.dp
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Box(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = app.appName,
                        style = AppShieldTextStyles.TitleMd,
                        color = OnSurface,
                        maxLines = 1,
                        softWrap = false,
                        modifier = Modifier
                            .fillMaxWidth()
                            .basicMarquee(
                                iterations = Int.MAX_VALUE,
                                initialDelayMillis = 1200,
                                repeatDelayMillis = 1200,
                                velocity = 28.dp
                            )
                            .padding(end = 10.dp)
                    )
                    Box(
                        modifier = Modifier
                            .align(Alignment.CenterEnd)
                            .size(width = 16.dp, height = 22.dp)
                            .background(
                                Brush.horizontalGradient(
                                    colors = listOf(Color.Transparent, SurfaceCard)
                                )
                            )
                    )
                }
                Box(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = app.packageName,
                        style = AppShieldTextStyles.MonoSm,
                        color = OnSurfaceVariant,
                        maxLines = 1,
                        softWrap = false,
                        modifier = Modifier
                            .fillMaxWidth()
                            .basicMarquee(
                                iterations = Int.MAX_VALUE,
                                initialDelayMillis = 1200,
                                repeatDelayMillis = 1200,
                                velocity = 24.dp
                            )
                            .padding(end = 10.dp)
                    )
                    Box(
                        modifier = Modifier
                            .align(Alignment.CenterEnd)
                            .size(width = 16.dp, height = 18.dp)
                            .background(
                                Brush.horizontalGradient(
                                    colors = listOf(Color.Transparent, SurfaceCard)
                                )
                            )
                    )
                }
            }

            StatusPill(
                text = if (app.isVerifiedSource) "Verified ✓" else "Unverified",
                bgColor = if (app.isVerifiedSource) PrimaryContainer else ErrorContainer,
                textColor = if (app.isVerifiedSource) OnPrimaryContainer else OnErrorContainer
            )
        }

        // Row 2: Even 5-column color-coded telemetry strip: VT | IPC | CVE | Trackers | Perm
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(SurfaceTonal)
                .border(1.dp, OutlineVariant.copy(alpha = 0.6f), RoundedCornerShape(14.dp))
                .padding(vertical = 7.dp, horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            val vtText = if (app.hasVtResult) "${app.vtMalicious}/${app.vtTotal}" else "Unscanned"
            MetricStripCell(
                label = "VT",
                value = vtText,
                dotBg = vtBg,
                dotFg = vtFg,
                compact = !app.hasVtResult,
                modifier = Modifier.weight(if (app.hasVtResult) 1f else 1.48f)
            )
            StripDivider()
            MetricStripCell(
                label = "Audit",
                value = ipcValue,
                dotBg = ipcBg,
                dotFg = ipcFg,
                modifier = Modifier.weight(1f)
            )
            StripDivider()
            MetricStripCell(
                label = "CVE",
                value = cveValue,
                dotBg = cveBg,
                dotFg = cveFg,
                modifier = Modifier.weight(1f)
            )
            StripDivider()
            MetricStripCell(
                label = "Trackers",
                value = if (app.isScanned) app.trackerCount.toString() else "—",
                dotBg = trkBg,
                dotFg = trkFg,
                modifier = Modifier.weight(1f)
            )
            StripDivider()
            MetricStripCell(
                label = "Perm",
                value = app.permissionCount.toString(),
                dotBg = permBg,
                dotFg = permFg,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun StripDivider() {
    Box(
        modifier = Modifier
            .size(width = 1.dp, height = 26.dp)
            .background(OutlineVariant.copy(alpha = 0.7f))
    )
}

@Composable
private fun MetricStripCell(
    label: String,
    value: String,
    dotBg: Color,
    dotFg: Color,
    modifier: Modifier = Modifier,
    compact: Boolean = false
) {
    Column(
        modifier = modifier.padding(horizontal = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Text(
            text = label,
            style = AppShieldTextStyles.LabelSm,
            color = OnSurfaceVariant,
            maxLines = 1,
            softWrap = false
        )
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(9999.dp))
                .background(dotBg)
                .padding(horizontal = if (compact) 6.dp else 8.dp, vertical = 2.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = value,
                style = AppShieldTextStyles.MonoSm.copy(
                    fontSize = if (compact) androidx.compose.ui.unit.TextUnit(9f, androidx.compose.ui.unit.TextUnitType.Sp) else AppShieldTextStyles.MonoSm.fontSize,
                    fontWeight = androidx.compose.ui.text.font.FontWeight.Bold
                ),
                color = dotFg,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

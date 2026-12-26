package com.appshield.scanner.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.basicMarquee
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.ui.graphics.Brush
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.appshield.scanner.model.AppDetailReport
import com.appshield.scanner.model.CveFinding
import com.appshield.scanner.scanner.ActionAdvisor
import com.appshield.scanner.model.ComponentInfo
import com.appshield.scanner.model.DetailTab
import com.appshield.scanner.model.PermissionCheckStatus
import com.appshield.scanner.model.PermissionDetail
import com.appshield.scanner.model.PermissionSecurityCheck
import com.appshield.scanner.model.RiskFinding
import com.appshield.scanner.model.RiskSeverity
import com.appshield.scanner.model.SignatureInfo
import com.appshield.scanner.model.TrackerMatch
import com.appshield.scanner.model.VtEngineResult
import com.appshield.scanner.scanner.ApkAnalyzer
import com.appshield.scanner.ui.components.AppIconSquircle
import com.appshield.scanner.ui.components.StatusPill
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

private val UnscannedPillBg = Color(0xFF22262E)

@Composable
fun AppDetailsScreen(
    uiState: MainUiState,
    onBack: () -> Unit,
    onEnsureLoaded: () -> Unit,
    onPickExternalApk: (android.net.Uri) -> Unit,
    onQueryVt: () -> Unit,
    onUploadVt: () -> Unit,
    onLaunchApp: (String) -> Unit,
    onLaunchComponent: (String, String) -> Unit,
    onUninstall: (String) -> Unit,
    onOpenAppInfo: (String) -> Unit,
    onShareApk: (com.appshield.scanner.model.AppSummary) -> Unit,
    onReverifyActions: () -> Unit = {},
    onCheckCves: () -> Unit = {}
) {
    LaunchedEffect(Unit) { onEnsureLoaded() }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                onReverifyActions()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val report = uiState.detailReport
    var activeTab by remember(report?.summary?.packageName) { mutableStateOf(DetailTab.VIRUSTOTAL) }
    val context = LocalContext.current

    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onPickExternalApk(uri)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Surface)
    ) {
        // Contextual Top Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier.weight(1f),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(SurfaceTonal)
                        .border(1.dp, OutlineVariant, CircleShape)
                        .clickable(onClick = onBack),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = "Back",
                        tint = OnSurface,
                        modifier = Modifier.size(20.dp)
                    )
                }

                Column(modifier = Modifier.weight(1f)) {
                    Box(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = report?.summary?.appName ?: "APK Analyzer",
                            style = AppShieldTextStyles.HeadlineMd,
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
                                .size(width = 16.dp, height = 26.dp)
                                .background(
                                    Brush.horizontalGradient(
                                        colors = listOf(Color.Transparent, Surface)
                                    )
                                )
                        )
                    }
                    Box(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = report?.summary?.packageName ?: "Select an app or .apk file",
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
                                        colors = listOf(Color.Transparent, Surface)
                                    )
                                )
                        )
                    }
                }
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (report != null) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(CircleShape)
                            .background(PrimaryContainer)
                            .border(1.dp, Primary.copy(alpha = 0.6f), CircleShape)
                            .clickable { launchAiSummary(context, report) },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.AutoAwesome,
                            contentDescription = "Summarize with Google Gemini / Assistant",
                            tint = Primary,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(CircleShape)
                        .background(SurfaceTonal)
                        .border(1.dp, OutlineVariant, CircleShape)
                        .clickable {
                            apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Outlined.FileOpen,
                        contentDescription = "Analyze APK file",
                        tint = Primary,
                        modifier = Modifier.size(18.dp)
                    )
                }

                if (report != null) {
                    val failAndCve = report.summary.vulnFailCount + report.cveFindings.size
                    val warnCount = report.summary.vulnWarnCount
                    val (vBg, vFg) = when {
                        failAndCve >= 2 || report.cveFindings.isNotEmpty() -> ErrorContainer to OnErrorContainer
                        failAndCve == 1 || warnCount > 0 -> TertiaryContainer to OnTertiaryContainer
                        else -> SecondaryContainer to OnSecondaryContainer
                    }
                    Column(
                        horizontalAlignment = Alignment.End,
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        StatusPill(
                            text = if (report.summary.isVerifiedSource) "Verified ✓" else "Unverified",
                            bgColor = if (report.summary.isVerifiedSource) PrimaryContainer else ErrorContainer,
                            textColor = if (report.summary.isVerifiedSource) OnPrimaryContainer else OnErrorContainer
                        )
                        Row(
                            modifier = Modifier
                                .clip(RoundedCornerShape(9999.dp))
                                .background(vBg)
                                .clickable { activeTab = DetailTab.SECURITY }
                                .padding(horizontal = 7.dp, vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.BugReport,
                                contentDescription = "Vulnerabilities",
                                tint = vFg,
                                modifier = Modifier.size(11.dp)
                            )
                            Text(
                                text = "$failAndCve Vuln",
                                style = AppShieldTextStyles.LabelSm,
                                color = vFg,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                }
            }
        }

        if (uiState.isLoadingDetail || report == null) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                CircularProgressIndicator(color = Primary)
            }
            return@Column
        }

        val summary = report.summary
        val vtFound = report.vtResult?.takeIf { it.found && it.totalEngines > 0 }
        val vtDetections = vtFound?.let { it.malicious + it.suspicious }
            ?: summary.vtMalicious?.takeIf { summary.hasVtResult }
        val vtTotal = vtFound?.totalEngines ?: summary.vtTotal?.takeIf { summary.hasVtResult }
        val hasVt = vtDetections != null && vtTotal != null && vtTotal > 0
        val vtPillText = if (hasVt) "$vtDetections/$vtTotal" else "Unscanned"
        val (vtBg, vtFg) = when {
            !hasVt -> UnscannedPillBg to OnSurfaceVariant
            (vtDetections ?: 0) >= 3 -> ErrorColor to OnError
            (vtDetections ?: 0) in 1..2 -> Tertiary to OnTertiary
            else -> Secondary to OnSecondary
        }

        val auditFail = report.securityChecks.count { it.status == PermissionCheckStatus.FAIL }
        val auditWarn = report.securityChecks.count { it.status == PermissionCheckStatus.WARN }
        val hasAudit = report.securityChecks.isNotEmpty()
        val (auditText, auditBg, auditFg) = when {
            !hasAudit -> Triple("—", UnscannedPillBg, OnSurfaceVariant)
            auditFail > 0 -> Triple("${auditFail}F", ErrorColor, OnError)
            auditWarn > 0 -> Triple("${auditWarn}W", Tertiary, OnTertiary)
            else -> Triple("PASS", Secondary, OnSecondary)
        }

        val cveCount = maxOf(report.cveFindings.size, summary.cveCount)
        val (cveText, cveBg, cveFg) = when {
            cveCount > 0 -> Triple(cveCount.toString(), ErrorColor, OnError)
            else -> Triple("0", Secondary, OnSecondary)
        }

        val (trkBg, trkFg) = when {
            report.trackers.size >= 10 -> ErrorColor to OnError
            report.trackers.size >= 3 -> Tertiary to OnTertiary
            else -> Secondary to OnSecondary
        }

        val dangerousPermCount = report.permissions.count { it.isDangerous || it.isHighRiskSpecial }
        val (permBg, permFg) = when {
            dangerousPermCount >= 10 -> ErrorColor to OnError
            dangerousPermCount >= 1 -> Tertiary to OnTertiary
            else -> Secondary to OnSecondary
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 108.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // 28dp Hero Package Card
            item(key = "hero") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(28.dp))
                        .background(SurfaceElevated)
                        .border(1.dp, OutlineVariant, RoundedCornerShape(28.dp))
                        .padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        AppIconSquircle(
                            drawable = summary.icon,
                            contentDescription = summary.appName,
                            size = 56.dp
                        )
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "v${summary.versionName} (${summary.versionCode})",
                                    style = AppShieldTextStyles.MonoSm,
                                    color = OnSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(9999.dp))
                                        .background(SurfacePill)
                                        .padding(horizontal = 8.dp, vertical = 2.dp)
                                ) {
                                    Text(
                                        text = "SDK ${summary.targetSdk}",
                                        style = AppShieldTextStyles.MonoSm,
                                        color = OnSurfaceVariant
                                    )
                                }
                            }
                            Text(
                                text = "Installed ${ApkAnalyzer.formatInstallDate(summary.firstInstallTimeMs)} · ${ApkAnalyzer.formatBytes(summary.apkSizeBytes)} · ${report.dexCount} DEX",
                                style = AppShieldTextStyles.BodySm,
                                color = OnSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    // 5-Column Color-Coded Telemetry Strip (synced with Home cards): VT | Audit | CVE | Trackers | Perm
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(SurfaceTonal)
                            .border(1.dp, OutlineVariant.copy(alpha = 0.7f), RoundedCornerShape(16.dp))
                            .padding(vertical = 10.dp, horizontal = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        DetailMetricCell(
                            label = "VT",
                            value = vtPillText,
                            bg = vtBg,
                            fg = vtFg,
                            compact = !hasVt,
                            modifier = Modifier
                                .weight(if (hasVt) 1f else 1.48f)
                                .clickable { activeTab = DetailTab.VIRUSTOTAL }
                        )
                        DetailStripDivider()
                        DetailMetricCell(
                            label = "Audit",
                            value = auditText,
                            bg = auditBg,
                            fg = auditFg,
                            modifier = Modifier
                                .weight(1f)
                                .clickable { activeTab = DetailTab.SECURITY }
                        )
                        DetailStripDivider()
                        DetailMetricCell(
                            label = "CVE",
                            value = cveText,
                            bg = cveBg,
                            fg = cveFg,
                            modifier = Modifier
                                .weight(1f)
                                .clickable { activeTab = DetailTab.SECURITY }
                        )
                        DetailStripDivider()
                        DetailMetricCell(
                            label = "Trackers",
                            value = report.trackers.size.toString(),
                            bg = trkBg,
                            fg = trkFg,
                            modifier = Modifier
                                .weight(1f)
                                .clickable { activeTab = DetailTab.TRACKERS }
                        )
                        DetailStripDivider()
                        DetailMetricCell(
                            label = "Perm",
                            value = report.permissions.size.toString(),
                            bg = permBg,
                            fg = permFg,
                            modifier = Modifier
                                .weight(1f)
                                .clickable { activeTab = DetailTab.PERMISSIONS }
                        )
                    }

                    // Expressive Full-Pill Actions
                    if (!report.isExternalApk) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(9999.dp))
                                    .background(if (summary.hasLaunchActivity) PrimaryContainer else SurfacePill)
                                    .clickable(enabled = summary.hasLaunchActivity) { onLaunchApp(summary.packageName) }
                                    .padding(vertical = 12.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                                    contentDescription = null,
                                    tint = if (summary.hasLaunchActivity) OnPrimaryContainer else OnSurfaceVariant,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.size(6.dp))
                                Text(
                                    text = if (summary.hasLaunchActivity) "Launch App" else "No Launcher",
                                    style = AppShieldTextStyles.LabelLg,
                                    color = if (summary.hasLaunchActivity) OnPrimaryContainer else OnSurfaceVariant
                                )
                            }
                            val cantUninstall = summary.isSystemApp || summary.packageName == context.packageName
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(9999.dp))
                                    .background(if (cantUninstall) SurfacePill else ErrorContainer)
                                    .clickable(enabled = !cantUninstall) { onUninstall(summary.packageName) }
                                    .padding(vertical = 12.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Delete,
                                    contentDescription = null,
                                    tint = if (cantUninstall) OnSurfaceVariant else OnErrorContainer,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.size(6.dp))
                                Text(
                                    text = when {
                                        summary.isSystemApp -> "System App"
                                        summary.packageName == context.packageName -> "This App"
                                        else -> "Uninstall"
                                    },
                                    style = AppShieldTextStyles.LabelLg,
                                    color = if (cantUninstall) OnSurfaceVariant else OnErrorContainer
                                )
                            }
                        }

                        // Compact secondary AppManager utilities
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            CompactUtilityPill(
                                label = "App Info",
                                icon = Icons.Outlined.Info,
                                onClick = { onOpenAppInfo(summary.packageName) },
                                modifier = Modifier.weight(1f)
                            )
                            CompactUtilityPill(
                                label = "Share APK",
                                icon = Icons.Outlined.Share,
                                onClick = { onShareApk(summary) },
                                modifier = Modifier.weight(1f)
                            )
                            CompactUtilityPill(
                                label = if (uiState.isQueryingVt) "Scanning" else "VT Scan",
                                icon = Icons.Outlined.Refresh,
                                enabled = !uiState.isQueryingVt,
                                onClick = onQueryVt,
                                modifier = Modifier.weight(1f)
                            )
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            CompactUtilityPill(
                                label = "Copy Report",
                                icon = Icons.Outlined.ContentCopy,
                                onClick = {
                                    copyToClipboard(context, "Security Report", buildSecurityReportText(report))
                                },
                                modifier = Modifier.weight(1f)
                            )
                            if (!summary.apkSha256.isNullOrBlank()) {
                                CompactUtilityPill(
                                    label = "Open VT Web",
                                    icon = Icons.AutoMirrored.Rounded.OpenInNew,
                                    onClick = {
                                        runCatching {
                                            context.startActivity(
                                                Intent(
                                                    Intent.ACTION_VIEW,
                                                    Uri.parse("https://virustotal.com/gui/file/${summary.apkSha256}")
                                                )
                                            )
                                        }
                                    },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            CompactUtilityPill(
                                label = if (uiState.isQueryingVt) "Scanning…" else "Scan on VT",
                                icon = Icons.Outlined.Refresh,
                                enabled = !uiState.isQueryingVt,
                                onClick = onQueryVt,
                                modifier = Modifier.weight(1f)
                            )
                            CompactUtilityPill(
                                label = "Copy Report",
                                icon = Icons.Outlined.ContentCopy,
                                onClick = {
                                    copyToClipboard(context, "Security Report", buildSecurityReportText(report))
                                },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }

            // Tailored Recommended Actions (hidden automatically when zero issues exist)
            val appActions = uiState.recommendedActions.filter { it.packageName == summary.packageName }
            if (appActions.isNotEmpty() && !report.isExternalApk) {
                item(key = "recommended_actions_header") {
                    Text(
                        text = "Recommended Actions (${appActions.size})",
                        style = AppShieldTextStyles.TitleMd,
                        color = OnSurface,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }
                items(items = appActions, key = { "detail_act_${it.id}" }) { action ->
                    RecommendedActionCard(
                        action = action,
                        showAppHeader = false,
                        onCardClick = { ActionAdvisor.launchAction(context, action) },
                        onActionClick = { ActionAdvisor.launchAction(context, action) }
                    )
                }
            }

            // Scrollable Stadium Tab Pills
            item(key = "tabs") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val vtCountLabel = report.vtResult?.takeIf { it.found }?.let { it.malicious + it.suspicious } ?: report.riskFindings.size
                    val secPassed = report.securityChecks.count { it.status == PermissionCheckStatus.PASS }
                    val secTotal = report.securityChecks.size
                    DetailTabPill(
                        text = "VirusTotal ($vtCountLabel)",
                        selected = activeTab == DetailTab.VIRUSTOTAL,
                        onClick = { activeTab = DetailTab.VIRUSTOTAL }
                    )
                    DetailTabPill(
                        text = "Audit ($secPassed/$secTotal)",
                        selected = activeTab == DetailTab.SECURITY,
                        onClick = { activeTab = DetailTab.SECURITY }
                    )
                    DetailTabPill(
                        text = "Trackers (${report.trackers.size})",
                        selected = activeTab == DetailTab.TRACKERS,
                        onClick = { activeTab = DetailTab.TRACKERS }
                    )
                    DetailTabPill(
                        text = "Permissions (${report.permissions.size})",
                        selected = activeTab == DetailTab.PERMISSIONS,
                        onClick = { activeTab = DetailTab.PERMISSIONS }
                    )
                    DetailTabPill(
                        text = "Components (${report.components.size})",
                        selected = activeTab == DetailTab.COMPONENTS,
                        onClick = { activeTab = DetailTab.COMPONENTS }
                    )
                    DetailTabPill(
                        text = "Signatures (${report.signatures.size})",
                        selected = activeTab == DetailTab.SIGNATURES,
                        onClick = { activeTab = DetailTab.SIGNATURES }
                    )
                }
            }

            // Tab Contents
            when (activeTab) {
                DetailTab.SECURITY -> {
                    val checks = report.securityChecks
                    val passed = checks.count { it.status == PermissionCheckStatus.PASS }
                    val failed = checks.count { it.status == PermissionCheckStatus.FAIL }
                    val warned = checks.count { it.status == PermissionCheckStatus.WARN }
                    item(key = "sec_summary") {
                        InfoBannerCard(
                            title = "Security Audit ($passed/${checks.size} Passed)",
                            body = "Android Security Tips + Permissions/IPC + OWASP Top 10 (M1/M5/M8/M9/M10) · $failed Failed · $warned Warnings"
                        )
                    }
                    item(key = "cve_header") {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 4.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Known CVEs · OSV.dev & NVD (${report.cveFindings.size})",
                                style = AppShieldTextStyles.TitleMd,
                                color = OnSurface
                            )
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(9999.dp))
                                    .background(PrimaryContainer)
                                    .clickable(enabled = !uiState.isCheckingDetailCves, onClick = onCheckCves)
                                    .padding(horizontal = 12.dp, vertical = 6.dp)
                            ) {
                                Text(
                                    text = if (uiState.isCheckingDetailCves) "Checking…" else "Check CVEs",
                                    style = AppShieldTextStyles.LabelSm,
                                    color = OnPrimaryContainer
                                )
                            }
                        }
                    }
                    if (report.cveFindings.isEmpty()) {
                        item(key = "cve_empty") {
                            InfoBannerCard(
                                title = if (uiState.isCheckingDetailCves) "Querying OSV.dev & NVD NIST…" else "No Known CVEs Matched",
                                body = "Public advisories checked against osv.dev and nvd.nist.gov."
                            )
                        }
                    } else {
                        items(items = report.cveFindings, key = { "cve_${it.id}" }) { cve ->
                            CveFindingCard(cve) {
                                runCatching {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(cve.url)))
                                }
                            }
                        }
                    }
                    items(items = checks, key = { "sec_${it.id}" }) { check ->
                        PermissionSecurityCheckCard(check)
                    }
                }
                DetailTab.VIRUSTOTAL -> {
                    val vt = report.vtResult
                    if (uiState.isQueryingVt) {
                        item(key = "vt_loading") {
                            InfoBannerCard(
                                title = "VirusTotal v3",
                                body = uiState.vtProgressMessage ?: "Checking SHA-256 hash against 65+ engines…"
                            )
                        }
                    } else if (vt != null && vt.found) {
                        item(key = "vt_summary") {
                            val badge = if (vt.cached) "Cached Report" else "Fresh Analysis"
                            val threat = vt.suggestedThreatLabel?.let { " · Label: $it" }.orEmpty()
                            val rep = vt.reputation?.let { " · Reputation: $it" }.orEmpty()
                            InfoBannerCard(
                                title = "${vt.malicious + vt.suspicious}/${vt.totalEngines} Detections ($badge)",
                                body = "Malicious: ${vt.malicious} · Suspicious: ${vt.suspicious} · Harmless: ${vt.harmless} · Undetected: ${vt.undetected}$threat$rep"
                            )
                        }
                        items(items = vt.engines.take(40), key = { "vt_${it.engineName}" }) { engine ->
                            VtEngineCard(engine)
                        }
                    } else if (vt != null && !vt.message.isNullOrBlank()) {
                        item(key = "vt_msg") {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(24.dp))
                                    .background(SurfaceCard)
                                    .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
                                    .padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Text(text = "VirusTotal Status", style = AppShieldTextStyles.TitleMd, color = OnSurface)
                                Text(text = vt.message, style = AppShieldTextStyles.BodySm, color = OnSurfaceVariant)
                                if (vt.canUpload) {
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(9999.dp))
                                            .background(Secondary)
                                            .clickable(onClick = onUploadVt)
                                            .padding(horizontal = 16.dp, vertical = 10.dp)
                                    ) {
                                        Text(
                                            text = "Upload APK to VirusTotal",
                                            style = AppShieldTextStyles.LabelSm,
                                            color = OnSecondary
                                        )
                                    }
                                }
                            }
                        }
                    } else if (!uiState.prefs.hasVtKey) {
                        item(key = "vt_nokey") {
                            InfoBannerCard(
                                title = "VirusTotal Key Not Set",
                                body = "Showing real on-device static security checks below. Add your VirusTotal v3 API key in Settings to scan hashes across 65+ engines."
                            )
                        }
                    }

                    if (report.nativeAbis.isNotEmpty()) {
                        item(key = "native_abis") {
                            InfoBannerCard(
                                title = "Native Libraries (.so)",
                                body = "Architectures bundled: ${report.nativeAbis.joinToString(", ")}"
                            )
                        }
                    }

                    items(items = report.riskFindings, key = { "risk_${it.title}" }) { finding ->
                        RiskFindingCard(finding)
                    }
                }

                DetailTab.TRACKERS -> {
                    if (report.trackers.isEmpty()) {
                        item(key = "trk_empty") {
                            InfoBannerCard(
                                title = "No Trackers Detected",
                                body = "Scanned ${report.dexCount} DEX file(s) against ${uiState.prefs.exodusTrackerCount} Exodus Privacy signatures."
                            )
                        }
                    } else {
                        items(items = report.trackers, key = { "trk_${it.id}" }) { tracker ->
                            TrackerCard(tracker)
                        }
                    }
                }

                DetailTab.PERMISSIONS -> {
                    if (report.permissions.isEmpty()) {
                        item(key = "perm_empty") {
                            InfoBannerCard("No Permissions Requested", "This package declares zero Android permissions.")
                        }
                    } else {
                        items(items = report.permissions, key = { "perm_${it.name}" }) { perm ->
                            PermissionCard(perm)
                        }
                    }
                }

                DetailTab.COMPONENTS -> {
                    if (report.components.isEmpty()) {
                        item(key = "cmp_empty") {
                            InfoBannerCard("No Declared Components", "No activities, services, receivers, or providers found.")
                        }
                    } else {
                        items(
                            items = report.components.take(150),
                            key = { "cmp_${it.type}_${it.name}" }
                        ) { cmp ->
                            ComponentCard(
                                component = cmp,
                                onLaunch = {
                                    if (!report.isExternalApk && cmp.exported && cmp.type.name == "ACTIVITY") {
                                        onLaunchComponent(summary.packageName, cmp.name)
                                    }
                                }
                            )
                        }
                    }
                }

                DetailTab.SIGNATURES -> {
                    if (report.signatures.isEmpty()) {
                        item(key = "sig_empty") {
                            InfoBannerCard("No Certificates Found", "Could not read X.509 signing certificates from this APK.")
                        }
                    } else {
                        items(items = report.signatures, key = { "sig_${it.sha256}" }) { sig ->
                            SignatureCard(sig = sig, onCopy = { label, value ->
                                copyToClipboard(context, label, value)
                            })
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CompactUtilityPill(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    onClick: () -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(9999.dp))
            .background(SurfacePill)
            .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(vertical = 8.dp, horizontal = 10.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (enabled) OnSurface else OnSurfaceVariant,
            modifier = Modifier.size(14.dp)
        )
        Spacer(modifier = Modifier.size(4.dp))
        Text(
            text = label,
            style = AppShieldTextStyles.LabelSm,
            color = if (enabled) OnSurface else OnSurfaceVariant,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun DetailStripDivider() {
    Box(
        modifier = Modifier
            .size(width = 1.dp, height = 28.dp)
            .background(OutlineVariant.copy(alpha = 0.7f))
    )
}

@Composable
private fun DetailMetricCell(
    label: String,
    value: String,
    bg: Color,
    fg: Color,
    modifier: Modifier = Modifier,
    compact: Boolean = false
) {
    Column(
        modifier = modifier.padding(horizontal = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp)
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
                .background(bg)
                .padding(horizontal = if (compact) 6.dp else 9.dp, vertical = 3.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = value,
                style = AppShieldTextStyles.MonoSm.copy(
                    fontSize = if (compact) 9.sp else 11.sp,
                    fontWeight = FontWeight.Bold
                ),
                color = fg,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

@Composable
private fun DetailTabPill(
    text: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(9999.dp))
            .background(if (selected) Primary else SurfaceTonal)
            .then(if (!selected) Modifier.border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp)) else Modifier)
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 8.dp)
    ) {
        Text(
            text = text,
            style = AppShieldTextStyles.LabelSm,
            color = if (selected) OnPrimary else OnSurface,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
private fun InfoBannerCard(title: String, body: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(text = title, style = AppShieldTextStyles.TitleMd, color = OnSurface)
        Text(text = body, style = AppShieldTextStyles.BodySm, color = OnSurfaceVariant)
    }
}

@Composable
private fun VtEngineCard(engine: VtEngineResult) {
    val flagged = engine.category == "malicious"
    val suspicious = engine.category == "suspicious"
    val (badgeBg, badgeFg, badgeText) = when {
        flagged -> Triple(ErrorContainer, OnErrorContainer, "Flagged")
        suspicious -> Triple(TertiaryContainer, OnTertiaryContainer, "Suspicious")
        else -> Triple(SecondaryContainer, OnSecondaryContainer, "Clean")
    }
    val subColor = when {
        flagged -> ErrorColor
        suspicious -> Tertiary
        else -> Secondary
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
            .padding(16.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(text = engine.engineName, style = AppShieldTextStyles.TitleMd, color = OnSurface)
            Text(
                text = engine.result ?: "No threats detected",
                style = AppShieldTextStyles.MonoSm,
                color = subColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        StatusPill(text = badgeText, bgColor = badgeBg, textColor = badgeFg)
    }
}

@Composable
private fun RiskFindingCard(finding: RiskFinding) {
    val (bg, fg, accent) = when (finding.severity) {
        RiskSeverity.CRITICAL, RiskSeverity.HIGH -> Triple(ErrorContainer, OnErrorContainer, ErrorColor)
        RiskSeverity.MEDIUM -> Triple(TertiaryContainer, OnTertiaryContainer, Tertiary)
        RiskSeverity.INFO -> Triple(SecondaryContainer, OnSecondaryContainer, Secondary)
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
            .padding(16.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier.weight(1f).padding(end = 10.dp),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            Text(text = finding.title, style = AppShieldTextStyles.TitleMd, color = OnSurface)
            Text(
                text = finding.detail,
                style = AppShieldTextStyles.BodySm,
                color = if (finding.severity == RiskSeverity.CRITICAL) accent else OnSurfaceVariant
            )
        }
        StatusPill(text = finding.badge, bgColor = bg, textColor = fg)
    }
}

@Composable
private fun TrackerCard(tracker: TrackerMatch) {
    val context = LocalContext.current
    val category = tracker.categories.firstOrNull() ?: "Tracker"
    val isAd = category.contains("Ad", ignoreCase = true)
    val badgeBg = if (isAd) ErrorContainer else TertiaryContainer
    val badgeFg = if (isAd) OnErrorContainer else OnTertiaryContainer

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
            .clickable(enabled = tracker.website.startsWith("http")) {
                runCatching {
                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(tracker.website)))
                }
            }
            .padding(16.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
            Text(text = tracker.name, style = AppShieldTextStyles.TitleMd, color = OnSurface)
            Text(
                text = "${tracker.matchedSignature}.*",
                style = AppShieldTextStyles.MonoSm,
                color = OnSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        StatusPill(text = category, bgColor = badgeBg, textColor = badgeFg)
    }
}

@Composable
private fun PermissionCard(perm: PermissionDetail) {
    val (subColor, badgeBg, badgeFg) = when {
        perm.isHighRiskSpecial -> Triple(ErrorColor, ErrorContainer, OnErrorContainer)
        perm.isDangerous -> Triple(Tertiary, TertiaryContainer, OnTertiaryContainer)
        else -> Triple(OnSurfaceVariant, PrimaryContainer, OnPrimaryContainer)
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
            .padding(16.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier.weight(1f).padding(end = 10.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = perm.shortName,
                style = AppShieldTextStyles.MonoSm,
                color = OnSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "${perm.protectionLevelLabel} · ${perm.description}",
                style = AppShieldTextStyles.BodySm,
                color = subColor,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        StatusPill(
            text = if (perm.isGranted) "Granted" else "Denied",
            bgColor = if (perm.isGranted) badgeBg else SurfacePill,
            textColor = if (perm.isGranted) badgeFg else OnSurfaceVariant
        )
    }
}

@Composable
private fun ComponentCard(component: ComponentInfo, onLaunch: () -> Unit) {
    val shortName = component.name.substringAfterLast('.')
    val canLaunch = component.exported && component.type.name == "ACTIVITY"
    val (badgeText, badgeBg, badgeFg) = when {
        component.isLaunchable -> Triple("Launch", PrimaryContainer, OnPrimaryContainer)
        component.exported && component.permission.isNullOrBlank() -> Triple("Exported", ErrorContainer, OnErrorContainer)
        component.exported -> Triple("Guarded", TertiaryContainer, OnTertiaryContainer)
        else -> Triple("Internal", SurfacePill, OnSurfaceVariant)
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
            .clickable(enabled = canLaunch, onClick = onLaunch)
            .padding(16.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier.weight(1f).padding(end = 10.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = ".$shortName",
                style = AppShieldTextStyles.MonoSm,
                color = OnSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "${component.type.label} · Exported: ${component.exported}" +
                    if (!component.permission.isNullOrBlank()) " · Perm guarded" else "",
                style = AppShieldTextStyles.BodySm,
                color = if (component.exported && component.permission.isNullOrBlank() && !component.isLaunchable) {
                    ErrorColor
                } else OnSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        StatusPill(text = badgeText, bgColor = badgeBg, textColor = badgeFg)
    }
}

@Composable
private fun SignatureCard(
    sig: SignatureInfo,
    onCopy: (String, String) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(text = sig.schemeLabel, style = AppShieldTextStyles.TitleMd, color = OnSurface)
            StatusPill(
                text = when {
                    sig.isDebugSigned -> "Debug Key"
                    sig.isSelfSigned -> "Self-Signed"
                    else -> "CA Signed"
                },
                bgColor = if (sig.isDebugSigned || sig.isSelfSigned) ErrorContainer else SecondaryContainer,
                textColor = if (sig.isDebugSigned || sig.isSelfSigned) OnErrorContainer else OnSecondaryContainer
            )
        }

        DigestBlock("Certificate SHA-256", sig.sha256) { onCopy("SHA-256", sig.sha256) }
        DigestBlock("Certificate SHA-1", sig.sha1) { onCopy("SHA-1", sig.sha1) }
        DigestBlock("Certificate MD5", sig.md5) { onCopy("MD5", sig.md5) }
        if (sig.apkFileSha256.isNotBlank()) {
            DigestBlock("APK File SHA-256 (VirusTotal)", sig.apkFileSha256) {
                onCopy("APK SHA-256", sig.apkFileSha256)
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text("Subject: ${sig.subject}", style = AppShieldTextStyles.BodySm, color = OnSurfaceVariant)
            Text("Algorithm: ${sig.algorithm} · Valid: ${sig.validFrom} → ${sig.validTo}", style = AppShieldTextStyles.BodySm, color = OnSurfaceVariant)
        }
    }
}

@Composable
private fun DigestBlock(label: String, value: String, onCopy: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(SurfaceTonal)
            .border(1.dp, OutlineVariant, RoundedCornerShape(14.dp))
            .clickable(onClick = onCopy)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(text = label, style = AppShieldTextStyles.LabelSm, color = OnSurfaceVariant)
            Icon(
                imageVector = Icons.Outlined.ContentCopy,
                contentDescription = "Copy $label",
                tint = Primary,
                modifier = Modifier.size(14.dp)
            )
        }
        Text(text = value, style = AppShieldTextStyles.MonoSm, color = OnSurface)
    }
}

private fun copyToClipboard(context: Context, label: String, value: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText(label, value))
    Toast.makeText(context, "$label copied", Toast.LENGTH_SHORT).show()
}

@Composable
private fun PermissionSecurityCheckCard(check: PermissionSecurityCheck) {
    val (bg, fg, border) = when (check.status) {
        PermissionCheckStatus.PASS -> Triple(SecondaryContainer, OnSecondaryContainer, Secondary.copy(alpha = 0.35f))
        PermissionCheckStatus.WARN -> Triple(TertiaryContainer, OnTertiaryContainer, Tertiary.copy(alpha = 0.4f))
        PermissionCheckStatus.FAIL -> Triple(ErrorContainer, OnErrorContainer, ErrorColor.copy(alpha = 0.45f))
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(SurfaceCard)
            .border(1.dp, border, RoundedCornerShape(20.dp))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = check.title,
                style = AppShieldTextStyles.TitleMd,
                color = OnSurface,
                modifier = Modifier.weight(1f).padding(end = 8.dp)
            )
            StatusPill(
                text = check.status.label,
                bgColor = bg,
                textColor = fg
            )
        }
        Text(
            text = check.summary,
            style = AppShieldTextStyles.BodySm,
            color = OnSurface
        )
        if (check.affectedItems.isNotEmpty()) {
            Text(
                text = check.affectedItems.joinToString(", "),
                style = AppShieldTextStyles.MonoSm,
                color = OnSurfaceVariant
            )
        }
        if (check.status != PermissionCheckStatus.PASS) {
            Text(
                text = "Fix: ${check.remediation}",
                style = AppShieldTextStyles.BodySm,
                color = OnSurfaceVariant
            )
        }
    }
}

@Composable
private fun CveFindingCard(cve: CveFinding, onOpen: () -> Unit) {
    val (bg, fg) = when (cve.severity.uppercase()) {
        "CRITICAL", "HIGH" -> ErrorContainer to OnErrorContainer
        "MEDIUM", "MODERATE" -> TertiaryContainer to OnTertiaryContainer
        else -> SecondaryContainer to OnSecondaryContainer
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(20.dp))
            .clickable(onClick = onOpen)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = cve.id,
                style = AppShieldTextStyles.TitleMd,
                color = OnSurface,
                modifier = Modifier.weight(1f).padding(end = 8.dp)
            )
            StatusPill(
                text = "${cve.source} · ${cve.severity}",
                bgColor = bg,
                textColor = fg
            )
        }
        Text(
            text = cve.summary,
            style = AppShieldTextStyles.BodySm,
            color = OnSurfaceVariant,
            maxLines = 3,
            overflow = TextOverflow.Ellipsis
        )
    }
}

private fun launchAiSummary(context: Context, report: AppDetailReport) {
    val prompt = buildString {
        appendLine("Summarize the security, privacy, vulnerabilities, and installation risks of this Android app in simple terms:")
        appendLine()
        append(buildSecurityReportText(report))
    }
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("App Warden AI Summary Prompt", prompt))

    // 1. Try Google Gemini app directly
    val geminiIntent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_TEXT, prompt)
        setPackage("com.google.android.apps.bard")
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    if (runCatching { context.startActivity(geminiIntent) }.isSuccess) return

    // 2. Fallback to system share sheet so user can pick Gemini, ChatGPT, or Assistant
    val shareIntent = Intent.createChooser(
        Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, prompt)
        },
        "Summarize with Gemini / Assistant"
    ).apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }

    if (runCatching { context.startActivity(shareIntent) }.isFailure) {
        // 3. Final fallback to Google Assistant
        runCatching {
            context.startActivity(Intent(Intent.ACTION_ASSIST).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }
    Toast.makeText(context, "Summary copied for Gemini / Assistant", Toast.LENGTH_SHORT).show()
}

private fun buildSecurityReportText(report: AppDetailReport): String {
    val s = report.summary
    val vtSection = report.vtResult?.takeIf { it.found }?.let { vt ->
        val flagged = vt.engines
            .filter { it.category == "malicious" || it.category == "suspicious" }
            .take(10)
            .joinToString(", ") { "${it.engineName}${it.result?.let { r -> " ($r)" }.orEmpty()}" }
        val threat = vt.suggestedThreatLabel?.let { " | Label: $it" }.orEmpty()
        val rep = vt.reputation?.let { " | Reputation: $it" }.orEmpty()
        buildString {
            append("${vt.malicious + vt.suspicious}/${vt.totalEngines} detections (Malicious: ${vt.malicious}, Suspicious: ${vt.suspicious}, Harmless: ${vt.harmless}, Undetected: ${vt.undetected}$threat$rep)")
            if (flagged.isNotBlank()) append("\n  Flagged by: $flagged")
        }
    } ?: if (s.hasVtResult) "${s.vtMalicious}/${s.vtTotal} detections (cached)" else "Not queried"

    val secPassed = report.securityChecks.count { it.status == PermissionCheckStatus.PASS }
    val secFailed = report.securityChecks.count { it.status == PermissionCheckStatus.FAIL }
    val secWarn = report.securityChecks.count { it.status == PermissionCheckStatus.WARN }
    val auditLines = if (report.securityChecks.isEmpty()) {
        "  Not evaluated"
    } else {
        report.securityChecks.joinToString("\n") { c ->
            val extra = if (c.affectedItems.isNotEmpty()) " -> ${c.affectedItems.take(4).joinToString(", ")}" else ""
            "  - [${c.status.label}] ${c.title}: ${c.summary}$extra"
        }
    }

    val cveLines = if (report.cveFindings.isEmpty()) {
        "  None matched"
    } else {
        report.cveFindings.joinToString("\n") { "  - ${it.id} (${it.source}, ${it.severity}): ${it.summary}" }
    }

    val trackerLines = if (report.trackers.isEmpty()) {
        "  None"
    } else {
        report.trackers.joinToString("\n") { "  - ${it.name} [${it.categories.joinToString(", ").ifBlank { "Tracker" }}]" }
    }

    val sensitivePerms = report.permissions.filter { it.isDangerous || it.isHighRiskSpecial }
    val permLines = if (sensitivePerms.isEmpty()) {
        "  None"
    } else {
        sensitivePerms.take(25).joinToString("\n") {
            "  - [${it.protectionLevelLabel}${if (it.isGranted) ", Granted" else ""}] ${it.name}"
        }
    }

    val sigInfo = report.signatures.firstOrNull()?.let {
        "${it.schemeLabel} | Self-signed: ${it.isSelfSigned} | Debug: ${it.isDebugSigned} | Cert SHA-256: ${it.sha256}"
    } ?: "Unavailable"

    val riskLines = if (report.riskFindings.isEmpty()) {
        "  None"
    } else {
        report.riskFindings.joinToString("\n") { "  - [${it.badge}] ${it.title}" }
    }

    return buildString {
        appendLine("App Warden Full Security Report")
        appendLine("App: ${s.appName} (${s.packageName})")
        appendLine("Version: ${s.versionName} (${s.versionCode}) | Target SDK: ${s.targetSdk} | Min SDK: ${s.minSdk}")
        appendLine("Install Size: ${ApkAnalyzer.formatBytes(s.apkSizeBytes)} | DEX: ${report.dexCount} | ABIs: ${report.nativeAbis.joinToString(", ").ifBlank { "None" }}")
        appendLine("Source: ${if (s.isVerifiedSource) "Verified" else "Unverified"} (${s.installerPackage ?: "Unknown"})")
        appendLine("APK SHA-256: ${s.apkSha256 ?: "N/A"}")
        appendLine("Signature: $sigInfo")
        appendLine()
        appendLine("VirusTotal: $vtSection")
        appendLine()
        appendLine("Security Audit ($secPassed/${report.securityChecks.size} Passed · $secFailed Failed · $secWarn Warnings):")
        appendLine(auditLines)
        appendLine()
        appendLine("CVEs · OSV.dev & NVD (${report.cveFindings.size}):")
        appendLine(cveLines)
        appendLine()
        appendLine("Trackers · Exodus Privacy (${report.trackers.size}):")
        appendLine(trackerLines)
        appendLine()
        appendLine("Permissions (${report.permissions.size} total, ${sensitivePerms.size} sensitive):")
        appendLine(permLines)
        appendLine()
        appendLine("Risk Findings (${report.riskFindings.size}):")
        append(riskLines)
    }
}

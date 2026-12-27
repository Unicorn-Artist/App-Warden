package com.appshield.scanner.ui.screens

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.appshield.scanner.BuildConfig
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.appshield.scanner.ui.components.StatusPill
import com.appshield.scanner.ui.theme.AppShieldTextStyles
import com.appshield.scanner.ui.theme.ErrorContainer
import com.appshield.scanner.ui.theme.OnErrorContainer
import com.appshield.scanner.ui.theme.OnPrimaryContainer
import com.appshield.scanner.ui.theme.OnSecondary
import com.appshield.scanner.ui.theme.OnSecondaryContainer
import com.appshield.scanner.ui.theme.OnSurface
import com.appshield.scanner.ui.theme.OnSurfaceVariant
import com.appshield.scanner.ui.theme.OutlineVariant
import com.appshield.scanner.ui.theme.Primary
import com.appshield.scanner.ui.theme.PrimaryContainer
import com.appshield.scanner.ui.theme.Secondary
import com.appshield.scanner.ui.theme.SecondaryContainer
import com.appshield.scanner.ui.theme.Surface
import com.appshield.scanner.ui.theme.SurfaceCard
import com.appshield.scanner.ui.theme.SurfaceElevated
import com.appshield.scanner.ui.theme.SurfacePill
import com.appshield.scanner.model.ScanMode
import com.appshield.scanner.scanner.VirusTotalClient
import com.appshield.scanner.ui.theme.ErrorColor
import com.appshield.scanner.ui.theme.SurfaceTonal
import com.appshield.scanner.ui.theme.Tertiary
import com.appshield.scanner.viewmodel.MainUiState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    uiState: MainUiState,
    initialVtKey: String,
    onBack: () -> Unit,
    onSaveVtKey: (String) -> Unit,
    onTestVtKey: (String) -> Unit,
    onAutoScanToggle: (Boolean) -> Unit,
    onIncludeSystemToggle: (Boolean) -> Unit,
    onDefaultScanModeChange: (ScanMode) -> Unit = {},
    onAutoSyncExodusToggle: (Boolean) -> Unit = {},
    onAutoSyncCvesToggle: (Boolean) -> Unit = {},
    onAutoAuditIpcToggle: (Boolean) -> Unit = {},
    onNotificationsToggle: (Boolean) -> Unit = {},
    onUpdateExodus: () -> Unit,
    onSyncCves: () -> Unit = {},
    onClearScanCache: () -> Unit,
    onRunSecurityAudit: () -> Unit,
    onCloseSecurityAudit: () -> Unit,
    onOpenAppInfo: (String) -> Unit
) {
    val context = LocalContext.current
    var apiKeyInput by remember(initialVtKey) { mutableStateOf(initialVtKey) }
    var keyVisible by remember { mutableStateOf(false) }

    val notifPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { }

    val cachedCount = remember(uiState.apps) { uiState.apps.count { it.isScanned } }

    LaunchedEffect(uiState.prefs.hasVtKey) {
        if (uiState.prefs.hasVtKey && !uiState.isTestingVtKey && uiState.vtStatusMessage == null) {
            onTestVtKey(initialVtKey)
        }
    }

    val exodusDate = remember(uiState.prefs.exodusLastUpdatedEpochMs) {
        SimpleDateFormat("MMM d, yyyy", Locale.US).format(Date(uiState.prefs.exodusLastUpdatedEpochMs))
    }
    val cveSyncLabel = remember(uiState.prefs.cveLastSyncedEpochMs) {
        if (uiState.prefs.cveLastSyncedEpochMs <= 0L) "Never"
        else SimpleDateFormat("MMM d, h:mm a", Locale.US).format(Date(uiState.prefs.cveLastSyncedEpochMs))
    }

    if (uiState.showAuditSheet) {
        ModalBottomSheet(
            onDismissRequest = onCloseSecurityAudit,
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = SurfaceElevated,
            contentColor = OnSurface
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Device Security Audit",
                    style = AppShieldTextStyles.HeadlineMd,
                    color = OnSurface
                )
                Text(
                    text = "Apps granted Accessibility, Notification Access, Overlay, or Install Unknown Apps.",
                    style = AppShieldTextStyles.BodySm,
                    color = OnSurfaceVariant
                )
                if (uiState.isRunningAudit) {
                    Box(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        CircularProgressIndicator(color = Primary)
                    }
                } else if (uiState.auditItems.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(18.dp))
                            .background(SecondaryContainer)
                            .padding(16.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = "No elevated special permissions detected",
                            style = AppShieldTextStyles.TitleMd,
                            color = OnSecondaryContainer
                        )
                    }
                } else {
                    uiState.auditItems.take(12).forEach { item ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(18.dp))
                                .background(SurfaceCard)
                                .border(1.dp, OutlineVariant, RoundedCornerShape(18.dp))
                                .clickable { onOpenAppInfo(item.packageName) }
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(
                                modifier = Modifier.weight(1f).padding(end = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    text = item.appName,
                                    style = AppShieldTextStyles.TitleMd,
                                    color = OnSurface
                                )
                                Text(
                                    text = "${item.category.label} · ${item.detail}",
                                    style = AppShieldTextStyles.BodySm,
                                    color = OnSurfaceVariant
                                )
                            }
                            StatusPill(
                                text = "Inspect",
                                bgColor = PrimaryContainer,
                                textColor = OnPrimaryContainer
                            )
                        }
                    }
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Surface)
    ) {
        // Top App Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 14.dp),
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
            Text(
                text = "Settings",
                style = AppShieldTextStyles.HeadlineLg,
                color = OnSurface
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 108.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // 28dp Hero VirusTotal API Key Card
            item(key = "vt_card") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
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
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(40.dp)
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(PrimaryContainer)
                                    .border(1.dp, Primary, RoundedCornerShape(14.dp)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Key,
                                    contentDescription = null,
                                    tint = Primary,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                            Text(
                                text = "VirusTotal Key",
                                style = AppShieldTextStyles.HeadlineMd,
                                color = OnSurface
                            )
                        }

                        StatusPill(
                            text = if (uiState.prefs.hasVtKey) "Connected" else "Missing Key",
                            bgColor = if (uiState.prefs.hasVtKey) SecondaryContainer else ErrorContainer,
                            textColor = if (uiState.prefs.hasVtKey) OnSecondaryContainer else OnErrorContainer
                        )
                    }

                    Text(
                        text = "Query APK SHA-256 digests against 65+ security engines via VirusTotal v3 API. Stored encrypted in Android Keystore.",
                        style = AppShieldTextStyles.BodySm,
                        color = OnSurfaceVariant
                    )

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(9999.dp))
                            .background(SurfaceCard)
                            .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                            .padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        BasicTextField(
                            value = apiKeyInput,
                            onValueChange = { apiKeyInput = it },
                            singleLine = true,
                            visualTransformation = if (keyVisible) VisualTransformation.None else PasswordVisualTransformation(),
                            textStyle = AppShieldTextStyles.MonoSm.copy(color = OnSurface),
                            cursorBrush = SolidColor(Primary),
                            modifier = Modifier.weight(1f),
                            decorationBox = { inner ->
                                if (apiKeyInput.isEmpty()) {
                                    Text(
                                        text = "Paste 64-character VirusTotal key",
                                        style = AppShieldTextStyles.MonoSm,
                                        color = OnSurfaceVariant
                                    )
                                }
                                inner()
                            }
                        )
                        if (apiKeyInput.isNotEmpty()) {
                            Box(
                                modifier = Modifier
                                    .size(34.dp)
                                    .clip(CircleShape)
                                    .clickable { apiKeyInput = "" },
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Close,
                                    contentDescription = "Clear key field",
                                    tint = OnSurfaceVariant,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                        Box(
                            modifier = Modifier
                                .size(34.dp)
                                .clip(CircleShape)
                                .clickable { keyVisible = !keyVisible },
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = if (keyVisible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = "Toggle key visibility",
                                tint = OnSurfaceVariant,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(9999.dp))
                                .background(Secondary)
                                .clickable { onSaveVtKey(apiKeyInput) }
                                .padding(vertical = 12.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Save Key",
                                style = AppShieldTextStyles.LabelLg,
                                color = OnSecondary
                            )
                        }
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(9999.dp))
                                .background(PrimaryContainer)
                                .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                                .clickable(enabled = !uiState.isTestingVtKey) { onTestVtKey(apiKeyInput) }
                                .padding(vertical = 12.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (uiState.isTestingVtKey) "Checking..." else "Test Quota",
                                style = AppShieldTextStyles.LabelLg,
                                color = OnPrimaryContainer
                            )
                        }
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(9999.dp))
                            .background(SurfaceCard)
                            .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                            .clickable {
                                runCatching {
                                    context.startActivity(
                                        Intent(Intent.ACTION_VIEW, Uri.parse("https://virustotal.com/gui/my-apikey"))
                                    )
                                }
                            }
                            .padding(vertical = 10.dp, horizontal = 14.dp),
                        horizontalArrangement = Arrangement.Center,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Get Free VirusTotal API Key",
                            style = AppShieldTextStyles.LabelSm,
                            color = Primary
                        )
                        Box(modifier = Modifier.size(6.dp))
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                            contentDescription = null,
                            tint = Primary,
                            modifier = Modifier.size(14.dp)
                        )
                    }

                    Text(
                        text = uiState.vtStatusMessage
                            ?: "Quota: ${uiState.prefs.vtDailyUsed} / ${uiState.prefs.vtDailyLimit} daily lookups used",
                        style = AppShieldTextStyles.MonoSm,
                        color = if (uiState.vtStatusMessage?.startsWith("HTTP ") == true ||
                            uiState.vtStatusMessage?.startsWith("Cannot ") == true ||
                            uiState.vtStatusMessage?.startsWith("Invalid ") == true
                        ) ErrorColor else OnSurfaceVariant
                    )

                    if (uiState.prefs.hasVtKey) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                QuotaMiniTile(
                                    label = "Per minute",
                                    used = uiState.vtMinuteUsed,
                                    allowed = VirusTotalClient.MINUTE_LOOKUP_LIMIT,
                                    modifier = Modifier.weight(1f)
                                )
                                QuotaMiniTile(
                                    label = "Per hour",
                                    used = uiState.prefs.vtHourlyUsed,
                                    allowed = uiState.prefs.vtHourlyLimit,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                QuotaMiniTile(
                                    label = "Per day",
                                    used = uiState.prefs.vtDailyUsed,
                                    allowed = uiState.prefs.vtDailyLimit,
                                    modifier = Modifier.weight(1f)
                                )
                                QuotaMiniTile(
                                    label = "Per month",
                                    used = uiState.prefs.vtMonthlyUsed,
                                    allowed = uiState.prefs.vtMonthlyLimit,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }
                }
            }

            // Default Scan Mode Selector Card
            item(key = "pref_default_scan_mode") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(SurfaceCard)
                        .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "Default Scan Type",
                            style = AppShieldTextStyles.TitleMd,
                            color = OnSurface
                        )
                        Text(
                            text = uiState.scanMode.subtitle,
                            style = AppShieldTextStyles.BodySm,
                            color = OnSurfaceVariant
                        )
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf(ScanMode.FULL_VT, ScanMode.HASH_VT).forEach { mode ->
                                val selected = uiState.scanMode == mode
                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(9999.dp))
                                        .background(if (selected) PrimaryContainer else SurfaceTonal)
                                        .border(
                                            1.dp,
                                            if (selected) Primary else OutlineVariant,
                                            RoundedCornerShape(9999.dp)
                                        )
                                        .clickable { onDefaultScanModeChange(mode) }
                                        .padding(vertical = 10.dp, horizontal = 10.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = mode.buttonLabel,
                                        style = AppShieldTextStyles.LabelLg,
                                        color = if (selected) OnPrimaryContainer else OnSurface,
                                        maxLines = 1
                                    )
                                }
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf(ScanMode.ONLINE_NO_VT, ScanMode.OFFLINE).forEach { mode ->
                                val selected = uiState.scanMode == mode
                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(9999.dp))
                                        .background(if (selected) PrimaryContainer else SurfaceTonal)
                                        .border(
                                            1.dp,
                                            if (selected) Primary else OutlineVariant,
                                            RoundedCornerShape(9999.dp)
                                        )
                                        .clickable { onDefaultScanModeChange(mode) }
                                        .padding(vertical = 10.dp, horizontal = 10.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = mode.buttonLabel,
                                        style = AppShieldTextStyles.LabelLg,
                                        color = if (selected) OnPrimaryContainer else OnSurface,
                                        maxLines = 1
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Scanner Preferences Cards
            item(key = "pref_autoscan") {
                TogglePreferenceCard(
                    title = "Auto-scan new installs",
                    subtitle = "Check signature & VirusTotal hash on install",
                    checked = uiState.prefs.autoScanNewInstalls,
                    onCheckedChange = { enabled ->
                        if (enabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                        onAutoScanToggle(enabled)
                    },
                    accentColor = Secondary
                )
            }

            item(key = "pref_system") {
                TogglePreferenceCard(
                    title = "Include system packages",
                    subtitle = "Scan privileged /system & /vendor apps",
                    checked = uiState.prefs.includeSystemPackages,
                    onCheckedChange = onIncludeSystemToggle,
                    accentColor = Primary
                )
            }

            item(key = "pref_security_audit") {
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
                    Row(
                        modifier = Modifier.weight(1f).padding(end = 12.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Security,
                            contentDescription = null,
                            tint = Secondary,
                            modifier = Modifier.size(22.dp)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "Quick Security Audit",
                                style = AppShieldTextStyles.TitleMd,
                                color = OnSurface
                            )
                            Text(
                                text = "Accessibility, Overlay, Notifs & Unknown Apps",
                                style = AppShieldTextStyles.BodySm,
                                color = OnSurfaceVariant
                            )
                        }
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(9999.dp))
                            .background(SecondaryContainer)
                            .clickable(onClick = onRunSecurityAudit)
                            .padding(horizontal = 14.dp, vertical = 8.dp)
                    ) {
                        Text(
                            text = "Audit",
                            style = AppShieldTextStyles.LabelSm,
                            color = OnSecondaryContainer
                        )
                    }
                }
            }

            item(key = "pref_notifications") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(SurfaceCard)
                        .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier.weight(1f).padding(end = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Text(
                                text = "Risk & Vuln Notifications",
                                style = AppShieldTextStyles.TitleMd,
                                color = OnSurface
                            )
                            Text(
                                text = "Separate High, Medium & Low channels in Android Settings",
                                style = AppShieldTextStyles.BodySm,
                                color = OnSurfaceVariant
                            )
                        }
                        Switch(
                            checked = uiState.prefs.notificationsEnabled,
                            onCheckedChange = { enabled ->
                                if (enabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                    notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                }
                                onNotificationsToggle(enabled)
                            },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = OnSecondary,
                                checkedTrackColor = Secondary,
                                uncheckedThumbColor = OnSurfaceVariant,
                                uncheckedTrackColor = SurfacePill
                            )
                        )
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(9999.dp))
                            .background(PrimaryContainer)
                            .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                            .clickable {
                                val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                                    putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                                }
                                runCatching { context.startActivity(intent) }.onFailure {
                                    runCatching {
                                        context.startActivity(
                                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))
                                        )
                                    }
                                }
                            }
                            .padding(horizontal = 14.dp, vertical = 8.dp)
                    ) {
                        Text(
                            text = "Manage High / Medium / Low Channels ↗",
                            style = AppShieldTextStyles.LabelSm,
                            color = OnPrimaryContainer
                        )
                    }
                }
            }

            item(key = "pref_auto_audit_ipc") {
                TogglePreferenceCard(
                    title = "Auto-check Android Audit & OWASP Rules",
                    subtitle = "18 built-in checks (Security Tips + IPC + OWASP) re-run on scan & resume",
                    checked = uiState.prefs.autoAuditIpc,
                    onCheckedChange = onAutoAuditIpcToggle,
                    accentColor = Primary
                )
            }

            item(key = "pref_exodus") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(SurfaceCard)
                        .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier.weight(1f).padding(end = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Text(
                                text = "Exodus Tracker Signatures",
                                style = AppShieldTextStyles.TitleMd,
                                color = OnSurface
                            )
                            Text(
                                text = uiState.exodusStatusMessage
                                    ?: "${uiState.prefs.exodusTrackerCount} trackers · Updated $exodusDate",
                                style = AppShieldTextStyles.MonoSm,
                                color = OnSurfaceVariant
                            )
                        }
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(9999.dp))
                                .background(SurfacePill)
                                .clickable(enabled = !uiState.isUpdatingExodus, onClick = onUpdateExodus)
                                .padding(horizontal = 14.dp, vertical = 8.dp)
                        ) {
                            Text(
                                text = if (uiState.isUpdatingExodus) "Syncing" else "Update",
                                style = AppShieldTextStyles.LabelSm,
                                color = OnSurface
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Auto-sync every 7 days",
                            style = AppShieldTextStyles.BodySm,
                            color = OnSurfaceVariant
                        )
                        Switch(
                            checked = uiState.prefs.autoSyncExodus,
                            onCheckedChange = onAutoSyncExodusToggle,
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = OnSecondary,
                                checkedTrackColor = Secondary,
                                uncheckedThumbColor = OnSurfaceVariant,
                                uncheckedTrackColor = SurfacePill
                            )
                        )
                    }
                }
            }

            item(key = "pref_cve_sync") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(SurfaceCard)
                        .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier.weight(1f).padding(end = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Text(
                                text = "CVE Feed (OSV.dev · NVD)",
                                style = AppShieldTextStyles.TitleMd,
                                color = OnSurface
                            )
                            Text(
                                text = uiState.cveStatusMessage
                                    ?: "${uiState.prefs.cveTotalCount} matches · Last sync: $cveSyncLabel",
                                style = AppShieldTextStyles.MonoSm,
                                color = OnSurfaceVariant
                            )
                        }
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(9999.dp))
                                .background(SurfacePill)
                                .clickable(enabled = !uiState.isSyncingCves, onClick = onSyncCves)
                                .padding(horizontal = 14.dp, vertical = 8.dp)
                        ) {
                            Text(
                                text = if (uiState.isSyncingCves) "Syncing" else "Sync",
                                style = AppShieldTextStyles.LabelSm,
                                color = OnSurface
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Auto-sync every 24 hours",
                            style = AppShieldTextStyles.BodySm,
                            color = OnSurfaceVariant
                        )
                        Switch(
                            checked = uiState.prefs.autoSyncCves,
                            onCheckedChange = onAutoSyncCvesToggle,
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = OnSecondary,
                                checkedTrackColor = Secondary,
                                uncheckedThumbColor = OnSurfaceVariant,
                                uncheckedTrackColor = SurfacePill
                            )
                        )
                    }
                }
            }

            item(key = "pref_clear_cache") {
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
                        modifier = Modifier.weight(1f).padding(end = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Text(
                            text = "Scan Cache",
                            style = AppShieldTextStyles.TitleMd,
                            color = OnSurface
                        )
                        Text(
                            text = "$cachedCount cached app report(s)",
                            style = AppShieldTextStyles.MonoSm,
                            color = OnSurfaceVariant
                        )
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(9999.dp))
                            .background(ErrorContainer)
                            .clickable(enabled = cachedCount > 0, onClick = onClearScanCache)
                            .padding(horizontal = 14.dp, vertical = 8.dp)
                    ) {
                        Text(
                            text = "Clear",
                            style = AppShieldTextStyles.LabelSm,
                            color = OnErrorContainer
                        )
                    }
                }
            }

            item(key = "about_footer") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = "App Warden v${BuildConfig.VERSION_NAME}",
                        style = AppShieldTextStyles.LabelSm,
                        color = OnSurfaceVariant
                    )
                    Text(
                        text = "VirusTotal v3 · Exodus Privacy Signatures",
                        style = AppShieldTextStyles.BodySm,
                        color = OnSurfaceVariant.copy(alpha = 0.7f)
                    )
                }
            }
        }
    }
}

@Composable
private fun QuotaMiniTile(
    label: String,
    used: Int,
    allowed: Int,
    modifier: Modifier = Modifier
) {
    val ratio = if (allowed > 0) (used.toFloat() / allowed).coerceIn(0f, 1f) else 0f
    val barColor = when {
        ratio >= 0.9f -> ErrorColor
        ratio >= 0.7f -> Tertiary
        else -> Primary
    }
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(16.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Text(text = label, style = AppShieldTextStyles.LabelSm, color = OnSurfaceVariant)
        Text(
            text = "$used / $allowed",
            style = AppShieldTextStyles.MonoMd,
            color = if (ratio >= 0.7f) barColor else OnSurface
        )
        LinearProgressIndicator(
            progress = { ratio },
            modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .clip(RoundedCornerShape(9999.dp)),
            color = barColor,
            trackColor = SurfacePill
        )
    }
}

@Composable
private fun TogglePreferenceCard(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    accentColor: androidx.compose.ui.graphics.Color
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(SurfaceCard)
            .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
            .clickable { onCheckedChange(!checked) }
            .padding(16.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier.weight(1f).padding(end = 12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(text = title, style = AppShieldTextStyles.TitleMd, color = OnSurface)
            Text(text = subtitle, style = AppShieldTextStyles.BodySm, color = OnSurfaceVariant)
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = OnSurface,
                checkedTrackColor = accentColor,
                uncheckedThumbColor = OnSurfaceVariant,
                uncheckedTrackColor = SurfaceTonal,
                uncheckedBorderColor = OutlineVariant
            )
        )
    }
}

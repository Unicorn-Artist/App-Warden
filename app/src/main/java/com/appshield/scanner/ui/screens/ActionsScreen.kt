package com.appshield.scanner.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import com.appshield.scanner.model.ActionSeverity
import com.appshield.scanner.model.AppSummary
import com.appshield.scanner.model.RecommendedAction
import com.appshield.scanner.scanner.ActionAdvisor
import com.appshield.scanner.ui.components.AppIconSquircle
import com.appshield.scanner.ui.components.StatusPill
import com.appshield.scanner.ui.theme.AppShieldTextStyles
import com.appshield.scanner.ui.theme.ErrorColor
import com.appshield.scanner.ui.theme.ErrorContainer
import com.appshield.scanner.ui.theme.OnErrorContainer
import com.appshield.scanner.ui.theme.OnPrimaryContainer
import com.appshield.scanner.ui.theme.OnSecondaryContainer
import com.appshield.scanner.ui.theme.OnSurface
import com.appshield.scanner.ui.theme.OnSurfaceVariant
import com.appshield.scanner.ui.theme.OnTertiaryContainer
import com.appshield.scanner.ui.theme.OutlineVariant
import com.appshield.scanner.ui.theme.Primary
import com.appshield.scanner.ui.theme.PrimaryContainer
import com.appshield.scanner.ui.theme.Secondary
import com.appshield.scanner.ui.theme.SecondaryContainer
import com.appshield.scanner.ui.theme.Surface
import com.appshield.scanner.ui.theme.SurfaceCard
import com.appshield.scanner.ui.theme.SurfaceTonal
import com.appshield.scanner.ui.theme.Tertiary
import com.appshield.scanner.ui.theme.TertiaryContainer
import com.appshield.scanner.viewmodel.MainUiState

private val CriticalPillBg = Color(0xFFEF4444)
private val CriticalPillFg = Color(0xFFFFFFFF)
private val WarningPillBg = Color(0xFFFACC15)
private val WarningPillFg = Color(0xFF1A1400)
private val InfoPillBg = Color(0xFF334155)
private val InfoPillFg = Color(0xFFE2E8F0)

@Composable
fun ActionsScreen(
    uiState: MainUiState,
    onRefreshActions: () -> Unit,
    onAppClick: (String) -> Unit,
    onOpenSettings: () -> Unit = {}
) {
    val context = LocalContext.current
    var selectedSeverity by remember { mutableStateOf<ActionSeverity?>(null) }

    val appsByPkg = remember(uiState.apps) { uiState.apps.associateBy { it.packageName } }
    val allActions = uiState.recommendedActions
    val critCount = remember(allActions) { allActions.count { it.severity == ActionSeverity.CRITICAL } }
    val warnCount = remember(allActions) { allActions.count { it.severity == ActionSeverity.WARNING } }
    val infoCount = remember(allActions) { allActions.count { it.severity == ActionSeverity.INFO } }
    val badgeCount = critCount + warnCount

    val visibleActions = remember(allActions, selectedSeverity) {
        if (selectedSeverity == null) allActions else allActions.filter { it.severity == selectedSeverity }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Surface)
    ) {
        // Top Header Bar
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
                Icon(
                    imageVector = Icons.Rounded.VerifiedUser,
                    contentDescription = null,
                    tint = if (badgeCount > 0) CriticalPillBg else Secondary,
                    modifier = Modifier.size(28.dp)
                )
                Column {
                    Text(
                        text = "Recommended Actions",
                        style = AppShieldTextStyles.HeadlineMd,
                        color = OnSurface
                    )
                    Text(
                        text = if (badgeCount > 0) "$badgeCount priority fix(es) active" else "Device security checks",
                        style = AppShieldTextStyles.BodySm,
                        color = OnSurfaceVariant
                    )
                }
            }
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(SurfaceTonal)
                    .border(1.dp, OutlineVariant, CircleShape)
                    .clickable(onClick = onRefreshActions),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Outlined.Refresh,
                    contentDescription = "Re-check security actions",
                    tint = OnSurface,
                    modifier = Modifier.size(20.dp)
                )
            }
        }

        // Severity Filter Chips
        LazyRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 12.dp),
            contentPadding = PaddingValues(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            item(key = "sev_all") {
                ActionFilterChip(
                    text = "All (${allActions.size})",
                    selected = selectedSeverity == null,
                    selectedBg = PrimaryContainer,
                    selectedBorder = Primary,
                    selectedFg = OnPrimaryContainer,
                    onClick = { selectedSeverity = null }
                )
            }
            item(key = "sev_crit") {
                ActionFilterChip(
                    text = "Critical ($critCount)",
                    selected = selectedSeverity == ActionSeverity.CRITICAL,
                    selectedBg = ErrorContainer,
                    selectedBorder = ErrorColor,
                    selectedFg = OnErrorContainer,
                    dotColor = CriticalPillBg,
                    onClick = {
                        selectedSeverity = if (selectedSeverity == ActionSeverity.CRITICAL) null else ActionSeverity.CRITICAL
                    }
                )
            }
            item(key = "sev_warn") {
                ActionFilterChip(
                    text = "Warning ($warnCount)",
                    selected = selectedSeverity == ActionSeverity.WARNING,
                    selectedBg = TertiaryContainer,
                    selectedBorder = Tertiary,
                    selectedFg = OnTertiaryContainer,
                    dotColor = WarningPillBg,
                    onClick = {
                        selectedSeverity = if (selectedSeverity == ActionSeverity.WARNING) null else ActionSeverity.WARNING
                    }
                )
            }
            item(key = "sev_info") {
                ActionFilterChip(
                    text = "Info ($infoCount)",
                    selected = selectedSeverity == ActionSeverity.INFO,
                    selectedBg = SecondaryContainer,
                    selectedBorder = Secondary,
                    selectedFg = OnSecondaryContainer,
                    dotColor = Color(0xFF60A5FA),
                    onClick = {
                        selectedSeverity = if (selectedSeverity == ActionSeverity.INFO) null else ActionSeverity.INFO
                    }
                )
            }
        }

        val showMissingVtCard = !uiState.prefs.hasVtKey
        val showNotificationsCard = !uiState.prefs.notificationsEnabled

        if (uiState.isRunningAudit && allActions.isEmpty()) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                CircularProgressIndicator(color = Primary)
            }
        } else if (visibleActions.isEmpty() && !showMissingVtCard && !showNotificationsCard) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 24.dp)
                    .clip(RoundedCornerShape(24.dp))
                    .background(SurfaceCard)
                    .border(1.dp, OutlineVariant, RoundedCornerShape(24.dp))
                    .padding(28.dp),
                contentAlignment = Alignment.Center
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.VerifiedUser,
                        contentDescription = null,
                        tint = Secondary,
                        modifier = Modifier.size(36.dp)
                    )
                    Text(
                        text = if (selectedSeverity == null) "All Clear" else "No ${selectedSeverity?.label} Actions",
                        style = AppShieldTextStyles.HeadlineMd,
                        color = OnSurface
                    )
                    Text(
                        text = if (selectedSeverity == null) {
                            "No critical risks, active special permissions, or heavy trackers need attention right now."
                        } else {
                            "Switch back to All to see other recommendations."
                        },
                        style = AppShieldTextStyles.BodySm,
                        color = OnSurfaceVariant
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 104.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                if (selectedSeverity == null || selectedSeverity == ActionSeverity.WARNING) {
                    if (showMissingVtCard) {
                        item(key = "setup_vt_key") {
                            SetupActionCard(
                                title = "Connect VirusTotal API Key",
                                reason = "Required to scan APK hashes across 65+ antivirus engines in Full Scan.",
                                buttonLabel = "Add Key",
                                icon = Icons.Rounded.Key,
                                ctaBg = WarningPillBg,
                                ctaFg = WarningPillFg,
                                onClick = onOpenSettings
                            )
                        }
                    }
                    if (showNotificationsCard) {
                        item(key = "setup_notifications") {
                            SetupActionCard(
                                title = "Enable Risk & CVE Alerts",
                                reason = "Get notified immediately when new installs or scans find threats.",
                                buttonLabel = "Turn On",
                                icon = Icons.Rounded.NotificationsActive,
                                ctaBg = InfoPillBg,
                                ctaFg = InfoPillFg,
                                onClick = {
                                    val i = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                                        putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                    }
                                    runCatching { context.startActivity(i) }.onFailure { onOpenSettings() }
                                }
                            )
                        }
                    }
                }
                items(items = visibleActions, key = { it.id }) { action ->
                    RecommendedActionCard(
                        action = action,
                        appSummary = appsByPkg[action.packageName],
                        showAppHeader = true,
                        onCardClick = { onAppClick(action.packageName) },
                        onActionClick = { ActionAdvisor.launchAction(context, action) }
                    )
                }
            }
        }
    }
}

@Composable
private fun SetupActionCard(
    title: String,
    reason: String,
    buttonLabel: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    ctaBg: Color,
    ctaFg: Color,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(22.dp))
            .background(SurfaceCard)
            .border(1.dp, ctaBg.copy(alpha = 0.4f), RoundedCornerShape(22.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = ctaBg,
            modifier = Modifier.size(22.dp)
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            Text(
                text = title,
                style = AppShieldTextStyles.TitleMd.copy(fontWeight = FontWeight.SemiBold),
                color = OnSurface
            )
            Text(
                text = reason,
                style = AppShieldTextStyles.BodySm,
                color = OnSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(9999.dp))
                .background(ctaBg)
                .clickable(onClick = onClick)
                .padding(horizontal = 14.dp, vertical = 9.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = buttonLabel,
                style = AppShieldTextStyles.LabelLg.copy(
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                ),
                color = ctaFg,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

@Composable
fun RecommendedActionCard(
    action: RecommendedAction,
    appSummary: AppSummary? = null,
    showAppHeader: Boolean = true,
    onCardClick: () -> Unit = {},
    onActionClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val borderColor = when (action.severity) {
        ActionSeverity.CRITICAL -> CriticalPillBg.copy(alpha = 0.42f)
        ActionSeverity.WARNING -> WarningPillBg.copy(alpha = 0.36f)
        ActionSeverity.INFO -> OutlineVariant
    }
    val (ctaBg, ctaFg) = when (action.severity) {
        ActionSeverity.CRITICAL -> CriticalPillBg to CriticalPillFg
        ActionSeverity.WARNING -> WarningPillBg to WarningPillFg
        ActionSeverity.INFO -> InfoPillBg to InfoPillFg
    }

    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(22.dp))
            .background(SurfaceCard)
            .border(1.dp, borderColor, RoundedCornerShape(22.dp))
            .clickable(onClick = onCardClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            if (showAppHeader) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    AppIconSquircle(
                        drawable = appSummary?.icon,
                        contentDescription = action.appName,
                        size = 20.dp
                    )
                    Text(
                        text = action.appName,
                        style = AppShieldTextStyles.BodySm,
                        color = OnSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            } else {
                StatusPill(
                    text = action.severity.label,
                    bgColor = ctaBg.copy(alpha = 0.18f),
                    textColor = if (action.severity == ActionSeverity.INFO) InfoPillFg else ctaBg
                )
            }
            Text(
                text = action.title,
                style = AppShieldTextStyles.TitleMd.copy(fontWeight = FontWeight.SemiBold),
                color = OnSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = action.reason,
                style = AppShieldTextStyles.BodySm,
                color = OnSurfaceVariant,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
        }

        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(9999.dp))
                .background(ctaBg)
                .clickable(onClick = onActionClick)
                .padding(horizontal = 16.dp, vertical = 10.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = action.buttonLabel,
                style = AppShieldTextStyles.LabelLg.copy(
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                ),
                color = ctaFg,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

@Composable
private fun ActionFilterChip(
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

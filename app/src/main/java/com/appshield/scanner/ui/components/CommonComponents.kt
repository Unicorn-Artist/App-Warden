package com.appshield.scanner.ui.components

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Troubleshoot
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Troubleshoot
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.appshield.scanner.ui.theme.AppShieldTextStyles
import com.appshield.scanner.ui.theme.OnPrimaryContainer
import com.appshield.scanner.ui.theme.OnSurfaceVariant
import com.appshield.scanner.ui.theme.OutlineVariant
import com.appshield.scanner.ui.theme.Primary
import com.appshield.scanner.ui.theme.PrimaryContainer
import com.appshield.scanner.ui.theme.SurfaceElevated

enum class NavTab(val route: String, val label: String) {
    HOME("home", "Apps"),
    ANALYZER("analyzer", "Analyzer"),
    ACTIONS("actions", "Actions"),
    SETTINGS("settings", "Settings")
}

@Composable
fun FloatingBottomNavBar(
    currentRoute: String,
    onNavigate: (NavTab) -> Unit,
    actionBadgeCount: Int = 0,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .background(
                Brush.verticalGradient(
                    colors = listOf(Color.Transparent, Color.Black.copy(alpha = 0.92f), Color.Black)
                )
            )
            .padding(horizontal = 12.dp, vertical = 12.dp),
        contentAlignment = Alignment.Center
    ) {
        Row(
            modifier = Modifier
                .widthIn(max = 408.dp)
                .fillMaxWidth()
                .height(68.dp)
                .clip(RoundedCornerShape(9999.dp))
                .background(SurfaceElevated)
                .border(1.dp, OutlineVariant, RoundedCornerShape(9999.dp))
                .padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            NavPillItem(
                label = "Installed Apps",
                shortLabel = "Apps",
                icon = if (currentRoute == NavTab.HOME.route) Icons.Rounded.Apps else Icons.Outlined.Apps,
                selected = currentRoute == NavTab.HOME.route,
                onClick = { onNavigate(NavTab.HOME) },
                modifier = Modifier.weight(1f)
            )
            NavPillItem(
                label = "APK Analyzer",
                shortLabel = "Analyzer",
                icon = if (currentRoute == NavTab.ANALYZER.route) Icons.Rounded.Troubleshoot else Icons.Outlined.Troubleshoot,
                selected = currentRoute == NavTab.ANALYZER.route,
                onClick = { onNavigate(NavTab.ANALYZER) },
                modifier = Modifier.weight(1f)
            )
            NavPillItem(
                label = "Actions",
                shortLabel = "Actions",
                icon = if (currentRoute == NavTab.ACTIONS.route) Icons.Rounded.VerifiedUser else Icons.Outlined.VerifiedUser,
                selected = currentRoute == NavTab.ACTIONS.route,
                badgeCount = actionBadgeCount,
                onClick = { onNavigate(NavTab.ACTIONS) },
                modifier = Modifier.weight(1f)
            )
            NavPillItem(
                label = "Settings",
                shortLabel = "Settings",
                icon = if (currentRoute == NavTab.SETTINGS.route) Icons.Rounded.Settings else Icons.Outlined.Settings,
                selected = currentRoute == NavTab.SETTINGS.route,
                onClick = { onNavigate(NavTab.SETTINGS) },
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun NavPillItem(
    label: String,
    shortLabel: String,
    icon: ImageVector,
    selected: Boolean,
    badgeCount: Int = 0,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val bgColor = if (selected) PrimaryContainer else Color.Transparent
    val contentColor = if (selected) OnPrimaryContainer else OnSurfaceVariant

    Column(
        modifier = modifier
            .fillMaxHeight()
            .clip(RoundedCornerShape(9999.dp))
            .background(bgColor)
            .clickable(onClick = onClick)
            .padding(horizontal = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        if (badgeCount > 0) {
            BadgedBox(
                badge = {
                    Badge(
                        containerColor = Color(0xFFEF4444),
                        contentColor = Color.White
                    ) {
                        Text(
                            text = if (badgeCount > 99) "99+" else badgeCount.toString(),
                            fontSize = 9.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = contentColor,
                    modifier = Modifier.size(19.dp)
                )
            }
        } else {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = contentColor,
                modifier = Modifier.size(19.dp)
            )
        }
        Box(modifier = Modifier.height(3.dp))
        Text(
            text = shortLabel,
            style = AppShieldTextStyles.LabelSm.copy(
                fontSize = 10.5.sp,
                platformStyle = PlatformTextStyle(includeFontPadding = false)
            ),
            color = contentColor,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun AppIconSquircle(
    drawable: Drawable?,
    contentDescription: String,
    size: Dp = 44.dp,
    fallbackTint: Color = Primary
) {
    val bitmap = remember(drawable) {
        drawable?.let { drawableToBitmap(it, 128) }
    }
    if (bitmap != null) {
        Image(
            bitmap = bitmap.asImageBitmap(),
            contentDescription = contentDescription,
            contentScale = ContentScale.Fit,
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(10.dp))
        )
    } else {
        Box(
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(10.dp))
                .background(PrimaryContainer),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Rounded.Shield,
                contentDescription = contentDescription,
                tint = fallbackTint,
                modifier = Modifier.size(size * 0.56f)
            )
        }
    }
}

@Composable
fun TelemetryCircle(
    valueText: String,
    caption: String,
    bgColor: Color,
    textColor: Color,
    borderColor: Color? = null,
    circleSize: Dp = 44.dp,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Box(
            modifier = Modifier
                .widthIn(min = circleSize)
                .height(circleSize)
                .clip(RoundedCornerShape(9999.dp))
                .background(bgColor)
                .then(
                    if (borderColor != null) Modifier.border(1.dp, borderColor, RoundedCornerShape(9999.dp))
                    else Modifier
                )
                .padding(horizontal = if (valueText.length >= 4) 7.dp else 4.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = valueText,
                style = (if (valueText.length >= 4) {
                    AppShieldTextStyles.MonoMd.copy(fontSize = 11.sp)
                } else {
                    AppShieldTextStyles.MonoMd.copy(fontSize = 13.sp)
                }).copy(
                    fontWeight = FontWeight.Bold,
                    platformStyle = PlatformTextStyle(includeFontPadding = false)
                ),
                textAlign = TextAlign.Center,
                color = textColor,
                maxLines = 1,
                softWrap = false
            )
        }
        Text(
            text = caption,
            style = AppShieldTextStyles.LabelSm.copy(
                fontSize = if (circleSize <= 34.dp) 9.sp else 11.sp,
                platformStyle = PlatformTextStyle(includeFontPadding = false)
            ),
            color = OnSurfaceVariant,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
fun StatusPill(
    text: String,
    bgColor: Color,
    textColor: Color,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(9999.dp))
            .background(bgColor)
            .padding(horizontal = 8.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = text,
            style = AppShieldTextStyles.LabelSm,
            color = textColor,
            maxLines = 1,
            softWrap = false
        )
    }
}

private fun drawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap {
    val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bmp)
    drawable.setBounds(0, 0, canvas.width, canvas.height)
    drawable.draw(canvas)
    return bmp
}

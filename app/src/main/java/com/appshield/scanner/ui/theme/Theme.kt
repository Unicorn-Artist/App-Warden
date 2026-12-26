package com.appshield.scanner.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable

private val AppShieldDarkColorScheme = darkColorScheme(
    primary = Primary,
    onPrimary = OnPrimary,
    primaryContainer = PrimaryContainer,
    onPrimaryContainer = OnPrimaryContainer,
    secondary = Secondary,
    onSecondary = OnSecondary,
    secondaryContainer = SecondaryContainer,
    onSecondaryContainer = OnSecondaryContainer,
    tertiary = Tertiary,
    onTertiary = OnTertiary,
    tertiaryContainer = TertiaryContainer,
    onTertiaryContainer = OnTertiaryContainer,
    error = ErrorColor,
    onError = OnError,
    errorContainer = ErrorContainer,
    onErrorContainer = OnErrorContainer,
    background = Background,
    onBackground = OnBackground,
    surface = Surface,
    onSurface = OnSurface,
    surfaceVariant = SurfaceCard,
    onSurfaceVariant = OnSurfaceVariant,
    outlineVariant = OutlineVariant,
    surfaceContainerLowest = Background,
    surfaceContainerLow = SurfaceCard,
    surfaceContainer = SurfaceTonal,
    surfaceContainerHigh = SurfaceElevated,
    surfaceContainerHighest = SurfacePill
)

@Composable
fun AppShieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = AppShieldDarkColorScheme,
        typography = AppShieldTypography,
        content = content
    )
}

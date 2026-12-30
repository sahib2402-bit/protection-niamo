package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val CyberDarkColorScheme = darkColorScheme(
    primary = DeepViolet,
    onPrimary = CrispWhite,
    primaryContainer = VividVioletContainer,
    onPrimaryContainer = SoftLavender,
    secondary = ElectricIris,
    onSecondary = ObsidianBlack,
    secondaryContainer = ColorTokens.SecondaryContainer,
    onSecondaryContainer = SoftLavender,
    tertiary = CyanAccent,
    onTertiary = ObsidianBlack,
    tertiaryContainer = CyanContainer,
    onTertiaryContainer = CrispWhite,
    background = ObsidianBlack,
    onBackground = CrispWhite,
    surface = CarbonSurface,
    onSurface = CrispWhite,
    surfaceVariant = ElevatedCard,
    onSurfaceVariant = CoolSlate,
    surfaceContainerLowest = ObsidianBlack,
    surfaceContainerLow = CarbonSurface,
    surfaceContainer = ElevatedCard,
    surfaceContainerHigh = ElevatedCardHigh,
    surfaceContainerHighest = ColorTokens.CardHighest,
    outline = HairlineBorder,
    outlineVariant = ColorTokens.HairlineSoft,
    error = CrimsonAlert,
    onError = CrispWhite,
    errorContainer = CrimsonContainer,
    onErrorContainer = CrispWhite
)

private object ColorTokens {
    val SecondaryContainer = androidx.compose.ui.graphics.Color(0xFF211A3D)
    val CardHighest = androidx.compose.ui.graphics.Color(0xFF25223C)
    val HairlineSoft = androidx.compose.ui.graphics.Color(0xFF1F1A33)
}

val AppShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

@Composable
fun NProtectionTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = CyberDarkColorScheme,
        typography = AppTypography,
        shapes = AppShapes,
        content = content
    )
}

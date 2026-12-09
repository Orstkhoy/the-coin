package com.thecoin.wallet.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider

private val DarkScheme = darkColorScheme(
    primary = DarkCoinPalette.accent,
    onPrimary = DarkCoinPalette.accentInk,
    secondary = DarkCoinPalette.green,
    onSecondary = DarkCoinPalette.accentInk,
    background = DarkCoinPalette.bg,
    onBackground = DarkCoinPalette.text,
    surface = DarkCoinPalette.card,
    onSurface = DarkCoinPalette.text,
    surfaceVariant = DarkCoinPalette.elev,
    onSurfaceVariant = DarkCoinPalette.soft,
    outline = DarkCoinPalette.borderStrong,
    error = DarkCoinPalette.red,
    onError = DarkCoinPalette.text,
)

private val LightScheme = lightColorScheme(
    primary = LightCoinPalette.accent,
    onPrimary = LightCoinPalette.accentInk,
    secondary = LightCoinPalette.green,
    onSecondary = LightCoinPalette.accentInk,
    background = LightCoinPalette.bg,
    onBackground = LightCoinPalette.text,
    surface = LightCoinPalette.card,
    onSurface = LightCoinPalette.text,
    surfaceVariant = LightCoinPalette.elev,
    onSurfaceVariant = LightCoinPalette.soft,
    outline = LightCoinPalette.borderStrong,
    error = LightCoinPalette.red,
    onError = LightCoinPalette.accentInk,
)

@Composable
fun TheCoinTheme(
    darkTheme: Boolean = true,
    content: @Composable () -> Unit,
) {
    val palette = if (darkTheme) DarkCoinPalette else LightCoinPalette
    val scheme = if (darkTheme) DarkScheme else LightScheme

    CompositionLocalProvider(LocalCoinPalette provides palette) {
        MaterialTheme(
            colorScheme = scheme,
            typography = CoinTypography,
            content = content,
        )
    }
}

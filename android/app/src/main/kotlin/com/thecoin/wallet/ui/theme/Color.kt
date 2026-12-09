package com.thecoin.wallet.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

@Immutable
data class CoinPalette(
    val bg: Color,
    val elev: Color,
    val card: Color,
    val inputBg: Color,
    val border: Color,
    val borderStrong: Color,
    val text: Color,
    val soft: Color,
    val muted: Color,
    val accent: Color,
    val accentInk: Color,
    val accentDim: Color,
    val green: Color,
    val greenDim: Color,
    val amber: Color,
    val amberDim: Color,
    val sky: Color,
    val skyDim: Color,
    val violet: Color,
    val violetDim: Color,
    val red: Color,
    val redDim: Color,
)

val DarkCoinPalette = CoinPalette(
    bg = Color(0xFF000000),
    elev = Color(0xFF0B0B0D),
    card = Color(0xFF141417),
    inputBg = Color(0xFF08080A),
    border = Color(0x18FFFFFF),
    borderStrong = Color(0x33FFFFFF),
    text = Color(0xFFFFFFFF),
    soft = Color(0xBDFFFFFF),
    muted = Color(0x78FFFFFF),
    accent = Color(0xFFDCF4CA),
    accentInk = Color(0xFF10140D),
    accentDim = Color(0x22DCF4CA),
    green = Color(0xFF4ADE80),
    greenDim = Color(0x244ADE80),
    amber = Color(0xFFF59E0B),
    amberDim = Color(0x26F59E0B),
    sky = Color(0xFF7DD3FC),
    skyDim = Color(0x247DD3FC),
    violet = Color(0xFFC4B5FD),
    violetDim = Color(0x24C4B5FD),
    red = Color(0xFFFF5C5C),
    redDim = Color(0x26FF5C5C),
)

val LightCoinPalette = CoinPalette(
    bg = Color(0xFFEBEBF0),
    elev = Color(0xFFF6F6F9),
    card = Color(0xFFFFFFFF),
    inputBg = Color(0xFFF8F8FB),
    border = Color(0x18000000),
    borderStrong = Color(0x30000000),
    text = Color(0xFF18181B),
    soft = Color(0xB0000000),
    muted = Color(0x78000000),
    accent = Color(0xFF3F6D24),
    accentInk = Color(0xFFFFFFFF),
    accentDim = Color(0x1F3F6D24),
    green = Color(0xFF15803D),
    greenDim = Color(0x1F15803D),
    amber = Color(0xFFB45309),
    amberDim = Color(0x1FB45309),
    sky = Color(0xFF0369A1),
    skyDim = Color(0x1F0369A1),
    violet = Color(0xFF6D28D9),
    violetDim = Color(0x1F6D28D9),
    red = Color(0xFFDC2626),
    redDim = Color(0x1FDC2626),
)

val LocalCoinPalette = staticCompositionLocalOf { DarkCoinPalette }

package com.compleus.trafficanalyser.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.sp

private val base = Typography()

val AppTypography = base.copy(
    bodyMedium = base.bodyMedium.copy(fontSize = 14.sp),
)

/** Monospace style used for IPs, ports and packet fields. */
val MonoStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp)

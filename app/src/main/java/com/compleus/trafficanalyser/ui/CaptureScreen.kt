package com.compleus.trafficanalyser.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.compleus.trafficanalyser.model.CaptureStats
import com.compleus.trafficanalyser.model.CapturedPacket
import com.compleus.trafficanalyser.model.Protocol
import com.compleus.trafficanalyser.ui.theme.MonoStyle
import com.compleus.trafficanalyser.ui.theme.ProtocolIcmp
import com.compleus.trafficanalyser.ui.theme.ProtocolOther
import com.compleus.trafficanalyser.ui.theme.ProtocolTcp
import com.compleus.trafficanalyser.ui.theme.ProtocolUdp
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun CaptureScreen(
    viewModel: TrafficViewModel,
    capturing: Boolean,
    onToggleCapture: () -> Unit,
) {
    val packets by viewModel.packets.collectAsStateWithLifecycle()
    val stats by viewModel.stats.collectAsStateWithLifecycle()
    val filter by viewModel.filter.collectAsStateWithLifecycle()
    var selected by remember { mutableStateOf<CapturedPacket?>(null) }

    Column(Modifier.fillMaxSize()) {
        CaptureStatusCard(capturing, stats, onToggleCapture)
        FilterRow(filter, viewModel::setFilter)
        if (packets.isEmpty()) {
            EmptyState(capturing)
        } else {
            LazyColumn(Modifier.fillMaxSize()) {
                items(packets, key = { it.id }) { packet ->
                    PacketRow(packet) { selected = packet }
                    HorizontalDivider(thickness = 0.5.dp)
                }
            }
        }
    }

    selected?.let { packet ->
        PacketDetailSheet(packet) { selected = null }
    }
}

@Composable
private fun CaptureStatusCard(
    capturing: Boolean,
    stats: CaptureStats,
    onToggle: () -> Unit,
) {
    Card(Modifier.fillMaxWidth().padding(12.dp)) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier
                        .size(12.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(if (capturing) Color(0xFF2E7D32) else Color(0xFF9E9E9E)),
                )
                Spacer(Modifier.width(8.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = if (capturing) "Capture active" else "Capture arrêtée",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = "${stats.totalPackets} paquets · ${formatBytes(stats.totalBytes)}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Button(onClick = onToggle) {
                    Text(if (capturing) "Arrêter" else "Démarrer")
                }
            }
            Spacer(Modifier.size(12.dp))
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                ProtoCount("TCP", stats.tcpPackets, ProtocolTcp)
                ProtoCount("UDP", stats.udpPackets, ProtocolUdp)
                ProtoCount("Autres", stats.otherPackets, ProtocolOther)
            }
        }
    }
}

@Composable
private fun ProtoCount(label: String, value: Long, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value.toString(), color = color, fontWeight = FontWeight.Bold)
        Text(label, style = MaterialTheme.typography.labelSmall)
    }
}

@Composable
private fun FilterRow(selected: ProtocolFilter, onSelect: (ProtocolFilter) -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        ProtocolFilter.entries.forEach { option ->
            FilterChip(
                selected = selected == option,
                onClick = { onSelect(option) },
                label = { Text(option.label) },
            )
        }
    }
}

@Composable
private fun PacketRow(packet: CapturedPacket, onClick: () -> Unit) {
    val appUi = rememberAppUi(packet.uid)
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppIcon(appUi.icon)
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                ProtocolBadge(packet.protocol)
                Spacer(Modifier.width(6.dp))
                Text(
                    appUi.label,
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(packet.source, style = MonoStyle, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                "→ ${packet.destination}",
                style = MonoStyle.copy(color = MaterialTheme.colorScheme.primary),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(8.dp))
        Column(horizontalAlignment = Alignment.End) {
            Text("${packet.totalLength} o", style = MaterialTheme.typography.labelMedium)
            Text(formatTime(packet.timestampMs), style = MaterialTheme.typography.labelSmall)
        }
    }
}

@Composable
private fun AppIcon(icon: ImageBitmap?) {
    if (icon != null) {
        Image(
            bitmap = icon,
            contentDescription = null,
            modifier = Modifier.size(32.dp).clip(RoundedCornerShape(8.dp)),
        )
    } else {
        Box(
            Modifier
                .size(32.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(Color(0xFFB0BEC5)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                Icons.Filled.Android,
                contentDescription = null,
                tint = Color.White,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

@Composable
fun ProtocolBadge(protocol: Protocol) {
    val color = protocolColor(protocol)
    Box(
        Modifier
            .clip(RoundedCornerShape(4.dp))
            .background(color)
            .padding(horizontal = 6.dp, vertical = 2.dp),
    ) {
        Text(protocol.label, color = Color.White, fontSize = 11.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun EmptyState(capturing: Boolean) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Text(
            text = if (capturing) {
                "En attente de paquets…"
            } else {
                "Appuyez sur Démarrer pour analyser le trafic réseau de l'appareil."
            },
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(32.dp),
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PacketDetailSheet(packet: CapturedPacket, onDismiss: () -> Unit) {
    val sheetState = rememberModalBottomSheetState()
    val appUi = rememberAppUi(packet.uid)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState) {
        Column(Modifier.padding(start = 20.dp, end = 20.dp, bottom = 32.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIcon(appUi.icon)
                Spacer(Modifier.width(10.dp))
                Text(appUi.label, style = MaterialTheme.typography.titleLarge)
            }
            Spacer(Modifier.size(12.dp))
            DetailRow("Application", appUi.label)
            DetailRow("Horodatage", formatTime(packet.timestampMs))
            DetailRow("Version IP", "IPv${packet.ipVersion}")
            DetailRow("Protocole", packet.protocol.label)
            DetailRow("Source", packet.source)
            DetailRow("Destination", packet.destination)
            DetailRow("Taille totale", "${packet.totalLength} octets")
            DetailRow("Charge utile", "${packet.payloadLength} octets")
            DetailRow("TTL", packet.ttl.toString())
            packet.tcpFlags?.let { DetailRow("Drapeaux TCP", it) }
        }
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(label, Modifier.width(130.dp), style = MaterialTheme.typography.labelLarge)
        Text(value, style = MonoStyle)
    }
}

private fun protocolColor(protocol: Protocol): Color = when (protocol) {
    Protocol.TCP -> ProtocolTcp
    Protocol.UDP -> ProtocolUdp
    Protocol.ICMP, Protocol.ICMPV6 -> ProtocolIcmp
    Protocol.OTHER -> ProtocolOther
}

private val timeFormatter = SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault())

private fun formatTime(millis: Long): String = timeFormatter.format(Date(millis))

internal fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes o"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format(Locale.getDefault(), "%.1f Ko", kb)
    val mb = kb / 1024.0
    if (mb < 1024) return String.format(Locale.getDefault(), "%.1f Mo", mb)
    return String.format(Locale.getDefault(), "%.1f Go", mb / 1024.0)
}

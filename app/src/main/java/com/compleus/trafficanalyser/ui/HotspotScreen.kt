package com.compleus.trafficanalyser.ui

import androidx.compose.foundation.background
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
import androidx.compose.material.icons.filled.Smartphone
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.compleus.trafficanalyser.hotspot.HotspotClient
import com.compleus.trafficanalyser.ui.theme.MonoStyle

@Composable
fun HotspotScreen(viewModel: TrafficViewModel) {
    val state by viewModel.hotspot.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize()) {
        Card(Modifier.fillMaxWidth().padding(12.dp)) {
            Row(
                Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    Modifier
                        .size(14.dp)
                        .clip(RoundedCornerShape(7.dp))
                        .background(if (state.active) Color(0xFF2E7D32) else Color(0xFF9E9E9E)),
                )
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(
                        text = if (state.active) "Point d'accès actif" else "Point d'accès inactif",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    val subtitle = if (state.active) {
                        buildString {
                            state.interfaceName?.let { append(it) }
                            state.ipAddress?.let { append(" · ").append(it) }
                        }.ifBlank { "Partage de connexion détecté" }
                    } else {
                        "Activez le partage de connexion pour voir les appareils connectés."
                    }
                    Text(subtitle, style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        if (state.active) {
            Text(
                "Le trafic des appareils connectés ne peut pas être capturé sans root : " +
                    "le VPN ne voit que le trafic de ce téléphone. Liste de présence ci-dessous.",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
            Text(
                "Clients connectés (${state.clientCount})",
                style = MaterialTheme.typography.titleSmall,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
            )
            if (state.clients.isEmpty()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        "Recherche d'appareils sur le réseau… aucun détecté pour l'instant.",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(32.dp),
                    )
                }
            } else {
                LazyColumn(Modifier.fillMaxSize()) {
                    items(state.clients, key = { it.ipAddress }) { client ->
                        ClientRow(client)
                    }
                }
            }
        } else {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    "Le point d'accès est éteint.",
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(32.dp),
                )
            }
        }
    }
}

@Composable
private fun ClientRow(client: HotspotClient) {
    Row(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(Icons.Filled.Smartphone, contentDescription = null)
        Spacer(Modifier.width(12.dp))
        Column {
            Text(client.ipAddress, style = MonoStyle)
            Text(
                client.macAddress.ifBlank { "MAC inconnue" },
                style = MaterialTheme.typography.labelMedium,
            )
        }
        Spacer(Modifier.width(8.dp))
        Text(client.iface, style = MaterialTheme.typography.labelSmall)
    }
}

package com.compleus.trafficanalyser.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Timeline
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppRoot(
    viewModel: TrafficViewModel,
    onToggleCapture: (Boolean) -> Unit,
) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val capturing by viewModel.capturing.collectAsStateWithLifecycle()
    val hotspot by viewModel.hotspot.collectAsStateWithLifecycle()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Traffic Analyser") },
                actions = {
                    if (tab == 0) {
                        IconButton(onClick = { viewModel.clear() }) {
                            Icon(Icons.Filled.DeleteSweep, contentDescription = "Effacer")
                        }
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Filled.Timeline, contentDescription = null) },
                    label = { Text("Trafic") },
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Filled.Wifi, contentDescription = null) },
                    label = { Text("Point d'accès") },
                    alwaysShowLabel = true,
                )
            }
        },
    ) { padding ->
        Box(Modifier.padding(padding)) {
            when (tab) {
                0 -> CaptureScreen(
                    viewModel = viewModel,
                    capturing = capturing,
                    onToggleCapture = { onToggleCapture(capturing) },
                )
                else -> HotspotScreen(state = hotspot)
            }
        }
    }
}

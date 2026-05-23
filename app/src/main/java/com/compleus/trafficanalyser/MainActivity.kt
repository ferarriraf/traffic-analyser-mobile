package com.compleus.trafficanalyser

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import com.compleus.trafficanalyser.capture.CaptureVpnService
import com.compleus.trafficanalyser.ui.AppRoot
import com.compleus.trafficanalyser.ui.TrafficViewModel
import com.compleus.trafficanalyser.ui.theme.TrafficAnalyserTheme

class MainActivity : ComponentActivity() {

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) onVpnReady()
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* best effort */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            TrafficAnalyserTheme {
                val viewModel: TrafficViewModel = viewModel()
                AppRoot(
                    viewModel = viewModel,
                    onToggleCapture = { running ->
                        if (running) stopCapture() else startCapture()
                    },
                )
            }
        }
    }

    private fun startCapture() {
        maybeRequestNotifications()
        val consent = VpnService.prepare(this)
        if (consent != null) {
            vpnPermissionLauncher.launch(consent)
        } else {
            onVpnReady()
        }
    }

    private fun onVpnReady() {
        CaptureVpnService.start(this)
    }

    private fun stopCapture() {
        CaptureVpnService.stop(this)
    }

    private fun maybeRequestNotifications() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}

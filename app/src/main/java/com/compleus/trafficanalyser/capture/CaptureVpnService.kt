package com.compleus.trafficanalyser.capture

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.compleus.trafficanalyser.MainActivity
import com.compleus.trafficanalyser.R
import com.compleus.trafficanalyser.appinfo.AppResolver
import com.compleus.trafficanalyser.net.PacketBridge
import java.net.DatagramSocket
import java.net.Socket

/**
 * The VPN service that captures this device's traffic. It establishes a tun
 * interface that routes all IPv4 traffic through the app, where [PacketBridge]
 * inspects every packet (for display) and forwards it to the real network so
 * connectivity is preserved.
 */
class CaptureVpnService : VpnService() {

    private var bridge: PacketBridge? = null
    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                stopCapture()
                START_NOT_STICKY
            }
            else -> {
                startCapture()
                START_STICKY
            }
        }
    }

    private fun startCapture() {
        if (bridge != null) return

        val pfd = try {
            buildInterface()
        } catch (e: Exception) {
            Log.e(TAG, "Unable to establish VPN", e)
            null
        }
        if (pfd == null) {
            stopSelf()
            return
        }
        tun = pfd

        startForegroundCompat()
        AppResolver.init(this)
        PacketRepository.startPump()

        val engine = PacketBridge(pfd) { socket ->
            when (socket) {
                is Socket -> protect(socket)
                is DatagramSocket -> protect(socket)
                else -> false
            }
        }
        engine.uidResolver = { AppResolver.resolveUid(it) }
        bridge = engine
        engine.start()
        CaptureState.setRunning(true)
    }

    private fun buildInterface(): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(PacketBridge.MTU)
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .addDnsServer("1.1.1.1")
            .setBlocking(true)
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            Log.w(TAG, "Could not exclude self from VPN: ${e.message}")
        }
        return builder.establish()
    }

    private fun stopCapture() {
        bridge?.stop()
        bridge = null
        try {
            tun?.close()
        } catch (_: Exception) {
        }
        tun = null
        PacketRepository.stopPump()
        CaptureState.setRunning(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }

    override fun onRevoke() {
        // Triggered when another VPN takes over or the user revokes consent.
        stopCapture()
        super.onRevoke()
    }

    private fun startForegroundCompat() {
        createChannel()
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_channel_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, CaptureVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.capturing_title))
            .setContentText(getString(R.string.capturing_text))
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Stop", stopIntent)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    companion object {
        private const val TAG = "CaptureVpnService"
        private const val CHANNEL_ID = "capture"
        private const val NOTIFICATION_ID = 1001

        const val ACTION_START = "com.compleus.trafficanalyser.START"
        const val ACTION_STOP = "com.compleus.trafficanalyser.STOP"

        fun start(context: Context) {
            val intent = Intent(context, CaptureVpnService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, CaptureVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }
}

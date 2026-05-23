package com.compleus.trafficanalyser.appinfo

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.net.ConnectivityManager
import android.os.Build
import android.system.OsConstants
import com.compleus.trafficanalyser.net.IpPacket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Attributes captured packets to the app that owns the underlying socket and
 * resolves that app's label and icon.
 *
 * UID resolution uses [ConnectivityManager.getConnectionOwnerUid] (API 29+),
 * which a running VpnService is allowed to call. Results are cached per
 * connection 5-tuple to keep the capture loop cheap. On older versions UID
 * resolution is unavailable and packets stay unattributed.
 */
object AppResolver {

    const val INVALID_UID = -1

    private var packageManager: PackageManager? = null
    private var connectivity: ConnectivityManager? = null

    private val uidByConnection = ConcurrentHashMap<String, Int>()
    private val labelByUid = ConcurrentHashMap<Int, String>()
    private val packageByUid = ConcurrentHashMap<Int, String>()

    fun init(context: Context) {
        val app = context.applicationContext
        if (packageManager == null) packageManager = app.packageManager
        if (connectivity == null) {
            connectivity = app.getSystemService(ConnectivityManager::class.java)
        }
    }

    fun resolveUid(packet: IpPacket): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return INVALID_UID
        if (packet.version != 4) return INVALID_UID
        val protocol = when (packet.protocol) {
            6 -> OsConstants.IPPROTO_TCP
            17 -> OsConstants.IPPROTO_UDP
            else -> return INVALID_UID
        }
        val key = "${packet.protocol}|${packet.sourceIp}:${packet.sourcePort}>${packet.destIp}:${packet.destPort}"
        uidByConnection[key]?.let { return it }

        val manager = connectivity ?: return INVALID_UID
        val uid = try {
            val local = InetSocketAddress(InetAddress.getByAddress(packet.srcAddr), packet.sourcePort)
            val remote = InetSocketAddress(InetAddress.getByAddress(packet.dstAddr), packet.destPort)
            manager.getConnectionOwnerUid(protocol, local, remote)
        } catch (e: Exception) {
            INVALID_UID
        }
        if (uidByConnection.size > MAX_CONN_CACHE) uidByConnection.clear()
        uidByConnection[key] = uid
        return uid
    }

    fun appLabel(uid: Int): String {
        if (uid < 0) return "Inconnu"
        labelByUid[uid]?.let { return it }
        val manager = packageManager ?: return "uid $uid"
        val label = try {
            when (val pkg = appPackage(uid)) {
                null -> "uid $uid"
                else -> manager.getApplicationLabel(manager.getApplicationInfo(pkg, 0)).toString()
            }
        } catch (e: Exception) {
            "uid $uid"
        }
        labelByUid[uid] = label
        return label
    }

    fun appPackage(uid: Int): String? {
        if (uid < 0) return null
        packageByUid[uid]?.let { return it }
        val manager = packageManager ?: return null
        val pkg = try {
            manager.getPackagesForUid(uid)?.firstOrNull()
        } catch (e: Exception) {
            null
        }
        if (pkg != null) packageByUid[uid] = pkg
        return pkg
    }

    fun loadIcon(uid: Int): Drawable? {
        val manager = packageManager ?: return null
        val pkg = appPackage(uid) ?: return null
        return try {
            manager.getApplicationIcon(pkg)
        } catch (e: Exception) {
            null
        }
    }

    private const val MAX_CONN_CACHE = 4096
}

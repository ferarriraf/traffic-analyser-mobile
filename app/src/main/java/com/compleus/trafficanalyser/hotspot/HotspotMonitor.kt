package com.compleus.trafficanalyser.hotspot

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withContext
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.Collections

/**
 * Detects whether this device is sharing its connection (Wi-Fi / USB / Bluetooth
 * tethering) and lists the connected clients, without requiring root.
 *
 * Detection looks for an "up" tethering-style interface holding an IPv4 address.
 * Because `/proc/net/arp` is unreadable on Android 10+, the client list is built
 * primarily by actively probing the hotspot subnet ([scanSubnet]) with ICMP/echo
 * reachability checks; ARP is still read as a best-effort source of MAC
 * addresses and merged in when available.
 *
 * Note: a no-root VpnService cannot capture the *traffic* of these clients (their
 * packets are NAT-routed by the kernel and never reach the local tun), so they
 * appear here as a presence list only.
 */
object HotspotMonitor {

    private val AP_INTERFACE_PREFIXES = listOf(
        "ap", "softap", "swlan", "wlan1", "wlan2", "rndis", "usb", "bt-pan",
    )

    // Common tethering subnets: Wi-Fi 192.168.43.x, USB 192.168.42.x, BT 192.168.44.x.
    private val AP_SUBNET_PREFIXES = listOf("192.168.43.", "192.168.42.", "192.168.44.")

    private const val PROBE_TIMEOUT_MS = 400

    fun observe(intervalMs: Long = 6_000): Flow<HotspotState> = flow {
        while (true) {
            emit(snapshot())
            delay(intervalMs)
        }
    }

    suspend fun snapshot(): HotspotState {
        val ap = withContext(Dispatchers.IO) { findApInterface() }
            ?: return HotspotState(active = false)

        val arp = withContext(Dispatchers.IO) { readArpTable(setOf(ap.name)) }
        val scanned = scanSubnet(ap.ip)

        val byIp = LinkedHashMap<String, HotspotClient>()
        scanned.forEach { ip -> byIp[ip] = HotspotClient(ipAddress = ip, macAddress = "", iface = ap.name) }
        arp.forEach { client -> byIp[client.ipAddress] = client } // ARP wins (has MAC)

        val clients = byIp.values.sortedBy { it.ipAddress.substringAfterLast('.').toIntOrNull() ?: 0 }
        return HotspotState(
            active = true,
            interfaceName = ap.name,
            ipAddress = ap.ip,
            clients = clients,
        )
    }

    private data class ApInterface(val name: String, val ip: String)

    private fun findApInterface(): ApInterface? {
        val interfaces = try {
            NetworkInterface.getNetworkInterfaces()?.let { Collections.list(it) }.orEmpty()
        } catch (e: Exception) {
            return null
        }
        for (nif in interfaces) {
            val up = try {
                nif.isUp && !nif.isLoopback
            } catch (e: Exception) {
                false
            }
            if (!up) continue
            val name = nif.name ?: continue
            val ipv4 = Collections.list(nif.inetAddresses)
                .filterIsInstance<Inet4Address>()
                .firstOrNull()?.hostAddress
            val nameMatch = AP_INTERFACE_PREFIXES.any { name.startsWith(it) } && name != "wlan0"
            val subnetMatch = ipv4 != null && AP_SUBNET_PREFIXES.any { ipv4.startsWith(it) }
            if ((nameMatch || subnetMatch) && ipv4 != null) {
                return ApInterface(name, ipv4)
            }
        }
        return null
    }

    /** Probes every host in the gateway's /24, returning the IPs that respond. */
    private suspend fun scanSubnet(gatewayIp: String): List<String> {
        val prefix = gatewayIp.substringBeforeLast('.', "")
        if (prefix.isEmpty()) return emptyList()
        val gatewayHost = gatewayIp.substringAfterLast('.').toIntOrNull()
        return coroutineScope {
            (1..254)
                .filter { it != gatewayHost }
                .map { host ->
                    val ip = "$prefix.$host"
                    async(Dispatchers.IO) {
                        val reachable = try {
                            InetAddress.getByName(ip).isReachable(PROBE_TIMEOUT_MS)
                        } catch (e: Exception) {
                            false
                        }
                        if (reachable) ip else null
                    }
                }
                .awaitAll()
                .filterNotNull()
        }
    }

    private fun readArpTable(interfaceNames: Set<String>): List<HotspotClient> {
        val file = File("/proc/net/arp")
        val lines = try {
            if (!file.canRead()) return emptyList()
            file.readLines()
        } catch (e: Exception) {
            return emptyList()
        }
        if (lines.size <= 1) return emptyList()

        return lines.drop(1).mapNotNull { line ->
            val cols = line.trim().split(Regex("\\s+"))
            if (cols.size < 6) return@mapNotNull null
            val ip = cols[0]
            val flags = cols[2]
            val mac = cols[3]
            val device = cols[5]
            // Flags 0x2 = ATF_COM (complete entry). Skip incomplete and null MACs.
            if (flags == "0x0" || mac == "00:00:00:00:00:00") return@mapNotNull null
            if (interfaceNames.isNotEmpty() && device !in interfaceNames) return@mapNotNull null
            HotspotClient(ipAddress = ip, macAddress = mac, iface = device)
        }
    }
}

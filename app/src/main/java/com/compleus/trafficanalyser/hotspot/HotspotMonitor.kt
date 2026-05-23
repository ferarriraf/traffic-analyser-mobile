package com.compleus.trafficanalyser.hotspot

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withContext
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.Collections

/**
 * Detects whether this device is sharing its connection (Wi-Fi / USB / Bluetooth
 * tethering) and lists the connected clients, without requiring root.
 *
 * Detection is heuristic: it looks for an "up" tethering-style network interface
 * holding an IPv4 address, and reads the kernel ARP table (`/proc/net/arp`) for
 * peers on that interface. On Android 10+ the ARP table may be empty due to
 * sandboxing, in which case the access point is still reported as active but the
 * client list may be incomplete.
 */
object HotspotMonitor {

    private val AP_INTERFACE_PREFIXES = listOf(
        "ap", "softap", "swlan", "wlan1", "wlan2", "rndis", "usb", "bt-pan",
    )

    // Common tethering subnets: Wi-Fi 192.168.43.x, USB 192.168.42.x, BT 192.168.44.x.
    private val AP_SUBNET_PREFIXES = listOf("192.168.43.", "192.168.42.", "192.168.44.")

    fun observe(intervalMs: Long = 3_000): Flow<HotspotState> = flow {
        while (true) {
            emit(withContext(Dispatchers.IO) { snapshot() })
            delay(intervalMs)
        }
    }

    fun snapshot(): HotspotState {
        val ap = findApInterface()
        val names = ap?.let { setOf(it.name) } ?: apLikeInterfaceNames()
        val clients = readArpTable(names)
        return HotspotState(
            active = ap != null,
            interfaceName = ap?.name,
            ipAddress = ap?.ip,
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

    private fun apLikeInterfaceNames(): Set<String> = try {
        NetworkInterface.getNetworkInterfaces()?.let { Collections.list(it) }.orEmpty()
            .mapNotNull { it.name }
            .filter { name -> AP_INTERFACE_PREFIXES.any { name.startsWith(it) } && name != "wlan0" }
            .toSet()
    } catch (e: Exception) {
        emptySet()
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

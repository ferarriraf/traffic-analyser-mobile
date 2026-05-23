package com.compleus.trafficanalyser.hotspot

/** A device seen connected to this phone's hotspot. */
data class HotspotClient(
    val ipAddress: String,
    val macAddress: String,
    val iface: String,
)

/** Snapshot of the tethering / access-point state of this device. */
data class HotspotState(
    val active: Boolean = false,
    val interfaceName: String? = null,
    val ipAddress: String? = null,
    val clients: List<HotspotClient> = emptyList(),
) {
    val clientCount: Int get() = clients.size
}

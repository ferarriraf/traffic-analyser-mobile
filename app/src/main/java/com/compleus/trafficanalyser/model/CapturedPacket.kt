package com.compleus.trafficanalyser.model

/**
 * A single packet observed on the VPN tun interface, reduced to the fields the
 * UI needs. This is intentionally lightweight and immutable so it can be shared
 * across threads and rendered in a list without further parsing.
 */
data class CapturedPacket(
    val id: Long,
    val timestampMs: Long,
    val ipVersion: Int,
    val protocol: Protocol,
    val sourceIp: String,
    val sourcePort: Int,
    val destIp: String,
    val destPort: Int,
    val totalLength: Int,
    val payloadLength: Int,
    val ttl: Int,
    val tcpFlags: String?,
    val uid: Int = -1,
) {
    val hasPorts: Boolean
        get() = protocol == Protocol.TCP || protocol == Protocol.UDP

    val source: String
        get() = if (hasPorts) "$sourceIp:$sourcePort" else sourceIp

    val destination: String
        get() = if (hasPorts) "$destIp:$destPort" else destIp
}

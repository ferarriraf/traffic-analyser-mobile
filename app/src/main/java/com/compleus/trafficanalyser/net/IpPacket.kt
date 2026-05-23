package com.compleus.trafficanalyser.net

import java.net.InetAddress

/**
 * A thin parser over a raw IP datagram sitting in [raw] (valid for [length] bytes).
 *
 * It does not copy the backing array, so callers must finish reading before the
 * buffer is reused. Only the fields needed for display and IPv4 forwarding are
 * decoded. IPv6 is parsed enough to be displayed but is not forwarded.
 */
class IpPacket private constructor(
    val raw: ByteArray,
    val length: Int,
    val version: Int,
    val protocol: Int,
    val headerLength: Int,
    val srcAddr: ByteArray,
    val dstAddr: ByteArray,
) {
    val sourceIp: String = bytesToIp(srcAddr)
    val destIp: String = bytesToIp(dstAddr)

    /** Offset of the transport (L4) header within [raw]. */
    val l4Offset: Int get() = headerLength

    val ttl: Int
        get() = if (version == 4) u(raw[8]) else u(raw[7]) // IPv6 hop limit

    // ---- TCP / UDP common ----
    val sourcePort: Int
        get() = if (hasPorts) read16(l4Offset) else 0
    val destPort: Int
        get() = if (hasPorts) read16(l4Offset + 2) else 0

    private val hasPorts: Boolean get() = protocol == 6 || protocol == 17

    // ---- UDP ----
    val udpPayloadOffset: Int get() = l4Offset + 8
    val udpPayloadLength: Int get() = (length - udpPayloadOffset).coerceAtLeast(0)

    // ---- TCP ----
    val tcpDataOffset: Int
        get() = ((u(raw[l4Offset + 12]) shr 4) and 0x0F) * 4
    val tcpSeq: Long get() = read32(l4Offset + 4)
    val tcpAck: Long get() = read32(l4Offset + 8)
    val tcpFlagsByte: Int get() = u(raw[l4Offset + 13]) and 0x3F
    val tcpPayloadOffset: Int get() = l4Offset + tcpDataOffset
    val tcpPayloadLength: Int get() = (length - tcpPayloadOffset).coerceAtLeast(0)

    val tcpFin: Boolean get() = tcpFlagsByte and 0x01 != 0
    val tcpSyn: Boolean get() = tcpFlagsByte and 0x02 != 0
    val tcpRst: Boolean get() = tcpFlagsByte and 0x04 != 0
    val tcpPsh: Boolean get() = tcpFlagsByte and 0x08 != 0
    val tcpAckFlag: Boolean get() = tcpFlagsByte and 0x10 != 0

    fun tcpFlagsLabel(): String = buildString {
        if (tcpSyn) append("SYN ")
        if (tcpAckFlag) append("ACK ")
        if (tcpFin) append("FIN ")
        if (tcpRst) append("RST ")
        if (tcpPsh) append("PSH ")
    }.trim().ifEmpty { "-" }

    private fun read16(off: Int): Int = (u(raw[off]) shl 8) or u(raw[off + 1])
    private fun read32(off: Int): Long =
        ((u(raw[off]).toLong() shl 24) or (u(raw[off + 1]).toLong() shl 16) or
            (u(raw[off + 2]).toLong() shl 8) or u(raw[off + 3]).toLong()) and 0xFFFFFFFFL

    companion object {
        private fun u(b: Byte): Int = b.toInt() and 0xFF

        private fun bytesToIp(addr: ByteArray): String = try {
            InetAddress.getByAddress(addr).hostAddress ?: "?"
        } catch (_: Exception) {
            "?"
        }

        /** Returns null if the buffer is too small or the version is unsupported. */
        fun parse(raw: ByteArray, length: Int): IpPacket? {
            if (length < 1) return null
            val version = (u(raw[0]) shr 4) and 0x0F
            return when (version) {
                4 -> parseV4(raw, length)
                6 -> parseV6(raw, length)
                else -> null
            }
        }

        private fun parseV4(raw: ByteArray, length: Int): IpPacket? {
            if (length < 20) return null
            val ihl = (u(raw[0]) and 0x0F) * 4
            if (ihl < 20 || ihl > length) return null
            val protocol = u(raw[9])
            val src = raw.copyOfRange(12, 16)
            val dst = raw.copyOfRange(16, 20)
            return IpPacket(raw, length, 4, protocol, ihl, src, dst)
        }

        private fun parseV6(raw: ByteArray, length: Int): IpPacket? {
            if (length < 40) return null
            val nextHeader = u(raw[6])
            val src = raw.copyOfRange(8, 24)
            val dst = raw.copyOfRange(24, 40)
            return IpPacket(raw, length, 6, nextHeader, 40, src, dst)
        }
    }
}

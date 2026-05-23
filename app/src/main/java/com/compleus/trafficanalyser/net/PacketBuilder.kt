package com.compleus.trafficanalyser.net

import java.nio.ByteBuffer

/**
 * Builds IPv4 datagrams (UDP and TCP) that are written back to the tun interface
 * so the local apps receive replies coming from the real network. All multi-byte
 * fields are big-endian (network order) and checksums are filled in.
 */
object PacketBuilder {

    private const val IP_HEADER_LEN = 20
    private const val TCP_HEADER_LEN = 20
    private const val UDP_HEADER_LEN = 8
    private const val DEFAULT_TTL = 64

    /** Builds an IPv4/UDP datagram. [src]/[dst] are 4-byte addresses. */
    fun buildUdp(
        src: ByteArray,
        srcPort: Int,
        dst: ByteArray,
        dstPort: Int,
        payload: ByteArray,
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size,
    ): ByteArray {
        val total = IP_HEADER_LEN + UDP_HEADER_LEN + payloadLength
        val buf = ByteBuffer.allocate(total)
        writeIpHeader(buf, total, 17, src, dst)
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort((UDP_HEADER_LEN + payloadLength).toShort())
        buf.putShort(0) // checksum 0 = disabled for IPv4 UDP
        buf.put(payload, payloadOffset, payloadLength)
        val out = buf.array()
        fillIpChecksum(out)
        return out
    }

    /** Builds an IPv4/TCP segment with the given control fields and optional payload. */
    fun buildTcp(
        src: ByteArray,
        srcPort: Int,
        dst: ByteArray,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray? = null,
        payloadOffset: Int = 0,
        payloadLength: Int = payload?.size ?: 0,
    ): ByteArray {
        val total = IP_HEADER_LEN + TCP_HEADER_LEN + payloadLength
        val buf = ByteBuffer.allocate(total)
        writeIpHeader(buf, total, 6, src, dst)

        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putInt(seq.toInt())
        buf.putInt(ack.toInt())
        buf.put((5 shl 4).toByte()) // data offset = 5 words, no options
        buf.put(flags.toByte())
        buf.putShort(window.toShort())
        buf.putShort(0) // checksum placeholder
        buf.putShort(0) // urgent pointer
        if (payload != null && payloadLength > 0) {
            buf.put(payload, payloadOffset, payloadLength)
        }

        val out = buf.array()
        fillIpChecksum(out)
        fillTcpChecksum(out, src, dst, TCP_HEADER_LEN + payloadLength)
        return out
    }

    // TCP control flag bits.
    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10

    private fun writeIpHeader(buf: ByteBuffer, total: Int, protocol: Int, src: ByteArray, dst: ByteArray) {
        buf.put(0x45.toByte())
        buf.put(0)
        buf.putShort(total.toShort())
        buf.putShort(0) // identification
        buf.putShort(0x4000.toShort()) // don't fragment
        buf.put(DEFAULT_TTL.toByte())
        buf.put(protocol.toByte())
        buf.putShort(0) // header checksum placeholder
        buf.put(src)
        buf.put(dst)
    }

    private fun fillIpChecksum(packet: ByteArray) {
        packet[10] = 0
        packet[11] = 0
        val sum = checksum(packet, 0, IP_HEADER_LEN, 0)
        packet[10] = (sum shr 8).toByte()
        packet[11] = sum.toByte()
    }

    private fun fillTcpChecksum(packet: ByteArray, src: ByteArray, dst: ByteArray, tcpLength: Int) {
        val checkOffset = IP_HEADER_LEN + 16
        packet[checkOffset] = 0
        packet[checkOffset + 1] = 0
        // Pseudo-header: src(4) dst(4) zero(1) protocol(1) tcpLength(2).
        var acc = 0L
        acc += ((src[0].toInt() and 0xFF) shl 8) + (src[1].toInt() and 0xFF)
        acc += ((src[2].toInt() and 0xFF) shl 8) + (src[3].toInt() and 0xFF)
        acc += ((dst[0].toInt() and 0xFF) shl 8) + (dst[1].toInt() and 0xFF)
        acc += ((dst[2].toInt() and 0xFF) shl 8) + (dst[3].toInt() and 0xFF)
        acc += 6L // protocol
        acc += tcpLength.toLong()
        val sum = checksum(packet, IP_HEADER_LEN, tcpLength, acc)
        packet[checkOffset] = (sum shr 8).toByte()
        packet[checkOffset + 1] = sum.toByte()
    }

    /** 16-bit one's complement checksum over [length] bytes from [offset], seeded with [initial]. */
    private fun checksum(data: ByteArray, offset: Int, length: Int, initial: Long): Int {
        var sum = initial
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) + (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while (sum shr 16 != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }
}

package com.compleus.trafficanalyser.net

import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey

/**
 * Forwards IPv4 UDP datagrams. Each flow (app port -> server) gets a protected
 * [DatagramChannel] connected to the destination; replies are wrapped back into
 * IP/UDP datagrams and written to tun. Idle flows are reaped by [sweepIdle].
 *
 * All methods run on the bridge's network thread.
 */
class UdpForwarder(private val bridge: PacketBridge) {

    private val flows = HashMap<String, UdpFlow>()

    fun handleOutbound(packet: IpPacket) {
        val key = "${packet.sourceIp}:${packet.sourcePort}>${packet.destIp}:${packet.destPort}"
        val flow = flows[key] ?: createFlow(packet, key)?.also { flows[key] = it } ?: return
        flow.lastActive = System.currentTimeMillis()
        val len = packet.udpPayloadLength
        if (len > 0) {
            val payload = packet.raw.copyOfRange(packet.udpPayloadOffset, packet.udpPayloadOffset + len)
            flow.sendToServer(payload)
        }
    }

    private fun createFlow(packet: IpPacket, key: String): UdpFlow? {
        val channel = DatagramChannel.open()
        return try {
            channel.configureBlocking(false)
            if (!bridge.protect(channel.socket())) {
                channel.close()
                return null
            }
            val target = InetSocketAddress(InetAddress.getByAddress(packet.dstAddr), packet.destPort)
            channel.connect(target)
            val flow = UdpFlow(
                bridge = bridge,
                channel = channel,
                appAddr = packet.srcAddr.copyOf(),
                appPort = packet.sourcePort,
                serverAddr = packet.dstAddr.copyOf(),
                serverPort = packet.destPort,
                onClose = { flows.remove(key) },
            )
            flow.selectionKey = bridge.register(channel, SelectionKey.OP_READ, flow)
            flow
        } catch (e: Exception) {
            try {
                channel.close()
            } catch (_: Exception) {
            }
            null
        }
    }

    fun sweepIdle(now: Long) {
        val expired = flows.values.filter { now - it.lastActive > IDLE_TIMEOUT_MS }
        expired.forEach { it.close() }
    }

    fun closeAll() {
        ArrayList(flows.values).forEach { it.close() }
        flows.clear()
    }

    companion object {
        private const val IDLE_TIMEOUT_MS = 60_000L
    }
}

private class UdpFlow(
    private val bridge: PacketBridge,
    private val channel: DatagramChannel,
    private val appAddr: ByteArray,
    private val appPort: Int,
    private val serverAddr: ByteArray,
    private val serverPort: Int,
    private val onClose: () -> Unit,
) : PacketBridge.ChannelHandler {

    var lastActive: Long = System.currentTimeMillis()
    var selectionKey: SelectionKey? = null

    private val readBuffer = ByteBuffer.allocate(65_535)

    fun sendToServer(payload: ByteArray) {
        try {
            channel.write(ByteBuffer.wrap(payload))
        } catch (e: Exception) {
            close()
        }
    }

    override fun onReadable(key: SelectionKey) {
        try {
            readBuffer.clear()
            val n = channel.read(readBuffer)
            if (n <= 0) return
            readBuffer.flip()
            val data = ByteArray(n)
            readBuffer.get(data)
            val datagram = PacketBuilder.buildUdp(
                src = serverAddr,
                srcPort = serverPort,
                dst = appAddr,
                dstPort = appPort,
                payload = data,
            )
            bridge.writeToTun(datagram, datagram.size)
            lastActive = System.currentTimeMillis()
        } catch (e: Exception) {
            close()
        }
    }

    fun close() {
        try {
            selectionKey?.cancel()
        } catch (_: Exception) {
        }
        try {
            channel.close()
        } catch (_: Exception) {
        }
        onClose()
    }
}

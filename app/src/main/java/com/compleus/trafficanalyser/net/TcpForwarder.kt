package com.compleus.trafficanalyser.net

import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.SocketChannel
import java.util.ArrayDeque

/**
 * Forwards IPv4 TCP using a userspace split proxy: it terminates the connection
 * facing the local app (synthesising the handshake, ACKs and teardown) while
 * relaying the byte stream over a real protected [SocketChannel] to the server.
 *
 * This is a pragmatic implementation tuned for the tun interface, which is a
 * reliable, in-order local pipe: it does not implement retransmission timers,
 * congestion control or receive-window enforcement. It is enough for everyday
 * browsing and app traffic; it has not been validated against adversarial or
 * lossy conditions. All methods run on the bridge's network thread.
 */
class TcpForwarder(private val bridge: PacketBridge) {

    private val connections = HashMap<String, TcpConnection>()

    fun handleOutbound(packet: IpPacket) {
        val key = "${packet.sourceIp}:${packet.sourcePort}>${packet.destIp}:${packet.destPort}"
        val existing = connections[key]
        if (existing == null) {
            if (packet.tcpSyn && !packet.tcpAckFlag) {
                val conn = TcpConnection(
                    bridge = bridge,
                    appAddr = packet.srcAddr.copyOf(),
                    appPort = packet.sourcePort,
                    serverAddr = packet.dstAddr.copyOf(),
                    serverPort = packet.destPort,
                    onClose = { connections.remove(key) },
                )
                connections[key] = conn
                conn.onClientSyn(packet)
            }
            return
        }
        existing.onClientPacket(packet)
    }

    fun closeAll() {
        ArrayList(connections.values).forEach { it.abort() }
        connections.clear()
    }
}

private const val MASK = 0xFFFFFFFFL
private const val OUR_WINDOW = 65535

private class TcpConnection(
    private val bridge: PacketBridge,
    private val appAddr: ByteArray,
    private val appPort: Int,
    private val serverAddr: ByteArray,
    private val serverPort: Int,
    private val onClose: () -> Unit,
) : PacketBridge.ChannelHandler {

    private enum class State { CONNECTING, ESTABLISHED, CLOSED }

    private var state = State.CONNECTING
    private var channel: SocketChannel? = null
    private var selectionKey: SelectionKey? = null

    private var mySeq = System.nanoTime() and MASK   // next seq we send to the app
    private var theirSeq = 0L                          // next seq we expect from the app

    private var connected = false
    private var finFromApp = false
    private var finToApp = false

    private val pendingToServer = ArrayDeque<ByteBuffer>()

    fun onClientSyn(packet: IpPacket) {
        theirSeq = (packet.tcpSeq + 1) and MASK
        val ch = try {
            SocketChannel.open().apply {
                configureBlocking(false)
                socket().tcpNoDelay = true
            }
        } catch (e: Exception) {
            sendReset()
            cleanup()
            return
        }
        channel = ch
        if (!bridge.protect(ch.socket())) {
            sendReset()
            abort()
            return
        }
        try {
            ch.connect(InetSocketAddress(InetAddress.getByAddress(serverAddr), serverPort))
            selectionKey = bridge.register(ch, SelectionKey.OP_CONNECT, this)
        } catch (e: Exception) {
            sendReset()
            abort()
        }
    }

    override fun onConnectable(key: SelectionKey) {
        val ch = channel ?: return
        val done = try {
            ch.finishConnect()
        } catch (e: Exception) {
            sendReset()
            abort()
            return
        }
        if (!done) return
        connected = true
        state = State.ESTABLISHED
        sendToApp(PacketBuilder.SYN or PacketBuilder.ACK, null)
        mySeq = (mySeq + 1) and MASK
        key.interestOps(SelectionKey.OP_READ)
        flushToServer()
    }

    fun onClientPacket(packet: IpPacket) {
        if (state == State.CLOSED) return
        if (packet.tcpRst) {
            abort()
            return
        }
        if (state == State.CONNECTING) return // SYN retransmit; ignore until connected

        val payloadLen = packet.tcpPayloadLength
        val seq = packet.tcpSeq

        if (payloadLen > 0) {
            if (seq == theirSeq) {
                val off = packet.tcpPayloadOffset
                val data = packet.raw.copyOfRange(off, off + payloadLen)
                theirSeq = (theirSeq + payloadLen) and MASK
                writeToServer(data)
                sendAck()
            } else {
                // Retransmit or out-of-order: re-acknowledge what we have.
                sendAck()
            }
        }

        if (packet.tcpFin) {
            val finSeq = (seq + payloadLen) and MASK
            if (finSeq == theirSeq && !finFromApp) {
                finFromApp = true
                theirSeq = (theirSeq + 1) and MASK
                sendAck()
                try {
                    channel?.socket()?.shutdownOutput()
                } catch (_: Exception) {
                }
                if (finToApp) cleanup()
            }
        }
    }

    override fun onReadable(key: SelectionKey) {
        val ch = channel ?: return
        val buffer = ByteBuffer.allocate(PacketBridge.MAX_TCP_PAYLOAD)
        val n = try {
            ch.read(buffer)
        } catch (e: Exception) {
            sendReset()
            abort()
            return
        }
        when {
            n > 0 -> {
                buffer.flip()
                val data = ByteArray(n)
                buffer.get(data)
                sendToApp(PacketBuilder.ACK or PacketBuilder.PSH, data)
                mySeq = (mySeq + n) and MASK
            }
            n < 0 -> {
                if (!finToApp) {
                    sendToApp(PacketBuilder.FIN or PacketBuilder.ACK, null)
                    mySeq = (mySeq + 1) and MASK
                    finToApp = true
                }
                key.interestOps(key.interestOps() and SelectionKey.OP_READ.inv())
                if (finFromApp) cleanup()
            }
        }
    }

    override fun onWritable(key: SelectionKey) {
        flushToServer()
    }

    private fun writeToServer(data: ByteArray) {
        pendingToServer.add(ByteBuffer.wrap(data))
        flushToServer()
    }

    private fun flushToServer() {
        val ch = channel ?: return
        if (!connected) return
        try {
            while (pendingToServer.isNotEmpty()) {
                val buf = pendingToServer.peek()
                ch.write(buf)
                if (buf.hasRemaining()) {
                    addInterest(SelectionKey.OP_WRITE)
                    return
                }
                pendingToServer.poll()
            }
            removeInterest(SelectionKey.OP_WRITE)
        } catch (e: Exception) {
            sendReset()
            abort()
        }
    }

    private fun sendAck() = sendToApp(PacketBuilder.ACK, null)

    private fun sendToApp(flags: Int, payload: ByteArray?) {
        val packet = PacketBuilder.buildTcp(
            src = serverAddr,
            srcPort = serverPort,
            dst = appAddr,
            dstPort = appPort,
            seq = mySeq,
            ack = theirSeq,
            flags = flags,
            window = OUR_WINDOW,
            payload = payload,
        )
        bridge.writeToTun(packet, packet.size)
    }

    private fun sendReset() {
        if (state == State.CLOSED) return
        val packet = PacketBuilder.buildTcp(
            src = serverAddr,
            srcPort = serverPort,
            dst = appAddr,
            dstPort = appPort,
            seq = mySeq,
            ack = theirSeq,
            flags = PacketBuilder.RST or PacketBuilder.ACK,
            window = 0,
        )
        bridge.writeToTun(packet, packet.size)
    }

    private fun addInterest(op: Int) {
        selectionKey?.takeIf { it.isValid }?.let { it.interestOps(it.interestOps() or op) }
    }

    private fun removeInterest(op: Int) {
        selectionKey?.takeIf { it.isValid }?.let { it.interestOps(it.interestOps() and op.inv()) }
    }

    fun abort() {
        cleanup()
    }

    private fun cleanup() {
        if (state == State.CLOSED) return
        state = State.CLOSED
        try {
            selectionKey?.cancel()
        } catch (_: Exception) {
        }
        try {
            channel?.close()
        } catch (_: Exception) {
        }
        onClose()
    }
}

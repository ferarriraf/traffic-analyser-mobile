package com.compleus.trafficanalyser.net

import android.os.ParcelFileDescriptor
import android.util.Log
import com.compleus.trafficanalyser.capture.PacketRepository
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Socket
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Heart of the capture engine. It owns the tun file descriptor and runs two
 * threads:
 *
 *  - the *device* thread reads outbound IP packets from tun, hands each one to
 *    [PacketRepository] for display, then forwards IPv4 TCP/UDP to the network.
 *  - the *network* thread runs a single NIO [Selector] loop. ALL socket and
 *    selector operations happen here, so connection state needs no locking.
 *
 * Cross-thread work (registering a freshly created channel, writing app data to
 * a server socket) is posted to the network thread via [post].
 */
class PacketBridge(
    private val pfd: ParcelFileDescriptor,
    private val protector: (Any) -> Boolean,
) {
    interface ChannelHandler {
        fun onConnectable(key: SelectionKey) {}
        fun onReadable(key: SelectionKey) {}
        fun onWritable(key: SelectionKey) {}
    }

    private val selector: Selector = Selector.open()
    private val tunIn = FileInputStream(pfd.fileDescriptor)
    private val tunOut = FileOutputStream(pfd.fileDescriptor)
    private val tunWriteLock = Any()
    private val pending = ConcurrentLinkedQueue<Runnable>()

    @Volatile private var running = false
    private var deviceThread: Thread? = null
    private var networkThread: Thread? = null

    private val udp = UdpForwarder(this)
    private val tcp = TcpForwarder(this)

    /** Optional hook to attribute a packet to the owning app's UID. */
    var uidResolver: ((IpPacket) -> Int)? = null

    fun start() {
        running = true
        networkThread = Thread({ networkLoop() }, "tun-network").apply { start() }
        deviceThread = Thread({ deviceLoop() }, "tun-device").apply { start() }
    }

    fun stop() {
        running = false
        try {
            selector.wakeup()
        } catch (_: Exception) {
        }
        try {
            tunIn.close()
        } catch (_: Exception) {
        }
        try {
            tunOut.close()
        } catch (_: Exception) {
        }
        try {
            pfd.close()
        } catch (_: Exception) {
        }
    }

    /** Registers a channel with the selector. Must run on the network thread. */
    fun register(channel: java.nio.channels.SelectableChannel, ops: Int, handler: ChannelHandler): SelectionKey =
        channel.register(selector, ops, handler)

    fun selector(): Selector = selector

    /** Schedules [block] to run on the network thread and wakes the selector. */
    fun post(block: Runnable) {
        pending.add(block)
        selector.wakeup()
    }

    fun protect(socket: Socket): Boolean = protector(socket)
    fun protect(socket: DatagramSocket): Boolean = protector(socket)

    /** Writes a fully built IP datagram back to the device. Network thread only. */
    fun writeToTun(packet: ByteArray, length: Int) {
        try {
            synchronized(tunWriteLock) {
                tunOut.write(packet, 0, length)
            }
        } catch (e: Exception) {
            Log.w(TAG, "tun write failed: ${e.message}")
        }
    }

    private fun deviceLoop() {
        val buffer = ByteArray(READ_BUFFER)
        while (running) {
            val n = try {
                tunIn.read(buffer)
            } catch (e: Exception) {
                break
            }
            if (n <= 0) {
                if (n < 0) break else continue
            }
            val packet = IpPacket.parse(buffer, n) ?: continue
            val uid = uidResolver?.invoke(packet) ?: -1
            PacketRepository.add(packet, uid)
            if (packet.version != 4) continue
            if (packet.protocol != 6 && packet.protocol != 17) continue
            val copy = buffer.copyOf(n)
            post { dispatchOutbound(copy, n) }
        }
    }

    private fun dispatchOutbound(raw: ByteArray, length: Int) {
        val packet = IpPacket.parse(raw, length) ?: return
        when (packet.protocol) {
            6 -> tcp.handleOutbound(packet)
            17 -> udp.handleOutbound(packet)
        }
    }

    private fun networkLoop() {
        var lastSweep = System.currentTimeMillis()
        while (running) {
            try {
                selector.select(SELECT_TIMEOUT_MS)
            } catch (e: Exception) {
                if (!running) break else continue
            }
            while (true) {
                val task = pending.poll() ?: break
                try {
                    task.run()
                } catch (e: Exception) {
                    Log.w(TAG, "pending task failed: ${e.message}")
                }
            }
            val keys = selector.selectedKeys().iterator()
            while (keys.hasNext()) {
                val key = keys.next()
                keys.remove()
                if (!key.isValid) continue
                val handler = key.attachment() as? ChannelHandler ?: continue
                try {
                    if (key.isConnectable) handler.onConnectable(key)
                    if (key.isValid && key.isReadable) handler.onReadable(key)
                    if (key.isValid && key.isWritable) handler.onWritable(key)
                } catch (e: Exception) {
                    Log.d(TAG, "channel error: ${e.message}")
                    try {
                        key.channel().close()
                    } catch (_: Exception) {
                    }
                    key.cancel()
                }
            }
            val now = System.currentTimeMillis()
            if (now - lastSweep > SWEEP_INTERVAL_MS) {
                udp.sweepIdle(now)
                lastSweep = now
            }
        }
        closeQuietly()
    }

    private fun closeQuietly() {
        udp.closeAll()
        tcp.closeAll()
        try {
            selector.close()
        } catch (_: Exception) {
        }
    }

    companion object {
        private const val TAG = "PacketBridge"
        const val MTU = 1500
        const val MAX_TCP_PAYLOAD = MTU - 40 // IP(20) + TCP(20)
        private const val READ_BUFFER = 32_767
        private const val SELECT_TIMEOUT_MS = 1000L
        private const val SWEEP_INTERVAL_MS = 10_000L
    }
}

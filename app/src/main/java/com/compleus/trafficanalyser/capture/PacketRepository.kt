package com.compleus.trafficanalyser.capture

import com.compleus.trafficanalyser.model.CaptureStats
import com.compleus.trafficanalyser.model.CapturedPacket
import com.compleus.trafficanalyser.model.Protocol
import com.compleus.trafficanalyser.net.IpPacket
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Shared, in-memory store of captured packets and live statistics. The VPN
 * service feeds it from its capture thread; the UI observes [packets] and
 * [stats]. Emissions to the UI are batched (see [pump]) to stay responsive even
 * under heavy traffic.
 */
object PacketRepository {

    private const val MAX_PACKETS = 2000

    private val lock = Any()
    private val buffer = ArrayDeque<CapturedPacket>()
    private var nextId = 1L

    // Running totals for the current session.
    private var totalPackets = 0L
    private var totalBytes = 0L
    private var tcp = 0L
    private var udp = 0L
    private var other = 0L

    @Volatile private var dirty = false

    private val _packets = MutableStateFlow<List<CapturedPacket>>(emptyList())
    val packets: StateFlow<List<CapturedPacket>> = _packets

    private val _stats = MutableStateFlow(CaptureStats())
    val stats: StateFlow<CaptureStats> = _stats

    private val scope = CoroutineScope(Dispatchers.Default)
    private var pump: Job? = null

    fun startPump() {
        if (pump?.isActive == true) return
        pump = scope.launch {
            while (isActive) {
                if (dirty) flush()
                delay(200)
            }
        }
    }

    fun stopPump() {
        pump?.cancel()
        pump = null
        flush()
    }

    /** Records a parsed datagram. Cheap and lock-guarded; safe from any thread. */
    fun add(packet: IpPacket, uid: Int = -1) {
        val captured = packet.toCaptured(System.currentTimeMillis(), uid)
        synchronized(lock) {
            buffer.addFirst(captured)
            while (buffer.size > MAX_PACKETS) buffer.removeLast()
            totalPackets++
            totalBytes += packet.length
            when (captured.protocol) {
                Protocol.TCP -> tcp++
                Protocol.UDP -> udp++
                else -> other++
            }
        }
        dirty = true
    }

    fun clear() {
        synchronized(lock) {
            buffer.clear()
            nextId = 1L
            totalPackets = 0
            totalBytes = 0
            tcp = 0
            udp = 0
            other = 0
        }
        flush()
    }

    private fun flush() {
        val snapshot: List<CapturedPacket>
        val statsSnapshot: CaptureStats
        synchronized(lock) {
            snapshot = ArrayList(buffer)
            statsSnapshot = CaptureStats(totalPackets, totalBytes, tcp, udp, other)
            dirty = false
        }
        _packets.value = snapshot
        _stats.value = statsSnapshot
    }

    private fun IpPacket.toCaptured(timestamp: Long, uid: Int): CapturedPacket {
        val proto = Protocol.fromNumber(protocol)
        val payload = when (proto) {
            Protocol.TCP -> tcpPayloadLength
            Protocol.UDP -> udpPayloadLength
            else -> (length - l4Offset).coerceAtLeast(0)
        }
        val id = synchronized(lock) { nextId++ }
        return CapturedPacket(
            id = id,
            timestampMs = timestamp,
            ipVersion = version,
            protocol = proto,
            sourceIp = sourceIp,
            sourcePort = sourcePort,
            destIp = destIp,
            destPort = destPort,
            totalLength = length,
            payloadLength = payload,
            ttl = ttl,
            tcpFlags = if (proto == Protocol.TCP) tcpFlagsLabel() else null,
            uid = uid,
        )
    }
}

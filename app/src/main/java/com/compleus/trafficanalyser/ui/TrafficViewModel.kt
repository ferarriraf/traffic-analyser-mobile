package com.compleus.trafficanalyser.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.compleus.trafficanalyser.capture.CaptureState
import com.compleus.trafficanalyser.capture.PacketRepository
import com.compleus.trafficanalyser.hotspot.HotspotMonitor
import com.compleus.trafficanalyser.hotspot.HotspotState
import com.compleus.trafficanalyser.model.CapturedPacket
import com.compleus.trafficanalyser.model.Protocol
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn

enum class ProtocolFilter(val label: String) {
    ALL("Tous"),
    TCP("TCP"),
    UDP("UDP"),
    OTHER("Autres"),
}

class TrafficViewModel : ViewModel() {

    val stats = PacketRepository.stats
    val capturing = CaptureState.running

    private val _filter = kotlinx.coroutines.flow.MutableStateFlow(ProtocolFilter.ALL)
    val filter: StateFlow<ProtocolFilter> = _filter

    val packets: StateFlow<List<CapturedPacket>> =
        combine(PacketRepository.packets, _filter) { list, filter ->
            when (filter) {
                ProtocolFilter.ALL -> list
                ProtocolFilter.TCP -> list.filter { it.protocol == Protocol.TCP }
                ProtocolFilter.UDP -> list.filter { it.protocol == Protocol.UDP }
                ProtocolFilter.OTHER -> list.filter {
                    it.protocol != Protocol.TCP && it.protocol != Protocol.UDP
                }
            }
        }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val hotspot: StateFlow<HotspotState> =
        HotspotMonitor.observe().stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5_000),
            HotspotState(),
        )

    fun setFilter(filter: ProtocolFilter) {
        _filter.value = filter
    }

    fun clear() = PacketRepository.clear()
}

package com.compleus.trafficanalyser.model

/** Cumulative counters for the current capture session. */
data class CaptureStats(
    val totalPackets: Long = 0,
    val totalBytes: Long = 0,
    val tcpPackets: Long = 0,
    val udpPackets: Long = 0,
    val otherPackets: Long = 0,
)

package com.compleus.trafficanalyser.model

/** Transport / network protocols recognised by the parser. */
enum class Protocol(val label: String) {
    TCP("TCP"),
    UDP("UDP"),
    ICMP("ICMP"),
    ICMPV6("ICMPv6"),
    OTHER("OTHER");

    companion object {
        /** Maps an IP protocol number (IPv4 "protocol" / IPv6 "next header") to an enum. */
        fun fromNumber(number: Int): Protocol = when (number) {
            6 -> TCP
            17 -> UDP
            1 -> ICMP
            58 -> ICMPV6
            else -> OTHER
        }
    }
}

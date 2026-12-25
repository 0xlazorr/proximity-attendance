package com.proximityattendance.storage

import com.proximityattendance.protocol.ProtocolCodec

data class LocalLogEntry(
    val seq: Long,
    val hostTime: Long,
    val flags: Int,
    val effectiveRssi: Int,
    val rawCheckIn: ByteArray,
    val prevHash: ByteArray,
    val recordHash: ByteArray,
)

/**
 * Stage 1-3 append-only SHA-256 hash-chained local attendance log on Android hosts.
 */
class HashChainedLog {
    private val entries = mutableListOf<LocalLogEntry>()
    private var headHash: ByteArray = ByteArray(32)

    fun head(): ByteArray = headHash.copyOf()

    fun size(): Int = entries.size

    fun append(hostTime: Long, flags: Int, effectiveRssi: Int, rawCheckIn: ByteArray): LocalLogEntry {
        val seq = entries.size.toLong()
        val prev = headHash.copyOf()
        val hash = ProtocolCodec.computeLogHash(prev, seq, hostTime, flags, effectiveRssi, rawCheckIn)
        val entry = LocalLogEntry(seq, hostTime, flags, effectiveRssi, rawCheckIn.copyOf(), prev, hash)
        entries.add(entry)
        headHash = hash
        return entry
    }

    fun verifyIntegrity(): Boolean {
        var prev = ByteArray(32)
        for ((idx, entry) in entries.withIndex()) {
            if (entry.seq != idx.toLong()) return false
            if (!entry.prevHash.contentEquals(prev)) return false
            val expected = ProtocolCodec.computeLogHash(
                prev,
                entry.seq,
                entry.hostTime,
                entry.flags,
                entry.effectiveRssi,
                entry.rawCheckIn,
            )
            if (!entry.recordHash.contentEquals(expected)) return false
            prev = expected
        }
        return prev.contentEquals(headHash)
    }

    fun allEntries(): List<LocalLogEntry> = entries.toList()
}

package com.proximityattendance.protocol

import java.security.MessageDigest
import java.util.UUID

/**
 * Explicit byte-level wire codec for ATT1 matching /spec/protocol.md and /spec/test-vectors.json.
 * All multi-byte integers are big-endian; bounds checks always execute before any byte reads.
 */
object Att1Constants {
    const val PROTO_VERSION: Byte = 0x01
    const val MSG_CHECKIN: Byte = 0x01
    const val MSG_CHALLENGE: Byte = 0x02
    const val MSG_RECEIPT: Byte = 0x03
    const val MSG_HOST_CERT: Byte = 0x04

    const val MAX_DER_SIG_LEN = 72
    const val MAX_ATT_PAYLOAD = 180
    const val NONCE_LEN = 16
    const val TAG_LEN = 8
    const val PUBKEY_SEC1_LEN = 65
    const val NONCE_TTL_SEC = 20L

    val DOMAIN_HOST_CERT = "ATT1-HOSTCERT".toByteArray(Charsets.US_ASCII)
    val DOMAIN_CHALLENGE = "ATT1-CHALLENGE".toByteArray(Charsets.US_ASCII)
    val DOMAIN_CHECKIN = "ATT1-CHECKIN".toByteArray(Charsets.US_ASCII)
    val DOMAIN_RECEIPT = "ATT1-RECEIPT".toByteArray(Charsets.US_ASCII)
    val DOMAIN_LOG = "ATT1-LOG".toByteArray(Charsets.US_ASCII)
    val DOMAIN_CHAINHEAD = "ATT1-CHAINHEAD".toByteArray(Charsets.US_ASCII)

    val SERVICE_UUID: UUID = UUID.fromString("7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0001")
    val CHAR_HOST_CERT: UUID = UUID.fromString("7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0002")
    val CHAR_CHALLENGE: UUID = UUID.fromString("7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0003")
    val CHAR_CHECKIN: UUID = UUID.fromString("7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0004")
    val CHAR_RECEIPT: UUID = UUID.fromString("7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0005")
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
}

enum class ReceiptResult(val code: Int) {
    OK(0),
    OK_DUPLICATE(1),
    UNKNOWN(2),
    EXPIRED(3),
    BAD_SIG(4),
    WINDOW_CLOSED(5),
    BUSY_RETRY(6);

    companion object {
        fun fromCode(code: Int): ReceiptResult =
            entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown receipt result code: $code")
    }
}

data class HostCertMsg(
    val version: Int,
    val hostId: Long,
    val courseId: Long,
    val validFrom: Long,
    val validTo: Long,
    val hostPubkey: ByteArray,
    val signature: ByteArray,
    val raw: ByteArray,
) {
    fun signedPayload(): ByteArray = Att1Constants.DOMAIN_HOST_CERT + raw.copyOfRange(0, 83)
}

data class ChallengeMsg(
    val version: Int,
    val sessionId: Long,
    val hostNonce: ByteArray,
    val hostTime: Long,
    val pingIndex: Int,
    val signature: ByteArray,
    val raw: ByteArray,
) {
    fun signedPayload(): ByteArray = Att1Constants.DOMAIN_CHALLENGE + raw.copyOfRange(0, 27)
}

data class CheckInMsg(
    val version: Int,
    val sessionId: Long,
    val hostNonce: ByteArray,
    val studentTag: ByteArray,
    val deviceCounter: Long,
    val rssiMedian: Int,
    val pingIndex: Int,
    val signature: ByteArray,
    val raw: ByteArray,
) {
    fun signedPayload(): ByteArray = Att1Constants.DOMAIN_CHECKIN + raw.copyOfRange(0, 36)
}

data class ReceiptMsg(
    val result: ReceiptResult,
    val sessionId: Long,
    val studentTag: ByteArray,
    val pingIndex: Int,
    val hostTime: Long,
    val signature: ByteArray,
    val raw: ByteArray,
) {
    fun signedPayload(): ByteArray = Att1Constants.DOMAIN_RECEIPT + raw.copyOfRange(0, 19)
}

object ProtocolCodec {
    private fun rdBe32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 24) or
            ((b[off + 1].toLong() and 0xFFL) shl 16) or
            ((b[off + 2].toLong() and 0xFFL) shl 8) or
            (b[off + 3].toLong() and 0xFFL)

    private fun wrBe16(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 8) and 0xFF).toByte()
        b[off + 1] = (v and 0xFF).toByte()
    }

    private fun wrBe32(b: ByteArray, off: Int, v: Long) {
        b[off] = ((v ushr 24) and 0xFFL).toByte()
        b[off + 1] = ((v ushr 16) and 0xFFL).toByte()
        b[off + 2] = ((v ushr 8) and 0xFFL).toByte()
        b[off + 3] = (v and 0xFFL).toByte()
    }

    fun computeStudentTag(studentPubkeySec1: ByteArray, sessionId: Long): ByteArray {
        require(studentPubkeySec1.size == Att1Constants.PUBKEY_SEC1_LEN && studentPubkeySec1[0] == 0x04.toByte()) {
            "Expected 65-byte uncompressed SEC1 P-256 public key"
        }
        val sid = ByteArray(4)
        wrBe32(sid, 0, sessionId)
        val md = MessageDigest.getInstance("SHA-256")
        md.update("TAG".toByteArray(Charsets.US_ASCII))
        md.update(studentPubkeySec1)
        md.update(sid)
        return md.digest().copyOfRange(0, Att1Constants.TAG_LEN)
    }

    fun buildCheckInBody(
        sessionId: Long,
        hostNonce: ByteArray,
        studentTag: ByteArray,
        deviceCounter: Long,
        rssiMedian: Int,
        pingIndex: Int,
    ): ByteArray {
        require(hostNonce.size == Att1Constants.NONCE_LEN)
        require(studentTag.size == Att1Constants.TAG_LEN)
        require(rssiMedian in -128..127)
        require(pingIndex in 0..255)
        val out = ByteArray(36)
        out[0] = Att1Constants.MSG_CHECKIN
        out[1] = Att1Constants.PROTO_VERSION
        wrBe32(out, 2, sessionId)
        System.arraycopy(hostNonce, 0, out, 6, Att1Constants.NONCE_LEN)
        System.arraycopy(studentTag, 0, out, 22, Att1Constants.TAG_LEN)
        wrBe32(out, 30, deviceCounter)
        out[34] = rssiMedian.toByte()
        out[35] = pingIndex.toByte()
        return out
    }

    fun parseHostCert(raw: ByteArray): HostCertMsg {
        require(raw.size in 84..Att1Constants.MAX_ATT_PAYLOAD) { "HOST_CERT length out of bounds" }
        require(raw[0] == Att1Constants.MSG_HOST_CERT && raw[1] == Att1Constants.PROTO_VERSION) { "Bad HOST_CERT header" }
        val sigLen = raw[83].toInt() and 0xFF
        require(sigLen in 1..Att1Constants.MAX_DER_SIG_LEN && raw.size == 84 + sigLen) { "Bad HOST_CERT sig_len" }
        val pub = raw.copyOfRange(18, 83)
        require(pub[0] == 0x04.toByte()) { "HOST_CERT pubkey must be uncompressed SEC1" }
        return HostCertMsg(
            version = raw[1].toInt() and 0xFF,
            hostId = rdBe32(raw, 2),
            courseId = rdBe32(raw, 6),
            validFrom = rdBe32(raw, 10),
            validTo = rdBe32(raw, 14),
            hostPubkey = pub,
            signature = raw.copyOfRange(84, raw.size),
            raw = raw.copyOf(),
        )
    }

    fun parseChallenge(raw: ByteArray): ChallengeMsg {
        require(raw.size in 28..100) { "CHALLENGE length out of bounds" }
        require(raw[0] == Att1Constants.MSG_CHALLENGE && raw[1] == Att1Constants.PROTO_VERSION) { "Bad CHALLENGE header" }
        val sigLen = raw[27].toInt() and 0xFF
        require(sigLen in 1..Att1Constants.MAX_DER_SIG_LEN && raw.size == 28 + sigLen) { "Bad CHALLENGE sig_len" }
        return ChallengeMsg(
            version = raw[1].toInt() and 0xFF,
            sessionId = rdBe32(raw, 2),
            hostNonce = raw.copyOfRange(6, 22),
            hostTime = rdBe32(raw, 22),
            pingIndex = raw[26].toInt() and 0xFF,
            signature = raw.copyOfRange(28, raw.size),
            raw = raw.copyOf(),
        )
    }

    fun parseCheckIn(raw: ByteArray): CheckInMsg {
        require(raw.size in 37..109) { "CHECKIN length out of bounds" }
        require(raw[0] == Att1Constants.MSG_CHECKIN && raw[1] == Att1Constants.PROTO_VERSION) { "Bad CHECKIN header" }
        val sigLen = raw[36].toInt() and 0xFF
        require(sigLen in 1..Att1Constants.MAX_DER_SIG_LEN && raw.size == 37 + sigLen) { "Bad CHECKIN sig_len" }
        return CheckInMsg(
            version = raw[1].toInt() and 0xFF,
            sessionId = rdBe32(raw, 2),
            hostNonce = raw.copyOfRange(6, 22),
            studentTag = raw.copyOfRange(22, 30),
            deviceCounter = rdBe32(raw, 30),
            rssiMedian = raw[34].toInt(),
            pingIndex = raw[35].toInt() and 0xFF,
            signature = raw.copyOfRange(37, raw.size),
            raw = raw.copyOf(),
        )
    }

    fun parseReceipt(raw: ByteArray): ReceiptMsg {
        require(raw.size in 20..92) { "RECEIPT length out of bounds" }
        require(raw[0] == Att1Constants.MSG_RECEIPT) { "Bad RECEIPT header" }
        val sigLen = raw[19].toInt() and 0xFF
        require(sigLen in 1..Att1Constants.MAX_DER_SIG_LEN && raw.size == 20 + sigLen) { "Bad RECEIPT sig_len" }
        return ReceiptMsg(
            result = ReceiptResult.fromCode(raw[1].toInt() and 0xFF),
            sessionId = rdBe32(raw, 2),
            studentTag = raw.copyOfRange(6, 14),
            pingIndex = raw[14].toInt() and 0xFF,
            hostTime = rdBe32(raw, 15),
            signature = raw.copyOfRange(20, raw.size),
            raw = raw.copyOf(),
        )
    }

    fun computeLogHash(
        prevHash: ByteArray,
        seq: Long,
        hostTime: Long,
        flags: Int,
        effectiveRssi: Int,
        rawCheckIn: ByteArray,
    ): ByteArray {
        require(prevHash.size == 32)
        val hdr = ByteArray(13)
        wrBe32(hdr, 0, seq)
        wrBe32(hdr, 4, hostTime)
        wrBe16(hdr, 8, flags)
        hdr[10] = effectiveRssi.toByte()
        wrBe16(hdr, 11, rawCheckIn.size)
        val md = MessageDigest.getInstance("SHA-256")
        md.update(Att1Constants.DOMAIN_LOG)
        md.update(prevHash)
        md.update(hdr)
        md.update(rawCheckIn)
        return md.digest()
    }
}

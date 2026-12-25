package com.proximityattendance

import com.proximityattendance.crypto.KeystoreCrypto
import com.proximityattendance.protocol.ProtocolCodec
import com.proximityattendance.storage.HashChainedLog
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Cross-platform test verifying Kotlin ProtocolCodec & KeystoreCrypto against /spec/test-vectors.json.
 */
class ProtocolVectorTest {
    private fun hex(s: String): ByteArray =
        ByteArray(s.length / 2) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    @Test
    fun verifyGoldenSpecVectors() {
        val vectorsFile = File("../../spec/test-vectors.json")
        val json = JSONObject(vectorsFile.readText())
        val keys = json.getJSONObject("keys")
        val sessionId = json.getJSONObject("session").getLong("session_id")

        val rootPub = hex(keys.getString("root_pubkey_hex"))
        val hostPub = hex(keys.getString("host_pubkey_hex"))
        val s1Pub = hex(keys.getString("student1_pubkey_hex"))

        val expectedS1Tag = hex(json.getJSONObject("student_tags").getString("student1_tag_hex"))
        assertArrayEquals(expectedS1Tag, ProtocolCodec.computeStudentTag(s1Pub, sessionId))

        val cert = ProtocolCodec.parseHostCert(hex(json.getJSONObject("host_cert").getString("wire_hex")))
        assertTrue(KeystoreCrypto.verifyDer(rootPub, cert.signedPayload(), cert.signature))
        assertArrayEquals(hostPub, cert.hostPubkey)

        val handshakes = json.getJSONArray("handshakes")
        val log = HashChainedLog()
        val chainRecs = json.getJSONObject("hash_chain").getJSONArray("records")

        for (i in 0 until handshakes.length()) {
            val hs = handshakes.getJSONObject(i)
            val ch = ProtocolCodec.parseChallenge(hex(hs.getString("challenge_hex")))
            assertTrue(KeystoreCrypto.verifyDer(hostPub, ch.signedPayload(), ch.signature))

            val ci = ProtocolCodec.parseCheckIn(hex(hs.getString("checkin_hex")))
            val stuPub = hex(keys.getString("${hs.getString("student")}_pubkey_hex"))
            assertTrue(KeystoreCrypto.verifyDer(stuPub, ci.signedPayload(), ci.signature))

            val rc = ProtocolCodec.parseReceipt(hex(hs.getString("receipt_hex")))
            assertTrue(KeystoreCrypto.verifyDer(hostPub, rc.signedPayload(), rc.signature))

            val recSpec = chainRecs.getJSONObject(i)
            val entry = log.append(
                recSpec.getLong("host_time"),
                recSpec.getInt("flags"),
                recSpec.getInt("effective_rssi"),
                ci.raw,
            )
            assertArrayEquals(hex(recSpec.getString("record_hash_hex")), entry.recordHash)
        }
        assertTrue(log.verifyIntegrity())
        assertEquals(2, log.size())
    }
}

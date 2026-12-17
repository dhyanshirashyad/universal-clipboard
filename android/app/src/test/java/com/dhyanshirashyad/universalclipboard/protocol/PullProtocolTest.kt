package com.dhyanshirashyad.universalclipboard.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PullProtocolTest {
    @Test
    fun pullProfileConstantMatchesCrossPlatformWireSpec() {
        assertEquals("clipboard_pull_v1", PULL_PROFILE)
    }

    @Test
    fun pullResponseWireFormatMatchesPythonServerAvailableAndEmpty() {
        val localId = "0".repeat(64)
        val remoteId = "1".repeat(64)
        val root = ByteArray(32) { 7 }
        val shared = ByteArray(32) { 9 }
        val salt = ByteArray(32) { 3 }
        val serverCipher = SessionCipher(remoteId, localId, root, shared, salt)
        val clientCipher = SessionCipher(localId, remoteId, root, shared, salt)

        // Python server sends status="available" with lamport_clock and no embedded event
        val req1 = "b".repeat(32)
        val req2 = "c".repeat(32)
        val availFrame = serverCipher.seal(
            "clipboard_pull_response",
            req1,
            12L,
            0L,
            System.currentTimeMillis(),
            30L,
            json("request_id" to req1, "responder_device_id" to remoteId, "status" to "available", "lamport_clock" to 12L),
        )
        val openedAvail = clientCipher.open(availFrame, "clipboard_pull_response")
        assertEquals("available", openedAvail.payload.string("status"))
        assertEquals(req1, openedAvail.payload.string("request_id"))
        assertEquals(12L, openedAvail.payload.integer("lamport_clock"))

        // Rejected / empty response
        val emptyFrame = serverCipher.seal(
            "clipboard_pull_response",
            req2,
            12L,
            0L,
            System.currentTimeMillis(),
            30L,
            json("request_id" to req2, "responder_device_id" to remoteId, "status" to "empty", "lamport_clock" to 12L),
        )
        val openedEmpty = clientCipher.open(emptyFrame, "clipboard_pull_response")
        assertEquals("empty", openedEmpty.payload.string("status"))

        // Wrong responder_device_id or event origin fails validation
        val eventId = "a".repeat(32)
        val raw = checkedText("Android V0.20.3 pull test")
        val now = System.currentTimeMillis()
        val eventJson = json(
            "event_id" to eventId,
            "origin_device_id" to remoteId,
            "origin_device_name" to "Windows Host",
            "lamport_clock" to 12L,
            "origin_seq" to 1L,
            "created_at_ms" to now,
            "ttl_seconds" to 120L,
            "content_type" to TEXT_MIME,
            "text" to "Android V0.20.3 pull test",
            "content_sha256" to hex(digest(raw)),
            "byte_length" to raw.size,
        )
        assertEquals(
            "Android V0.20.3 pull test",
            validatedText(Decoded(Header("clipboard_event", eventId, remoteId, localId, 12L, 1L, now, 120L, "s1", 1L), eventJson)),
        )
        assertThrows(ProtocolFailure::class.java) {
            validatedText(Decoded(Header("clipboard_event", eventId, "2".repeat(64), localId, 12L, 1L, now, 120L, "s1", 1L), eventJson))
        }
    }
}

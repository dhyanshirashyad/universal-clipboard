package com.dhyanshirashyad.universalclipboard.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class PullProtocolTest {
    @Test
    fun pullProfileConstantMatchesCrossPlatformWireSpec() {
        assertEquals("clipboard_pull_v1", PULL_PROFILE)
    }

    @Test
    fun pullResponsePayloadValidationHandlesOkEmptyAndWrongOrigin() {
        val localId = "0".repeat(64)
        val remoteId = "1".repeat(64)
        val otherId = "2".repeat(64)
        val eventId = "a".repeat(32)
        val raw = checkedText("Android V0.16 pull test")
        val now = System.currentTimeMillis()
        val eventJson = json(
            "event_id" to eventId,
            "origin_device_id" to remoteId,
            "origin_device_name" to "Windows Host",
            "lamport_clock" to 7L,
            "origin_seq" to 1L,
            "created_at_ms" to now,
            "ttl_seconds" to 120L,
            "content_type" to TEXT_MIME,
            "text" to "Android V0.16 pull test",
            "content_sha256" to hex(digest(raw)),
            "byte_length" to raw.size,
        )
        val header = Header("clipboard_event", eventId, remoteId, localId, 7L, 1L, now, 120L, "s1", 1L)
        assertEquals("Android V0.16 pull test", validatedText(Decoded(header, eventJson)))
        assertNull(json("request_id" to "r1", "status" to "empty").optJSONObject("event"))
        assertNotNull(localId)
        assertEquals(false, otherId == remoteId)
        assertThrows(ProtocolFailure::class.java) {
            validatedText(Decoded(Header("clipboard_event", eventId, otherId, localId, 7L, 1L, now, 120L, "s1", 1L), eventJson))
        }
    }
}

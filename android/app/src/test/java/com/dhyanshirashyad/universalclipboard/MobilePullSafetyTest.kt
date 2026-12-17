package com.dhyanshirashyad.universalclipboard

import com.dhyanshirashyad.universalclipboard.protocol.SessionCipher
import com.dhyanshirashyad.universalclipboard.protocol.json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MobilePullSafetyTest {
    @Test
    fun interleavedPushDoesNotConsumeOrInheritPullPermission() {
        var nowElapsed = 1_000L
        val wallNow = 1_700_000_000_000L
        val coord = PullCoordinator(elapsedMs = { nowElapsed }, wallClockMs = { wallNow })
        var cbResult: String? = null

        coord.registerRequest("req1", "peerA", 1L) { cbResult = it }
        val arm = coord.onPullResponse("req1", "peerA", 1L, "available", "ev_pulled")
        assertTrue(arm is PullResponseDisposition.Armed)

        // Interleaved unsolicited push arrives BEFORE ev_pulled while autoReceive=false
        val pushDisp = coord.onIncomingEvent(
            peerId = "peerA",
            currentGeneration = 1L,
            eventId = "ev_unsolicited",
            issuedMs = wallNow,
            ttlSeconds = 120,
            sessionActive = true,
            canReceive = true,
            autoReceiveEnabled = false,
        )
        assertFalse(pushDisp.matchedPull)
        assertFalse(pushDisp.shouldWriteToClipboard)
        assertNull(cbResult)

        // Exact pulled event arrives next -> matchedPull=true and shouldWriteToClipboard=true
        val pullDisp = coord.onIncomingEvent(
            peerId = "peerA",
            currentGeneration = 1L,
            eventId = "ev_pulled",
            issuedMs = wallNow,
            ttlSeconds = 120,
            sessionActive = true,
            canReceive = true,
            autoReceiveEnabled = false,
        )
        assertTrue(pullDisp.matchedPull)
        assertTrue(pullDisp.shouldWriteToClipboard)
        assertNotNull(pullDisp.pullCallback)
    }

    @Test
    fun duplicateExpiredStaleGenerationAndMissingEventsAreHandledSafely() {
        var nowElapsed = 1_000L
        val wallNow = 1_700_000_000_000L
        val coord = PullCoordinator(elapsedMs = { nowElapsed }, wallClockMs = { wallNow })

        // 1) Duplicate event must be rejected even if a pull arms for it
        coord.registerRequest("req_dup", "peerA", 1L, null)
        assertTrue(coord.onPullResponse("req_dup", "peerA", 1L, "available", "ev_dup") is PullResponseDisposition.Armed)
        val first = coord.onIncomingEvent("peerA", 1L, "ev_dup", wallNow, 120, true, true, false)
        assertNull(first.rejectedReason)

        coord.registerRequest("req_dup2", "peerA", 1L, null)
        assertTrue(coord.onPullResponse("req_dup2", "peerA", 1L, "available", "ev_dup") is PullResponseDisposition.Armed)
        val second = coord.onIncomingEvent("peerA", 1L, "ev_dup", wallNow, 120, true, true, false)
        assertEquals("already_processed", second.rejectedReason)
        assertFalse(second.shouldWriteToClipboard)

        // 2) Stale grant after 5s expiry does not grant overwrite
        coord.registerRequest("req_stale", "peerA", 1L, null)
        assertTrue(coord.onPullResponse("req_stale", "peerA", 1L, "available", "ev_stale") is PullResponseDisposition.Armed)
        nowElapsed += 6_000L
        val stale = coord.onIncomingEvent("peerA", 1L, "ev_stale", wallNow, 120, true, true, false)
        assertFalse(stale.matchedPull)
        assertFalse(stale.shouldWriteToClipboard)

        // 3) Reconnect / session generation change rejects pending response
        var mismatchCb: String? = null
        coord.registerRequest("req_gen", "peerA", 1L) { mismatchCb = it }
        val genDisp = coord.onPullResponse("req_gen", "peerA", 2L, "available", "ev_gen")
        assertTrue(genDisp is PullResponseDisposition.SessionMismatch)
        (genDisp as PullResponseDisposition.SessionMismatch).callback?.invoke("Session changed")
        assertEquals("Session changed", mismatchCb)

        // 4) Missing event binding fails closed without arming
        var missingBindingCb: String? = null
        coord.registerRequest("req_nobind", "peerA", 2L) { missingBindingCb = it }
        val noBind = coord.onPullResponse("req_nobind", "peerA", 2L, "available", "")
        assertTrue(noBind is PullResponseDisposition.MissingEventBinding)
        (noBind as PullResponseDisposition.MissingEventBinding).callback?.invoke("Missing binding")
        assertEquals("Missing binding", missingBindingCb)

        // 5) Disconnect cancels both pending requests and armed grants
        val cancelled = mutableListOf<String>()
        coord.registerRequest("req_dc", "peerB", 1L) { cancelled.add(it) }
        coord.registerRequest("req_dc2", "peerB", 1L) { cancelled.add(it) }
        coord.onPullResponse("req_dc2", "peerB", 1L, "available", "ev_dc2")
        val cbs = coord.cancelForPeer("peerB", 1L)
        cbs.forEach { it("Disconnected") }
        assertEquals(2, cancelled.size)
    }

    @Test
    fun pullResponseDecodesOptionalEventId() {
        val localId = "0".repeat(64)
        val remoteId = "1".repeat(64)
        val root = ByteArray(32) { 7 }
        val shared = ByteArray(32) { 9 }
        val salt = ByteArray(32) { 3 }
        val serverCipher = SessionCipher(remoteId, localId, root, shared, salt)
        val clientCipher = SessionCipher(localId, remoteId, root, shared, salt)

        val reqId = "d".repeat(32)
        val evId = "e".repeat(32)
        val frame = serverCipher.seal(
            "clipboard_pull_response",
            reqId,
            5L,
            0L,
            System.currentTimeMillis(),
            30L,
            json(
                "request_id" to reqId,
                "responder_device_id" to remoteId,
                "status" to "available",
                "lamport_clock" to 5L,
                "event_id" to evId,
            ),
        )
        val opened = clientCipher.open(frame, "clipboard_pull_response")
        assertEquals(evId, opened.payload.optString("event_id", ""))
    }
}

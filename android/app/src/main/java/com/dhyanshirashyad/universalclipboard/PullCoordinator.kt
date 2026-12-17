package com.dhyanshirashyad.universalclipboard

internal data class PendingPullRequest(
    val requestId: String,
    val peerId: String,
    val generation: Long,
    val callback: ((String) -> Unit)?,
)

internal data class ArmedPullGrant(
    val requestId: String,
    val peerId: String,
    val generation: Long,
    val expectedEventId: String,
    val callback: ((String) -> Unit)?,
    val expiresAtMs: Long,
)

internal sealed class PullResponseDisposition {
    object IgnoredUnknown : PullResponseDisposition()
    data class SessionMismatch(val callback: ((String) -> Unit)?) : PullResponseDisposition()
    data class MissingEventBinding(val callback: ((String) -> Unit)?) : PullResponseDisposition()
    data class Armed(val grant: ArmedPullGrant, val supersededCallback: ((String) -> Unit)? = null) : PullResponseDisposition()
    data class CompletedNonAvailable(val status: String, val callback: ((String) -> Unit)?) : PullResponseDisposition()
}

internal data class IncomingEventDisposition(
    val matchedPull: Boolean,
    val pullCallback: ((String) -> Unit)?,
    val staleGrantCallback: ((String) -> Unit)?,
    val rejectedReason: String?,
    val shouldWriteToClipboard: Boolean,
)

/**
 * Serialized pull-request / event-correlation state machine.
 * All methods must be invoked from the serialized main-thread / single-owner executor.
 */
internal class PullCoordinator(
    private val elapsedMs: () -> Long,
    private val wallClockMs: () -> Long,
) {
    private val pendingPulls = mutableMapOf<String, PendingPullRequest>()
    private val armedPulls = mutableMapOf<Pair<String, String>, ArmedPullGrant>()
    private val seen = LinkedHashSet<Pair<String, String>>()

    fun registerRequest(requestId: String, peerId: String, generation: Long, callback: ((String) -> Unit)?) {
        pendingPulls[requestId] = PendingPullRequest(requestId, peerId, generation, callback)
    }

    fun expireRequest(requestId: String): ((String) -> Unit)? =
        pendingPulls.remove(requestId)?.callback

    fun failRequest(requestId: String): ((String) -> Unit)? =
        pendingPulls.remove(requestId)?.callback

    fun expireGrant(peerId: String, eventId: String): ((String) -> Unit)? =
        armedPulls.remove(peerId to eventId)?.callback

    fun onPullResponse(
        requestId: String,
        peerId: String,
        currentGeneration: Long?,
        status: String,
        eventId: String,
    ): PullResponseDisposition {
        val req = pendingPulls.remove(requestId) ?: return PullResponseDisposition.IgnoredUnknown
        if (req.peerId != peerId || currentGeneration == null || currentGeneration != req.generation) {
            return PullResponseDisposition.SessionMismatch(req.callback)
        }
        if (status != "available") {
            return PullResponseDisposition.CompletedNonAvailable(status, req.callback)
        }
        if (eventId.isEmpty()) {
            return PullResponseDisposition.MissingEventBinding(req.callback)
        }
        val superseded = armedPulls.remove(peerId to eventId)?.callback
        val grant = ArmedPullGrant(
            requestId = req.requestId,
            peerId = peerId,
            generation = currentGeneration,
            expectedEventId = eventId,
            callback = req.callback,
            expiresAtMs = elapsedMs() + 5_000L,
        )
        armedPulls[peerId to eventId] = grant
        return PullResponseDisposition.Armed(grant, superseded)
    }

    fun onIncomingEvent(
        peerId: String,
        currentGeneration: Long?,
        eventId: String,
        issuedMs: Long,
        ttlSeconds: Long,
        sessionActive: Boolean,
        canReceive: Boolean,
        autoReceiveEnabled: Boolean,
    ): IncomingEventDisposition {
        val existing = armedPulls[peerId to eventId]
        val isMatchingGeneration = existing != null &&
            sessionActive &&
            currentGeneration != null &&
            currentGeneration == existing.generation
        val isExpired = existing != null && elapsedMs() >= existing.expiresAtMs
        val grant = if (isMatchingGeneration || isExpired) armedPulls.remove(peerId to eventId) else null
        val matchedPull = grant != null && isMatchingGeneration && !isExpired
        val staleCb = if (grant != null && !matchedPull) grant.callback else null

        if (!sessionActive || !canReceive) {
            return IncomingEventDisposition(
                matchedPull = matchedPull,
                pullCallback = if (matchedPull) grant!!.callback else null,
                staleGrantCallback = staleCb,
                rejectedReason = "rejected_policy",
                shouldWriteToClipboard = false,
            )
        }
        val now = wallClockMs()
        if (issuedMs > now + 120_000L || issuedMs < now - minOf(120L, ttlSeconds) * 1000L) {
            return IncomingEventDisposition(
                matchedPull = matchedPull,
                pullCallback = if (matchedPull) grant!!.callback else null,
                staleGrantCallback = staleCb,
                rejectedReason = "rejected_expired",
                shouldWriteToClipboard = false,
            )
        }
        if (!seen.add(peerId to eventId)) {
            return IncomingEventDisposition(
                matchedPull = matchedPull,
                pullCallback = if (matchedPull) grant!!.callback else null,
                staleGrantCallback = staleCb,
                rejectedReason = "already_processed",
                shouldWriteToClipboard = false,
            )
        }
        if (seen.size > 1000) seen.remove(seen.first())
        return IncomingEventDisposition(
            matchedPull = matchedPull,
            pullCallback = if (matchedPull) grant!!.callback else null,
            staleGrantCallback = staleCb,
            rejectedReason = null,
            shouldWriteToClipboard = matchedPull || autoReceiveEnabled,
        )
    }

    fun cancelForPeer(peerId: String, generation: Long? = null): List<((String) -> Unit)> {
        val callbacks = mutableListOf<((String) -> Unit)>()
        val reqIt = pendingPulls.entries.iterator()
        while (reqIt.hasNext()) {
            val req = reqIt.next().value
            if (req.peerId == peerId && (generation == null || req.generation == generation)) {
                reqIt.remove()
                req.callback?.let(callbacks::add)
            }
        }
        val grantIt = armedPulls.entries.iterator()
        while (grantIt.hasNext()) {
            val grant = grantIt.next().value
            if (grant.peerId == peerId && (generation == null || grant.generation == generation)) {
                grantIt.remove()
                grant.callback?.let(callbacks::add)
            }
        }
        return callbacks
    }
}

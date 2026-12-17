package com.dhyanshirashyad.universalclipboard

import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import com.dhyanshirashyad.universalclipboard.protocol.ConnectedPeer
import com.dhyanshirashyad.universalclipboard.protocol.Decoded
import com.dhyanshirashyad.universalclipboard.protocol.Endpoint
import com.dhyanshirashyad.universalclipboard.protocol.Header
import com.dhyanshirashyad.universalclipboard.protocol.Invitation
import com.dhyanshirashyad.universalclipboard.protocol.MAX_CLOCK
import com.dhyanshirashyad.universalclipboard.protocol.PeerClient
import com.dhyanshirashyad.universalclipboard.protocol.ProtocolFailure
import com.dhyanshirashyad.universalclipboard.protocol.TextEvent
import com.dhyanshirashyad.universalclipboard.protocol.TrustedPeer
import com.dhyanshirashyad.universalclipboard.protocol.checkWire
import com.dhyanshirashyad.universalclipboard.protocol.checkedText
import com.dhyanshirashyad.universalclipboard.protocol.knownRejections
import com.dhyanshirashyad.universalclipboard.protocol.string
import com.dhyanshirashyad.universalclipboard.protocol.validatedText
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

internal const val LAN_PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK"

internal fun lanAllowed(context: Context): Boolean =
    Build.VERSION.SDK_INT < 37 || context.checkSelfPermission(LAN_PERMISSION) == PackageManager.PERMISSION_GRANTED

class ClipboardApplication : Application() {
    internal val companionState by lazy { CompanionState(this) }
}

internal data class PeerRow(
    val id: String, val name: String, val address: String, val connected: Boolean, val disconnected: Boolean,
)

internal data class ScreenState(
    val deviceId: String, val peers: List<PeerRow>, val selected: String?, val pending: Boolean,
    val paused: Boolean, val receive: Boolean, val status: String, val available: Boolean,
    val autoReceive: Boolean = false, val backgroundService: Boolean = false,
    val imeAutoSend: Boolean = false, val connectedCount: Int = 0,
)

internal class CompanionState(private val context: Context) {
    private class Attempt(val socket: Socket, val generation: Long) {
        var link: ConnectedPeer? = null
        var waitingForReceipt: String? = null
    }

    private class Pending(val text: String, val header: Header, val expires: Long)

    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newFixedThreadPool(MAX_PEERS * 2 + 2)
    private val prefs = context.getSharedPreferences("uclip_v016_prefs", Context.MODE_PRIVATE)
    private val backgroundClipboard = ClipboardAccess(context, null)
    private var credentials: Credentials? = null
    private var saved: LocalState? = null
    private var listener: ((ScreenState) -> Unit)? = null
    private val sessions = mutableMapOf<String, Attempt>()
    private val disconnected = mutableSetOf<String>()
    private val advertised = mutableMapOf<String, Endpoint>()
    private val retries = mutableMapOf<String, Int>()
    private val retryTasks = mutableMapOf<String, Runnable>()
    private val pending = mutableMapOf<String, Pending>()
    private val pullCoordinator = PullCoordinator(
        elapsedMs = { SystemClock.elapsedRealtime() },
        wallClockMs = { System.currentTimeMillis() },
    )
    private data class PullTimeout(val peerId: String, val generation: Long, val runnable: Runnable)

    private val pullTimeouts = mutableMapOf<String, PullTimeout>()
    private val grantTimeouts = mutableMapOf<Pair<String, String>, PullTimeout>()
    private var nextSessionGen = 1L
    private var pairing: Socket? = null
    private var selected: String? = null
    private var status = "Opening device credentials…"
    private var clock = 0L
    private var sequence = 0L
    private var foreground = false
    private var backgroundServiceActive = false
    private var activeOwner: Any? = null

    init {
        io.execute {
            try {
                val store = Credentials(context)
                val local = store.load()
                main.post {
                    credentials = store
                    saved = local
                    selected = local.peers.firstOrNull()?.id
                    report(if (local.paused) "Sync paused" else "Ready to connect")
                    ensureConnections()
                }
            } catch (_: Exception) {
                main.post { failStorage() }
            }
        }
    }

    fun attach(owner: Any, render: (ScreenState) -> Unit) {
        activeOwner = owner
        listener = render
        foreground = true
        if (!lanAllowed(context)) closeConnections()
        draw()
        ensureConnections()
    }

    fun detach(owner: Any, rotating: Boolean) {
        if (activeOwner !== owner) return
        listener = null
        if (rotating) {
            main.postDelayed({ if (activeOwner === owner) detach(owner, false) }, 750)
            return
        }
        foreground = false
        activeOwner = null
        if (!backgroundServiceActive) {
            closeConnections()
            status = "Connections resume when you return"
        } else {
            report("Background sync active")
        }
    }

    fun setBackgroundServiceActive(active: Boolean) {
        backgroundServiceActive = active
        if (!active && !foreground) {
            closeConnections()
            report("Background sync stopped")
        } else {
            ensureConnections()
        }
    }

    fun isAutoReceiveEnabled(): Boolean = prefs.getBoolean("auto_receive", false)
    fun isBackgroundServiceEnabled(): Boolean = prefs.getBoolean("background_service", false)
    fun isImeAutoSendEnabled(): Boolean = prefs.getBoolean("ime_auto_send", false)
    fun isPaused(): Boolean = saved?.paused != false
    fun hasConnectedPeer(): Boolean = sessions.values.any { it.link != null }

    fun setAutoReceiveEnabled(enabled: Boolean) {
        prefs.edit().putBoolean("auto_receive", enabled).apply()
        report(if (enabled) "Automatic background receive enabled" else "Automatic background receive disabled")
    }

    fun setBackgroundServiceEnabled(enabled: Boolean) {
        prefs.edit().putBoolean("background_service", enabled).apply()
        if (enabled) {
            SyncForegroundService.start(context)
        } else {
            SyncForegroundService.stop(context)
        }
        draw()
    }

    fun setImeAutoSendEnabled(enabled: Boolean) {
        prefs.edit().putBoolean("ime_auto_send", enabled).apply()
        report(if (enabled) "Keyboard auto-send enabled" else "Keyboard auto-send disabled")
    }

    fun onDeviceUnlocked() {
        val current = saved ?: return
        if (!isAutoReceiveEnabled() || !current.receive || current.paused) return
        val now = SystemClock.elapsedRealtime()
        for ((peerId, item) in pending.toMap()) {
            if (current.peers.none { it.id == peerId } || now >= item.expires) {
                pending.remove(peerId)
                continue
            }
            if (backgroundClipboard.writeInBackground(item.text, allowOverwriteWhenUnobservable = false) == BackgroundWriteOutcome.APPLIED) {
                pending.remove(peerId)
                val attempt = sessions[peerId]
                val link = attempt?.link
                if (attempt != null && link != null) {
                    io.execute {
                        try {
                            if (!attempt.socket.isClosed) link.acknowledge(item.header, "applied_to_os")
                        } catch (_: Exception) {
                            attempt.socket.close()
                        }
                    }
                }
                report("Applied pending clipboard after unlock")
            }
        }
        draw()
    }

    fun onNetworkAvailable() {
        if (!canNetwork()) return
        retries.clear()
        retryTasks.values.forEach(main::removeCallbacks)
        retryTasks.clear()
        ensureConnections()
    }

    fun pullLatest(onResult: ((String) -> Unit)? = null) {
        val targetId = selected ?: saved?.peers?.firstOrNull()?.id
        if (targetId == null) {
            onResult?.invoke("No paired device selected")
            return
        }
        val existingPending = pending[targetId]
        if (existingPending != null && SystemClock.elapsedRealtime() < existingPending.expires) {
            if (backgroundClipboard.writeInBackground(existingPending.text) == BackgroundWriteOutcome.APPLIED) {
                pending.remove(targetId)
                val attempt = sessions[targetId]
                val link = attempt?.link
                if (attempt != null && link != null) {
                    io.execute {
                        try { if (!attempt.socket.isClosed) link.acknowledge(existingPending.header, "applied_to_os") } catch (_: Exception) {}
                    }
                }
                report("Copied to the Android clipboard")
                onResult?.invoke("Applied received clipboard")
                return
            }
        }
        val attempt = sessions[targetId]
        val link = attempt?.link
        if (!canNetwork() || attempt == null || link == null) {
            onResult?.invoke("Not connected to peer")
            return
        }
        if (!link.supportsPull) {
            onResult?.invoke("Peer does not support on-demand pull")
            return
        }
        val requestId = java.util.UUID.randomUUID().toString().replace("-", "")
        val sessionGen = attempt.generation
        val timeoutTask = Runnable {
            pullTimeouts.remove(requestId)
            pullCoordinator.expireRequest(requestId)?.invoke("Pull request timed out")
        }
        pullCoordinator.registerRequest(requestId, targetId, sessionGen, onResult)
        pullTimeouts[requestId] = PullTimeout(targetId, sessionGen, timeoutTask)
        main.postDelayed(timeoutTask, 12_000)
        report("Pulling latest clipboard…")
        io.execute {
            try {
                link.requestPull(requestId, clock)
            } catch (_: Exception) {
                main.post {
                    pullTimeouts.remove(requestId)?.let { main.removeCallbacks(it.runnable) }
                    pullCoordinator.failRequest(requestId)?.invoke("Pull request failed")
                }
                attempt.socket.close()
            }
        }
    }

    fun permissionChanged() {
        if (lanAllowed(context)) {
            if (saved != null) report("Local network access granted")
            ensureConnections()
        } else {
            closeConnections()
            report("Allow local network access to connect")
        }
    }

    fun found(id: String, endpoint: Endpoint) {
        if (saved?.peers?.none { it.id == id } != false) return
        advertised[id] = endpoint
        if (sessions[id] == null && id !in disconnected) {
            retryTasks.remove(id)?.let(main::removeCallbacks)
            ensureConnections()
        }
    }

    fun select(id: String) {
        selected = id
        draw()
    }

    fun pair(invite: Invitation, endpoint: Endpoint) {
        val current = saved ?: return
        if (!canNetwork() || pairing != null || current.peers.size >= MAX_PEERS) {
            report("Pairing unavailable. Check sync, permissions and the trusted device limit.")
            return
        }
        if (current.peers.any { it.fingerprint.contentEquals(invite.fingerprint) }) {
            report("This Windows computer is already trusted. Update its address or revoke it before pairing again.")
            return
        }
        val socket = Socket()
        pairing = socket
        report("Verifying the Windows invitation…")
        io.execute {
            var peer: TrustedPeer? = null
            var result = "Pairing failed. Verify the address and open a new Windows invitation."
            try {
                val paired = socket.use { PeerClient(current.identity, DEVICE_NAME).pair(it, invite, endpoint) }
                peer = paired.first
                result = "Paired. Windows and Android verification code: ${paired.second}"
            } catch (failure: Exception) {
                result = when ((failure as? ProtocolFailure)?.reason) {
                    "wrong_certificate" -> "Certificate mismatch. Create a new invitation on the intended PC."
                    "pin_rejected" -> "Windows rejected the PIN. Open a new invitation."
                    "pairing_not_open" -> "Open a live pairing invitation on Windows."
                    else -> result
                }
            }
            main.post {
                if (pairing !== socket) return@post
                pairing = null
                val local = saved ?: return@post
                if (peer != null && canNetwork()) {
                    if (local.peers.any { it.id == peer.id }) {
                        report("A matching identity is already trusted.")
                        return@post
                    }
                    if (!save(local.copy(peers = local.peers + peer))) return@post
                    selected = peer.id
                }
                report(result)
                ensureConnections()
            }
        }
    }

    fun pause(paused: Boolean) {
        val local = saved ?: return
        if (paused) closeConnections()
        if (!save(local.copy(paused = paused))) return
        report(if (paused) "Sync paused" else "Sync resumed")
        ensureConnections()
    }

    fun receive(enabled: Boolean) {
        val local = saved ?: return
        if (!enabled) pending.clear()
        if (save(local.copy(receive = enabled))) report(if (enabled) "Receive enabled" else "Receive disabled")
    }

    fun disconnect(id: String) {
        disconnected.add(id)
        closePeer(id)
        report("Device disconnected")
    }

    fun reconnect(id: String) {
        disconnected.remove(id)
        retries.remove(id)
        report("Connecting…")
        ensureConnections()
    }

    fun changeAddress(id: String, endpoint: Endpoint) {
        val current = saved ?: return
        if (current.peers.none { it.id == id }) return
        closePeer(id)
        advertised.remove(id)
        if (save(current.copy(peers = current.peers.map { if (it.id == id) it.at(endpoint) else it }))) reconnect(id)
    }

    fun revoke(id: String) {
        val current = saved ?: return
        closePeer(id)
        advertised.remove(id)
        disconnected.remove(id)
        if (!save(current.copy(peers = current.peers.filterNot { it.id == id }))) return
        if (selected == id) selected = saved?.peers?.firstOrNull()?.id
        report("Trust removed on this phone. Remove it on Windows as well.")
    }

    fun send(text: String): Boolean {
        checkedText(text)
        val id = selected ?: throw ProtocolFailure("no_selected_device")
        val attempt = sessions[id]
        val link = attempt?.link
        checkWire(canNetwork() && link != null, "not_connected")
        if (attempt == null || link == null) return false
        checkWire(attempt.waitingForReceipt == null, "send_in_progress")
        checkWire(clock < MAX_CLOCK && sequence < MAX_CLOCK, "clock_limit")
        val event = TextEvent.create(text, ++clock, ++sequence)
        attempt.waitingForReceipt = event.id
        report("Sending text…")
        io.execute {
            try {
                if (!attempt.socket.isClosed && System.currentTimeMillis() - event.time <= 5_000) link.send(event)
            } catch (_: Exception) {
                attempt.socket.close()
            }
        }
        main.postDelayed({
            if (sessions[id] === attempt && attempt.waitingForReceipt == event.id) {
                attempt.waitingForReceipt = null
                report("Windows did not confirm delivery")
            }
        }, 12_000)
        return true
    }

    fun apply(write: (String) -> Unit) {
        val id = selected ?: throw ProtocolFailure("no_selected_device")
        val item = pending[id] ?: throw ProtocolFailure("no_pending_text")
        if (!canNetwork() || SystemClock.elapsedRealtime() >= item.expires) {
            pending.remove(id)
            draw()
            throw ProtocolFailure("no_pending_text")
        }
        write(item.text)
        pending.remove(id)
        val attempt = sessions[id]
        val link = attempt?.link
        if (attempt != null && link != null) {
            io.execute {
                try {
                    if (!attempt.socket.isClosed) link.acknowledge(item.header, "applied_to_os")
                } catch (_: Exception) {
                    attempt.socket.close()
                }
            }
        }
        report("Copied to the Android clipboard")
    }

    fun report(message: String) {
        status = message
        draw()
    }

    private fun canNetwork() = (foreground || backgroundServiceActive) && saved?.paused == false && lanAllowed(context)

    private fun ensureConnections() {
        if (!canNetwork()) return
        val local = saved ?: return
        for (known in local.peers) {
            if (known.id in sessions || known.id in disconnected || known.id in retryTasks) continue
            val endpoint = advertised[known.id] ?: known.endpoint
            val peer = known.at(endpoint)
            val attempt = Attempt(Socket(), nextSessionGen++)
            sessions[peer.id] = attempt
            val initial = clock
            io.execute { runSession(peer, attempt, PeerClient(local.identity, DEVICE_NAME), initial) }
        }
        draw()
    }

    private fun runSession(peer: TrustedPeer, attempt: Attempt, client: PeerClient, initial: Long) {
        var reason = "network_unavailable"
        try {
            attempt.socket.use { socket ->
                val link = client.connect(socket, peer, initial)
                main.post {
                    if (sessions[peer.id] !== attempt) return@post
                    attempt.link = link
                    retries.remove(peer.id)
                    clock = maxOf(clock, link.initialClock)
                    val local = saved ?: return@post
                    if (local.peers.any { it.id == peer.id && it.endpoint != peer.endpoint }) {
                        if (!save(local.copy(peers = local.peers.map { if (it.id == peer.id) peer else it }))) return@post
                    }
                    if (status != "Sending text…" && !status.startsWith("Paired.")) report("Secure connection established") else draw()
                }
                while (!socket.isClosed) {
                    val frame = link.receive()
                    when (frame.string("type")) {
                        "ping" -> link.pong(frame)
                        "clipboard_event" -> {
                            val decoded = link.decodeEvent(frame)
                            val text = validatedText(decoded)
                            val decision = FutureTask { handleIncomingEvent(peer.id, attempt, decoded, text) }
                            main.post(decision)
                            val outcome = try { decision.get(5, TimeUnit.SECONDS) } finally { decision.cancel(false) }
                            link.acknowledge(decoded.header, outcome)
                        }
                        "clipboard_receipt" -> {
                            val receipt = link.decodeReceipt(frame)
                            main.post {
                                if (sessions[peer.id] !== attempt || attempt.waitingForReceipt != receipt.header.eventId) return@post
                                attempt.waitingForReceipt = null
                                val label = when (receipt.payload.optString("outcome")) {
                                    "applied_to_os" -> "Copied to the peer clipboard"
                                    "held_in_inbox" -> "Held in the peer inbox"
                                    "already_processed" -> "Peer already processed this copy"
                                    else -> "Peer declined this copy"
                                }
                                report(label)
                            }
                        }
                        "clipboard_pull_response" -> {
                            val pull = link.decodePullResponse(frame)
                            main.post {
                                pullTimeouts.remove(pull.requestId)?.let { main.removeCallbacks(it.runnable) }
                                val activeGen = if (sessions[peer.id] === attempt) attempt.generation else null
                                when (val disp = pullCoordinator.onPullResponse(pull.requestId, peer.id, activeGen, pull.status, pull.eventId)) {
                                    is PullResponseDisposition.IgnoredUnknown -> Unit
                                    is PullResponseDisposition.SessionMismatch -> {
                                        disp.callback?.invoke("Session changed before pull completed")
                                    }
                                    is PullResponseDisposition.MissingEventBinding -> {
                                        val msg = "Pull response missing event binding"
                                        disp.callback?.invoke(msg)
                                        report(msg)
                                    }
                                    is PullResponseDisposition.CompletedNonAvailable -> {
                                        val msg = when (disp.status) {
                                            "empty" -> "No eligible clipboard on peer"
                                            "expired" -> "Peer clipboard expired"
                                            "rejected_policy" -> "Pull rejected by peer policy"
                                            else -> "Pull ${disp.status}"
                                        }
                                        disp.callback?.invoke(msg)
                                        report(msg)
                                    }
                                    is PullResponseDisposition.Armed -> {
                                        disp.supersededCallback?.invoke("Superseded by newer pull request")
                                        val key = peer.id to disp.grant.expectedEventId
                                        grantTimeouts.remove(key)?.let { main.removeCallbacks(it.runnable) }
                                        val grantTimeout = Runnable {
                                            grantTimeouts.remove(key)
                                            val expiredCb = pullCoordinator.expireGrant(peer.id, disp.grant.expectedEventId)
                                            if (expiredCb != null) {
                                                val msg = "Pulled clipboard event was not delivered"
                                                expiredCb.invoke(msg)
                                                report(msg)
                                            }
                                        }
                                        grantTimeouts[key] = PullTimeout(peer.id, disp.grant.generation, grantTimeout)
                                        main.postDelayed(grantTimeout, 5_000L)
                                        report("Receiving pulled clipboard…")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch (failure: Exception) {
            reason = (failure as? ProtocolFailure)?.reason ?: reason
        } finally {
            main.post { ended(peer, attempt, reason) }
        }
    }

    private fun handleIncomingEvent(id: String, attempt: Attempt, decoded: Decoded, text: String): String {
        val header = decoded.header
        val sessionActive = sessions[id] === attempt
        val disp = pullCoordinator.onIncomingEvent(
            peerId = id,
            currentGeneration = if (sessionActive) attempt.generation else null,
            eventId = header.eventId,
            issuedMs = header.issuedMs,
            ttlSeconds = header.ttl,
            sessionActive = sessionActive,
            canReceive = canNetwork() && saved?.receive == true,
            autoReceiveEnabled = isAutoReceiveEnabled(),
        )
        if (disp.matchedPull || disp.staleGrantCallback != null) {
            grantTimeouts.remove(id to header.eventId)?.let { main.removeCallbacks(it.runnable) }
        }
        disp.staleGrantCallback?.invoke("Pull response expired or session changed")
        val outcome = accept(id, header, text, disp)
        if (disp.matchedPull) {
            val msg = when (outcome) {
                "applied_to_os" -> "Pulled and copied to Android clipboard"
                "held_in_inbox" -> "Pulled to inbox (unlock, conflict, or tap Apply)"
                else -> "Pull declined ($outcome)"
            }
            disp.pullCallback?.invoke(msg)
            report(msg)
        }
        return outcome
    }

    private fun accept(id: String, header: Header, text: String, disp: IncomingEventDisposition): String {
        if (disp.rejectedReason != null) return disp.rejectedReason
        val now = System.currentTimeMillis()
        clock = maxOf(clock, header.clock)

        if (disp.shouldWriteToClipboard) {
            when (backgroundClipboard.writeInBackground(text, allowOverwriteWhenUnobservable = false)) {
                BackgroundWriteOutcome.APPLIED -> {
                    pending.remove(id)
                    report("Auto-copied from peer to Android clipboard")
                    return "applied_to_os"
                }
                BackgroundWriteOutcome.DEFERRED_LOCKED,
                BackgroundWriteOutcome.DEFERRED_CONFLICT,
                BackgroundWriteOutcome.DEFERRED_UNOBSERVABLE,
                BackgroundWriteOutcome.FAILED -> {
                    // Fall through to hold in inbox safely until unlock or explicit apply
                }
            }
        }

        val duration = minOf(60_000L, (header.issuedMs - now).coerceAtMost(0) + minOf(120, header.ttl) * 1000)
        val item = Pending(text, header, SystemClock.elapsedRealtime() + duration)
        pending[id] = item
        val eventId = header.eventId
        main.postDelayed({
            if (pending[id]?.header?.eventId == eventId) {
                pending.remove(id)
                draw()
            }
        }, duration)
        report("New text is ready to apply")
        return "held_in_inbox"
    }

    private fun cancelPullsForPeer(peerId: String, generation: Long? = null, message: String = "Disconnected before pull completed") {
        val reqIt = pullTimeouts.entries.iterator()
        while (reqIt.hasNext()) {
            val entry = reqIt.next().value
            if (entry.peerId == peerId && (generation == null || entry.generation == generation)) {
                main.removeCallbacks(entry.runnable)
                reqIt.remove()
            }
        }
        val grantIt = grantTimeouts.entries.iterator()
        while (grantIt.hasNext()) {
            val entry = grantIt.next().value
            if (entry.peerId == peerId && (generation == null || entry.generation == generation)) {
                main.removeCallbacks(entry.runnable)
                grantIt.remove()
            }
        }
        pullCoordinator.cancelForPeer(peerId, generation).forEach { it.invoke(message) }
    }

    private fun ended(peer: TrustedPeer, attempt: Attempt, reason: String) {
        if (sessions[peer.id] !== attempt) return
        sessions.remove(peer.id)
        pending.remove(peer.id)
        cancelPullsForPeer(peer.id, attempt.generation)
        val fallback = saved?.peers?.firstOrNull { it.id == peer.id }?.endpoint
        if (fallback != null && fallback != peer.endpoint && reason == "wrong_certificate") {
            advertised.remove(peer.id)
            ensureConnections()
            return
        }
        if (reason in knownRejections || reason in setOf("wrong_certificate", "windows_upgrade_required")) {
            disconnected.add(peer.id)
            report(when (reason) {
                "windows_upgrade_required" -> "Update Windows to V0.10 before syncing"
                "wrong_certificate" -> "Windows certificate does not match the trusted device"
                "peer_temporarily_disconnected" -> "Windows disconnected this phone. Reconnect on both devices."
                else -> "Windows rejected trust. Check its trusted device list."
            })
            return
        }
        val delayPower = minOf(5, retries[peer.id] ?: 0)
        retries[peer.id] = delayPower + 1
        if (advertised[peer.id] == peer.endpoint) advertised.remove(peer.id)
        val retry = Runnable {
            retryTasks.remove(peer.id)
            ensureConnections()
        }
        retryTasks[peer.id] = retry
        main.postDelayed(retry, minOf(30_000L, 1_000L shl delayPower))
        report("Connection interrupted. Retrying while the app is open.")
    }

    private fun closePeer(id: String) {
        sessions.remove(id)?.socket?.close()
        retryTasks.remove(id)?.let(main::removeCallbacks)
        pending.remove(id)
        cancelPullsForPeer(id, message = "Cancelled before pull completed")
    }

    private fun closeConnections() {
        pairing?.close()
        pairing = null
        (sessions.keys + retryTasks.keys).toList().forEach(::closePeer)
        pending.clear()
    }

    private fun save(updated: LocalState): Boolean = try {
        checkNotNull(credentials).save(updated)
        saved = updated
        true
    } catch (_: Exception) {
        failStorage()
        false
    }

    private fun failStorage() {
        saved = null
        closeConnections()
        report("Credential storage is unavailable. Sync is disabled.")
    }

    private fun draw() {
        val current = saved
        val connectedCount = sessions.values.count { it.link != null }
        listener?.invoke(ScreenState(
            current?.identity?.certificate?.id.orEmpty(),
            current?.peers.orEmpty().map { PeerRow(
                it.id, it.name, (advertised[it.id] ?: it.endpoint).toString(), sessions[it.id]?.link != null,
                it.id in disconnected,
            ) },
            selected, selected in pending, current?.paused != false, current?.receive == true, status, current != null,
            isAutoReceiveEnabled(), isBackgroundServiceEnabled(), isImeAutoSendEnabled(), connectedCount,
        ))
    }

    private companion object {
        const val DEVICE_NAME = "Android companion"
    }
}

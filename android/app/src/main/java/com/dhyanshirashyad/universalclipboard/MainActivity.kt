package com.dhyanshirashyad.universalclipboard

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.dhyanshirashyad.universalclipboard.protocol.Endpoint
import com.dhyanshirashyad.universalclipboard.protocol.Invitation
import com.dhyanshirashyad.universalclipboard.protocol.ProtocolFailure
import com.google.zxing.integration.android.IntentIntegrator

class MainActivity : Activity() {
    private val state get() = (application as ClipboardApplication).companionState
    private lateinit var clipboard: ClipboardAccess
    private lateinit var discovery: Discovery
    private lateinit var body: LinearLayout
    private lateinit var identity: TextView
    private lateinit var status: TextView
    private lateinit var available: LinearLayout
    private lateinit var trusted: LinearLayout
    private lateinit var send: Button
    private lateinit var apply: Button
    private lateinit var pause: Button
    private lateinit var receive: Button
    private lateinit var autoReceive: Button
    private lateinit var pullLatest: Button
    private lateinit var imeAutoSend: Button
    private lateinit var imeSettings: Button
    private lateinit var scan: Button
    private lateinit var manual: Button
    private lateinit var network: Button
    private lateinit var discard: Button
    private var sharedText: String? = null
    private var stateOnScreen: ScreenState? = null
    private var drawnPeers: Pair<List<PeerRow>, String?>? = null
    private var started = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        clipboard = ClipboardAccess(this)
        body = column(20)
        setContentView(ScrollView(this).apply {
            addView(body)
            setOnApplyWindowInsetsListener { view, insets ->
                if (Build.VERSION.SDK_INT >= 30) {
                    val areas = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                    view.setPadding(areas.left, areas.top, areas.right, areas.bottom)
                }
                insets
            }
        })
        label(body, "Universal Clipboard", 26)
        identity = label(body, "", 14)
        status = label(body, "", 16)
        status.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE

        label(body, "Clipboard", 20)
        label(body, "Enable Background Auto-Receive to apply incoming copies without opening this app. Sending from other apps uses Quick Settings tiles, Share, or the optional Universal Clipboard Keyboard (Android blocks background clipboard reads).", 14)
        send = button(body, "Send clipboard") {
            action {
                if (state.send(sharedText ?: clipboard.read())) {
                    sharedText = null
                    stateOnScreen?.let(::render)
                }
            }
        }
        apply = button(body, "Apply received text") { action { state.apply(clipboard::write) } }
        pullLatest = button(body, "Pull latest from peer") { state.pullLatest() }
        discard = button(body, "Discard shared text") {
            sharedText = null
            state.report("Shared text discarded")
        }
        pause = button(body, "Pause sync") { stateOnScreen?.let { state.pause(!it.paused) } }
        receive = button(body, "Disable receiving") { stateOnScreen?.let { state.receive(!it.receive) } }
        autoReceive = button(body, "Enable background auto-receive") {
            val current = stateOnScreen ?: return@button
            val enable = !(current.autoReceive && current.backgroundService)
            if (enable && Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 1603)
            }
            state.setAutoReceiveEnabled(enable)
            state.setBackgroundServiceEnabled(enable)
        }
        imeAutoSend = button(body, "Enable keyboard auto-send") {
            val current = stateOnScreen ?: return@button
            state.setImeAutoSendEnabled(!current.imeAutoSend)
        }
        imeSettings = button(body, "Open Android keyboard settings") {
            startActivity(Intent(android.provider.Settings.ACTION_INPUT_METHOD_SETTINGS))
        }

        label(body, "Pair a Windows computer", 20)
        label(body, "On Windows, open Add Device, generate a PIN, and choose Show Android QR.", 14)
        network = button(body, "Allow local network access") { requestLan() }
        scan = button(body, "Scan Android pairing QR") {
            if (!requireLan()) return@button
            IntentIntegrator(this).setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                .setPrompt("Scan the Android QR from your Windows computer")
                .setBeepEnabled(false).setOrientationLocked(false).initiateScan()
        }
        manual = button(body, "Enter invitation or IP address") {
            if (requireLan()) invitationDialog()
        }

        label(body, "Available on your network", 20)
        available = column(0).also(body::addView)
        label(body, "Trusted devices", 20)
        trusted = column(0).also(body::addView)

        discovery = Discovery(this) { devices ->
            available.removeAllViews()
            if (devices.isEmpty()) label(available, "No Windows devices found. You can use the IP address shown on Windows.", 14)
            for (entry in devices) {
                state.found(entry.id, entry.endpoint)
                button(available, "${entry.label} · ${entry.endpoint}") {
                    if (requireLan()) invitationDialog(address = entry.endpoint)
                }
            }
        }
        sharedText = lastNonConfigurationInstance as? String
        takeShare(intent)
    }

    override fun onRetainNonConfigurationInstance(): Any? = sharedText

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        takeShare(intent)
    }

    override fun onStart() {
        super.onStart()
        started = true
        state.attach(this, ::render)
        if (lanAllowed(this)) discovery.start()
    }

    override fun onStop() {
        started = false
        discovery.stop()
        state.detach(this, isChangingConfigurations)
        if (!isChangingConfigurations) sharedText = null
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        if (!lanAllowed(this)) {
            discovery.stop()
            state.permissionChanged()
        }
    }

    @Deprecated("Required by the embedded scanner and permission APIs")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        val scanned = IntentIntegrator.parseActivityResult(request, result, data)?.contents ?: return
        action { invitationDialog(Invitation.parse(scanned)) }
    }

    override fun onRequestPermissionsResult(request: Int, permissions: Array<out String>, grants: IntArray) {
        super.onRequestPermissionsResult(request, permissions, grants)
        if (request != LAN_REQUEST) return
        state.permissionChanged()
        if (started && lanAllowed(this)) discovery.start()
    }

    private fun takeShare(intent: Intent?) {
        if (intent?.action != Intent.ACTION_SEND) return
        setIntent(Intent(this, MainActivity::class.java))
        sharedText = null
        action {
            sharedText = receiveShare(intent)
            state.report("Shared text is ready. Select a trusted PC and tap Send.")
        }
    }

    private fun render(view: ScreenState) {
        stateOnScreen = view
        identity.text = if (view.deviceId.isBlank()) "Device identity unavailable" else "This device · ${view.deviceId.take(12)}"
        status.text = view.status
        val allowed = lanAllowed(this)
        val selectedPeer = view.peers.firstOrNull { it.id == view.selected }
        send.isEnabled = allowed && !view.paused && selectedPeer?.connected == true
        apply.isEnabled = allowed && !view.paused && view.receive && view.pending
        pullLatest.isEnabled = allowed && !view.paused && view.receive && view.connectedCount > 0
        discard.visibility = if (sharedText == null) View.GONE else View.VISIBLE
        send.text = if (sharedText == null) "Send clipboard" else "Send shared text"
        pause.text = if (view.paused) "Resume sync" else "Pause sync"
        pause.isEnabled = view.available
        receive.text = if (view.receive) "Disable receiving" else "Enable receiving"
        receive.isEnabled = view.available
        val bgOn = view.autoReceive && view.backgroundService
        autoReceive.text = if (bgOn) "Disable background auto-receive" else "Enable background auto-receive"
        autoReceive.isEnabled = view.available
        imeAutoSend.text = if (view.imeAutoSend) "Disable keyboard auto-send" else "Enable keyboard auto-send"
        imeAutoSend.isEnabled = view.available
        network.visibility = if (allowed) View.GONE else View.VISIBLE
        scan.isEnabled = view.available && !view.paused && packageManager.hasSystemFeature("android.hardware.camera.any")
        manual.isEnabled = view.available && !view.paused

        val rows = view.peers to view.selected
        if (drawnPeers == rows) return
        drawnPeers = rows
        trusted.removeAllViews()
        if (view.peers.isEmpty()) label(trusted, "Pair a Windows computer to get started.", 14)
        for (peer in view.peers) {
            val connection = when {
                peer.connected -> "Connected"
                peer.disconnected -> "Disconnected"
                else -> "Offline"
            }
            val selection = if (peer.id == view.selected) " · Selected" else ""
            button(trusted, "${peer.name} · $connection$selection") { trustedOptions(peer) }
        }
    }

    private fun trustedOptions(peer: PeerRow) {
        val connectionAction = if (peer.disconnected) "Reconnect" else "Disconnect"
        val options = arrayOf("Select for send and apply", connectionAction, "Change IP address and port", "Revoke trust")
        AlertDialog.Builder(this).setTitle(peer.name)
            .setItems(options) { _, which ->
                when (which) {
                    0 -> state.select(peer.id)
                    1 -> if (peer.disconnected) state.reconnect(peer.id) else state.disconnect(peer.id)
                    2 -> addressDialog(peer)
                    3 -> AlertDialog.Builder(this).setTitle("Revoke trust?")
                        .setMessage("This stops sync immediately. Remove the phone from Windows too.")
                        .setNegativeButton("Cancel", null)
                        .setPositiveButton("Revoke") { _, _ -> state.revoke(peer.id) }
                        .show()
                }
            }.show()
    }

    private fun invitationDialog(invite: Invitation? = null, address: Endpoint? = null) {
        val content = column(20)
        val entry = if (invite == null) field(content, "Android invitation URI", "", false) else null
        val hint = address ?: invite?.endpoint
        val host = field(content, "IPv4 address (optional override)", hint?.host.orEmpty(), false)
        val port = field(content, "Port (optional override)", hint?.port?.toString().orEmpty(), true)
        val error = label(content, "", 14)
        val dialog = AlertDialog.Builder(this).setTitle("Confirm Windows pairing")
            .setView(ScrollView(this).apply { addView(content) })
            .setNegativeButton("Cancel", null).setPositiveButton("Pair", null).create()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                try {
                    val verifiedInvite = invite ?: Invitation.parse(entry?.text?.toString().orEmpty())
                    val endpoint = Endpoint(
                        host.text.toString().trim().ifBlank { verifiedInvite.endpoint.host },
                        port.text.toString().trim().ifBlank { verifiedInvite.endpoint.port.toString() }.toIntOrNull() ?: 0,
                    )
                    state.pair(verifiedInvite, endpoint)
                    dialog.dismiss()
                } catch (_: Exception) {
                    error.text = "Enter the full Android invitation from Windows and a valid IPv4 address and port."
                }
            }
        }
        dialog.show()
    }

    private fun addressDialog(peer: PeerRow) {
        val fields = column(20)
        val host = field(fields, "IPv4 address", peer.address.substringBefore(':'), false)
        val port = field(fields, "Port", peer.address.substringAfter(':'), true)
        AlertDialog.Builder(this).setTitle("Change trusted device address").setView(fields)
            .setNegativeButton("Cancel", null).setPositiveButton("Save") { _, _ ->
                action { state.changeAddress(peer.id, Endpoint(host.text.toString().trim(), port.text.toString().toIntOrNull() ?: 0)) }
            }.show()
    }

    private fun requestLan() {
        if (Build.VERSION.SDK_INT >= 37) requestPermissions(arrayOf(LAN_PERMISSION), LAN_REQUEST)
    }

    private fun requireLan(): Boolean {
        if (lanAllowed(this)) return true
        requestLan()
        return false
    }

    private fun action(task: () -> Unit) {
        try {
            task()
        } catch (problem: Exception) {
            state.report(when ((problem as? ProtocolFailure)?.reason) {
                "empty_clipboard" -> "Copy text in another app first"
                "sensitive_clipboard" -> "This text is marked sensitive and was not sent"
                "received_clipboard" -> "This copy came from Windows and will not be sent back"
                "unsupported_clipboard", "unsupported_share" -> "Select plain text to send"
                "invalid_text_size" -> "Text must be between 1 byte and 96 KiB and contain no NUL characters"
                "not_connected", "no_selected_device" -> "Select a connected Windows computer"
                "send_in_progress" -> "Waiting for Windows to confirm the last copy"
                "no_pending_text" -> "There is no pending text for this device"
                "clipboard_needs_focus" -> "Unlock the phone and bring Universal Clipboard into focus"
                "clipboard_write_failed" -> "Android did not accept the clipboard write"
                "invalid_invitation" -> "Scan or enter the full Android pairing invitation from Windows"
                "invalid_endpoint" -> "Enter a valid IPv4 address and port"
                else -> "The action could not be completed"
            })
        }
    }

    private fun column(padding: Int) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        val space = (padding * resources.displayMetrics.density).toInt()
        setPadding(space, space, space, space)
    }

    private fun label(parent: LinearLayout, value: String, size: Int) = TextView(this).apply {
        text = value
        textSize = size.toFloat()
        setPadding(0, 12, 0, 6)
        parent.addView(this)
    }

    private fun button(parent: LinearLayout, value: String, action: () -> Unit) = Button(this).apply {
        text = value
        isAllCaps = false
        setOnClickListener { action() }
        parent.addView(this)
    }

    private fun field(parent: LinearLayout, label: String, initial: String, number: Boolean) = EditText(this).apply {
        hint = label
        inputType = if (number) InputType.TYPE_CLASS_NUMBER else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        setSingleLine()
        setText(initial)
        parent.addView(this)
    }

    private companion object {
        const val LAN_REQUEST = 11
    }
}

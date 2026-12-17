package com.dhyanshirashyad.universalclipboard

import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import com.dhyanshirashyad.universalclipboard.protocol.ProtocolFailure

class QuickSendActivity : Activity() {
    private val state get() = (application as ClipboardApplication).companionState
    private var handled = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus || handled) return
        handled = true
        val message = try {
            val text = ClipboardAccess(this, this).read()
            if (state.send(text)) "Sending clipboard to peer…" else "Peer not connected"
        } catch (failure: ProtocolFailure) {
            when (failure.reason) {
                "empty_clipboard" -> "Clipboard is empty"
                "sensitive_clipboard" -> "Skipped sensitive clipboard content"
                "received_clipboard" -> "Skipped clipboard received from another device"
                "not_connected", "no_selected_device" -> "Open Universal Clipboard to connect a peer"
                else -> "Clipboard unavailable (${failure.reason})"
            }
        } catch (_: Exception) {
            "Unable to send clipboard"
        }
        Toast.makeText(applicationContext, message, Toast.LENGTH_SHORT).show()
        finish()
    }
}

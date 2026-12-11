package com.dhyanshirashyad.universalclipboard

import android.app.Activity
import android.app.KeyguardManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.os.PersistableBundle
import com.dhyanshirashyad.universalclipboard.protocol.ProtocolFailure
import com.dhyanshirashyad.universalclipboard.protocol.checkWire
import com.dhyanshirashyad.universalclipboard.protocol.checkedText

internal const val CLIP_SENSITIVE = "android.content.extra.IS_SENSITIVE"
private const val CLIP_REMOTE = "com.dhyanshirashyad.universalclipboard.REMOTE"

internal class ClipboardAccess(private val activity: Activity) {
    private val clipboard = activity.getSystemService(ClipboardManager::class.java)
    private val lock = activity.getSystemService(KeyguardManager::class.java)

    fun read(): String {
        requireFocus()
        val data = clipboard.primaryClip ?: throw ProtocolFailure("empty_clipboard")
        val flags = data.description.extras
        checkWire(flags?.getBoolean(CLIP_REMOTE) != true, "received_clipboard")
        checkWire(flags?.getBoolean(CLIP_SENSITIVE) != true, "sensitive_clipboard")
        checkWire(data.description.hasMimeType("text/plain") && data.itemCount == 1, "unsupported_clipboard")
        val item = data.getItemAt(0)
        checkWire(item.uri == null && item.intent == null, "unsupported_clipboard")
        val text = item.text?.toString() ?: throw ProtocolFailure("unsupported_clipboard")
        checkedText(text)
        return text
    }

    fun write(text: String) {
        requireFocus()
        checkedText(text)
        val marker = java.util.UUID.randomUUID().toString()
        val data = ClipData.newPlainText("Universal Clipboard", text)
        data.description.extras = PersistableBundle().apply {
            putBoolean(CLIP_SENSITIVE, true)
            putBoolean(CLIP_REMOTE, true)
            putString("com.dhyanshirashyad.universalclipboard.WRITE", marker)
        }
        clipboard.setPrimaryClip(data)
        checkWire(
            clipboard.primaryClipDescription?.extras?.getString("com.dhyanshirashyad.universalclipboard.WRITE") == marker,
            "clipboard_write_failed",
        )
    }

    private fun requireFocus() {
        checkWire(activity.hasWindowFocus() && !lock.isDeviceLocked, "clipboard_needs_focus")
    }
}

internal fun receiveShare(intent: Intent): String {
    checkWire(intent.action == Intent.ACTION_SEND && intent.type == "text/plain", "unsupported_share")
    val shared = intent.clipData
    checkWire(
        shared == null || (shared.itemCount == 1 && shared.getItemAt(0).uri == null && shared.getItemAt(0).intent == null),
        "unsupported_share",
    )
    checkWire(shared?.description?.extras?.getBoolean(CLIP_SENSITIVE) != true, "sensitive_clipboard")
    val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString() ?: throw ProtocolFailure("unsupported_share")
    checkedText(text)
    return text
}

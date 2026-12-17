package com.dhyanshirashyad.universalclipboard

import android.app.Activity
import android.app.KeyguardManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import com.dhyanshirashyad.universalclipboard.protocol.ProtocolFailure
import com.dhyanshirashyad.universalclipboard.protocol.checkWire
import com.dhyanshirashyad.universalclipboard.protocol.checkedText

internal const val CLIP_SENSITIVE = "android.content.extra.IS_SENSITIVE"
internal const val CLIP_REMOTE = "com.dhyanshirashyad.universalclipboard.REMOTE"
internal const val CLIP_WRITE_MARKER = "com.dhyanshirashyad.universalclipboard.WRITE"

internal enum class BackgroundWriteOutcome {
    APPLIED,
    DEFERRED_LOCKED,
    DEFERRED_CONFLICT,
    DEFERRED_UNOBSERVABLE,
    FAILED,
}

internal class ClipboardAccess(
    private val context: Context,
    private val activity: Activity? = context as? Activity,
) {
    private val clipboard = context.getSystemService(ClipboardManager::class.java)
    private val lock = context.getSystemService(KeyguardManager::class.java)
    @Volatile
    private var lastAppliedAtMs: Long = 0L

    fun read(): String {
        requireFocus()
        return readInternal()
    }

    fun readFromIme(): String {
        checkWire(!lock.isDeviceLocked, "device_locked")
        return readInternal()
    }

    private fun readInternal(): String {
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
        val marker = writeClip(text)
        checkWire(
            clipboard.primaryClipDescription?.extras?.getString(CLIP_WRITE_MARKER) == marker,
            "clipboard_write_failed",
        )
    }

    fun writeInBackground(text: String, allowOverwriteWhenUnobservable: Boolean = false): BackgroundWriteOutcome {
        checkedText(text)
        if (lock.isDeviceLocked) return BackgroundWriteOutcome.DEFERRED_LOCKED
        val desc = clipboard.primaryClipDescription
        if (desc == null) {
            if (!allowOverwriteWhenUnobservable) {
                return BackgroundWriteOutcome.DEFERRED_UNOBSERVABLE
            }
        } else {
            val isRemote = desc.extras?.getBoolean(CLIP_REMOTE) == true
            val isSensitive = desc.extras?.getBoolean(CLIP_SENSITIVE) == true && !isRemote
            if (isSensitive) return BackgroundWriteOutcome.DEFERRED_CONFLICT
            if (!isRemote && lastAppliedAtMs == 0L && desc.mimeTypeCount > 0) {
                return BackgroundWriteOutcome.DEFERRED_CONFLICT
            }
            if (Build.VERSION.SDK_INT >= 26 && !isRemote && desc.timestamp > lastAppliedAtMs && lastAppliedAtMs > 0L) {
                return BackgroundWriteOutcome.DEFERRED_CONFLICT
            }
        }
        return try {
            val marker = writeClip(text)
            // Background metadata reads may return null on Android 10+; only fail if metadata is observable and mismatched.
            val afterDesc = clipboard.primaryClipDescription
            if (afterDesc != null && afterDesc.extras?.getString(CLIP_WRITE_MARKER) != marker) {
                BackgroundWriteOutcome.FAILED
            } else {
                BackgroundWriteOutcome.APPLIED
            }
        } catch (_: Exception) {
            BackgroundWriteOutcome.FAILED
        }
    }

    private fun writeClip(text: String): String {
        checkedText(text)
        val marker = java.util.UUID.randomUUID().toString()
        val data = ClipData.newPlainText("Universal Clipboard", text)
        data.description.extras = PersistableBundle().apply {
            putBoolean(CLIP_SENSITIVE, true)
            putBoolean(CLIP_REMOTE, true)
            putString(CLIP_WRITE_MARKER, marker)
        }
        clipboard.setPrimaryClip(data)
        lastAppliedAtMs = System.currentTimeMillis()
        return marker
    }

    private fun requireFocus() {
        val focused = activity?.hasWindowFocus() == true
        checkWire(focused && !lock.isDeviceLocked, "clipboard_needs_focus")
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

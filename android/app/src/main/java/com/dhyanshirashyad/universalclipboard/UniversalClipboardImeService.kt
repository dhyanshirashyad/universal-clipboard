package com.dhyanshirashyad.universalclipboard

import android.content.ClipboardManager
import android.graphics.Color
import android.inputmethodservice.InputMethodService
import android.os.Build
import android.text.InputType
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Toast
import com.dhyanshirashyad.universalclipboard.protocol.ProtocolFailure

/**
 * Optional, privacy-preserving InputMethodService that enables authorized clipboard reading
 * without opening the companion window. Never logs, stores, or transmits keystrokes.
 */
class UniversalClipboardImeService : InputMethodService() {
    private val state get() = (application as ClipboardApplication).companionState
    private lateinit var clipboardManager: ClipboardManager
    private lateinit var clipboardAccess: ClipboardAccess
    private var sensitiveField = true
    private var autoSendButton: Button? = null

    private val clipListener = ClipboardManager.OnPrimaryClipChangedListener {
        if (!state.isImeAutoSendEnabled() || state.isPaused() || !state.hasConnectedPeer()) return@OnPrimaryClipChangedListener
        if (sensitiveField || isSensitiveInput(currentInputEditorInfo)) return@OnPrimaryClipChangedListener
        try {
            val text = clipboardAccess.readFromIme()
            state.send(text)
        } catch (_: Exception) {
            // Respect sensitive, remote, empty, or disconnected states silently.
        }
    }

    override fun onCreate() {
        super.onCreate()
        clipboardManager = getSystemService(ClipboardManager::class.java)
        clipboardAccess = ClipboardAccess(this, null)
        clipboardManager.addPrimaryClipChangedListener(clipListener)
    }

    override fun onDestroy() {
        clipboardManager.removePrimaryClipChangedListener(clipListener)
        super.onDestroy()
    }

    override fun onStartInput(attribute: EditorInfo?, restarting: Boolean) {
        super.onStartInput(attribute, restarting)
        sensitiveField = isSensitiveInput(attribute)
    }

    override fun onStartInputView(info: EditorInfo?, restarting: Boolean) {
        super.onStartInputView(info, restarting)
        sensitiveField = isSensitiveInput(info ?: currentInputEditorInfo)
        refreshAutoSendLabel()
    }

    override fun onCreateInputView(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#ECEFF1"))
            setPadding(12, 12, 12, 16)
        }

        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        bar.addView(actionBtn("Send Clipboard") {
            if (state.isPaused()) {
                Toast.makeText(applicationContext, "Sync is paused", Toast.LENGTH_SHORT).show()
                return@actionBtn
            }
            if (sensitiveField || isSensitiveInput(currentInputEditorInfo)) {
                Toast.makeText(applicationContext, "Blocked in sensitive or unknown field", Toast.LENGTH_SHORT).show()
                return@actionBtn
            }
            try {
                val text = clipboardAccess.readFromIme()
                val msg = if (state.send(text)) "Sending clipboard…" else "Not connected"
                Toast.makeText(applicationContext, msg, Toast.LENGTH_SHORT).show()
            } catch (failure: ProtocolFailure) {
                Toast.makeText(applicationContext, "Skipped (${failure.reason})", Toast.LENGTH_SHORT).show()
            } catch (_: Exception) {
                Toast.makeText(applicationContext, "Clipboard unavailable", Toast.LENGTH_SHORT).show()
            }
        })
        autoSendButton = actionBtn("Auto-Send") {
            state.setImeAutoSendEnabled(!state.isImeAutoSendEnabled())
            refreshAutoSendLabel()
        }.also(bar::addView)
        bar.addView(actionBtn("Switch KB") {
            val imm = getSystemService(InputMethodManager::class.java)
            if (Build.VERSION.SDK_INT >= 28) {
                switchToNextInputMethod(false)
            } else {
                imm.showInputMethodPicker()
            }
        })
        root.addView(bar)

        val rows = listOf("QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM")
        for (rowKeys in rows) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER
            }
            for (ch in rowKeys) {
                val b = Button(this).apply {
                    text = ch.toString()
                    setPadding(0, 8, 0, 8)
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    setOnClickListener {
                        currentInputConnection?.commitText(ch.lowercase(), 1)
                    }
                }
                row.addView(b)
            }
            root.addView(row)
        }

        val bottom = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        bottom.addView(keyBtn("Space", 3f) { currentInputConnection?.commitText(" ", 1) })
        bottom.addView(keyBtn("⌫", 1f) { currentInputConnection?.deleteSurroundingText(1, 0) })
        bottom.addView(keyBtn("↵", 1.2f) {
            currentInputConnection?.sendKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER))
        })
        root.addView(bottom)
        refreshAutoSendLabel()
        return root
    }

    private fun actionBtn(label: String, onClick: () -> Unit) = Button(this).apply {
        text = label
        textSize = 12f
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        setOnClickListener { onClick() }
    }

    private fun keyBtn(label: String, weight: Float, onClick: () -> Unit) = Button(this).apply {
        text = label
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, weight)
        setOnClickListener { onClick() }
    }

    private fun refreshAutoSendLabel() {
        autoSendButton?.text = if (state.isImeAutoSendEnabled()) "Auto-Send: On" else "Auto-Send: Off"
    }

    companion object {
        internal fun isSensitiveInput(info: EditorInfo?): Boolean {
            if (info == null) return true
            if ((info.imeOptions and EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING) != 0) return true
            val variation = info.inputType and InputType.TYPE_MASK_VARIATION
            val klass = info.inputType and InputType.TYPE_MASK_CLASS
            if (klass == InputType.TYPE_CLASS_TEXT) {
                return variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
            }
            if (klass == InputType.TYPE_CLASS_NUMBER) {
                return variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
            }
            return false
        }
    }
}

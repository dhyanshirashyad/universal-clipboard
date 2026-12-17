package com.dhyanshirashyad.universalclipboard

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.os.PersistableBundle
import android.text.InputType
import android.view.inputmethod.EditorInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.dhyanshirashyad.universalclipboard.protocol.ProtocolFailure
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ClipboardInstrumentedTest {
    @Test
    fun focusedApplicationReadsAndWritesNativeClipboard() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            waitForFocus(scenario)
            scenario.onActivity { activity ->
                val system = activity.getSystemService(ClipboardManager::class.java)
                val native = ClipboardAccess(activity)
                val text = "Instrumented Unicode 🚀 e\u0301\nnext line"
                try {
                    system.setPrimaryClip(ClipData.newPlainText("test fixture", text))
                    assertEquals(text, native.read())
                    native.write(text)
                    assertEquals(text, system.primaryClip?.getItemAt(0)?.text)
                    val blocked = assertThrows(ProtocolFailure::class.java) { native.read() }
                    assertEquals("received_clipboard", blocked.reason)
                    val sensitive = ClipData.newPlainText("test fixture", text)
                    sensitive.description.extras = PersistableBundle().apply { putBoolean(CLIP_SENSITIVE, true) }
                    system.setPrimaryClip(sensitive)
                    assertEquals("sensitive_clipboard", assertThrows(ProtocolFailure::class.java) { native.read() }.reason)
                } finally {
                    system.clearPrimaryClip()
                }
            }
            scenario.recreate()
            waitForFocus(scenario)
        }
    }

    @Test
    fun sharesheetAcceptsOnlyExplicitPlainTextWithoutUris() {
        val plain = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, "test 🪐")
        assertEquals("test 🪐", receiveShare(plain))
        assertThrows(ProtocolFailure::class.java) { receiveShare(Intent(plain).setType("image/png")) }
        val stream = Intent(plain)
        stream.clipData = ClipData.newRawUri("test URI", android.net.Uri.parse("content://example.invalid/testing"))
        assertThrows(ProtocolFailure::class.java) { receiveShare(stream) }
    }

    @Test
    fun backgroundWriteAppliesRemoteMarkerAndRespectsSensitiveLocalConflict() {
        val context = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val system = context.getSystemService(ClipboardManager::class.java)
        val access = ClipboardAccess(context, null)
        try {
            system.clearPrimaryClip()
            assertEquals(BackgroundWriteOutcome.APPLIED, access.writeInBackground("Background sync text"))
            assertEquals("Background sync text", system.primaryClip?.getItemAt(0)?.text)
            assertEquals(true, system.primaryClipDescription?.extras?.getBoolean(CLIP_REMOTE))
            assertEquals(true, system.primaryClipDescription?.extras?.getBoolean(CLIP_SENSITIVE))

            val localSensitive = ClipData.newPlainText("password", "secret123")
            localSensitive.description.extras = PersistableBundle().apply { putBoolean(CLIP_SENSITIVE, true) }
            system.setPrimaryClip(localSensitive)
            assertEquals(BackgroundWriteOutcome.DEFERRED_CONFLICT, access.writeInBackground("Should defer"))
        } finally {
            system.clearPrimaryClip()
        }
    }

    @Test
    fun imeSensitiveInputDetectionBlocksPasswordFields() {
        val passwordInfo = EditorInfo().apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val normalInfo = EditorInfo().apply {
            inputType = InputType.TYPE_CLASS_TEXT
        }
        assertEquals(true, UniversalClipboardImeService.isSensitiveInput(passwordInfo))
        assertEquals(true, UniversalClipboardImeService.isSensitiveInput(null))
        assertEquals(false, UniversalClipboardImeService.isSensitiveInput(normalInfo))
    }

    private fun waitForFocus(scenario: ActivityScenario<MainActivity>) {
        repeat(50) {
            var focused = false
            scenario.onActivity { focused = it.hasWindowFocus() }
            if (focused) return
            Thread.sleep(50)
        }
        throw AssertionError("Activity did not gain input focus")
    }
}

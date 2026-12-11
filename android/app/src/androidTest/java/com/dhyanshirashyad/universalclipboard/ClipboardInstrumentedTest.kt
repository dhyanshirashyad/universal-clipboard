package com.dhyanshirashyad.universalclipboard

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.os.PersistableBundle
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

package com.dhyanshirashyad.universalclipboard.protocol

import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.decoder.Decoder
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.file.Files
import java.util.concurrent.TimeUnit

class WireTest {
    @Test
    fun sharedVectorValidatesPairingAndAuthenticatedEnvelope() {
        val fixture = checkNotNull(javaClass.getResourceAsStream("/v1-text-vectors.json")).use { parseObject(it.readBytes()) }
        val pair = fixture.getJSONObject("pair")
        val session = fixture.getJSONObject("session")
        val raw: (String) -> ByteArray = { pair.string(it).hexBytes() }
        val secrets = pairSecrets(
            pair.string("pin"), pair.string("initiator"), pair.string("responder"),
            pair.string("initiator_fp"), pair.string("responder_fp"), raw("initiator_x25519"),
            raw("responder_x25519"), raw("initiator_nonce"), raw("responder_nonce"), raw("shared"),
        )
        assertEquals(pair.string("hash"), hex(secrets.hash))
        assertEquals(pair.string("root"), hex(secrets.root))
        assertEquals(pair.string("sas"), secrets.sas)
        assertEquals(pair.string("initiator_proof"), hex(secrets.proof("initiator")))
        assertEquals(pair.string("responder_proof"), hex(secrets.proof("responder")))
        val salt = sessionSalt(raw("initiator_nonce"), raw("responder_nonce"))
        assertEquals(session.string("salt"), hex(salt))
        val cipher = SessionCipher(pair.string("responder"), pair.string("initiator"), secrets.root, session.string("shared").hexBytes(), salt)
        val expected = session.getJSONObject("frame")
        val tampered = JSONObject(expected.toString())
        tampered.getJSONObject("envelope").put("created_at_ms", 1_801_000_000_000)
        assertThrows(ProtocolFailure::class.java) { cipher.open(tampered, "sync_ready") }
        val opened = cipher.open(expected, "sync_ready")
        assertEquals(session.string("aad"), decodeUtf8(opened.header.aad()))
        assertTrue(TEXT_PROFILE in features(opened.payload))
        assertThrows(ProtocolFailure::class.java) { cipher.open(expected, "sync_ready") }
    }

    @Test
    fun generatedIdentitiesAreIndependentAndRestorable() {
        val one = DeviceIdentity.generate()
        val two = DeviceIdentity.generate()
        assertNotEquals(one.certificate.id, two.certificate.id)
        val restored = DeviceIdentity.restore(one.seed, one.certificate.encoded)
        assertEquals(one.certificate.id, restored.certificate.id)
        val input = bytes("Synthetic signature fixture")
        assertTrue(restored.certificate.verify(one.sign(input), input))
        assertThrows(ProtocolFailure::class.java) { DeviceIdentity.restore(two.seed, one.certificate.encoded) }
    }

    @Test
    fun frameAndTextLimitsRejectMalformedInput() {
        val output = ByteArrayOutputStream()
        val invalidFrame = ByteBuffer.allocate(4).putInt(FRAME_LIMIT + 1).array()
        assertThrows(ProtocolFailure::class.java) { Frames(ByteArrayInputStream(invalidFrame), output).receive() }
        assertThrows(ProtocolFailure::class.java) { parseObject(bytes("{\"nested\":" + "[".repeat(9) + "0" + "]".repeat(9) + "}")) }
        assertThrows(ProtocolFailure::class.java) { parseObject(bytes("{}{}")) }
        assertThrows(ProtocolFailure::class.java) { checkedText("t\u0000ext") }
        assertThrows(ProtocolFailure::class.java) { checkedText("🚀".repeat(MAX_TEXT / 4 + 1)) }
        assertEquals(MAX_TEXT, checkedText("🚀".repeat(MAX_TEXT / 4)).size)
    }

    @Test(timeout = 90_000)
    fun liveWindowsPairingTransferReconnectAndRevocation() {
        val python = System.getenv("UCLIP_TEST_PYTHON")
        assumeTrue("Set UCLIP_TEST_PYTHON for the live Windows transport test", !python.isNullOrBlank())
        val root = generateSequence(File(".").canonicalFile) { it.parentFile }.first {
            File(it, "scripts/serve_android_interop_fixture.py").isFile
        }
        val startupLog = Files.createTempFile("uclip-interop-stderr-", ".log").toFile()
        startupLog.deleteOnExit()
        val server = ProcessBuilder(python, "-u", File(root, "scripts/serve_android_interop_fixture.py").path)
            .directory(root).redirectError(startupLog).apply {
                environment()["PYTHONPATH"] = File(root, "src").path
                environment()["PYTHONUTF8"] = "1"
            }.start()
        val source = server.inputStream.bufferedReader(Charsets.UTF_8)
        val command = server.outputStream.bufferedWriter(Charsets.UTF_8)
        fun request(value: String): String? {
            command.write(value)
            command.newLine()
            command.flush()
            return source.readLine()
        }
        fun steadyConnected() {
            repeat(60) {
                if (request("connected") == "1") return
                Thread.sleep(50)
            }
            throw AssertionError("Windows did not register the authenticated link")
        }
        try {
            val token = source.readLine() ?: error(
                "Windows fixture did not start. " +
                    startupLog.useLines { it.lastOrNull { line -> line.isNotBlank() } }.orEmpty().take(240),
            )
            val rows = JSONArray(request("qr"))
            val matrix = BitMatrix(rows.length())
            for (y in 0 until rows.length()) {
                val row = rows.getString(y)
                for (x in row.indices) if (row[x] == '1') matrix.set(x, y)
            }
            assertTrue("Windows QR must decode to the complete certificate-pinned invitation", Decoder().decode(matrix).text == token)
            val invitation = Invitation.parse(token)
            val client = PeerClient(DeviceIdentity.generate(), "Android test")
            val mismatch = Invitation(invitation.endpoint, invitation.code, ByteArray(32))
            Socket().use { socket ->
                assertThrows(IOException::class.java) { client.pair(socket, mismatch) }
            }
            val pairStart = System.nanoTime()
            val (peer, sas) = Socket().use { client.pair(it, invitation) }
            val pairingMs = elapsedMillis(pairStart)
            assertTrue(sas.matches(Regex("[0-9]{6}")))
            Socket().use { socket ->
                val unpaired = PeerClient(DeviceIdentity.generate(), "Unpaired test")
                val rejected = assertThrows(ProtocolFailure::class.java) { unpaired.connect(socket, peer, 0) }
                assertEquals("unpaired_or_untrusted_device", rejected.reason)
            }
            Socket().use { socket ->
                val connection = client.connect(socket, peer, 0)
                steadyConnected()
                assertEquals("0", request("file-peers"))
                assertEquals("0", request("oversized"))
                val copyStarted = System.nanoTime()
                assertEquals("copied", request("copy"))
                val received = connection.decodeEvent(nextFrame(connection, "clipboard_event"))
                val decodedText = validatedText(received)
                val copyMs = elapsedMillis(copyStarted)
                assertTrue("Windows fixture round-trip mismatch", "Windows fixture: café e\u0301 日本語 🚀\r\nsecond line\n".repeat(1600) == decodedText)
                connection.acknowledge(received.header, "held_in_inbox")
                val outgoing = TextEvent.create("Android fixture: café e\u0301 日本語 🪐\nsecond line", received.header.clock + 1, 1)
                val sendStarted = System.nanoTime()
                connection.send(outgoing)
                val receipt = connection.decodeReceipt(nextFrame(connection, "clipboard_receipt"))
                val sendMs = elapsedMillis(sendStarted)
                assertEquals(outgoing.id, receipt.header.eventId)
                assertEquals("applied_to_os", receipt.payload.string("outcome"))
                assertEquals("matched", request("verify"))
                connection.send(outgoing)
                val duplicate = connection.decodeReceipt(nextFrame(connection, "clipboard_receipt"))
                assertEquals("already_processed", duplicate.payload.string("outcome"))
                connection.close()
                println("Synthetic loopback: pair=${pairingMs}ms Windows-to-client=${copyMs}ms (${bytes(decodedText).size} bytes) client-to-Windows receipt=${sendMs}ms (${bytes(outgoing.text).size} bytes)")
            }
            repeat(50) {
                if (request("connected") != "0") Thread.sleep(50)
            }
            Socket().use { socket ->
                client.connect(socket, peer, 20)
                steadyConnected()
                assertEquals("revoked", request("revoke"))
            }
            Socket().use { socket ->
                val failure = assertThrows(ProtocolFailure::class.java) { client.connect(socket, peer, 21) }
                assertEquals("unpaired_or_untrusted_device", failure.reason)
            }
        } finally {
            command.close()
            if (!server.waitFor(8, TimeUnit.SECONDS)) server.destroyForcibly()
            startupLog.delete()
        }
    }

    private fun nextFrame(peer: ConnectedPeer, expected: String): JSONObject {
        repeat(8) {
            val frame = peer.receive()
            if (frame.string("type") == expected) return frame
            if (frame.string("type") == "ping") peer.pong(frame)
        }
        throw AssertionError("Expected $expected")
    }

    private fun String.hexBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun elapsedMillis(start: Long): Long = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
}

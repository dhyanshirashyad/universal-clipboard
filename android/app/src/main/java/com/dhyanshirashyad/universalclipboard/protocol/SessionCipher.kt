package com.dhyanshirashyad.universalclipboard.protocol

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.json.JSONObject
import java.nio.ByteBuffer

internal data class Header(
    val type: String, val eventId: String, val origin: String, val target: String,
    val clock: Long, val sequence: Long, val issuedMs: Long, val ttl: Long,
    val session: String, val counter: Long,
) {
    private fun fields() = arrayOf(
        "created_at_ms" to issuedMs, "event_id" to eventId, "lamport_clock" to clock,
        "msg_counter" to counter, "msg_type" to type, "origin_device_id" to origin,
        "origin_seq" to sequence, "protocol_version" to 1, "session_id" to session,
        "target_device_id" to target, "ttl_seconds" to ttl,
    )

    fun aad(): ByteArray = bytes(fields().joinToString(",", "{", "}") { (key, value) ->
        // The string fields are validated protocol tokens consisting of ASCII letters, digits and underscores.
        "\"$key\":" + if (value is String) "\"$value\"" else value.toString()
    })

    fun envelope(nonce: ByteArray, ciphertext: ByteArray): JSONObject =
        json(*fields(), "nonce_b64" to b64(nonce), "ciphertext_b64" to b64(ciphertext))
}

internal data class Decoded(val header: Header, val payload: JSONObject)

internal class SessionCipher(
    private val local: String,
    private val peer: String,
    root: ByteArray,
    shared: ByteArray,
    salt: ByteArray,
    private val noncePrefix: ByteArray = ByteArray(4).also(random::nextBytes),
) {
    val sessionId = hex(digest(salt + bytes(":uclip-sid"))).take(24)
    private val lowFirst = local < peer
    private val low = minOf(local, peer)
    private val high = maxOf(local, peer)
    private val material = hkdf(root + shared, salt, "uclip-v1-session:$low:$high", 64)
    private val sendKey = material.copyOfRange(if (lowFirst) 0 else 32, if (lowFirst) 32 else 64)
    private val receiveKey = material.copyOfRange(if (lowFirst) 32 else 0, if (lowFirst) 64 else 32)
    private var sendCounter = 0L
    private var receiveCounter = 0L

    fun seal(
        type: String, eventId: String, clock: Long, sequence: Long, issuedMs: Long, ttl: Long, payload: JSONObject,
    ): JSONObject {
        val counter = Math.incrementExact(sendCounter)
        sendCounter = counter
        val header = Header(type, eventId, local, peer, clock, sequence, issuedMs, ttl, sessionId, counter)
        val nonce = ByteBuffer.allocate(12).put(noncePrefix).putLong(counter).array()
        val encrypted = crypt(true, sendKey, nonce, header.aad(), bytes(payload.toString()))
        return json("type" to type, "envelope" to header.envelope(nonce, encrypted))
    }

    fun open(frame: JSONObject, expectedType: String): Decoded {
        val env = frame.optJSONObject("envelope") ?: throw ProtocolFailure("invalid_envelope")
        val header = Header(
            env.string("msg_type"), env.string("event_id"), env.string("origin_device_id"),
            env.string("target_device_id"), env.integer("lamport_clock"), env.integer("origin_seq"),
            env.integer("created_at_ms"), env.integer("ttl_seconds"), env.string("session_id"),
            env.integer("msg_counter"),
        )
        checkWire(
            frame.string("type") == expectedType && env.integer("protocol_version") == 1L &&
                header.type == expectedType && header.origin == peer && header.target == local &&
                header.session == sessionId && header.counter > receiveCounter &&
                header.clock in 0..MAX_CLOCK && header.sequence in 0..MAX_CLOCK &&
                header.issuedMs > 0 && header.ttl in 1..86_400 &&
                if (expectedType == "sync_ready") header.eventId == sessionId else EVENT_ID.matches(header.eventId),
            "invalid_envelope",
        )
        val nonce = unb64(env.string("nonce_b64"), 12)
        checkWire(ByteBuffer.wrap(nonce, 4, 8).long == header.counter, "invalid_nonce")
        val payload = crypt(false, receiveKey, nonce, header.aad(), unb64(env.string("ciphertext_b64")))
        receiveCounter = header.counter
        return Decoded(header, try { parseObject(payload) } finally { payload.fill(0) })
    }

    private fun crypt(
        encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray,
    ): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(encrypt, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val result = ByteArray(cipher.getOutputSize(input.size))
        val length = cipher.processBytes(input, 0, input.size, result, 0)
        try {
            cipher.doFinal(result, length)
        } catch (_: InvalidCipherTextException) {
            result.fill(0)
            throw ProtocolFailure("authentication_failed")
        }
        return result
    }
}

internal fun sessionSalt(first: ByteArray, second: ByteArray): ByteArray =
    if (hex(first) < hex(second)) digest(first + second) else digest(second + first)

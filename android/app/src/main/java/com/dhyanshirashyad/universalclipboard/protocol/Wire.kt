package com.dhyanshirashyad.universalclipboard.protocol

import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal const val TEXT_PROFILE = "clipboard_text_v1"
internal const val TEXT_ONLY = "clipboard_text_only_v1"
internal const val PULL_PROFILE = "clipboard_pull_v1"
internal const val MAX_TEXT = 96 * 1024
internal const val TEXT_MIME = "text/plain;charset=utf-8"
internal const val HANDSHAKE_LIMIT = 16 * 1024
internal const val FRAME_LIMIT = 800 * 1024
internal val DEVICE_ID = Regex("[0-9a-f]{64}")
internal val EVENT_ID = Regex("[0-9a-f]{32}")
internal const val MAX_CLOCK = 9_007_199_254_740_991L

internal class ProtocolFailure(val reason: String) : IOException(reason)

internal fun checkWire(condition: Boolean, reason: String) {
    if (!condition) throw ProtocolFailure(reason)
}

internal fun json(vararg values: Pair<String, Any>) = JSONObject().apply {
    for ((key, value) in values) put(key, value)
}

internal fun JSONObject.string(key: String): String =
    opt(key) as? String ?: throw ProtocolFailure("invalid_fields")

internal fun JSONObject.integer(key: String): Long = when (val value = opt(key)) {
    is Long -> value
    is Int -> value.toLong()
    else -> throw ProtocolFailure("invalid_fields")
}

internal fun bytes(value: String): ByteArray {
    val encoded = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(value))
    return ByteArray(encoded.remaining()).also { encoded.get(it) }
}

internal fun decodeUtf8(value: ByteArray): String =
    Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(value)).toString()

internal fun checkedText(value: String): ByteArray {
    checkWire(value.isNotEmpty() && value.length <= MAX_TEXT && '\u0000' !in value, "invalid_text_size")
    return bytes(value).also { checkWire(it.size <= MAX_TEXT, "invalid_text_size") }
}

internal fun digest(value: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(value)
internal fun equal(first: ByteArray, second: ByteArray): Boolean = MessageDigest.isEqual(first, second)
internal fun hex(value: ByteArray): String = buildString(value.size * 2) {
    val digits = "0123456789abcdef"
    for (byte in value) {
        val unsigned = byte.toInt() and 255
        append(digits[unsigned ushr 4]).append(digits[unsigned and 15])
    }
}

internal fun b64(value: ByteArray): String = Base64.getEncoder().encodeToString(value)
internal fun unb64(value: String, length: Int? = null): ByteArray {
    val decoded = try {
        Base64.getDecoder().decode(value)
    } catch (_: IllegalArgumentException) {
        throw ProtocolFailure("invalid_base64")
    }
    checkWire((length == null || decoded.size == length) && b64(decoded) == value, "invalid_base64")
    return decoded
}

internal fun hmac(key: ByteArray, message: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(key, "HmacSHA256"))
    doFinal(message)
}

internal fun hkdf(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray {
    val prk = hmac(salt, ikm)
    val result = ByteArray(length)
    var block = ByteArray(0)
    for (offset in result.indices step 32) {
        block = hmac(prk, block + bytes(info) + byteArrayOf((offset / 32 + 1).toByte()))
        block.copyInto(result, offset, 0, minOf(32, length - offset))
    }
    return result
}

internal fun transcript(vararg fields: ByteArray): ByteArray =
    fields.reduce { previous, next -> previous + byteArrayOf('|'.code.toByte()) + next }

internal fun parseObject(value: ByteArray): JSONObject {
    val source = decodeUtf8(value)
    var depth = 0
    var quoted = false
    var escaped = false
    // Bound recursion before calling the platform JSON parser.
    for (char in source) {
        when {
            escaped -> escaped = false
            quoted && char == '\\' -> escaped = true
            char == '"' -> quoted = !quoted
            !quoted && char in "/'#=;\\" ->
                throw ProtocolFailure("invalid_json")
            !quoted && (char == '{' || char == '[') -> {
                depth++
                checkWire(depth <= 8, "invalid_json_depth")
            }
            !quoted && (char == '}' || char == ']') -> {
                depth--
                checkWire(depth >= 0, "invalid_json_depth")
            }
        }
    }
    checkWire(depth == 0 && !quoted && source.trimStart().startsWith('{'), "invalid_json")
    val reader = JSONTokener(source)
    val result = reader.nextValue() as? JSONObject ?: throw ProtocolFailure("invalid_json")
    checkWire(reader.nextClean() == 0.toChar(), "invalid_json")
    return result
}

internal class Frames(input: java.io.InputStream, output: java.io.OutputStream) {
    private val reader = DataInputStream(input)
    private val writer = DataOutputStream(output)

    fun receive(limit: Int = FRAME_LIMIT): JSONObject {
        val size = reader.readInt()
        checkWire(size in 1..limit, "invalid_frame_length")
        return parseObject(ByteArray(size).also(reader::readFully))
    }

    fun send(message: JSONObject, limit: Int = FRAME_LIMIT) {
        val raw = bytes(message.toString())
        checkWire(raw.size in 1..limit, "invalid_frame_length")
        writer.writeInt(raw.size)
        writer.write(raw)
        writer.flush()
    }
}

internal fun features(values: JSONObject): Set<String> {
    val data = values.opt("features") as? JSONArray ?: return emptySet()
    checkWire(data.length() <= 32, "invalid_capabilities")
    return (0 until data.length()).mapNotNull { data.opt(it) as? String }.toSet()
}

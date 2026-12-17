package com.dhyanshirashyad.universalclipboard.protocol

import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.tls.CertificateRequest
import org.bouncycastle.tls.DefaultTlsClient
import org.bouncycastle.tls.ProtocolVersion
import org.bouncycastle.tls.TlsAuthentication
import org.bouncycastle.tls.TlsClientProtocol
import org.bouncycastle.tls.TlsCredentials
import org.bouncycastle.tls.TlsServerCertificate
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.util.Base64
import java.util.UUID

internal val knownRejections = setOf(
    "blocked_device", "unpaired_or_untrusted_device", "trust_expired", "peer_temporarily_disconnected",
)

internal data class Endpoint(val host: String, val port: Int) {
    init {
        checkWire(port in 1..65535 && host.length <= 128, "invalid_endpoint")
        val parts = host.split('.')
        checkWire(parts.size == 4 && parts.all { part ->
            part.isNotEmpty() && part.all { it in '0'..'9' } &&
                part.toIntOrNull()?.let { it in 0..255 && it.toString() == part } == true
        }, "invalid_endpoint")
    }

    fun socketAddress(): InetSocketAddress {
        val octets = host.split('.').map { it.toInt().toByte() }.toByteArray()
        return InetSocketAddress(InetAddress.getByAddress(octets), port)
    }

    override fun toString() = "$host:$port"
}

internal class Invitation(val endpoint: Endpoint, val code: String, val fingerprint: ByteArray) {
    companion object {
        fun parse(value: String): Invitation {
            checkWire(value.length <= 512, "invalid_invitation")
            val uri = try { URI(value.trim()) } catch (_: Exception) { throw ProtocolFailure("invalid_invitation") }
            checkWire(
                uri.scheme == "uclip-pair" && uri.rawAuthority == "v2" &&
                    uri.rawPath.isNullOrEmpty() && uri.rawFragment == null,
                "invalid_invitation",
            )
            val fields = mutableMapOf<String, String>()
            for (part in uri.rawQuery.orEmpty().split('&')) {
                val pair = part.split('=', limit = 2)
                checkWire(pair.size == 2 && pair[0] !in fields, "invalid_invitation")
                fields[pair[0]] = URLDecoder.decode(pair[1], "UTF-8")
            }
            checkWire(fields.keys == setOf("h", "p", "pin", "fp"), "invalid_invitation")
            val code = fields.getValue("pin")
            val pin = fields.getValue("fp")
            checkWire(code.matches(Regex("[0-9]{4,12}")) && pin.matches(Regex("[A-Za-z0-9_-]{43}")), "invalid_invitation")
            val fingerprint = Base64.getUrlDecoder().decode(pin)
            checkWire(Base64.getUrlEncoder().withoutPadding().encodeToString(fingerprint) == pin, "invalid_invitation")
            return Invitation(
                Endpoint(fields.getValue("h"), fields.getValue("p").toIntOrNull() ?: 0), code, fingerprint,
            )
        }
    }
}

internal class TrustedPeer(
    val id: String, val name: String, val endpoint: Endpoint, val fingerprint: ByteArray, val root: ByteArray,
) {
    fun at(endpoint: Endpoint) = TrustedPeer(id, name, endpoint, fingerprint, root)
}

internal class TlsLink(socket: Socket, endpoint: Endpoint, fingerprint: ByteArray) : java.io.Closeable {
    private val tls: TlsClientProtocol
    val peer: DeviceCertificate
    val frames: Frames

    init {
        socket.soTimeout = 10_000
        socket.tcpNoDelay = true
        socket.connect(endpoint.socketAddress(), 5_000)
        tls = TlsClientProtocol(socket.getInputStream(), socket.getOutputStream())
        var verifiedCertificate: DeviceCertificate? = null
        tls.connect(object : DefaultTlsClient(BcTlsCrypto(random)) {
            override fun getSupportedVersions() = arrayOf(ProtocolVersion.TLSv13)
            override fun getAuthentication() = object : TlsAuthentication {
                override fun getClientCredentials(request: CertificateRequest): TlsCredentials? = null
                override fun notifyServerCertificate(serverCertificate: TlsServerCertificate) {
                    val chain = serverCertificate.certificate
                    checkWire(chain.length == 1, "invalid_certificate")
                    val der = chain.getCertificateAt(0).encoded
                    checkWire(equal(digest(der), fingerprint), "wrong_certificate")
                    verifiedCertificate = DeviceCertificate.read(der)
                }
            }
        })
        peer = verifiedCertificate ?: throw ProtocolFailure("missing_certificate")
        frames = Frames(tls.inputStream, tls.outputStream)
    }

    override fun close() = tls.close()
}

private class Ephemeral {
    private val key = X25519PrivateKeyParameters(random)
    val public: ByteArray = key.generatePublicKey().encoded
    val nonce = ByteArray(16).also(random::nextBytes)

    fun agree(other: ByteArray): ByteArray = ByteArray(32).also { output ->
        key.generateSecret(X25519PublicKeyParameters(other, 0), output, 0)
    }
}

internal fun authBytes(
    context: String, role: String, local: DeviceCertificate, peer: DeviceCertificate,
    ephemeral: ByteArray, nonce: ByteArray,
) = transcript(
    bytes(context), bytes(role), bytes(local.id), bytes(peer.id), bytes(local.fingerprintHex),
    bytes(peer.fingerprintHex), ephemeral, nonce,
)

internal data class PairSecrets(val auth: ByteArray, val root: ByteArray, val hash: ByteArray, val sas: String) {
    fun proof(role: String) = hmac(auth, bytes("$role:") + hash)
}

internal fun pairSecrets(
    code: String, localId: String, peerId: String, localFingerprint: String, peerFingerprint: String, localPublic: ByteArray,
    peerPublic: ByteArray, localNonce: ByteArray, peerNonce: ByteArray, shared: ByteArray,
): PairSecrets {
    val hash = digest(if (localId < peerId) {
        transcript(
            bytes(localId), bytes(peerId), bytes(localFingerprint), bytes(peerFingerprint),
            localPublic, peerPublic, localNonce, peerNonce,
        )
    } else {
        transcript(
            bytes(peerId), bytes(localId), bytes(peerFingerprint), bytes(localFingerprint),
            peerPublic, localPublic, peerNonce, localNonce,
        )
    })
    val sasBytes = hkdf(shared, hash, "uclip-v1-sas", 4)
    val sasValue = sasBytes.fold(0L) { number, byte -> number * 256 + (byte.toInt() and 255) }
    return PairSecrets(
        hkdf(shared, hash, "uclip-v1-pair-auth:$code", 32), hkdf(shared, hash, "uclip-v1-pair-root", 32),
        hash, (sasValue % 1_000_000).toString().padStart(6, '0'),
    )
}

internal class PeerClient(private val identity: DeviceIdentity, private val name: String) {
    private val local = identity.certificate

    fun pair(socket: Socket, invitation: Invitation, endpoint: Endpoint = invitation.endpoint): Pair<TrustedPeer, String> =
        TlsLink(socket, endpoint, invitation.fingerprint).use { link -> pair(link, invitation, endpoint) }

    private fun pair(link: TlsLink, invitation: Invitation, endpoint: Endpoint): Pair<TrustedPeer, String> {
        val peer = link.peer
        checkWire(peer.id != local.id, "self_pairing")
        val ephemeral = Ephemeral()
        val context = "uclip-v1-pair-hello"
        val hello = authMessage("initiator", context, ephemeral, peer).apply {
            put("device_name", name)
            put("cert_fp", local.fingerprintHex)
        }
        link.frames.send(
            json("type" to "pair_request", "cert_der_b64" to b64(local.encoded), "hello" to hello,
                "platform_family" to "android", "is_simulated" to false),
            HANDSHAKE_LIMIT,
        )
        val offer = link.frames.receive(HANDSHAKE_LIMIT)
        checkWire(offer.string("type") == "pair_challenge", "pairing_not_open")
        val response = offer.optJSONObject("hello") ?: throw ProtocolFailure("invalid_pair_challenge")
        checkWire(response.string("cert_fp") == peer.fingerprintHex, "wrong_certificate")
        val (public, nonce) = verifyAuth(response, "responder", context, peer)
        val secrets = pairSecrets(
            invitation.code, local.id, peer.id, local.fingerprintHex, peer.fingerprintHex,
            ephemeral.public, public, ephemeral.nonce, nonce, ephemeral.agree(public),
        )
        link.frames.send(json("type" to "pair_verify", "proof_b64" to b64(secrets.proof("initiator"))), HANDSHAKE_LIMIT)
        val confirmation = link.frames.receive(HANDSHAKE_LIMIT)
        checkWire(confirmation.string("type") == "pair_confirm", "pin_rejected")
        checkWire(equal(unb64(confirmation.string("proof_b64"), 32), secrets.proof("responder")), "bad_pair_proof")
        val label = response.string("device_name").filterNot { it.isISOControl() }.take(64).ifBlank { peer.id.take(12) }
        return TrustedPeer(peer.id, label, endpoint, invitation.fingerprint, secrets.root) to secrets.sas
    }

    fun connect(socket: Socket, trusted: TrustedPeer, clock: Long): ConnectedPeer {
        val link = TlsLink(socket, trusted.endpoint, trusted.fingerprint)
        val peer = link.peer
        checkWire(peer.id == trusted.id && peer.id != local.id, "wrong_device")
        val ephemeral = Ephemeral()
        val context = "uclip-v1-sync-auth"
        val hello = authMessage("initiator", context, ephemeral, peer).apply { put("type", "sync_hello") }
        link.frames.send(hello, HANDSHAKE_LIMIT)
        val response = link.frames.receive(HANDSHAKE_LIMIT)
        if (response.string("type") == "sync_rejected") {
            val reason = response.optString("reason")
            throw ProtocolFailure(if (reason in knownRejections) reason else "sync_rejected")
        }
        checkWire(response.string("type") == "sync_ack", "invalid_sync_ack")
        val (public, nonce) = verifyAuth(response, "responder", context, peer)
        val cipher = SessionCipher(local.id, peer.id, trusted.root, ephemeral.agree(public), sessionSalt(ephemeral.nonce, nonce))

        // Windows sends its proof first. Withhold our proof if the server can send legacy formats.
        val ready = cipher.open(link.frames.receive(HANDSHAKE_LIMIT), "sync_ready")
        checkWire(
            ready.payload.opt("ready") == true && ready.payload.string("device_id") == peer.id &&
                ready.payload.integer("lamport_clock") == ready.header.clock,
            "invalid_sync_proof",
        )
        val serverFeatures = features(ready.payload)
        checkWire(TEXT_PROFILE in serverFeatures, "windows_upgrade_required")
        link.frames.send(
            cipher.seal(
                "sync_ready", cipher.sessionId, maxOf(clock, ready.header.clock), 0, System.currentTimeMillis(), 60,
                json("ready" to true, "device_id" to local.id, "lamport_clock" to maxOf(clock, ready.header.clock),
                    "features" to JSONArray(listOf(TEXT_PROFILE, TEXT_ONLY, PULL_PROFILE))),
            ),
            HANDSHAKE_LIMIT,
        )
        socket.soTimeout = 45_000
        return ConnectedPeer(link, cipher, local.id, peer.id, name, ready.header.clock, PULL_PROFILE in serverFeatures)
    }

    private fun authMessage(role: String, context: String, ephemeral: Ephemeral, peer: DeviceCertificate) = json(
        "device_id" to local.id, "x25519_pub_b64" to b64(ephemeral.public), "nonce_b64" to b64(ephemeral.nonce),
        "signature_b64" to b64(identity.sign(authBytes(context, role, local, peer, ephemeral.public, ephemeral.nonce))),
    )

    private fun verifyAuth(
        message: JSONObject, role: String, context: String, peer: DeviceCertificate,
    ): Pair<ByteArray, ByteArray> {
        checkWire(message.string("device_id") == peer.id, "wrong_device")
        val public = unb64(message.string("x25519_pub_b64"), 32)
        val nonce = unb64(message.string("nonce_b64"), 16)
        val signature = unb64(message.string("signature_b64"), 64)
        checkWire(peer.verify(signature, authBytes(context, role, peer, local, public, nonce)), "bad_signature")
        return public to nonce
    }
}

internal class TextEvent(val id: String, val text: String, val clock: Long, val sequence: Long, val time: Long) {
    companion object {
        fun create(text: String, clock: Long, sequence: Long) = TextEvent(
            UUID.randomUUID().toString().replace("-", ""), text, clock, sequence, System.currentTimeMillis(),
        )
    }
}

internal data class PullResult(val requestId: String, val status: String, val decoded: Decoded?)

internal class ConnectedPeer(
    private val link: TlsLink, private val cipher: SessionCipher, private val local: String,
    private val remote: String, private val name: String, val initialClock: Long,
    val supportsPull: Boolean = false,
) : java.io.Closeable {
    private val frames = link.frames
    private val writer = Any()

    override fun close() = synchronized(writer) { link.close() }

    fun receive() = frames.receive()
    fun decodeEvent(frame: JSONObject): Decoded = cipher.open(frame, "clipboard_event")
    fun decodeReceipt(frame: JSONObject): Decoded = cipher.open(frame, "clipboard_receipt").also {
        checkWire(
            it.payload.string("responder_device_id") == remote && it.payload.string("event_id") == it.header.eventId,
            "invalid_receipt",
        )
    }

    fun pong(ping: JSONObject) = synchronized(writer) {
        frames.send(json("type" to "pong", "ts" to ping.integer("ts")))
    }

    fun send(event: TextEvent) = synchronized(writer) {
        val raw = checkedText(event.text)
        val ttl = 120L
        val payload = json(
            "event_id" to event.id, "origin_device_id" to local, "origin_device_name" to name,
            "lamport_clock" to event.clock, "origin_seq" to event.sequence, "created_at_ms" to event.time,
            "ttl_seconds" to ttl, "content_type" to TEXT_MIME, "text" to event.text,
            "content_sha256" to hex(digest(raw)), "byte_length" to raw.size,
        )
        frames.send(cipher.seal("clipboard_event", event.id, event.clock, event.sequence, event.time, ttl, payload))
    }

    fun acknowledge(received: Header, outcome: String) = synchronized(writer) {
        frames.send(
            cipher.seal(
                "clipboard_receipt", received.eventId, received.clock, 0, System.currentTimeMillis(), 60,
                json("event_id" to received.eventId, "responder_device_id" to local, "outcome" to outcome,
                    "applied_to_os" to (outcome == "applied_to_os"), "responder_lamport_clock" to received.clock),
            ),
        )
    }

    fun requestPull(requestId: String = UUID.randomUUID().toString().replace("-", ""), clock: Long = initialClock) = synchronized(writer) {
        checkWire(supportsPull, "pull_unsupported")
        val now = System.currentTimeMillis()
        frames.send(
            cipher.seal(
                "clipboard_pull_request", requestId, clock, 0, now, 30,
                json("request_id" to requestId, "requester_device_id" to local, "requested_at_ms" to now),
            ),
        )
    }

    fun decodePullResponse(frame: JSONObject): PullResult {
        val opened = cipher.open(frame, "clipboard_pull_response")
        val requestId = opened.payload.string("request_id")
        val status = opened.payload.string("status")
        if (status != "ok") return PullResult(requestId, status, null)
        val eventJson = opened.payload.optJSONObject("event") ?: throw ProtocolFailure("invalid_pull_payload")
        val header = Header(
            "clipboard_event",
            eventJson.string("event_id"),
            eventJson.string("origin_device_id"),
            local,
            eventJson.integer("lamport_clock"),
            eventJson.integer("origin_seq"),
            eventJson.integer("created_at_ms"),
            eventJson.integer("ttl_seconds"),
            opened.header.session,
            opened.header.counter,
        )
        checkWire(header.origin == remote, "wrong_device")
        return PullResult(requestId, status, Decoded(header, eventJson))
    }
}

internal fun validatedText(decoded: Decoded): String {
    val (header, payload) = decoded
    checkWire(
        payload.string("content_type") == TEXT_MIME && !payload.has("formats") &&
            payload.string("event_id") == header.eventId && payload.string("origin_device_id") == header.origin &&
            payload.integer("lamport_clock") == header.clock && payload.integer("origin_seq") == header.sequence &&
            payload.integer("created_at_ms") == header.issuedMs && payload.integer("ttl_seconds") == header.ttl,
        "invalid_text_metadata",
    )
    val text = payload.string("text")
    val raw = checkedText(text)
    checkWire(raw.size.toLong() == payload.integer("byte_length") && hex(digest(raw)) == payload.string("content_sha256"), "invalid_text_digest")
    return text
}

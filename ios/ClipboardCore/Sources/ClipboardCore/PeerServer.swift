import Crypto
import Foundation

public struct PairingWindow {
    public let pin: String
    public let expiresAt: Date
    public var remainingAttempts: Int

    public init(pin: String? = nil, durationSeconds: TimeInterval = 120, maxAttempts: Int = 3) {
        if let pin {
            self.pin = pin
        } else {
            let value = Int.random(in: 0..<1_000_000)
            self.pin = String(format: "%06d", value)
        }
        self.expiresAt = Date().addingTimeInterval(durationSeconds)
        self.remainingAttempts = maxAttempts
    }

    public var isActive: Bool {
        remainingAttempts > 0 && Date() < expiresAt
    }
}

@MainActor
public final class PeerServer {
    private let identity: DeviceIdentity
    private let name: String
    private let listener = TLSListener()

    public var activePairing: PairingWindow?
    public var onLookupTrustedPeer: ((String) -> TrustedPeer?)?
    public var onLookupPeerCertificate: ((String) -> Curve25519.Signing.PublicKey?)?
    public var onPaired: ((PairingProof) -> Void)?
    public var onConnected: ((String, ConnectedPeer) -> Void)?
    public var getLamportClock: (() -> Int64)?

    public var boundPort: UInt16? { listener.boundPort }

    public init(identity: DeviceIdentity, name: String) {
        self.identity = identity
        self.name = name
    }

    public func start(host: String = "0.0.0.0", port: UInt16 = 47831) async throws -> UInt16 {
        try await listener.start(host: host, port: port, identity: identity) { [weak self] link, remoteHost, remotePort in
            Task { @MainActor in
                await self?.handleConnection(link, remoteHost: remoteHost, remotePort: remotePort)
            }
        }
    }

    public func stop() {
        listener.stop()
        activePairing = nil
    }

    public func startPairingWindow(pin: String? = nil) -> PairingWindow {
        let window = PairingWindow(pin: pin)
        activePairing = window
        return window
    }

    private func handleConnection(_ link: TLSChannel, remoteHost: String, remotePort: UInt16) async {
        var keepOpen = false
        defer { if !keepOpen { link.close() } }
        do {
            let first = try await link.read(maximum: handshakeLimit)
            switch try first.string("type") {
            case "pair_request":
                try await handlePairRequest(first, on: link, remoteHost: remoteHost, remotePort: remotePort)
            case "sync_hello":
                let (peerID, peer) = try await handleSyncHello(first, on: link)
                keepOpen = true
                onConnected?(peerID, peer)
            default:
                break
            }
        } catch {
            // Connection closed cleanly or failed authentication; fail closed.
        }
    }

    private func handlePairRequest(_ msg: WireObject, on link: TLSChannel, remoteHost: String, remotePort: UInt16) async throws {
        guard var window = activePairing, window.isActive else {
            throw WireFailure("pairing_not_open")
        }
        let certData = try base64(msg.string("cert_der_b64"))
        let peerCert = try DeviceCertificate(der: certData)
        try require(peerCert.id != identity.id, "self_pairing")
        let hello = try msg.object("hello")
        try require(hello.string("cert_fp") == hex(peerCert.fingerprint), "wrong_certificate")
        try require(hello.string("device_id") == peerCert.id, "wrong_device")

        let initiatorEphemeral = HandshakeIdentity(
            id: peerCert.id,
            fingerprint: peerCert.fingerprint,
            ephemeralKey: try base64(hello.string("x25519_pub_b64"), count: 32),
            nonce: try base64(hello.string("nonce_b64"), count: 16)
        )
        let signature = try base64(hello.string("signature_b64"), count: 64)
        let context = "uclip-v1-pair-hello"
        let signed = transcript([
            utf8(context), utf8("initiator"), utf8(initiatorEphemeral.id), utf8(identity.id),
            utf8(hex(initiatorEphemeral.fingerprint)), utf8(hex(identity.certificate.fingerprint)),
            initiatorEphemeral.ephemeralKey, initiatorEphemeral.nonce,
        ])
        try require(peerCert.publicKey.isValidSignature(signature, for: signed), "bad_signature")

        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let responderEphemeral = HandshakeIdentity(
            id: identity.id,
            fingerprint: identity.certificate.fingerprint,
            ephemeralKey: privateKey.publicKey.rawRepresentation,
            nonce: randomBytes(count: 16)
        )
        let respSigned = transcript([
            utf8(context), utf8("responder"), utf8(responderEphemeral.id), utf8(peerCert.id),
            utf8(hex(responderEphemeral.fingerprint)), utf8(hex(peerCert.fingerprint)),
            responderEphemeral.ephemeralKey, responderEphemeral.nonce,
        ])
        let respSig = try identity.sign(respSigned)
        try await link.write([
            "type": "pair_challenge",
            "hello": [
                "device_id": identity.id,
                "device_name": name,
                "cert_fp": hex(identity.certificate.fingerprint),
                "x25519_pub_b64": responderEphemeral.ephemeralKey.base64EncodedString(),
                "nonce_b64": responderEphemeral.nonce.base64EncodedString(),
                "signature_b64": respSig.base64EncodedString(),
            ],
        ], maximum: handshakeLimit)

        let verify = try await link.read(maximum: handshakeLimit)
        try require(verify.string("type") == "pair_verify", "invalid_pair_verify")
        guard var currentWindow = activePairing, currentWindow.pin == window.pin, currentWindow.isActive else {
            throw WireFailure("pairing_not_open")
        }
        let peerAgreement = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: initiatorEphemeral.ephemeralKey)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peerAgreement).withUnsafeBytes { Data($0) }
        let secrets = PairSecrets(pin: currentWindow.pin, one: responderEphemeral, two: initiatorEphemeral, shared: shared)
        let initiatorProof = try base64(verify.string("proof_b64"), count: 32)
        guard secrets.verifies(initiatorProof, role: "initiator") else {
            currentWindow.remainingAttempts -= 1
            activePairing = currentWindow.remainingAttempts > 0 ? currentWindow : nil
            throw WireFailure("pin_rejected")
        }

        try await link.write([
            "type": "pair_confirm",
            "proof_b64": secrets.proof("responder").base64EncodedString(),
        ], maximum: handshakeLimit)

        if (msg["supports_pair_commit"] as? Bool) == true {
            let commitMsg = try await link.read(maximum: handshakeLimit)
            try require(commitMsg.string("type") == "pair_commit", "pairing_aborted")
            guard activePairing?.pin == currentWindow.pin, activePairing?.isActive == true else {
                throw WireFailure("pairing_not_open")
            }
        }
        activePairing = nil

        let label = try hello.string("device_name").unicodeScalars
            .filter { !CharacterSet.controlCharacters.contains($0) }
        let displayName = String(String.UnicodeScalarView(label.prefix(64))).trimmingCharacters(in: .whitespacesAndNewlines)
        let peerPort = (msg["listen_port"] as? NSNumber)?.uint16Value
            ?? (hello["listen_port"] as? NSNumber)?.uint16Value
            ?? (remotePort == 0 ? 47831 : remotePort)
        let endpoint = try Endpoint(host: remoteHost, port: peerPort == 0 ? 47831 : peerPort)
        let trusted = TrustedPeer(
            id: peerCert.id,
            name: displayName.isEmpty ? String(peerCert.id.prefix(12)) : displayName,
            endpoint: endpoint,
            fingerprint: peerCert.fingerprint,
            root: secrets.root,
            publicKeyRaw: peerCert.publicKey.rawRepresentation
        )
        if (msg["supports_pair_commit"] as? Bool) == true {
            try await link.write(["type": "pair_committed"], maximum: handshakeLimit)
        }
        onPaired?(PairingProof(peer: trusted, verificationCode: secrets.sas))
    }

    private func handleSyncHello(_ msg: WireObject, on link: TLSChannel) async throws -> (String, ConnectedPeer) {
        let peerID = try msg.string("device_id")
        guard let trusted = onLookupTrustedPeer?(peerID), peerID != identity.id else {
            try? await link.write(["type": "sync_rejected", "reason": "unpaired_or_untrusted_device"], maximum: handshakeLimit)
            throw WireFailure("unpaired_or_untrusted_device")
        }
        try trusted.validate()
        let initiatorEphemeral = HandshakeIdentity(
            id: peerID,
            fingerprint: trusted.fingerprint,
            ephemeralKey: try base64(msg.string("x25519_pub_b64"), count: 32),
            nonce: try base64(msg.string("nonce_b64"), count: 16)
        )
        let peerPublicKey: Curve25519.Signing.PublicKey?
        if let rawKey = trusted.publicKeyRaw {
            peerPublicKey = try Curve25519.Signing.PublicKey(rawRepresentation: rawKey)
        } else {
            peerPublicKey = onLookupPeerCertificate?(peerID)
        }
        guard let peerPublicKey else {
            try? await link.write(["type": "sync_rejected", "reason": "unpaired_or_untrusted_device"], maximum: handshakeLimit)
            throw WireFailure("unpaired_or_untrusted_device")
        }
        let signature = try base64(msg.string("signature_b64"), count: 64)
        let signed = transcript([
            utf8("uclip-v1-sync-auth"), utf8("initiator"), utf8(peerID), utf8(identity.id),
            utf8(hex(trusted.fingerprint)), utf8(hex(identity.certificate.fingerprint)),
            initiatorEphemeral.ephemeralKey, initiatorEphemeral.nonce,
        ])
        try require(peerPublicKey.isValidSignature(signature, for: signed), "bad_signature")

        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let responderEphemeral = HandshakeIdentity(
            id: identity.id,
            fingerprint: identity.certificate.fingerprint,
            ephemeralKey: privateKey.publicKey.rawRepresentation,
            nonce: randomBytes(count: 16)
        )
        let respSigned = transcript([
            utf8("uclip-v1-sync-auth"), utf8("responder"), utf8(identity.id), utf8(peerID),
            utf8(hex(identity.certificate.fingerprint)), utf8(hex(trusted.fingerprint)),
            responderEphemeral.ephemeralKey, responderEphemeral.nonce,
        ])
        let respSig = try identity.sign(respSigned)
        try await link.write([
            "type": "sync_ack",
            "device_id": identity.id,
            "x25519_pub_b64": responderEphemeral.ephemeralKey.base64EncodedString(),
            "nonce_b64": responderEphemeral.nonce.base64EncodedString(),
            "signature_b64": respSig.base64EncodedString(),
        ], maximum: handshakeLimit)

        let peerAgreement = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: initiatorEphemeral.ephemeralKey)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peerAgreement).withUnsafeBytes { Data($0) }
        var cipher = SessionCipher(
            local: identity.id,
            remote: peerID,
            root: trusted.root,
            shared: shared,
            salt: sessionSalt(initiatorEphemeral.nonce, responderEphemeral.nonce)
        )

        let localClock = getLamportClock?() ?? 0
        try await link.write(cipher.seal(
            "sync_ready",
            eventID: cipher.sessionID,
            clock: localClock,
            sequence: 0,
            issued: nowMillis(),
            ttl: 60,
            payload: [
                "ready": true,
                "device_id": identity.id,
                "lamport_clock": localClock,
                "features": [textProfile, textOnlyProfile],
            ]
        ), maximum: handshakeLimit)

        let peerReadyFrame = try await link.read(maximum: handshakeLimit)
        let (header, ready) = try cipher.open(peerReadyFrame, type: "sync_ready")
        try require(ready.boolean("ready") && ready.string("device_id") == peerID
                    && ready.integer("lamport_clock") == header.clock && header.sequence == 0, "invalid_sync_proof")
        let features = ready["features"] as? [String] ?? []
        try require(features.count <= 32 && features.contains(textProfile), "unsupported_profile")

        let aligned = max(localClock, header.clock)
        link.finishHandshake()
        let connected = ConnectedPeer(
            channel: link,
            cipher: cipher,
            name: name,
            clock: aligned,
            supportsPull: features.contains(pullProfile)
        )
        return (peerID, connected)
    }
}

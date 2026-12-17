import Crypto
import Foundation
import Network

public struct PairingProof {
    public let peer: TrustedPeer
    public let verificationCode: String
}

@MainActor
public struct PeerClient {
    private let identity: DeviceIdentity
    private let name: String
    private let platformFamily: String

    public init(identity: DeviceIdentity, name: String, platformFamily: String = "ios") {
        self.identity = identity
        self.name = name
        self.platformFamily = platformFamily
    }

    public func pair(_ invitation: Invitation) async throws -> PairingProof {
        let link = TLSChannel(endpoint: invitation.endpoint.networkEndpoint, fingerprint: invitation.fingerprint)
        defer { link.close() }
        let peer = try await link.open()
        try require(peer.id != identity.id, "self_pairing")
        let exchange = Ephemeral(identity.certificate)
        let context = "uclip-v1-pair-hello"
        var hello = try signedHello(exchange, context: context, peer: peer)
        hello["device_name"] = name
        hello["cert_fp"] = hex(identity.certificate.fingerprint)
        #if targetEnvironment(simulator)
        let isSimulator = true
        #else
        let isSimulator = false
        #endif
        try await link.write([
            "type": "pair_request", "hello": hello, "cert_der_b64": identity.certificate.der.base64EncodedString(),
            "platform_family": platformFamily, "is_simulated": isSimulator,
        ], maximum: handshakeLimit)
        let challenge = try await link.read(maximum: handshakeLimit)
        try require(challenge.string("type") == "pair_challenge", "pairing_not_open")
        let response = try challenge.object("hello")
        try require(response.string("cert_fp") == hex(peer.fingerprint), "wrong_certificate")
        let responder = try verifiedHello(response, context: context, peer: peer)
        let secrets = try PairSecrets(pin: invitation.pin, one: exchange.values, two: responder,
                                      shared: exchange.shared(with: responder.ephemeralKey))
        try await link.write([
            "type": "pair_verify", "proof_b64": secrets.proof("initiator").base64EncodedString(),
        ], maximum: handshakeLimit)

        let confirmation = try await link.read(maximum: handshakeLimit)
        try require(confirmation.string("type") == "pair_confirm", "pin_rejected")
        let proof = try base64(confirmation.string("proof_b64"), count: 32)
        try require(secrets.verifies(proof, role: "responder"), "bad_pair_proof")
        let label = try response.string("device_name").unicodeScalars
            .filter { !CharacterSet.controlCharacters.contains($0) }
        let displayName = String(String.UnicodeScalarView(label.prefix(64))).trimmingCharacters(in: .whitespacesAndNewlines)
        let trusted = TrustedPeer(id: peer.id, name: displayName.isEmpty ? String(peer.id.prefix(12)) : displayName,
                                  endpoint: invitation.endpoint, fingerprint: peer.fingerprint, root: secrets.root,
                                  publicKeyRaw: peer.publicKey.rawRepresentation)
        return PairingProof(peer: trusted, verificationCode: secrets.sas)
    }

    public func connect(_ trusted: TrustedPeer, via endpoint: NWEndpoint? = nil, clock: Int64 = 0) async throws -> ConnectedPeer {
        try trusted.validate()
        let link = TLSChannel(endpoint: endpoint ?? trusted.endpoint.networkEndpoint, fingerprint: trusted.fingerprint)
        do {
            let peer = try await link.open()
            try require(peer.id == trusted.id && peer.id != identity.id, "wrong_device")
            let exchange = Ephemeral(identity.certificate)
            let context = "uclip-v1-sync-auth"
            var hello = try signedHello(exchange, context: context, peer: peer)
            hello["type"] = "sync_hello"
            try await link.write(hello, maximum: handshakeLimit)
            let response = try await link.read(maximum: handshakeLimit)
            if try response.string("type") == "sync_rejected" {
                let reason = try response.string("reason")
                let known = ["blocked_device", "unpaired_or_untrusted_device", "trust_expired", "peer_temporarily_disconnected"]
                throw WireFailure(known.contains(reason) ? reason : "sync_rejected")
            }

            try require(response.string("type") == "sync_ack", "invalid_sync_ack")
            let responder = try verifiedHello(response, context: context, peer: peer)
            var cipher = try SessionCipher(local: identity.id, remote: peer.id, root: trusted.root,
                                           shared: exchange.shared(with: responder.ephemeralKey),
                                           salt: sessionSalt(exchange.values.nonce, responder.nonce))
            let readyFrame = try await link.read(maximum: handshakeLimit)
            let (header, ready) = try cipher.open(readyFrame, type: "sync_ready")
            try require(ready.boolean("ready") && ready.string("device_id") == peer.id
                        && ready.integer("lamport_clock") == header.clock && header.sequence == 0, "invalid_sync_proof")
            let features = ready["features"] as? [String] ?? []
            // Windows proves the text profile before we disclose the client's session proof.
            try require(features.count <= 32 && features.contains(textProfile), "windows_upgrade_required")
            let aligned = max(clock, header.clock)
            link.finishHandshake()
            try await link.write(cipher.seal("sync_ready", eventID: cipher.sessionID, clock: aligned, sequence: 0,
                                            issued: nowMillis(), ttl: 60,
                                            payload: ["ready": true, "device_id": identity.id, "lamport_clock": aligned,
                                                      "features": [textProfile, textOnlyProfile, pullProfile]]), maximum: handshakeLimit)
            return ConnectedPeer(channel: link, cipher: cipher, name: name, clock: aligned,
                                 supportsPull: features.contains(pullProfile))
        } catch {
            link.close()
            throw error
        }
    }

    private func signedHello(_ exchange: Ephemeral, context: String, peer: DeviceCertificate) throws -> WireObject {
        let values = exchange.values
        let signature = try identity.sign(authTranscript(context, role: "initiator", sender: values, receiver: peer))
        return ["device_id": identity.id, "x25519_pub_b64": values.ephemeralKey.base64EncodedString(),
                "nonce_b64": values.nonce.base64EncodedString(), "signature_b64": signature.base64EncodedString()]
    }

    private func verifiedHello(_ message: WireObject, context: String, peer: DeviceCertificate) throws -> HandshakeIdentity {
        try require(message.string("device_id") == peer.id, "wrong_device")
        let values = try HandshakeIdentity(id: peer.id, fingerprint: peer.fingerprint,
                                           ephemeralKey: base64(message.string("x25519_pub_b64"), count: 32),
                                           nonce: base64(message.string("nonce_b64"), count: 16))
        let signature = try base64(message.string("signature_b64"), count: 64)
        let signed = authTranscript(context, role: "responder", sender: values, receiver: identity.certificate)
        try require(peer.publicKey.isValidSignature(signature, for: signed), "bad_signature")
        return values
    }
}

private struct Ephemeral {
    private let key = Curve25519.KeyAgreement.PrivateKey()
    let values: HandshakeIdentity

    init(_ device: DeviceCertificate) {
        values = HandshakeIdentity(id: device.id, fingerprint: device.fingerprint,
                                   ephemeralKey: key.publicKey.rawRepresentation, nonce: randomBytes(count: 16))
    }

    func shared(with peerKey: Data) throws -> Data {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerKey)
        return try key.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }
}

private func authTranscript(_ context: String, role: String, sender: HandshakeIdentity,
                            receiver: DeviceCertificate) -> Data {
    transcript([utf8(context), utf8(role), utf8(sender.id), utf8(receiver.id),
                utf8(hex(sender.fingerprint)), utf8(hex(receiver.fingerprint)), sender.ephemeralKey, sender.nonce])
}

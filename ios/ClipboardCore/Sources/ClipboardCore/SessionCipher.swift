import CryptoKit
import Foundation

func transcript(_ fields: [Data]) -> Data {
    fields.dropFirst().reduce(fields.first ?? Data()) { $0 + Data([124]) + $1 }
}

func hkdf(_ key: Data, salt: Data, info: String, count: Int) -> Data {
    HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: key), salt: salt,
                           info: utf8(info), outputByteCount: count).withUnsafeBytes { Data($0) }
}

func sessionSalt(_ one: Data, _ two: Data) -> Data {
    digest(one.lexicographicallyPrecedes(two) ? one + two : two + one)
}

func randomBytes(count: Int) -> Data {
    var random = SystemRandomNumberGenerator()
    return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &random) })
}

struct HandshakeIdentity {
    let id: String
    let fingerprint: Data
    let ephemeralKey: Data
    let nonce: Data
}

struct PairSecrets {
    let hash: Data
    let root: Data
    let sas: String
    private let auth: SymmetricKey

    init(pin: String, one: HandshakeIdentity, two: HandshakeIdentity, shared: Data) {
        let (low, high) = one.id < two.id ? (one, two) : (two, one)
        hash = digest(transcript([utf8(low.id), utf8(high.id), utf8(hex(low.fingerprint)),
                                  utf8(hex(high.fingerprint)), low.ephemeralKey, high.ephemeralKey,
                                  low.nonce, high.nonce]))
        root = hkdf(shared, salt: hash, info: "uclip-v1-pair-root", count: 32)
        auth = SymmetricKey(data: hkdf(shared, salt: hash, info: "uclip-v1-pair-auth:\(pin)", count: 32))
        let number = readBigEndian(hkdf(shared, salt: hash, info: "uclip-v1-sas", count: 4)) % 1_000_000
        sas = String(format: "%06d", Int(number))
    }

    func proof(_ role: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: utf8(role + ":") + hash, using: auth))
    }

    func verifies(_ proof: Data, role: String) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating: utf8(role + ":") + hash, using: auth)
    }
}

struct Header {
    let type: String
    let eventID: String
    let origin: String
    let target: String
    let clock: Int64
    let sequence: Int64
    let issued: Int64
    let ttl: Int64
    let session: String
    let counter: Int64

    var fields: WireObject {
        ["protocol_version": 1, "msg_type": type, "event_id": eventID,
         "origin_device_id": origin, "target_device_id": target, "session_id": session,
         "lamport_clock": clock, "origin_seq": sequence, "created_at_ms": issued,
         "ttl_seconds": ttl, "msg_counter": counter]
    }
}

struct SessionCipher {
    let sessionID: String
    let local: String
    let remote: String
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let prefix: Data
    private var sent: Int64 = 0
    private var received: Int64 = 0

    init(local: String, remote: String, root: Data, shared: Data, salt: Data, prefix: Data = randomBytes(count: 4)) {
        self.local = local
        self.remote = remote
        self.prefix = prefix
        sessionID = String(hex(digest(salt + utf8(":uclip-sid"))).prefix(24))
        let (low, high) = local < remote ? (local, remote) : (remote, local)
        let material = hkdf(root + shared, salt: salt, info: "uclip-v1-session:\(low):\(high)", count: 64)
        let lowToHigh = SymmetricKey(data: material.prefix(32))
        let highToLow = SymmetricKey(data: material.suffix(32))
        (sendKey, receiveKey) = local == low ? (lowToHigh, highToLow) : (highToLow, lowToHigh)
    }

    mutating func seal(_ type: String, eventID: String, clock: Int64, sequence: Int64,
                       issued: Int64, ttl: Int64, payload: WireObject) throws -> WireObject {
        try require(sent < Int64.max, "counter_exhausted")
        sent += 1
        let header = Header(type: type, eventID: eventID, origin: local, target: remote, clock: clock,
                            sequence: sequence, issued: issued, ttl: ttl, session: sessionID, counter: sent)
        let nonce = prefix + bigEndian(sent)
        var env = header.fields
        let sealed = try ChaChaPoly.seal(encodeObject(payload), using: sendKey,
                                         nonce: ChaChaPoly.Nonce(data: nonce),
                                         authenticating: encodeObject(env))
        env["nonce_b64"] = nonce.base64EncodedString()
        env["ciphertext_b64"] = (sealed.ciphertext + sealed.tag).base64EncodedString()
        return ["type": type, "envelope": env]
    }

    mutating func open(_ frame: WireObject, type: String) throws -> (Header, WireObject) {
        let env = try frame.object("envelope")
        let header = try Header(type: env.string("msg_type"), eventID: env.string("event_id"),
                                origin: env.string("origin_device_id"), target: env.string("target_device_id"),
                                clock: env.integer("lamport_clock"), sequence: env.integer("origin_seq"),
                                issued: env.integer("created_at_ms"), ttl: env.integer("ttl_seconds"),
                                session: env.string("session_id"), counter: env.integer("msg_counter"))
        let validEventID = type == "sync_ready" ? header.eventID == sessionID : isHex(header.eventID, count: 32)
        try require(frame.string("type") == type && env.integer("protocol_version") == 1
                    && header.type == type && header.origin == remote && header.target == local
                    && header.session == sessionID && header.counter > received && validEventID
                    && (0...maximumClock).contains(header.clock) && (0...maximumClock).contains(header.sequence)
                    && header.issued > 0 && (1...86_400).contains(header.ttl), "invalid_envelope")
        let nonce = try base64(env.string("nonce_b64"), count: 12)
        try require(nonce.suffix(8) == bigEndian(header.counter), "invalid_nonce")
        let encrypted = try base64(env.string("ciphertext_b64"))
        try require(encrypted.count >= 16, "invalid_envelope")
        let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce),
                                           ciphertext: encrypted.dropLast(16), tag: encrypted.suffix(16))
        guard let plaintext = try? ChaChaPoly.open(box, using: receiveKey, authenticating: encodeObject(header.fields)) else {
            throw WireFailure("authentication_failed")
        }
        let payload = try parseObject(plaintext)
        received = header.counter
        return (header, payload)
    }
}

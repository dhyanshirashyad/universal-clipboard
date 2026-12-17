import Foundation
import XCTest
@testable import ClipboardCore

final class WireTests: XCTestCase {
    private let fixtureRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    func testV010PairingAndAuthenticatedEnvelope() throws {
        let fixture = try parseObject(Data(contentsOf: fixtureRoot.appendingPathComponent("protocol/v1-text-vectors.json")))
        let pair = try fixture.object("pair")
        let session = try fixture.object("session")

        func peer(_ prefix: String) throws -> HandshakeIdentity {
            try HandshakeIdentity(id: pair.string(prefix), fingerprint: unhex(pair.string(prefix + "_fp")),
                                  ephemeralKey: unhex(pair.string(prefix + "_x25519")),
                                  nonce: unhex(pair.string(prefix + "_nonce")))
        }

        let one = try peer("initiator")
        let two = try peer("responder")
        let secrets = try PairSecrets(pin: pair.string("pin"), one: one, two: two, shared: unhex(pair.string("shared")))
        XCTAssertEqual(hex(secrets.hash), try pair.string("hash"))
        XCTAssertEqual(hex(secrets.root), try pair.string("root"))
        XCTAssertEqual(secrets.sas, try pair.string("sas"))
        XCTAssertEqual(hex(secrets.proof("initiator")), try pair.string("initiator_proof"))
        XCTAssertTrue(try secrets.verifies(unhex(pair.string("responder_proof")), role: "responder"))
        XCTAssertFalse(try secrets.verifies(unhex(pair.string("responder_proof")), role: "initiator"))
        let salt = sessionSalt(one.nonce, two.nonce)
        XCTAssertEqual(hex(salt), try session.string("salt"))

        let shared = try unhex(session.string("shared"))
        var receiver = SessionCipher(local: two.id, remote: one.id, root: secrets.root, shared: shared, salt: salt)
        let frame = try session.object("frame")
        var tampered = frame
        var envelope = try frame.object("envelope")
        envelope["created_at_ms"] = 1_801_000_000_000 as Int64
        tampered["envelope"] = envelope
        XCTAssertThrowsError(try receiver.open(tampered, type: "sync_ready"))
        let (header, payload) = try receiver.open(frame, type: "sync_ready")
        XCTAssertEqual(try encodeObject(header.fields), try utf8(session.string("aad")))
        XCTAssertEqual(payload["features"] as? [String], [textProfile])
        XCTAssertThrowsError(try receiver.open(frame, type: "sync_ready"))

        var sender = SessionCipher(local: one.id, remote: two.id, root: secrets.root,
                                   shared: shared, salt: salt, prefix: Data([1, 2, 3, 4]))
        let sealed = try sender.seal(header.type, eventID: header.eventID, clock: header.clock,
                                     sequence: header.sequence, issued: header.issued, ttl: header.ttl, payload: payload)
        var fresh = SessionCipher(local: two.id, remote: one.id, root: secrets.root, shared: shared, salt: salt)
        let (_, roundTripped) = try fresh.open(sealed, type: "sync_ready")
        XCTAssertEqual(try encodeObject(roundTripped), try encodeObject(payload))
    }

    func testCertificatePinSignatureAndStoredIdentityBinding() throws {
        let identity = try DeviceIdentity.generate()
        let second = try DeviceIdentity.generate()
        let restored = try DeviceIdentity(record: identity.record)
        XCTAssertEqual(identity.id, restored.id)
        XCTAssertNotEqual(second.id, restored.id)
        XCTAssertThrowsError(try DeviceIdentity(record: .init(seed: second.record.seed, certificate: identity.record.certificate)))
        XCTAssertThrowsError(try DeviceCertificate.pinned(der: identity.certificate.der, fingerprint: second.certificate.fingerprint))
        XCTAssertThrowsError(try DeviceCertificate(der: identity.certificate.der, at: .distantFuture))
        let verified = try DeviceCertificate.pinned(der: identity.certificate.der, fingerprint: identity.certificate.fingerprint)
        let message = utf8("synthetic")
        XCTAssertTrue(try verified.publicKey.isValidSignature(identity.sign(message), for: message))
    }

    func testMalformedFramesAndTextBoundaries() throws {
        XCTAssertThrowsError(try frameSize(Data([0, 0, 0, 0]), limit: frameLimit))
        XCTAssertThrowsError(try frameSize(bigEndian(UInt32(frameLimit + 1)), limit: frameLimit))
        XCTAssertThrowsError(try parseObject(utf8("{\"key\":" + String(repeating: "[", count: 9) + "0" +
                                                 String(repeating: "]", count: 9) + "}")))
        XCTAssertThrowsError(try parseObject(utf8("{}{}")))
        XCTAssertThrowsError(try parseObject(Data([123, 34, 255, 34, 58, 49, 125])))
        XCTAssertThrowsError(try parseObject(utf8("{\"clock\":true}")).integer("clock"))
        XCTAssertThrowsError(try checkedText("a\u{0}b"))
        XCTAssertEqual(try checkedText(String(repeating: "🚀", count: textLimit / 4)).count, textLimit)
        XCTAssertThrowsError(try checkedText(String(repeating: "🚀", count: textLimit / 4 + 1)))
    }

    func testInvitationRejectsPartialOrAmbiguousTrust() throws {
        let pin = String(repeating: "A", count: 43)
        let raw = "uclip-pair://v2?h=192.168.0.4&p=45910&pin=001234&fp=\(pin)"
        let parsed = try Invitation(raw)
        XCTAssertEqual(parsed.pin, "001234")
        XCTAssertEqual(parsed.fingerprint, Data(repeating: 0, count: 32))
        XCTAssertThrowsError(try Invitation(raw + "&pin=5678"))
        XCTAssertThrowsError(try Invitation(raw.replacingOccurrences(of: "192.168.0.4", with: "pc.local")))
        XCTAssertThrowsError(try Invitation(raw.replacingOccurrences(of: "fp=\(pin)", with: "fp=1234")))
        XCTAssertThrowsError(try Invitation(raw.replacingOccurrences(of: "//v2", with: "//user@v2")))
    }

    func testTextMetadataExpiryDuplicateAndEchoSuppression() throws {
        let issued: Int64 = 1_800_000_000_000
        let origin = String(repeating: "a", count: 64)
        let target = String(repeating: "b", count: 64)
        let eventID = String(repeating: "1", count: 32)
        let raw = utf8("line\r\ncafe\u{301} 日本語 🚀")
        let header = Header(type: "clipboard_event", eventID: eventID, origin: origin,
                            target: target, clock: 2, sequence: 3, issued: issued, ttl: 120, session: "", counter: 1)
        let payload: WireObject = [
            "event_id": eventID, "origin_device_id": origin, "lamport_clock": 2, "origin_seq": 3,
            "created_at_ms": issued, "ttl_seconds": 120, "content_type": textMIME,
            "text": String(decoding: raw, as: UTF8.self), "content_sha256": hex(digest(raw)), "byte_length": raw.count,
        ]
        let text = try IncomingText(header: header, payload: payload)
        XCTAssertEqual(utf8(text.text), raw)
        var bad = payload
        bad["content_sha256"] = String(repeating: "0", count: 64)
        XCTAssertThrowsError(try IncomingText(header: header, payload: bad))
        bad = payload
        bad["origin_seq"] = 4
        XCTAssertThrowsError(try IncomingText(header: header, payload: bad))

        var recent = RecentClipboardEvents()
        XCTAssertEqual(recent.record(text, at: issued + 10), .held)
        XCTAssertEqual(recent.record(text, at: issued + 11), .duplicate)
        XCTAssertEqual(recent.record(text, at: issued + 120_001), .expired)
        XCTAssertEqual(recent.record(text, at: issued - 120_001), .expired)
        var ahead = RecentClipboardEvents()
        XCTAssertEqual(ahead.record(text, at: issued - 119_000), .held)
        XCTAssertEqual(ahead.record(text, at: issued + 115_000), .duplicate)

        var provenance = ClipboardProvenance()
        provenance.remember(text.text, changeCount: 4)
        XCTAssertFalse(try provenance.maySend(text.text, changeCount: 4))
        XCTAssertTrue(try provenance.maySend(text.text, changeCount: 5))
        XCTAssertTrue(try provenance.maySend("new text", changeCount: 4))
    }

    func testDuplicateReceiptRetainsWindowsOriginalWriteState() throws {
        let header = Header(type: "clipboard_receipt", eventID: String(repeating: "1", count: 32),
                            origin: String(repeating: "a", count: 64), target: String(repeating: "b", count: 64),
                            clock: 5, sequence: 0, issued: 1_800_000_000_000, ttl: 60, session: "", counter: 7)
        var payload: WireObject = [
            "event_id": header.eventID, "responder_device_id": header.origin, "responder_lamport_clock": header.clock,
            "outcome": "already_processed", "applied_to_os": true,
        ]
        XCTAssertEqual(try TextReceipt(header: header, payload: payload).outcome, .duplicate)
        payload["applied_to_os"] = false
        XCTAssertEqual(try TextReceipt(header: header, payload: payload).outcome, .duplicate)
        payload["outcome"] = "applied_to_os"
        XCTAssertThrowsError(try TextReceipt(header: header, payload: payload))
        payload["applied_to_os"] = true
        XCTAssertEqual(try TextReceipt(header: header, payload: payload).outcome, .applied)
        payload["responder_device_id"] = header.target
        XCTAssertThrowsError(try TextReceipt(header: header, payload: payload))
    }

    func testPullResponseValidation() throws {
        let header = Header(type: "clipboard_pull_response", eventID: String(repeating: "2", count: 32),
                            origin: String(repeating: "a", count: 64), target: String(repeating: "b", count: 64),
                            clock: 4, sequence: 0, issued: 1_800_000_000_000, ttl: 30, session: "", counter: 2)
        for status in ["available", "empty", "expired", "rejected_policy"] {
            let payload: WireObject = [
                "request_id": header.eventID,
                "responder_device_id": header.origin,
                "status": status,
                "lamport_clock": 4,
            ]
            XCTAssertEqual(try PullResponse(header: header, payload: payload).status.rawValue, status)
        }
        XCTAssertThrowsError(try PullResponse(header: header, payload: [
            "request_id": String(repeating: "9", count: 32),
            "responder_device_id": header.origin,
            "status": "empty",
        ]))
        XCTAssertThrowsError(try PullResponse(header: header, payload: [
            "request_id": header.eventID,
            "responder_device_id": header.target,
            "status": "empty",
        ]))
        XCTAssertThrowsError(try PullResponse(header: header, payload: [
            "request_id": header.eventID,
            "responder_device_id": header.origin,
            "status": "unknown_status",
        ]))
    }

    private func unhex(_ text: String) throws -> Data {
        let digits = Array(text.utf8)
        return try Data(stride(from: 0, to: digits.count, by: 2).map { offset in
            let digits = String(decoding: digits[offset..<offset + 2], as: UTF8.self)
            return try XCTUnwrap(UInt8(digits, radix: 16))
        })
    }
}

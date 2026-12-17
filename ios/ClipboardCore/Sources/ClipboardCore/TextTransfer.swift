import Foundation

public enum ReceiptOutcome: String {
    case applied = "applied_to_os"
    case held = "held_in_inbox"
    case duplicate = "already_processed"
    case rejected = "rejected_policy"
    case expired = "rejected_expired"
    case writeFailed = "write_failed"
}

public struct TextReceipt {
    public let eventID: String
    public let outcome: ReceiptOutcome

    init(header: Header, payload: WireObject) throws {
        guard try payload.string("event_id") == header.eventID,
              try payload.string("responder_device_id") == header.origin,
              try payload.integer("responder_lamport_clock") == header.clock,
              let outcome = try ReceiptOutcome(rawValue: payload.string("outcome")) else {
            throw WireFailure("invalid_receipt")
        }
        let applied = try payload.boolean("applied_to_os")
        // Windows echoes the original write state for an already-processed event.
        try require(outcome == .duplicate || applied == (outcome == .applied), "invalid_receipt")
        eventID = header.eventID
        self.outcome = outcome
    }
}

public struct IncomingText {
    let header: Header
    public let text: String
    public var id: String { header.eventID }
    public var peerID: String { header.origin }

    init(header: Header, payload: WireObject) throws {
        try require(payload["formats"] == nil && payload.string("content_type") == textMIME
                    && payload.string("event_id") == header.eventID && payload.string("origin_device_id") == header.origin
                    && payload.integer("lamport_clock") == header.clock && payload.integer("origin_seq") == header.sequence
                    && payload.integer("created_at_ms") == header.issued && payload.integer("ttl_seconds") == header.ttl,
                    "invalid_text_metadata")
        let text = try payload.string("text")
        let raw = try checkedText(text)
        try require(payload.integer("byte_length") == Int64(raw.count)
                    && payload.string("content_sha256") == hex(digest(raw)), "invalid_text_digest")
        self.header = header
        self.text = text
    }

    public var fresh: Bool { remaining(at: nowMillis()) > 0 }

    public var secondsUntilExpiry: Double { Double(remaining(at: nowMillis())) / 1000 }

    func remaining(at now: Int64) -> Int64 {
        let lifetime = min(header.ttl, 120) * 1000
        guard header.issued <= now + 120_000, header.issued >= now - lifetime else { return 0 }
        return min(lifetime, header.issued + lifetime - now)
    }
}

public enum PullStatus: String {
    case available = "available"
    case empty = "empty"
    case expired = "expired"
    case rejected = "rejected_policy"
}

public struct PullResponse {
    public let requestID: String
    public let status: PullStatus
    public let eventID: String

    init(header: Header, payload: WireObject) throws {
        guard try payload.string("request_id") == header.eventID,
              try payload.string("responder_device_id") == header.origin,
              let status = try PullStatus(rawValue: payload.string("status")) else {
            throw WireFailure("invalid_pull_response")
        }
        requestID = header.eventID
        self.status = status
        eventID = (payload["event_id"] as? String) ?? ""
    }
}

public enum PeerMessage {
    case text(IncomingText)
    case receipt(TextReceipt)
    case pullResponse(PullResponse)
}

@MainActor
public final class ConnectedPeer {
    private let channel: TLSChannel
    private var cipher: SessionCipher
    private let name: String
    private var reading = false
    public private(set) var clock: Int64
    public let supportsPull: Bool

    init(channel: TLSChannel, cipher: SessionCipher, name: String, clock: Int64, supportsPull: Bool = false) {
        self.channel = channel
        self.cipher = cipher
        self.name = name
        self.clock = clock
        self.supportsPull = supportsPull
    }

    public func close() { channel.close() }

    public func send(_ text: String, id: String, sequence: Int64) async throws {
        let raw = try checkedText(text)
        try require(isHex(id, count: 32) && (1...maximumClock).contains(sequence) && clock < maximumClock,
                    "invalid_text_metadata")
        clock += 1
        let issued = nowMillis()
        let ttl: Int64 = 120
        let payload: WireObject = [
            "event_id": id, "origin_device_id": cipher.local, "origin_device_name": name,
            "lamport_clock": clock, "origin_seq": sequence, "created_at_ms": issued, "ttl_seconds": ttl,
            "content_type": textMIME, "text": text, "content_sha256": hex(digest(raw)), "byte_length": raw.count,
        ]
        let frame = try cipher.seal("clipboard_event", eventID: id, clock: clock, sequence: sequence,
                                    issued: issued, ttl: ttl, payload: payload)
        try await channel.write(frame, maximum: frameLimit)
    }

    public func acknowledge(_ text: IncomingText, outcome: ReceiptOutcome) async throws {
        try require(text.peerID == cipher.remote, "wrong_device")
        let payload: WireObject = ["event_id": text.id, "responder_device_id": cipher.local,
                                   "outcome": outcome.rawValue, "applied_to_os": outcome == .applied,
                                   "responder_lamport_clock": clock]
        let frame = try cipher.seal("clipboard_receipt", eventID: text.id, clock: clock, sequence: 0,
                                    issued: nowMillis(), ttl: 60, payload: payload)
        try await channel.write(frame, maximum: frameLimit)
    }

    public func requestPull(id: String) async throws {
        try require(supportsPull, "pull_unsupported")
        try require(isHex(id, count: 32) && clock < maximumClock, "invalid_pull_request")
        let payload: WireObject = [
            "request_id": id,
            "requester_device_id": cipher.local,
            "lamport_clock": clock,
        ]
        let frame = try cipher.seal("clipboard_pull_request", eventID: id, clock: clock, sequence: 0,
                                    issued: nowMillis(), ttl: 30, payload: payload)
        try await channel.write(frame, maximum: handshakeLimit)
    }

    public func receive() async throws -> PeerMessage {
        try require(!reading, "read_in_progress")
        reading = true
        defer { reading = false }
        while true {
            let frame = try await channel.read(maximum: frameLimit)
            switch try frame.string("type") {
            case "ping":
                try await channel.write(["type": "pong", "ts": frame.integer("ts")], maximum: handshakeLimit)
            case "pong":
                _ = try frame.integer("ts")
            case "clipboard_event":
                let (header, payload) = try cipher.open(frame, type: "clipboard_event")
                let text = try IncomingText(header: header, payload: payload)
                clock = max(clock, header.clock)
                return .text(text)
            case "clipboard_receipt":
                let (header, payload) = try cipher.open(frame, type: "clipboard_receipt")
                let receipt = try TextReceipt(header: header, payload: payload)
                clock = max(clock, header.clock)
                return .receipt(receipt)
            case "clipboard_pull_response":
                let (header, payload) = try cipher.open(frame, type: "clipboard_pull_response")
                let response = try PullResponse(header: header, payload: payload)
                clock = max(clock, header.clock)
                return .pullResponse(response)
            default:
                throw WireFailure("invalid_frame_type")
            }
        }
    }
}

// Recent event IDs survive reconnects in memory. Text and digests never enter the trust record.
public struct RecentClipboardEvents {
    private var deadlines: [String: Int64] = [:]

    public init() {}

    public mutating func record(_ text: IncomingText) -> ReceiptOutcome {
        record(text, at: nowMillis())
    }

    mutating func record(_ text: IncomingText, at now: Int64) -> ReceiptOutcome {
        let remaining = text.remaining(at: now)
        guard remaining > 0 else { return .expired }
        let key = text.peerID + text.id
        deadlines = deadlines.filter { $0.value > now }
        guard deadlines[key] == nil else { return .duplicate }
        // Reject bursts at the bound rather than forgetting still-fresh event IDs.
        guard deadlines.count < 256 else { return .rejected }
        deadlines[key] = text.header.issued + min(text.header.ttl, 120) * 1000
        return .held
    }
}

public struct ClipboardProvenance {
    private var digestOfAppliedText: Data?
    private var changeCount: Int?

    public init() {}

    public mutating func remember(_ text: String, changeCount: Int) {
        digestOfAppliedText = digest(utf8(text))
        self.changeCount = changeCount
    }

    public func maySend(_ text: String, changeCount: Int) throws -> Bool {
        let raw = try checkedText(text)
        return self.changeCount != changeCount || digestOfAppliedText != digest(raw)
    }
}

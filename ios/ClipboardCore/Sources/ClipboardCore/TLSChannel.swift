import Foundation
import Network
import Security

private final class PeerVerification: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<DeviceCertificate, Error>?

    func finish(_ result: Result<DeviceCertificate, Error>) {
        lock.withLock { self.result = result }
    }

    func certificate() throws -> DeviceCertificate? {
        try lock.withLock { try result?.get() }
    }
}

@MainActor
final class TLSChannel {
    private enum OpenState: Sendable {
        case ready
        case waiting(NWError)
        case failed(NWError)
        case closed
    }

    private let connection: NWConnection
    private let verification: PeerVerification
    private let queue: DispatchQueue
    private var readTimeout: UInt64 = 10_000_000_000

    init(endpoint: NWEndpoint, fingerprint: Data) {
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv13)
        let verification = PeerVerification()
        let queue = DispatchQueue(label: "net.universalclipboard.tls")
        sec_protocol_options_set_verify_block(options, { _, secTrust, complete in
            let result = Result {
                let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
                guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                      chain.count == 1, let leaf = chain.first else {
                    throw WireFailure("invalid_certificate")
                }
                let der = SecCertificateCopyData(leaf) as Data
                return try DeviceCertificate.pinned(der: der, fingerprint: fingerprint)
            }
            verification.finish(result)
            if case .success = result {
                complete(true)
            } else {
                complete(false)
            }
        }, queue)
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        self.verification = verification
        self.queue = queue
        connection = NWConnection(to: endpoint, using: NWParameters(tls: tls, tcp: tcp))
    }

    func open() async throws -> DeviceCertificate {
        let (states, continuation) = AsyncStream<OpenState>.makeStream(bufferingPolicy: .bufferingNewest(4))
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                continuation.yield(.ready)
                continuation.finish()
            case .waiting(let error):
                continuation.yield(.waiting(error))
            case .failed(let error):
                continuation.yield(.failed(error))
                continuation.finish()
            case .cancelled:
                continuation.yield(.closed)
                continuation.finish()
            default:
                break
            }
        }
        let timer = disconnectAfter(10_000_000_000)
        defer { timer.cancel() }
        connection.start(queue: queue)
        var failure: NWError?
        for await state in states {
            switch state {
            case .ready:
                try Task.checkCancellation()
                guard let certificate = try verification.certificate() else {
                    throw WireFailure("missing_certificate")
                }
                return certificate
            case .waiting(let error), .failed(let error):
                failure = error
            case .closed:
                break
            }
        }
        try Task.checkCancellation()
        _ = try verification.certificate()
        if let failure { throw failure }
        throw WireFailure("network_unavailable")
    }

    func finishHandshake() { readTimeout = 20_000_000_000 }

    func close() { connection.cancel() }

    func read(maximum: Int) async throws -> WireObject {
        let timer = disconnectAfter(readTimeout)
        defer { timer.cancel() }
        let prefix = try await receive(count: 4)
        let length = try frameSize(prefix, limit: maximum)
        let body = try await receive(count: length)
        return try parseObject(body)
    }

    func write(_ object: WireObject, maximum: Int) async throws {
        let body = try encodeObject(object)
        try require((1...maximum).contains(body.count), "invalid_frame_length")
        let frame = bigEndian(UInt32(body.count)) + body
        let connection = connection
        let timer = disconnectAfter(10_000_000_000)
        defer { timer.cancel() }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                connection.send(content: frame, completion: .contentProcessed { error in
                    if let error {
                        continuation.resume(throwing: error)
                    } else {
                        continuation.resume()
                    }
                })
            }
        } onCancel: {
            connection.cancel()
        }
    }

    private func receive(count: Int) async throws -> Data {
        let connection = connection
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
                connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, _, error in
                    if let error {
                        continuation.resume(throwing: error)
                    } else if let data, data.count == count {
                        continuation.resume(returning: data)
                    } else {
                        continuation.resume(throwing: WireFailure("link_closed"))
                    }
                }
            }
        } onCancel: {
            connection.cancel()
        }
    }

    private func disconnectAfter(_ nanoseconds: UInt64) -> Task<Void, Never> {
        Task { [connection] in
            do {
                try await Task.sleep(nanoseconds: nanoseconds)
                connection.cancel()
            } catch {
                // A completed operation cancels its timer.
            }
        }
    }
}

extension Endpoint {
    var networkEndpoint: NWEndpoint {
        // Endpoint validates every stored or parsed port before use.
        .hostPort(host: NWEndpoint.Host(host), port: NWEndpoint.Port(integerLiteral: port))
    }
}

import Foundation
import Network
import NIOCore
import NIOSSL
import NIOTLS
import NIOTransportServices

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

// All mutable state belongs to the connection's event loop.
private final class InboundBytes: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private var buffered = ByteBuffer()
    private var capacity = 2 * (handshakeLimit + 4)
    private var reader: (count: Int, promise: EventLoopPromise<Data>)?
    private var handshake: EventLoopPromise<Void>?
    private var handshakeComplete = false
    private var terminalError: Error?

    func handlerAdded(context: ChannelHandlerContext) {
        handshake = context.eventLoop.makePromise()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let event = event as? TLSUserEvent, case .handshakeCompleted = event, !handshakeComplete {
            handshakeComplete = true
            handshake?.succeed(())
        }
        context.fireUserInboundEventTriggered(event)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var chunk = unwrapInboundIn(data)
        guard buffered.readableBytes + chunk.readableBytes <= capacity else {
            buffered.clear()
            end(WireFailure("invalid_frame_length"))
            context.close(promise: nil)
            return
        }
        buffered.discardReadBytes()
        buffered.writeBuffer(&chunk)
        if let reader, let bytes = buffered.readBytes(length: reader.count) {
            self.reader = nil
            reader.promise.succeed(Data(bytes))
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        end(error)
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        end(WireFailure("link_closed"))
        context.fireChannelInactive()
    }

    func awaitHandshake(on loop: EventLoop) -> EventLoopFuture<Void> {
        loop.flatSubmit { [self] in
            handshake?.futureResult ?? loop.makeFailedFuture(WireFailure("link_closed"))
        }
    }

    func allowTextFrames(on loop: EventLoop) {
        loop.execute { [self] in capacity = frameLimit + handshakeLimit }
    }

    func receive(count: Int, on loop: EventLoop) -> EventLoopFuture<Data> {
        loop.flatSubmit { [self] in
            if let bytes = buffered.readBytes(length: count) {
                return loop.makeSucceededFuture(Data(bytes))
            }
            if let terminalError { return loop.makeFailedFuture(terminalError) }
            guard reader == nil else { return loop.makeFailedFuture(WireFailure("read_in_progress")) }
            let promise = loop.makePromise(of: Data.self)
            reader = (count, promise)
            return promise.futureResult
        }
    }

    private func end(_ error: Error) {
        guard terminalError == nil else { return }
        terminalError = error
        if !handshakeComplete { handshake?.fail(error) }
        let pending = reader
        reader = nil
        pending?.promise.fail(error)
    }
}

@MainActor
final class TLSChannel {
    private static let group = NIOTSEventLoopGroup(loopCount: 1)
    private let endpoint: NWEndpoint
    private let fingerprint: Data
    private let inbound = InboundBytes()
    private var channel: (any Channel)?
    private var readTimeout: UInt64 = 10_000_000_000

    init(endpoint: NWEndpoint, fingerprint: Data) {
        self.endpoint = endpoint
        self.fingerprint = fingerprint
    }

    func open() async throws -> DeviceCertificate {
        // The platform TLS client did not offer a signature algorithm accepted by V0.10.
        // Keep Network.framework for TCP and explicitly offer Ed25519 in SwiftNIO SSL.
        var configuration = TLSConfiguration.makeClientConfiguration()
        configuration.minimumTLSVersion = .tlsv13
        configuration.maximumTLSVersion = .tlsv13
        configuration.verifySignatureAlgorithms = [.ed25519]
        configuration.certificateVerification = .noHostnameVerification
        let context = try NIOSSLContext(configuration: configuration)
        let verification = PeerVerification()
        let inbound = inbound
        let fingerprint = fingerprint
        let bootstrap = NIOTSConnectionBootstrap(group: Self.group)
            .connectTimeout(.seconds(10))
            .channelInitializer { channel in
                do {
                    let tls = try NIOSSLClientHandler(context: context, serverHostname: nil, customVerificationCallback: { chain, promise in
                        let result = Result {
                            guard chain.count == 1, let leaf = chain.first else {
                                throw WireFailure("invalid_certificate")
                            }
                            return try DeviceCertificate.pinned(der: Data(leaf.toDERBytes()), fingerprint: fingerprint)
                        }
                        verification.finish(result)
                        if case .success = result {
                            promise.succeed(.certificateVerified)
                        } else {
                            promise.succeed(.failed)
                        }
                    })
                    return channel.pipeline.addHandler(tls).flatMap {
                        channel.pipeline.addHandler(inbound)
                    }
                } catch {
                    return channel.eventLoop.makeFailedFuture(error)
                }
            }
        let channel = try await bootstrap.connect(endpoint: endpoint).get()
        self.channel = channel
        do {
            try Task.checkCancellation()
            let timer = disconnectAfter(10_000_000_000, channel: channel)
            defer { timer.cancel() }
            try await withTaskCancellationHandler {
                try await inbound.awaitHandshake(on: channel.eventLoop).get()
            } onCancel: {
                channel.close(promise: nil)
            }
            guard let certificate = try verification.certificate() else {
                throw WireFailure("missing_certificate")
            }
            return certificate
        } catch {
            close()
            _ = try verification.certificate()
            throw error
        }
    }

    func finishHandshake() {
        readTimeout = 20_000_000_000
        if let channel { inbound.allowTextFrames(on: channel.eventLoop) }
    }

    func close() { channel?.close(promise: nil) }

    func read(maximum: Int) async throws -> WireObject {
        guard let channel else { throw WireFailure("link_closed") }
        let timer = disconnectAfter(readTimeout, channel: channel)
        defer { timer.cancel() }
        let inbound = inbound
        return try await withTaskCancellationHandler {
            let prefix = try await inbound.receive(count: 4, on: channel.eventLoop).get()
            let length = try frameSize(prefix, limit: maximum)
            let body = try await inbound.receive(count: length, on: channel.eventLoop).get()
            return try parseObject(body)
        } onCancel: {
            channel.close(promise: nil)
        }
    }

    func write(_ object: WireObject, maximum: Int) async throws {
        guard let channel else { throw WireFailure("link_closed") }
        let body = try encodeObject(object)
        try require((1...maximum).contains(body.count), "invalid_frame_length")
        let frame = ByteBuffer(bytes: bigEndian(UInt32(body.count)) + body)
        let timer = disconnectAfter(10_000_000_000, channel: channel)
        defer { timer.cancel() }
        try await withTaskCancellationHandler {
            try await channel.writeAndFlush(frame).get()
        } onCancel: {
            channel.close(promise: nil)
        }
    }

    private func disconnectAfter(_ nanoseconds: UInt64, channel: any Channel) -> Task<Void, Never> {
        Task {
            do {
                try await Task.sleep(nanoseconds: nanoseconds)
                channel.close(promise: nil)
            } catch {
                // A completed operation cancels its timer.
            }
        }
    }
}

extension Endpoint {
    var networkEndpoint: NWEndpoint {
        .hostPort(host: NWEndpoint.Host(host), port: NWEndpoint.Port(integerLiteral: port))
    }
}

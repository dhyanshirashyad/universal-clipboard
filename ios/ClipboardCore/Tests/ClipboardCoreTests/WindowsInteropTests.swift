import Foundation
import XCTest
#if os(macOS)
import Darwin
#endif
@testable import ClipboardCore

final class WindowsInteropTests: XCTestCase {
    @MainActor
    func testWindowsSourcePairTextReconnectAndRevocation() async throws {
        guard let python = ProcessInfo.processInfo.environment["UCLIP_TEST_PYTHON"] else {
            throw XCTSkip("Set UCLIP_TEST_PYTHON to run the V0.10 Windows-source loopback fixture")
        }

        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let fixture = try WindowsFixture(root: root, python: python)
        defer { fixture.stop() }

        let invitation = try Invitation(fixture.readLine())
        let mismatched = Invitation(endpoint: invitation.endpoint, pin: invitation.pin, fingerprint: Data(repeating: 0, count: 32))
        let client = try PeerClient(identity: DeviceIdentity.generate(), name: "iOS test")
        do {
            _ = try await client.pair(mismatched)
            XCTFail("An incorrect pin must fail before pairing")
        } catch {
            XCTAssertEqual(error as? WireFailure, WireFailure("wrong_certificate"))
        }

        let proof = try await client.pair(invitation)
        XCTAssertEqual(proof.verificationCode.utf8.count, 6)
        let unpaired = try PeerClient(identity: DeviceIdentity.generate(), name: "Unpaired test")
        do {
            let unauthorized = try await unpaired.connect(proof.peer)
            unauthorized.close()
            XCTFail("A different identity reused a trusted record")
        } catch {
            XCTAssertEqual(error as? WireFailure, WireFailure("unpaired_or_untrusted_device"))
        }

        let link = try await client.connect(proof.peer)
        defer { link.close() }
        try await fixture.waitForConnections(1)
        XCTAssertEqual(try fixture.request("file-peers"), "0")
        XCTAssertEqual(try fixture.request("oversized"), "0")
        XCTAssertEqual(try fixture.request("copy"), "copied")
        guard case .text(let incoming) = try await link.receive() else {
            return XCTFail("Expected the fixture clipboard_event")
        }
        let expected = String(repeating: "Windows fixture: café e\u{301} 日本語 🚀\r\nsecond line\n", count: 1_600)
        XCTAssertEqual(utf8(incoming.text), utf8(expected))
        try await link.acknowledge(incoming, outcome: .held)

        let outgoing = "Android fixture: café e\u{301} 日本語 🪐\nsecond line"
        let eventID = "f0b1c2d3e4f5061728394a5b6c7d8e90"
        try await link.send(outgoing, id: eventID, sequence: 1)
        guard case .receipt(let receipt) = try await link.receive() else {
            return XCTFail("Expected a Windows write receipt")
        }
        XCTAssertEqual(receipt.eventID, eventID)
        XCTAssertEqual(receipt.outcome, .applied)
        XCTAssertEqual(try fixture.request("verify"), "matched")

        try await link.send(outgoing, id: eventID, sequence: 1)
        guard case .receipt(let duplicate) = try await link.receive() else {
            return XCTFail("Expected a duplicate receipt")
        }
        XCTAssertEqual(duplicate.outcome, .duplicate)
        link.close()

        try await fixture.waitForConnections(0)
        let reconnected = try await client.connect(proof.peer, clock: link.clock)
        defer { reconnected.close() }
        try await fixture.waitForConnections(1)
        XCTAssertTrue(reconnected.supportsPull)
        reconnected.close()

        // Cold-connect on-demand pull: copy on Windows while iOS is disconnected, then connect and pull.
        try await fixture.waitForConnections(0)
        XCTAssertEqual(try fixture.request("copy-pull"), "copied")
        fputs("[interop] cold pull connect\n", stderr)
        let coldPull = try await client.connect(proof.peer, clock: reconnected.clock)
        defer { coldPull.close() }
        try await fixture.waitForConnections(1)
        let pullID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        fputs("[interop] requestPull\n", stderr)
        try await coldPull.requestPull(id: pullID)
        guard case .pullResponse(let pullResponse) = try await coldPull.receive() else {
            return XCTFail("Expected clipboard_pull_response")
        }
        XCTAssertEqual(pullResponse.requestID, pullID)
        guard pullResponse.status == .available else {
            return XCTFail("Expected available pull status, got \(pullResponse.status.rawValue)")
        }
        guard case .text(let pulledText) = try await coldPull.receive() else {
            return XCTFail("Expected pulled clipboard_event")
        }
        let expectedPull = "Windows pull fixture: café e\u{301} 日本語 🚀\nsecond line"
        XCTAssertEqual(utf8(pulledText.text), utf8(expectedPull))
        try await coldPull.acknowledge(pulledText, outcome: .applied)
        fputs("[interop] revoke\n", stderr)

        XCTAssertEqual(try fixture.request("revoke"), "revoked")
        do {
            _ = try await coldPull.receive()
            XCTFail("Revocation must disconnect the old session")
        } catch {}
        do {
            let revoked = try await client.connect(proof.peer)
            revoked.close()
            XCTFail("Revocation must prevent reconnection")
        } catch {
            XCTAssertEqual(error as? WireFailure, WireFailure("unpaired_or_untrusted_device"))
        }
    }
}

private final class WindowsFixture {
    private let process = Process()
    private let stdout = Pipe()
    private let stdin = Pipe()
    private var buffered = Data()

    init(root: URL, python: String) throws {
        process.executableURL = URL(fileURLWithPath: python)
        process.arguments = ["-u", root.appendingPathComponent("scripts/serve_android_interop_fixture.py").path]
        process.currentDirectoryURL = root
        process.environment = ProcessInfo.processInfo.environment.merging([
            "PYTHONPATH": root.appendingPathComponent("src").path, "PYTHONUTF8": "1",
            "PYTHONASYNCIODEBUG": "1",
        ]) { _, value in value }
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = FileHandle.standardError
        try process.run()
    }

    func readLine() throws -> String {
        while true {
            if let newline = buffered.firstIndex(of: 10) {
                let line = String(decoding: buffered[..<newline], as: UTF8.self)
                buffered.removeSubrange(...newline)
                return line
            }
            #if os(macOS)
            var pfd = pollfd(fd: stdout.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, 10_000)
            guard ready > 0 else {
                throw FixtureError.timeout
            }
            #endif
            let chunk = stdout.fileHandleForReading.availableData
            guard !chunk.isEmpty, buffered.count + chunk.count <= 32_768 else {
                throw FixtureError.invalidResponse
            }
            buffered.append(chunk)
        }
    }

    func request(_ command: String) throws -> String {
        try stdin.fileHandleForWriting.write(contentsOf: utf8(command + "\n"))
        return try readLine()
    }

    func waitForConnections(_ count: Int) async throws {
        for _ in 0..<60 {
            if try request("connected") == String(count) { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw FixtureError.invalidResponse
    }

    func stop() {
        try? stdin.fileHandleForWriting.close()
        if process.isRunning { process.terminate() }
    }

    private enum FixtureError: Error { case invalidResponse, timeout }
}

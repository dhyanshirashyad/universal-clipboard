import ClipboardCore
import Network
import Observation
import SwiftUI
import UIKit
import UniformTypeIdentifiers

@MainActor
protocol ClipboardAccess {
    var changeCount: Int { get }
    var isCompanionWrite: Bool { get }
    func write(_ text: String, expiresAt: Date) -> Bool
}

struct SystemClipboard: ClipboardAccess {
    private static let provenanceType = "org.uclip.companion.applied-text"
    var changeCount: Int { UIPasteboard.general.changeCount }
    var isCompanionWrite: Bool {
        UIPasteboard.general.contains(pasteboardTypes: [Self.provenanceType])
    }

    func write(_ text: String, expiresAt: Date) -> Bool {
        let before = changeCount
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: text, Self.provenanceType: Data([1])]],
            options: [.localOnly: true, .expirationDate: expiresAt]
        )
        return changeCount != before
    }
}

@MainActor
@Observable
final class CompanionModel {
    private var credentials: CompanionCredentials?
    private var session: ConnectedPeer?
    private var readTask: Task<Void, Never>?
    private var connectTask: Task<Void, Never>?
    private var expiryTask: Task<Void, Never>?
    private var sendTimer: Task<Void, Never>?
    private var pendingDeadline: ContinuousClock.Instant?
    private var revision = UUID()
    private var active = false
    private var foreground = false
    private var pasteID: UUID?
    private var sentID: String?
    private var clock: Int64 = 0
    private var sequence: Int64 = 0
    private var received = RecentClipboardEvents()
    private var provenance = ClipboardProvenance()
    private let clipboard: any ClipboardAccess
    private let discovery = PeerDiscovery()

    private(set) var nearby: [DiscoveredPeer] = []
    private(set) var discoveryStatus = "Search to find Windows devices on this network."
    private(set) var status = "Disconnected"
    private(set) var feedback = ""
    private(set) var busy = false
    private(set) var pendingPairing: PairingProof?
    private(set) var pendingText: IncomingText?

    init(clipboard: (any ClipboardAccess)? = nil) {
        self.clipboard = clipboard ?? SystemClipboard()
    }

    var available: Bool { credentials != nil && foreground }
    var peers: [TrustedPeer] { credentials?.peers ?? [] }
    var selectedID: String? { credentials?.selectedID }
    var selectedPeer: TrustedPeer? { peers.first { $0.id == selectedID } }
    var paused: Bool { credentials?.paused ?? false }
    var connected: Bool { session != nil }
    var canSend: Bool { active && !paused && connected && sentID == nil && pasteID == nil }
    var canPull: Bool { active && !paused && connected && (session?.supportsPull == true) }
    var canApply: Bool {
        guard let deadline = pendingDeadline else { return false }
        return active && !paused && connected && pendingText?.fresh == true && ContinuousClock.now < deadline
    }

    func sceneChanged(_ phase: ScenePhase) {
        active = phase == .active
        switch phase {
        case .active:
            foreground = true
            loadCredentials()
        case .background:
            lock()
        default:
            break
        }
    }

    func lock() {
        let provisionalPairing = pendingPairing != nil || (busy && status == "Pairing…")
        foreground = false
        active = false
        stopLink()
        stopDiscovery()
        credentials = nil
        pendingPairing = nil
        feedback = provisionalPairing ? "Pairing stopped. Remove any provisional phone entry on Windows." : ""
        status = "Disconnected"
    }

    func loadCredentials() {
        guard active, credentials == nil, UIApplication.shared.isProtectedDataAvailable else { return }
        do {
            if let stored = try KeychainVault.load() {
                let identity = try DeviceIdentity(record: stored.identity)
                guard !stored.peers.contains(where: { $0.id == identity.id }) else { throw CredentialFailure.invalid }
                credentials = stored
            } else {
                let new = CompanionCredentials(identity: try DeviceIdentity.generate().record)
                try KeychainVault.save(new, create: true)
                credentials = new
            }
            status = paused ? "Paused" : "Disconnected"
        } catch {
            feedback = "Could not read or create secure credentials. Unlock the device and try again."
        }
    }

    func search() {
        guard available, active, !paused else { return }
        nearby = []
        discoveryStatus = "Starting Local Network discovery…"
        discovery.start(onState: { [weak self] in self?.discoveryStatus = $0 },
                        onResults: { [weak self] in self?.nearby = $0 })
    }

    func beginPairing(_ input: String) {
        guard active, !paused, !busy, pendingPairing == nil, let credentials else { return }
        do {
            let invitation = try Invitation(input)
            let client = try makeClient(credentials)
            stopLink()
            status = "Pairing…"
            feedback = ""
            busy = true
            let ticket = revision
            connectTask = Task { [weak self] in
                do {
                    let proof = try await client.pair(invitation)
                    guard let self, self.revision == ticket else { return }
                    self.pendingPairing = proof
                    self.status = "Verify the pairing code"
                    self.busy = false
                } catch {
                    self?.connectionFailed(error, ticket: ticket)
                }
            }
        } catch {
            feedback = "Use the complete pairing invitation copied from Windows."
        }
    }

    func confirmPairing() {
        guard active, !paused, let proof = pendingPairing, var next = credentials else { return }
        if next.peers.count >= 32 && !next.peers.contains(where: { $0.id == proof.peer.id }) {
            feedback = "Forget an unused device to pair another. Remove this provisional entry on Windows if you cancel."
            return
        }
        next.peers.removeAll { $0.id == proof.peer.id }
        next.peers.append(proof.peer)
        next.selectedID = proof.peer.id
        guard persist(next) else { return }
        pendingPairing = nil
        reconnect()
    }

    func cancelPairing() {
        guard pendingPairing != nil || (busy && status == "Pairing…") else { return }
        stopLink()
        pendingPairing = nil
        status = paused ? "Paused" : "Disconnected"
        feedback = "Pairing canceled. Remove the provisional phone entry on Windows if it appears."
    }

    func select(_ id: String?) {
        guard var next = credentials, id != next.selectedID,
              id.map({ value in next.peers.contains { $0.id == value } }) ?? true else { return }
        stopLink()
        status = paused ? "Paused" : "Disconnected"
        next.selectedID = id
        _ = persist(next)
    }

    func setPaused(_ value: Bool) {
        guard var next = credentials, value != next.paused else { return }
        let provisional = pendingPairing != nil || (busy && status == "Pairing…")
        stopLink()
        stopDiscovery()
        pendingPairing = nil
        next.paused = value
        status = value ? "Paused" : "Disconnected"
        feedback = provisional ? "Pairing canceled. Remove any provisional entry on Windows." : ""
        _ = persist(next)
    }

    func disconnect() {
        stopLink()
        status = paused ? "Paused" : "Disconnected"
        feedback = ""
    }

    func forgetSelected() {
        guard let id = selectedID, var next = credentials else { return }
        stopLink()
        next.peers.removeAll { $0.id == id }
        next.selectedID = next.peers.first?.id
        status = paused ? "Paused" : "Disconnected"
        guard persist(next) else { return }
        feedback = "Device forgotten here. Remove this phone on Windows to revoke the other side."
    }

    func changeSavedAddress(_ address: String, port: String) {
        guard let peer = selectedPeer, var next = credentials else { return }
        do {
            guard let number = UInt16(port), let index = next.peers.firstIndex(where: { $0.id == peer.id }) else {
                feedback = "Enter a Windows IPv4 address and port."
                return
            }
            let endpoint = try Endpoint(host: address.trimmingCharacters(in: .whitespaces), port: number)
            stopLink()
            status = paused ? "Paused" : "Disconnected"
            next.peers[index] = peer.withEndpoint(endpoint)
            if persist(next) { feedback = "Saved address updated. Reconnect to verify this device." }
        } catch {
            feedback = "Enter a Windows IPv4 address and port."
        }
    }

    func reconnect(useDiscovery: Bool = true) {
        guard active, !paused, pendingPairing == nil, let credentials, let peer = selectedPeer else { return }
        stopLink()
        let hints = useDiscovery ? Set(nearby.filter { $0.id == peer.id }.map(\.endpoint)) : []
        // Ambiguous Bonjour results never choose a route or change a saved address.
        let hint = hints.count == 1 ? hints.first : nil
        let ticket = revision
        let lastClock = clock
        busy = true
        status = "Connecting…"
        feedback = ""

        connectTask = Task { [weak self] in
            do {
                guard let client = try self?.makeClient(credentials) else { return }
                let link: ConnectedPeer
                if let hint {
                    do {
                        link = try await client.connect(peer, via: hint, clock: lastClock)
                    } catch {
                        try Task.checkCancellation()
                        guard Self.mayRetryAddress(error) else { throw error }
                        link = try await client.connect(peer, clock: lastClock)
                    }
                } else {
                    link = try await client.connect(peer, clock: lastClock)
                }
                guard let self, self.revision == ticket else {
                    link.close()
                    return
                }
                self.session = link
                self.busy = false
                self.status = "Connected"
                self.readTask = Task { [weak self] in
                    do {
                        while !Task.isCancelled {
                            let message = try await link.receive()
                            guard let self, self.revision == ticket else { return }
                            try await self.handle(message, on: link, ticket: ticket)
                        }
                    } catch {
                        self?.connectionFailed(error, ticket: ticket)
                    }
                }
            } catch {
                self?.connectionFailed(error, ticket: ticket)
            }
        }
    }

    func paste(_ providers: [NSItemProvider]) {
        guard canSend, providers.count == 1, let item = providers.first,
              item.canLoadObject(ofClass: NSString.self) else {
            if canSend { feedback = "Copy one plain-text item before sending." }
            return
        }
        guard !clipboard.isCompanionWrite else {
            feedback = "This clipboard text was received from another device. Copy new text to send."
            return
        }
        let ticket = revision
        let pasteID = UUID()
        let count = clipboard.changeCount
        self.pasteID = pasteID
        sendTimer = Task { [weak self] in
            do {
                try await Task.sleep(for: .seconds(8))
                guard let self, self.revision == ticket, self.pasteID == pasteID else { return }
                self.pasteID = nil
                self.feedback = "iOS did not provide the pasted text. Copy again and retry."
            } catch {}
        }
        item.loadObject(ofClass: NSString.self) { [weak self] object, _ in
            let text = object as? String
            Task { @MainActor in
                self?.finishPaste(text, changeCount: count, ticket: ticket, pasteID: pasteID)
            }
        }
    }

    func pullLatest() {
        guard canPull, let link = session else { return }
        let id = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let ticket = revision
        feedback = "Checking Windows clipboard…"
        Task { [weak self] in
            do {
                try await link.requestPull(id: id)
            } catch {
                self?.connectionFailed(error, ticket: ticket)
            }
        }
    }

    func apply() {
        guard canApply, let text = pendingText, let link = session, text.peerID == selectedID else { return }
        expiryTask?.cancel()
        pendingText = nil
        pendingDeadline = nil
        let written = clipboard.write(text.text, expiresAt: Date().addingTimeInterval(min(60, text.secondsUntilExpiry)))
        if written { provenance.remember(text.text, changeCount: clipboard.changeCount) }
        feedback = written ? "Text copied. Paste it in another app." : "iOS did not confirm the pasteboard write."
        let ticket = revision
        Task { [weak self] in
            do {
                try await link.acknowledge(text, outcome: written ? .applied : .writeFailed)
            } catch {
                self?.connectionFailed(error, ticket: ticket)
            }
        }
    }

    private func finishPaste(_ text: String?, changeCount: Int, ticket: UUID, pasteID: UUID) {
        guard revision == ticket, self.pasteID == pasteID else { return }
        self.pasteID = nil
        sendTimer?.cancel()
        guard canSend, let link = session else { return }
        guard let text, changeCount == clipboard.changeCount else {
            feedback = "The paste was unavailable or the clipboard changed. Copy again and retry."
            return
        }
        do {
            guard !clipboard.isCompanionWrite, try provenance.maySend(text, changeCount: changeCount) else {
                feedback = "This clipboard text was received from another device. Copy new text to send."
                return
            }
        } catch {
            feedback = "Copy non-empty plain text of up to 96 KiB."
            return
        }
        sequence += 1
        let sequence = sequence
        let id = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        sentID = id
        feedback = "Sending…"
        sendTimer = Task { [weak self] in
            do {
                try await Task.sleep(for: .seconds(12))
                guard let self, self.revision == ticket, self.sentID == id else { return }
                self.sentID = nil
                self.feedback = "Windows did not acknowledge the send."
            } catch {}
        }
        Task { [weak self] in
            do {
                try await link.send(text, id: id, sequence: sequence)
            } catch {
                self?.connectionFailed(error, ticket: ticket)
            }
        }
    }

    private func handle(_ message: PeerMessage, on link: ConnectedPeer, ticket: UUID) async throws {
        switch message {
        case .text(let text):
            let outcome = received.record(text)
            try await link.acknowledge(text, outcome: outcome)
            guard revision == ticket, outcome == .held, text.fresh else { return }
            let delay = Duration.seconds(min(60, text.secondsUntilExpiry))
            let deadline = ContinuousClock.now.advanced(by: delay)
            expiryTask?.cancel()
            pendingDeadline = deadline
            pendingText = text
            expiryTask = Task { [weak self] in
                do {
                    try await Task.sleep(until: deadline, clock: .continuous)
                    guard let self, self.revision == ticket, self.pendingText?.id == text.id else { return }
                    self.pendingText = nil
                    self.pendingDeadline = nil
                } catch {}
            }
        case .receipt(let receipt):
            guard receipt.eventID == sentID else { return }
            sentID = nil
            sendTimer?.cancel()
            switch receipt.outcome {
            case .applied: feedback = "Sent. Paste the text on Windows."
            case .held: feedback = "Sent to the Windows inbox. Apply it there to paste."
            case .duplicate: feedback = "Windows already received this text."
            case .rejected: feedback = "Windows rejected the text under its clipboard settings."
            case .expired: feedback = "The text expired before Windows accepted it."
            case .writeFailed: feedback = "Windows could not write its clipboard."
            }
        case .pullResponse(let response):
            switch response.status {
            case .available:
                feedback = "Receiving latest Windows text…"
            case .empty:
                feedback = "No fresh Windows text is available."
            case .expired:
                feedback = "The latest Windows clipboard text has expired."
            case .rejected:
                feedback = "Windows policy or privacy mode blocked retrieval."
            }
        }
    }

    private func makeClient(_ credentials: CompanionCredentials) throws -> PeerClient {
        let name = UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        return PeerClient(identity: try DeviceIdentity(record: credentials.identity), name: name)
    }

    private func stopLink() {
        revision = UUID()
        if let session { clock = max(clock, session.clock) }
        session?.close()
        session = nil
        readTask?.cancel()
        readTask = nil
        connectTask?.cancel()
        connectTask = nil
        expiryTask?.cancel()
        expiryTask = nil
        sendTimer?.cancel()
        sendTimer = nil
        pendingText = nil
        pendingDeadline = nil
        pasteID = nil
        sentID = nil
        busy = false
    }

    private func stopDiscovery() {
        discovery.stop()
        nearby = []
        discoveryStatus = "Search to find Windows devices on this network."
    }

    private func persist(_ record: CompanionCredentials) -> Bool {
        do {
            try KeychainVault.save(record)
            credentials = record
            return true
        } catch {
            stopLink()
            stopDiscovery()
            pendingPairing = nil
            credentials = nil
            status = "Disconnected"
            feedback = "Could not save secure settings. Previous trust settings remain stored."
            return false
        }
    }

    private func connectionFailed(_ error: Error, ticket: UUID) {
        guard revision == ticket else { return }
        stopLink()
        status = "Disconnected"
        switch (error as? WireFailure)?.code {
        case "unpaired_or_untrusted_device", "trust_expired", "blocked_device":
            feedback = "Windows no longer authorizes this phone. Check trust on Windows before pairing again."
        case "peer_temporarily_disconnected":
            feedback = "Windows disconnected this phone. Use Reconnect on Windows before trying again."
        case "wrong_certificate", "invalid_certificate", "wrong_device":
            feedback = "The Windows identity could not be verified. Check the address and confirm any identity change before pairing again."
        case "windows_upgrade_required":
            feedback = "This PC must support the V0.10 text profile."
        case "pairing_not_open", "pin_rejected", "bad_pair_proof":
            feedback = "Pairing failed. Create a fresh Windows invitation and try again."
        case "authentication_failed", "invalid_json", "invalid_frame_length", "invalid_frame_type",
             "invalid_envelope", "invalid_text_metadata", "invalid_text_digest":
            feedback = "The connection closed after an invalid or unauthenticated message."
        default:
            feedback = "Connection unavailable or closed. Check the network and Windows, then reconnect."
        }
    }

    private static func mayRetryAddress(_ error: Error) -> Bool {
        if error is NWError { return true }
        guard let code = (error as? WireFailure)?.code else { return false }
        return ["wrong_certificate", "network_unavailable", "link_closed"].contains(code)
    }

    private enum CredentialFailure: Error { case invalid }
}

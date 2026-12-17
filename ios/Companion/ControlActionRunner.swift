import ClipboardCore
import Foundation
import Network
import UIKit
import UniformTypeIdentifiers
import os

enum ControlActionRunner {
    static let log = Logger(subsystem: "org.uclip.companion", category: "controls")
    private static let provenanceType = "org.uclip.companion.applied-text"

    @MainActor
    static func sendSystemClipboard() async -> String {
        if UIPasteboard.general.contains(pasteboardTypes: [provenanceType]) {
            log.notice("Send control: skipped remote-origin clipboard item")
            return "Current clipboard item came from Universal Clipboard."
        }
        guard UIPasteboard.general.hasStrings, let text = UIPasteboard.general.string else {
            log.notice("Send control: system pasteboard unavailable or empty")
            return "Clipboard text is unavailable in the background. Use the Send to Windows Shortcut or open Universal Clipboard."
        }
        return await sendText(text)
    }

    @MainActor
    static func sendText(_ text: String) async -> String {
        guard !text.isEmpty, text.utf8.count <= 96 * 1024, !text.utf8.contains(0) else {
            return "Clipboard text is empty, oversized, or unsupported."
        }
        do {
            let (credentials, peer) = try loadSelectedPeer()
            let identity = try DeviceIdentity(record: credentials.identity)
            let client = PeerClient(identity: identity, name: UIDevice.current.name)
            let link = try await connect(client: client, peer: peer)
            defer { link.close() }
            let eventID = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            try await link.send(text, id: eventID, sequence: 1)
            while true {
                let message = try await link.receive()
                if case .receipt(let receipt) = message, receipt.eventID == eventID {
                    switch receipt.outcome {
                    case .applied:
                        return "Sent to \(peer.name)."
                    case .held:
                        return "Delivered to \(peer.name) inbox."
                    case .duplicate:
                        return "Already on \(peer.name)."
                    case .rejected, .expired, .writeFailed:
                        return "Windows did not accept the clipboard item (\(receipt.outcome.rawValue))."
                    }
                }
            }
        } catch let failure as ControlFailure {
            return failure.message
        } catch let wire as WireFailure {
            return describeWireFailure(wire)
        } catch {
            log.error("Send control failed: \(error.localizedDescription, privacy: .public)")
            return "Could not reach Windows on the local network."
        }
    }

    @MainActor
    static func receiveFromWindows(writeToPasteboard: Bool = true) async -> (message: String, text: String?) {
        do {
            let (credentials, peer) = try loadSelectedPeer()
            let identity = try DeviceIdentity(record: credentials.identity)
            let client = PeerClient(identity: identity, name: UIDevice.current.name)
            let link = try await connect(client: client, peer: peer)
            defer { link.close() }
            guard link.supportsPull else {
                return ("Update Windows Universal Clipboard to support on-demand Receive.", nil)
            }
            let requestID = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            try await link.requestPull(id: requestID)
            var pullStatus: PullStatus?
            var expectedEventID = ""
            while pullStatus == nil {
                if case .pullResponse(let response) = try await link.receive(), response.requestID == requestID {
                    pullStatus = response.status
                    expectedEventID = response.eventID
                }
            }
            switch pullStatus {
            case .empty:
                return ("No fresh Windows text is available.", nil)
            case .expired:
                return ("The latest Windows clipboard text has expired.", nil)
            case .rejected:
                return ("Windows policy or privacy mode blocked retrieval.", nil)
            case .available:
                if expectedEventID.isEmpty {
                    return ("Pull response missing event binding.", nil)
                }
                break
            case .none:
                return ("No response from Windows.", nil)
            }

            while true {
                if case .text(let incoming) = try await link.receive() {
                    if !expectedEventID.isEmpty && incoming.id != expectedEventID {
                        continue
                    }
                    guard incoming.fresh else {
                        try? await link.acknowledge(incoming, outcome: .expired)
                        return ("The received Windows text has expired.", nil)
                    }
                    if writeToPasteboard {
                        let expiresAt = Date().addingTimeInterval(min(60, max(1, incoming.secondsUntilExpiry)))
                        let before = UIPasteboard.general.changeCount
                        UIPasteboard.general.setItems(
                            [[UTType.utf8PlainText.identifier: incoming.text, provenanceType: Data([1])]],
                            options: [.localOnly: true, .expirationDate: expiresAt]
                        )
                        let wrote = UIPasteboard.general.changeCount != before
                        try? await link.acknowledge(incoming, outcome: wrote ? .applied : .held)
                        if wrote {
                            return ("Received clipboard from \(peer.name).", incoming.text)
                        }
                        return ("Fetched text from \(peer.name), but iOS did not update the clipboard in the background.", incoming.text)
                    } else {
                        try? await link.acknowledge(incoming, outcome: .held)
                        return ("Received text from \(peer.name).", incoming.text)
                    }
                }
            }
        } catch let failure as ControlFailure {
            return (failure.message, nil)
        } catch let wire as WireFailure {
            return (describeWireFailure(wire), nil)
        } catch {
            log.error("Receive control failed: \(error.localizedDescription, privacy: .public)")
            return ("Could not reach Windows on the local network.", nil)
        }
    }

    @MainActor
    private static func loadSelectedPeer() throws -> (CompanionCredentials, TrustedPeer) {
        let credentials: CompanionCredentials?
        do {
            credentials = try KeychainVault.load()
        } catch {
            throw ControlFailure("Unlock your device to use Universal Clipboard.")
        }
        guard let credentials else {
            throw ControlFailure("Open Universal Clipboard and pair a Windows device first.")
        }
        guard !credentials.paused else {
            throw ControlFailure("Sync is paused in Universal Clipboard.")
        }
        guard let selectedID = credentials.selectedID,
              let peer = credentials.peers.first(where: { $0.id == selectedID }) else {
            throw ControlFailure("Select a trusted Windows device in Universal Clipboard.")
        }
        return (credentials, peer)
    }

    @MainActor
    private static func connect(client: PeerClient, peer: TrustedPeer) async throws -> ConnectedPeer {
        do {
            return try await client.connect(peer)
        } catch {
            if let discovered = await discoverEndpoint(for: peer.id) {
                return try await client.connect(peer, via: discovered)
            }
            throw error
        }
    }

    private static func discoverEndpoint(for peerID: String) async -> NWEndpoint? {
        await withCheckedContinuation { continuation in
            let browser = NWBrowser(for: .bonjourWithTXTRecord(type: "_uclip._tcp", domain: nil), using: .tcp)
            let queue = DispatchQueue(label: "net.universalclipboard.controls.discovery")
            var finished = false
            func finish(_ endpoint: NWEndpoint?) {
                guard !finished else { return }
                finished = true
                browser.cancel()
                continuation.resume(returning: endpoint)
            }
            browser.browseResultsChangedHandler = { results, _ in
                for result in results {
                    if case .bonjour(let txt) = result.metadata,
                       case .string(let id) = txt.getEntry(for: "id"),
                       id == peerID {
                        finish(result.endpoint)
                        return
                    }
                }
            }
            browser.stateUpdateHandler = { state in
                if case .failed = state { finish(nil) }
            }
            browser.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 2.5) { finish(nil) }
        }
    }

    private static func describeWireFailure(_ wire: WireFailure) -> String {
        switch wire.code {
        case "unpaired_or_untrusted_device", "blocked_device", "trust_expired":
            return "Windows rejected this device. Re-pair in Universal Clipboard."
        case "wrong_certificate", "wrong_device":
            return "The Windows device identity did not match the pinned certificate."
        case "windows_upgrade_required":
            return "Update Windows Universal Clipboard to pair with iOS."
        default:
            return "Transfer failed (\(wire.code))."
        }
    }

    private struct ControlFailure: Error {
        let message: String
        init(_ message: String) { self.message = message }
    }
}

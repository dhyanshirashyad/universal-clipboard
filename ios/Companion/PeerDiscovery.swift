import Foundation
import Network

struct DiscoveredPeer: Identifiable {
    let id: String
    let name: String
    let endpoint: NWEndpoint

    init?(_ result: NWBrowser.Result) {
        guard case .bonjour(let txtRecord) = result.metadata,
              case .string(let id) = txtRecord.getEntry(for: "id"), id.utf8.count == 64,
              id.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            return nil
        }
        self.id = id
        self.endpoint = result.endpoint
        if case .string(let label) = txtRecord.getEntry(for: "name") {
            let cleaned = label.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
            let name = String(String.UnicodeScalarView(cleaned.prefix(64))).trimmingCharacters(in: .whitespacesAndNewlines)
            self.name = name.isEmpty ? String(id.prefix(12)) : name
        } else {
            self.name = String(id.prefix(12))
        }
    }
}

@MainActor
final class PeerDiscovery {
    private var browser: NWBrowser?
    private var scanID = UUID()

    func start(onState: @escaping @MainActor (String) -> Void,
               onResults: @escaping @MainActor ([DiscoveredPeer]) -> Void) {
        stop()
        let id = scanID
        let browser = NWBrowser(for: .bonjourWithTXTRecord(type: "_uclip._tcp", domain: nil), using: .tcp)
        self.browser = browser
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let peers = results.compactMap(DiscoveredPeer.init).sorted { $0.name < $1.name }
            Task { @MainActor in
                guard self?.scanID == id else { return }
                onResults(peers)
            }
        }
        browser.stateUpdateHandler = { [weak self] state in
            let status: String
            switch state {
            case .ready:
                status = "Searching this network for Universal Clipboard."
            case .waiting(.dns(let code)) where code == -65570:
                status = "Local Network access is off or waiting for permission. Allow access in Settings, then search again."
            case .failed:
                status = "Discovery stopped. Check Wi-Fi and Local Network access, then search again."
            default:
                return
            }
            Task { @MainActor in
                guard self?.scanID == id else { return }
                onState(status)
            }
        }
        browser.start(queue: DispatchQueue(label: "net.universalclipboard.discovery"))
    }

    func stop() {
        scanID = UUID()
        browser?.cancel()
        browser = nil
    }
}

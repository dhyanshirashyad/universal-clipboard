import Foundation
import Network

struct DiscoveredMacPeer: Identifiable {
    let id: String
    let name: String
    let platform: String
    let endpoint: NWEndpoint

    init?(_ result: NWBrowser.Result) {
        guard case .bonjour(let txt) = result.metadata,
              case .string(let id) = txt.getEntry(for: "id"),
              id.utf8.count == 64,
              id.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            return nil
        }
        self.id = id
        self.endpoint = result.endpoint
        if case .string(let plat) = txt.getEntry(for: "plat") {
            self.platform = plat
        } else {
            self.platform = "unknown"
        }
        if case .string(let label) = txt.getEntry(for: "name") {
            let cleaned = label.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
            let trimmed = String(String.UnicodeScalarView(cleaned.prefix(64))).trimmingCharacters(in: .whitespacesAndNewlines)
            self.name = trimmed.isEmpty ? String(id.prefix(12)) : trimmed
        } else {
            self.name = String(id.prefix(12))
        }
    }
}

@MainActor
final class BonjourService: NSObject, NetServiceDelegate {
    private var browser: NWBrowser?
    private var advertiser: NetService?
    private var scanID = UUID()

    func startAdvertising(deviceID: String, deviceName: String, port: UInt16) {
        stopAdvertising()
        let service = NetService(domain: "local.", type: "_uclip._tcp.", name: deviceName, port: Int32(port))
        let txt: [String: Data] = [
            "v": Data("1".utf8),
            "id": Data(deviceID.utf8),
            "name": Data(deviceName.utf8),
            "sim": Data("0".utf8),
            "plat": Data("macos".utf8),
        ]
        service.setTXTRecord(NetService.data(fromTXTRecord: txt))
        service.delegate = self
        service.publish()
        self.advertiser = service
    }

    func stopAdvertising() {
        advertiser?.stop()
        advertiser = nil
    }

    func startBrowsing(onResults: @escaping @MainActor ([DiscoveredMacPeer]) -> Void) {
        stopBrowsing()
        let id = scanID
        let browser = NWBrowser(for: .bonjourWithTXTRecord(type: "_uclip._tcp", domain: nil), using: .tcp)
        self.browser = browser
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let peers = results.compactMap(DiscoveredMacPeer.init).sorted { $0.name < $1.name }
            Task { @MainActor in
                guard self?.scanID == id else { return }
                onResults(peers)
            }
        }
        browser.start(queue: DispatchQueue(label: "org.uclip.macos.bonjour"))
    }

    func stopBrowsing() {
        scanID = UUID()
        browser?.cancel()
        browser = nil
    }
}

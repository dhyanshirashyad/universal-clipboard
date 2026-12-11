import Network
import OSLog

enum Probe {
    static let sendFixture = "UClip V0.11A send fixture"
    static let receiveFixture = "UClip V0.11A receive fixture"
    static let log = Logger(subsystem: "org.uclip.capabilityprobe", category: "V011A")

    enum DiscoveryResult: String, Sendable {
        case found = "Service found"
        case policyDenied = "Local Network denied"
        case failed = "Browse failed"
        case timedOut = "No service within four seconds"
        case cancelled = "Browse cancelled"
    }

    static func discoverWindowsService() async -> DiscoveryResult {
        let browser = NWBrowser(for: .bonjour(type: "_uclip._tcp", domain: nil), using: .tcp)
        let queue = DispatchQueue(label: "org.uclip.capabilityprobe.bonjour")
        let (results, continuation) = AsyncStream<DiscoveryResult>.makeStream()

        browser.browseResultsChangedHandler = { results, _ in
            if !results.isEmpty {
                continuation.yield(.found)
                continuation.finish()
            }
        }
        browser.stateUpdateHandler = { state in
            switch state {
            case .waiting(.dns(let code)) where code == -65570:
                continuation.yield(.policyDenied)
                continuation.finish()
            case .failed(.dns(let code)) where code == -65570:
                continuation.yield(.policyDenied)
                continuation.finish()
            case .failed:
                continuation.yield(.failed)
                continuation.finish()
            default:
                break
            }
        }

        queue.asyncAfter(deadline: .now() + .seconds(4)) {
            continuation.yield(.timedOut)
            continuation.finish()
        }
        browser.start(queue: queue)
        defer { browser.cancel() }

        var iterator = results.makeAsyncIterator()
        return await iterator.next() ?? .cancelled
    }
}

import AppIntents
import SwiftUI

@main
struct ProbeApp: App {
    var body: some Scene {
        WindowGroup {
            ProbeView()
        }
    }
}

private struct ProbeView: View {
    @State private var discoveryStatus = "Ready"
    @State private var browsing = false

    var body: some View {
        Form {
            Section("Synthetic clipboard test") {
                Text(Probe.sendFixture)
                    .textSelection(.enabled)
                Text("Receive Clipboard replaces the clipboard with a test phrase.")
            }
            Section("Local Network") {
                Button("Check Windows discovery") {
                    browsing = true
                    Task {
                        let result = await Probe.discoverWindowsService()
                        discoveryStatus = result.rawValue
                        browsing = false
                    }
                }
                .disabled(browsing)
                Text(browsing ? "Browsing…" : discoveryStatus)
            }
        }
        .onAppear {
            Probe.log.notice("Host probe view appeared")
        }
    }
}

struct CheckSendFixtureIntent: AppIntent {
    static let title: LocalizedStringResource = "Check UClip Send Fixture"
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @Parameter(title: "Clipboard Text")
    var text: String

    func perform() async throws -> some IntentResult & ReturnsValue<Bool> {
        let matched = text == Probe.sendFixture
        Probe.log.notice("Shortcut send fixture matched: \(matched, privacy: .public)")
        return .result(value: matched)
    }
}

struct GetReceiveFixtureIntent: AppIntent {
    static let title: LocalizedStringResource = "Get UClip Receive Fixture"
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        Probe.log.notice("Shortcut returned receive fixture")
        return .result(value: Probe.receiveFixture)
    }
}

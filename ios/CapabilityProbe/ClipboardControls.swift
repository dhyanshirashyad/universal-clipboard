import AppIntents
import SwiftUI
import UIKit
import WidgetKit

@main
struct ClipboardControls: WidgetBundle {
    var body: some Widget {
        SendClipboardControl()
        ReceiveClipboardControl()
    }
}

struct SendClipboardControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "org.uclip.capabilityprobe.send") {
            ControlWidgetButton(action: SendClipboardIntent()) {
                Label("Send Clipboard", systemImage: "arrow.up.doc")
            }
        }
        .displayName("Send Clipboard")
        .description("Check whether the control can read the synthetic test phrase.")
    }
}

struct ReceiveClipboardControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "org.uclip.capabilityprobe.receive") {
            ControlWidgetButton(action: ReceiveClipboardIntent()) {
                Label("Receive Clipboard", systemImage: "arrow.down.doc")
            }
        }
        .displayName("Receive Clipboard")
        .description("Replace the clipboard with the synthetic test phrase.")
    }
}

struct SendClipboardIntent: AppIntent {
    static let title: LocalizedStringResource = "Send Clipboard"
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @MainActor
    func perform() async throws -> some IntentResult {
        Probe.log.notice("Send control ran")
        let text = UIPasteboard.general.string
        let outcome = text == Probe.sendFixture ? "matched" : (text == nil ? "unavailable" : "other text")
        Probe.log.notice("Send control pasteboard outcome: \(outcome, privacy: .public)")
        let discovery = await Probe.discoverWindowsService()
        Probe.log.notice("Send control discovery: \(discovery.rawValue, privacy: .public)")
        return .result()
    }
}

struct ReceiveClipboardIntent: AppIntent {
    static let title: LocalizedStringResource = "Receive Clipboard"
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @MainActor
    func perform() async throws -> some IntentResult {
        Probe.log.notice("Receive control ran")
        UIPasteboard.general.setObjects(
            [Probe.receiveFixture as NSString],
            localOnly: true,
            expirationDate: Date().addingTimeInterval(60)
        )
        Probe.log.notice("Receive control called pasteboard write")
        let discovery = await Probe.discoverWindowsService()
        Probe.log.notice("Receive control discovery: \(discovery.rawValue, privacy: .public)")
        return .result()
    }
}

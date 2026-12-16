import AppIntents
import SwiftUI
import WidgetKit

@main
struct ClipboardControlsBundle: WidgetBundle {
    var body: some Widget {
        SendClipboardControl()
        ReceiveClipboardControl()
    }
}

struct SendClipboardControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "org.uclip.companion.controls.send") {
            ControlWidgetButton(action: SendClipboardControlIntent()) {
                Label("Send Clipboard", systemImage: "arrow.up.doc")
            }
        }
        .displayName("Send Clipboard")
        .description("Send copied plain text to the selected trusted Windows device.")
    }
}

struct ReceiveClipboardControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "org.uclip.companion.controls.receive") {
            ControlWidgetButton(action: ReceiveClipboardControlIntent()) {
                Label("Receive Clipboard", systemImage: "arrow.down.doc")
            }
        }
        .displayName("Receive Clipboard")
        .description("Fetch the latest plain text from the selected trusted Windows device.")
    }
}

struct SendClipboardControlIntent: AppIntent {
    static let title: LocalizedStringResource = "Send Clipboard"
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let message = await ControlActionRunner.sendSystemClipboard()
        return .result(dialog: IntentDialog(stringLiteral: message))
    }
}

struct ReceiveClipboardControlIntent: AppIntent {
    static let title: LocalizedStringResource = "Receive Clipboard"
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let outcome = await ControlActionRunner.receiveFromWindows(writeToPasteboard: true)
        return .result(dialog: IntentDialog(stringLiteral: outcome.message))
    }
}

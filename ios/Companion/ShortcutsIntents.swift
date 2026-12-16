import AppIntents
import Foundation
import UIKit

struct SendTextToWindowsIntent: AppIntent {
    static let title: LocalizedStringResource = "Send Clipboard to Windows"
    static let description = IntentDescription(
        "Send plain text to the selected trusted Windows device. Pass text from Get Clipboard in Shortcuts if background clipboard access is restricted."
    )
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @Parameter(title: "Text")
    var text: String?

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let message: String
        if let text, !text.isEmpty {
            message = await ControlActionRunner.sendText(text)
        } else {
            message = await ControlActionRunner.sendSystemClipboard()
        }
        return .result(dialog: IntentDialog(stringLiteral: message))
    }
}

struct ReceiveTextFromWindowsIntent: AppIntent {
    static let title: LocalizedStringResource = "Receive Clipboard from Windows"
    static let description = IntentDescription(
        "Fetch the latest eligible plain text from the selected trusted Windows device and place it on the iOS clipboard."
    )
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<String?> & ProvidesDialog {
        let outcome = await ControlActionRunner.receiveFromWindows(writeToPasteboard: true)
        return .result(value: outcome.text, dialog: IntentDialog(stringLiteral: outcome.message))
    }
}

struct UClipShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: SendTextToWindowsIntent(),
            phrases: [
                "Send clipboard to Windows with \(.applicationName)",
                "Send to Windows with \(.applicationName)",
            ],
            shortTitle: "Send to Windows",
            systemImageName: "arrow.up.doc"
        )
        AppShortcut(
            intent: ReceiveTextFromWindowsIntent(),
            phrases: [
                "Receive clipboard from Windows with \(.applicationName)",
                "Get Windows clipboard with \(.applicationName)",
            ],
            shortTitle: "Receive from Windows",
            systemImageName: "arrow.down.doc"
        )
    }
}

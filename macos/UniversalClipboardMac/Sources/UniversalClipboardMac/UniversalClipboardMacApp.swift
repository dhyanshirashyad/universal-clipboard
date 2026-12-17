import SwiftUI

@main
struct UniversalClipboardMacApp: App {
    @State private var model = MacAgentModel()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        MenuBarExtra("Universal Clipboard", systemImage: model.paused ? "clipboard" : "clipboard.fill") {
            Text("Status: \(model.status)")
            Text("Pasteboard Access: \(model.pasteboardPermission.rawValue)")
            Divider()
            if !model.peers.isEmpty {
                ForEach(model.peers) { peer in
                    let online = model.connectedPeerIDs.contains(peer.id)
                    Text("\(online ? "●" : "○") \(peer.name)")
                }
                Divider()
            }
            Button(model.paused ? "Resume Sync" : "Pause Sync") {
                model.togglePaused()
            }
            Button(model.privateMode ? "Disable Private Copy Mode" : "Enable Private Copy Mode") {
                model.togglePrivateMode()
            }
            Button(model.launchAtLogin ? "✓ Launch at Login" : "Launch at Login") {
                model.toggleLaunchAtLogin()
            }
            Divider()
            Button("Pair & Manage Devices…") {
                openWindow(id: "devices")
                NSApp.activate(ignoringOtherApps: true)
            }
            Divider()
            Button("Quit Universal Clipboard") {
                model.shutdown()
                NSApp.terminate(nil)
            }
        }
        .onChange(of: model.boundPort, initial: true) { _, _ in
            if model.boundPort == 0 && model.status == "Starting…" {
                model.start()
            }
        }

        Window("Universal Clipboard Devices", id: "devices") {
            DevicesManagementView(model: model)
                .frame(minWidth: 440, minHeight: 420)
        }
    }
}

private struct DevicesManagementView: View {
    let model: MacAgentModel
    @State private var invitationInput = ""

    var body: some View {
        Form {
            Section("Status") {
                LabeledContent("Agent", value: model.status)
                LabeledContent("Pasteboard Permission", value: model.pasteboardPermission.rawValue)
                if !model.feedback.isEmpty {
                    Text(model.feedback).foregroundStyle(.secondary)
                }
            }
            if let proof = model.pendingPairing {
                Section("Verify Pairing Code") {
                    Text(proof.verificationCode).font(.title.monospacedDigit())
                    Text("Confirm this 6-digit code matches \(proof.peer.name).")
                    HStack {
                        Button("Codes Match") { model.confirmPairing() }
                        Button("Cancel", role: .cancel) { model.cancelPairing() }
                    }
                }
            } else {
                Section("Pair Another Device") {
                    HStack {
                        TextField("Paste uclip-pair://v2 invitation", text: $invitationInput)
                        Button("Pair") {
                            model.pairWithInvitation(invitationInput)
                            invitationInput = ""
                        }
                        .disabled(invitationInput.isEmpty || model.paused)
                    }
                    Button("Generate Invitation for Other Devices") {
                        model.generateInvitation()
                    }
                    if let uri = model.generatedInvitation, let pin = model.generatedPin {
                        Text("PIN: \(pin)").font(.headline.monospacedDigit())
                        Text(uri).textSelection(.enabled).font(.caption.monospaced())
                    }
                }
            }
            Section("Trusted Devices") {
                if model.peers.isEmpty {
                    Text("No paired devices yet.").foregroundStyle(.secondary)
                } else {
                    ForEach(model.peers) { peer in
                        HStack {
                            Text(model.connectedPeerIDs.contains(peer.id) ? "●" : "○")
                            VStack(alignment: .leading) {
                                Text(peer.name)
                                Text("\(peer.endpoint.host):\(peer.endpoint.port)")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Forget", role: .destructive) {
                                model.forgetPeer(peer.id)
                            }
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .padding()
    }
}

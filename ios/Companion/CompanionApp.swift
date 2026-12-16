import ClipboardCore
import SwiftUI
import UIKit

@main
struct CompanionApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var model = CompanionModel()

    var body: some Scene {
        WindowGroup {
            CompanionView(model: model)
                .onChange(of: scenePhase, initial: true) { _, phase in
                    model.sceneChanged(phase)
                }
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataWillBecomeUnavailableNotification)) {
                    _ in model.lock()
                }
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataDidBecomeAvailableNotification)) {
                    _ in model.sceneChanged(scenePhase)
                }
        }
    }
}

private struct CompanionView: View {
    let model: CompanionModel
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    @State private var invitation = ""
    @State private var showingForget = false
    @State private var showingAddress = false
    @State private var address = ""
    @State private var port = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Connection") {
                    LabeledContent("Status", value: model.status)
                    if !model.feedback.isEmpty {
                        Text(model.feedback)
                            .foregroundStyle(.secondary)
                    }
                    if !model.available {
                        Button("Retry Secure Storage") { model.loadCredentials() }
                    }
                    if model.available {
                        devicesSection
                    }
                }
                if model.available {
                    clipboardSection
                    if let proof = model.pendingPairing {
                        verificationSection(proof)
                    } else {
                        pairingSection
                    }
                    discoverySection
                    settingsSection
                }
            }
            .navigationTitle("Universal Clipboard")
            .onChange(of: scenePhase) { _, phase in
                if phase == .background {
                    invitation = ""
                    showingForget = false
                    showingAddress = false
                }
            }
            .confirmationDialog("Forget this Windows device?", isPresented: $showingForget, titleVisibility: .visible) {
                Button("Forget Device", role: .destructive) { model.forgetSelected() }
            } message: {
                Text("This removes local trust. Remove the iPhone or iPad in Universal Clipboard on Windows to revoke trust there.")
            }
            .sheet(isPresented: $showingAddress) {
                NavigationStack {
                    Form {
                        TextField("IPv4 address", text: $address)
                            .keyboardType(.numbersAndPunctuation)
                            .autocorrectionDisabled()
                        TextField("Port", text: $port)
                            .keyboardType(.numberPad)
                    }
                    .navigationTitle("Saved Windows Address")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { showingAddress = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Save") {
                                model.changeSavedAddress(address, port: port)
                                showingAddress = false
                            }
                            .disabled(address.isEmpty || port.isEmpty)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var devicesSection: some View {
        if model.peers.isEmpty {
            Text("Pair a Windows device to send and receive text.")
                .foregroundStyle(.secondary)
        } else {
            Picker("Device", selection: Binding(get: { model.selectedID }, set: { model.select($0) })) {
                Text("Select a device").tag(nil as String?)
                ForEach(model.peers) { peer in
                    Text("\(peer.name) · \(peer.id.prefix(8))").tag(Optional(peer.id))
                }
            }
            .disabled(model.busy || model.pendingPairing != nil)
            if model.selectedPeer != nil && model.pendingPairing == nil {
                if model.connected {
                    Button("Disconnect") { model.disconnect() }
                } else {
                    Button("Reconnect") { model.reconnect() }
                        .disabled(model.paused || model.busy)
                }
            }
        }
    }

    private var clipboardSection: some View {
        Section {
            HStack {
                Text("Send Clipboard")
                Spacer()
                ClipboardPasteControl { providers in model.paste(providers) }
                    .frame(width: 112, height: 40)
                    .allowsHitTesting(model.canSend)
                    .accessibilityHidden(!model.canSend)
                    .opacity(model.canSend ? 1 : 0.45)
            }
            Button("Fetch Latest from Windows") { model.pullLatest() }
                .disabled(!model.canPull)
            Button("Apply Received Text") { model.apply() }
                .disabled(!model.canApply)
            if model.pendingText != nil {
                Label("Text ready to apply", systemImage: "doc.badge.arrow.up")
            }
        } header: {
            Text("Clipboard")
        } footer: {
            Text("Paste sends plain text to the selected Windows device. After applying received text, use Paste in another app.")
        }
    }

    private var pairingSection: some View {
        Section {
            SecureField("Pairing invitation", text: $invitation)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            PasteButton(payloadType: String.self) { values in
                if values.count == 1, let first = values.first { invitation = first }
            }
            if model.busy && model.status == "Pairing…" {
                Button("Cancel Pairing") { model.cancelPairing() }
            } else {
                Button("Pair Device") {
                    model.beginPairing(invitation)
                    invitation = ""
                }
                .disabled(invitation.isEmpty || model.paused || model.busy)
            }
        } header: {
            Text("Pair a Device")
        } footer: {
            Text("On Windows, open Add Device and choose Show Android QR, then Copy Pairing URI. Bring the complete invitation to this device through a channel you control.")
        }
    }

    private func verificationSection(_ proof: PairingProof) -> some View {
        Section("Verify Pairing") {
            Text(proof.verificationCode)
                .font(.title.monospacedDigit())
                .accessibilityLabel(proof.verificationCode.map { String($0) }.joined(separator: " "))
            Text("Compare this code with the code on \(proof.peer.name).")
            Button("Codes Match") { model.confirmPairing() }
            Button("Cancel Pairing", role: .destructive) { model.cancelPairing() }
        }
    }

    private var discoverySection: some View {
        Section("Local Network") {
            Button("Find Windows Devices") { model.search() }
                .disabled(model.paused || model.busy)
            Text(model.discoveryStatus)
                .foregroundStyle(.secondary)
            ForEach(Array(model.nearby.enumerated()), id: \.offset) { entry in
                let device = entry.element
                let trust = model.peers.contains(where: { $0.id == device.id })
                LabeledContent(device.name, value: trust ? "Paired ID advertised" : "Invitation required")
            }
        }
    }

    private var settingsSection: some View {
        Section("Settings") {
            Toggle("Pause Sync", isOn: Binding(get: { model.paused }, set: { model.setPaused($0) }))
            Button("Open iOS Settings") {
                if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
            }
            if let peer = model.selectedPeer {
                Button("Edit Saved Windows Address") {
                    address = peer.endpoint.host
                    port = String(peer.endpoint.port)
                    showingAddress = true
                }
                .disabled(model.busy || model.pendingPairing != nil)
                Button("Forget Device", role: .destructive) { showingForget = true }
                    .disabled(model.busy || model.pendingPairing != nil)
            }
        }
    }
}

private struct ClipboardPasteControl: UIViewControllerRepresentable {
    let onPaste: ([NSItemProvider]) -> Void

    func makeUIViewController(context: Context) -> PasteController {
        PasteController(onPaste: onPaste)
    }

    func updateUIViewController(_ controller: PasteController, context: Context) {
        controller.onPaste = onPaste
    }

    final class PasteController: UIViewController {
        var onPaste: ([NSItemProvider]) -> Void

        init(onPaste: @escaping ([NSItemProvider]) -> Void) {
            self.onPaste = onPaste
            super.init(nibName: nil, bundle: nil)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) {
            fatalError("ClipboardPasteControl is created in code")
        }

        override func loadView() {
            pasteConfiguration = UIPasteConfiguration(forAccepting: NSString.self)
            let configuration = UIPasteControl.Configuration()
            let control = UIPasteControl(configuration: configuration)
            control.target = self
            control.accessibilityLabel = "Paste and send clipboard"
            view = control
        }

        override func paste(itemProviders: [NSItemProvider]) {
            onPaste(itemProviders)
        }
    }
}

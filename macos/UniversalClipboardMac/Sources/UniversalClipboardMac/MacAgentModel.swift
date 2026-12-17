import AppKit
import ClipboardCore
import Foundation
import Network
import Observation
import ServiceManagement

@MainActor
@Observable
final class MacAgentModel {
    private var credentials: MacAgentCredentials?
    private var identity: DeviceIdentity?
    private var server: PeerServer?
    private var sessions: [String: ConnectedPeer] = [:]
    private var readTasks: [String: Task<Void, Never>] = [:]
    private var reconnectTasks: [String: Task<Void, Never>] = [:]
    private var received = RecentClipboardEvents()
    private var provenance = ClipboardProvenance()
    private var latestPullCandidate: (text: String, clock: Int64, issued: Int64)?
    private var clock: Int64 = 0
    private var sequence: Int64 = 0
    private var sleeping = false
    private var screenLocked = false

    private let pasteboard: any MacPasteboardAccess
    private let monitor: PasteboardMonitor
    private let bonjour = BonjourService()
    private let pathMonitor = NWPathMonitor()
    private var observers: [NSObjectProtocol] = []

    private(set) var status = "Starting…"
    private(set) var feedback = ""
    private(set) var nearby: [DiscoveredMacPeer] = []
    private(set) var pendingPairing: PairingProof?
    private(set) var generatedInvitation: String?
    private(set) var generatedPin: String?
    private(set) var boundPort: UInt16 = 0
    private(set) var pasteboardPermission: PasteboardPermissionState = .unknown

    init(pasteboard: any MacPasteboardAccess = SystemMacPasteboard()) {
        self.pasteboard = pasteboard
        self.monitor = PasteboardMonitor(pasteboard: pasteboard)
    }

    var peers: [TrustedPeer] { credentials?.peers ?? [] }
    var paused: Bool { credentials?.paused ?? false }
    var privateMode: Bool { credentials?.privateMode ?? false }
    var launchAtLogin: Bool { credentials?.launchAtLogin ?? false }
    var connectedPeerIDs: Set<String> { Set(sessions.keys) }
    var connectedCount: Int { sessions.count }

    func start() {
        loadCredentials()
        pasteboardPermission = pasteboard.permissionState
        installLifecycleObservers()
        startNetworkMonitor()
        guard let credentials, let identity else { return }
        startServer(identity: identity)
        if !credentials.paused {
            startMonitor()
            reconnectAll()
        }
        bonjour.startBrowsing { [weak self] peers in
            guard let self, let ownID = self.identity?.id else { return }
            self.nearby = peers.filter { $0.id != ownID }
        }
        updateStatusLabel()
    }

    func shutdown() {
        monitor.stop()
        bonjour.stopBrowsing()
        bonjour.stopAdvertising()
        pathMonitor.cancel()
        for observer in observers {
            NSWorkspace.shared.notificationCenter.removeObserver(observer)
            DistributedNotificationCenter.default().removeObserver(observer)
        }
        observers.removeAll()
        closeAllSessions()
        server?.stop()
    }

    func togglePaused() {
        guard var next = credentials else { return }
        next.paused.toggle()
        saveCredentials(next)
        if next.paused {
            monitor.stop()
            latestPullCandidate = nil
            closeAllSessions()
        } else {
            monitor.syncBaseline()
            startMonitor()
            reconnectAll()
        }
        updateStatusLabel()
    }

    func togglePrivateMode() {
        guard var next = credentials else { return }
        next.privateMode.toggle()
        saveCredentials(next)
        if next.privateMode {
            latestPullCandidate = nil
            feedback = "Private Copy Mode enabled — local copies will not sync."
        } else {
            monitor.syncBaseline()
            feedback = "Private Copy Mode disabled."
        }
        updateStatusLabel()
    }

    func toggleLaunchAtLogin() {
        guard var next = credentials else { return }
        let target = !next.launchAtLogin
        do {
            if target {
                try SMAppService.mainApp.register()
                if SMAppService.mainApp.status == .requiresApproval {
                    SMAppService.openSystemSettingsLoginItems()
                    feedback = "Approve Universal Clipboard in System Settings → Login Items."
                }
            } else {
                try SMAppService.mainApp.unregister()
            }
            next.launchAtLogin = target
            saveCredentials(next)
        } catch {
            feedback = "Could not update Login Item registration: \(error.localizedDescription)"
        }
    }

    func generateInvitation() {
        guard let server, let identity, boundPort != 0 else {
            feedback = "Listener is not ready yet."
            return
        }
        let window = server.startPairingWindow()
        let host = localLANIPv4() ?? "127.0.0.1"
        do {
            generatedInvitation = try Invitation.build(
                host: host,
                port: boundPort,
                pin: window.pin,
                fingerprint: identity.fingerprint
            )
            generatedPin = window.pin
            feedback = "Share this invitation with your other device within 120 seconds."
        } catch {
            feedback = "Could not build pairing invitation."
        }
    }

    func pairWithInvitation(_ input: String) {
        guard let identity, !paused else { return }
        Task { [weak self] in
            guard let self else { return }
            do {
                let invitation = try Invitation(input)
                let client = PeerClient(identity: identity, name: Host.current().localizedName ?? "Mac", platformFamily: "macos")
                let proof = try await client.pair(invitation)
                self.pendingPairing = proof
                self.feedback = "Compare code \(proof.verificationCode) with \(proof.peer.name)."
            } catch {
                self.feedback = "Pairing failed: \(error.localizedDescription)"
            }
        }
    }

    func confirmPairing() {
        guard let proof = pendingPairing, var next = credentials else { return }
        if !next.peers.contains(where: { $0.id == proof.peer.id }), next.peers.count >= 32 {
            feedback = "Peer limit (32) reached. Forget an unused device first."
            return
        }
        next.peers.removeAll { $0.id == proof.peer.id }
        next.peers.append(proof.peer)
        guard saveCredentials(next) else { return }
        pendingPairing = nil
        feedback = "Paired with \(proof.peer.name)."
        connectPeer(proof.peer)
    }

    func cancelPairing() {
        pendingPairing = nil
        feedback = "Pairing canceled."
    }

    func forgetPeer(_ peerID: String) {
        guard var next = credentials else { return }
        next.peers.removeAll { $0.id == peerID }
        guard saveCredentials(next) else { return }
        disconnectPeer(peerID)
        feedback = "Removed peer trust."
        updateStatusLabel()
    }

    func reconnectAll() {
        guard !paused, !sleeping, !screenLocked, let credentials else { return }
        for peer in credentials.peers where sessions[peer.id] == nil {
            connectPeer(peer)
        }
    }

    private func loadCredentials() {
        do {
            if let stored = try MacKeychainVault.load() {
                let id = try DeviceIdentity(record: stored.identity)
                self.credentials = stored
                self.identity = id
            } else {
                let id = try DeviceIdentity.generate()
                let created = MacAgentCredentials(identity: id.record)
                try MacKeychainVault.save(created, create: true)
                self.credentials = created
                self.identity = id
            }
        } catch {
            status = "Keychain Unavailable"
            feedback = "Unlock your Mac Keychain to enable Universal Clipboard."
        }
    }

    @discardableResult
    private func saveCredentials(_ next: MacAgentCredentials) -> Bool {
        do {
            try MacKeychainVault.save(next)
            credentials = next
            return true
        } catch {
            feedback = "Could not save credentials to Keychain."
            return false
        }
    }

    private func startServer(identity: DeviceIdentity) {
        let hostName = Host.current().localizedName ?? "Mac"
        let srv = PeerServer(identity: identity, name: hostName)
        srv.getLamportClock = { [weak self] in self?.clock ?? 0 }
        srv.onLookupTrustedPeer = { [weak self] peerID in
            self?.credentials?.peers.first(where: { $0.id == peerID })
        }
        srv.onPaired = { [weak self] proof in
            guard let self else { return }
            self.pendingPairing = proof
            self.generatedInvitation = nil
            self.generatedPin = nil
            self.feedback = "Confirm pairing code \(proof.verificationCode) for \(proof.peer.name)."
        }
        srv.onConnected = { [weak self] peerID, peer in
            self?.attachSession(peer, for: peerID)
        }
        self.server = srv
        Task { [weak self] in
            guard let self else { return }
            do {
                let port = try await srv.start(port: 47831)
                self.boundPort = port
                self.bonjour.startAdvertising(deviceID: identity.id, deviceName: hostName, port: port)
            } catch {
                if let fallback = try? await srv.start(port: 0) {
                    self.boundPort = fallback
                    self.bonjour.startAdvertising(deviceID: identity.id, deviceName: hostName, port: fallback)
                }
            }
        }
    }

    private func startMonitor() {
        monitor.start(
            onTextCopied: { [weak self] text, changeCount in
                self?.handleLocalCopy(text, changeCount: changeCount)
            },
            onExcludedCopy: { [weak self] in
                self?.latestPullCandidate = nil
            }
        )
    }

    private func handleLocalCopy(_ text: String, changeCount: Int) {
        pasteboardPermission = pasteboard.permissionState
        guard !paused, !privateMode, !sleeping, !screenLocked else {
            latestPullCandidate = nil
            return
        }
        guard (try? provenance.maySend(text, changeCount: changeCount)) == true else { return }
        clock += 1
        sequence += 1
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        latestPullCandidate = (text, clock, nowMs)
        let eventID = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let currentSeq = sequence
        for (peerID, session) in sessions {
            Task { [weak self] in
                do {
                    try await session.send(text, id: eventID, sequence: currentSeq)
                } catch {
                    self?.disconnectPeer(peerID)
                }
            }
        }
    }

    private func connectPeer(_ peer: TrustedPeer, attempt: Int = 0) {
        guard !paused, !sleeping, !screenLocked, sessions[peer.id] == nil, let identity else { return }
        reconnectTasks[peer.id]?.cancel()
        let client = PeerClient(identity: identity, name: Host.current().localizedName ?? "Mac", platformFamily: "macos")
        let discovered = nearby.first(where: { $0.id == peer.id })?.endpoint
        let currentClock = clock
        reconnectTasks[peer.id] = Task { [weak self] in
            do {
                let connected = try await client.connect(peer, via: discovered, clock: currentClock)
                guard let self, !self.paused, !self.sleeping, !self.screenLocked,
                      self.credentials?.peers.contains(where: { $0.id == peer.id }) == true else {
                    connected.close()
                    return
                }
                self.attachSession(connected, for: peer.id)
            } catch {
                guard let self, !Task.isCancelled, !self.paused, !self.sleeping, !self.screenLocked,
                      self.credentials?.peers.contains(where: { $0.id == peer.id }) == true else { return }
                let baseDelay = min(30.0, pow(2.0, Double(min(attempt, 5))))
                let jitter = Double.random(in: 0.75...1.25)
                try? await Task.sleep(for: .seconds(baseDelay * jitter))
                guard !Task.isCancelled else { return }
                self.connectPeer(peer, attempt: attempt + 1)
            }
        }
    }

    private func attachSession(_ session: ConnectedPeer, for peerID: String) {
        disconnectPeer(peerID)
        sessions[peerID] = session
        clock = max(clock, session.clock)
        updateStatusLabel()
        readTasks[peerID] = Task { [weak self] in
            do {
                while !Task.isCancelled {
                    let message = try await session.receive()
                    guard let self else { return }
                    await self.handleMessage(message, from: peerID, on: session)
                }
            } catch {
                self?.disconnectPeer(peerID)
                if let peer = self?.credentials?.peers.first(where: { $0.id == peerID }) {
                    self?.connectPeer(peer)
                }
            }
        }
    }

    private func handleMessage(_ message: PeerMessage, from peerID: String, on session: ConnectedPeer) async {
        switch message {
        case .text(let incoming):
            let outcome = received.record(incoming)
            guard outcome == .held, incoming.fresh, !paused, !sleeping, !screenLocked else {
                try? await session.acknowledge(incoming, outcome: outcome == .held ? .rejected : outcome)
                return
            }
            latestPullCandidate = nil
            let wrote = pasteboard.writePlainText(incoming.text)
            if wrote {
                provenance.remember(incoming.text, changeCount: pasteboard.changeCount)
                monitor.syncBaseline()
            }
            try? await session.acknowledge(incoming, outcome: wrote ? .applied : .writeFailed)
        case .receipt:
            break
        case .pullResponse:
            break
        }
    }

    private func disconnectPeer(_ peerID: String) {
        reconnectTasks[peerID]?.cancel()
        reconnectTasks[peerID] = nil
        readTasks[peerID]?.cancel()
        readTasks[peerID] = nil
        sessions[peerID]?.close()
        sessions[peerID] = nil
        updateStatusLabel()
    }

    private func closeAllSessions() {
        for peerID in Array(sessions.keys) {
            disconnectPeer(peerID)
        }
    }

    private func updateStatusLabel() {
        if paused {
            status = "Paused"
        } else if sleeping || screenLocked {
            status = "Sleeping / Locked"
        } else if sessions.isEmpty {
            status = peers.isEmpty ? "Ready (No Paired Devices)" : "Waiting for Devices"
        } else {
            status = "Connected (\(sessions.count))"
        }
    }

    private func installLifecycleObservers() {
        let ws = NSWorkspace.shared.notificationCenter
        observers.append(ws.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.sleeping = true
                self?.latestPullCandidate = nil
                self?.closeAllSessions()
                self?.updateStatusLabel()
            }
        })
        observers.append(ws.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.sleeping = false
                self?.monitor.syncBaseline()
                self?.reconnectAll()
                self?.updateStatusLabel()
            }
        })
        observers.append(ws.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.screenLocked = true
                self?.latestPullCandidate = nil
                self?.closeAllSessions()
                self?.updateStatusLabel()
            }
        })
        observers.append(ws.addObserver(forName: NSWorkspace.sessionDidBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.screenLocked = false
                self?.monitor.syncBaseline()
                self?.reconnectAll()
                self?.updateStatusLabel()
            }
        })
    }

    private func startNetworkMonitor() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard path.status == .satisfied else { return }
            Task { @MainActor in
                self?.reconnectAll()
            }
        }
        pathMonitor.start(queue: DispatchQueue(label: "org.uclip.macos.path"))
    }

    private func localLANIPv4() -> String? {
        var addrList: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&addrList) == 0, let first = addrList else { return nil }
        defer { freeifaddrs(addrList) }
        for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let flags = Int32(ptr.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0,
                  ptr.pointee.ifa_addr.pointee.sa_family == UInt8(AF_INET) else { continue }
            var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(ptr.pointee.ifa_addr, socklen_t(ptr.pointee.ifa_addr.pointee.sa_len),
                           &hostname, socklen_t(hostname.count), nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: hostname)
                if !ip.hasPrefix("169.254.") { return ip }
            }
        }
        return nil
    }
}

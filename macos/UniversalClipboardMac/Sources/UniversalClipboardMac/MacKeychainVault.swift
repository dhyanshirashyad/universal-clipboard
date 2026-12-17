import ClipboardCore
import Foundation
import Security

struct MacAgentCredentials: Codable {
    let identity: DeviceIdentity.Record
    var peers: [TrustedPeer] = []
    var paused = false
    var launchAtLogin = false
    var privateMode = false
}

enum MacKeychainVault {
    private static let key: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "org.uclip.macos.credentials",
        kSecAttrAccount as String: "v1",
        kSecAttrSynchronizable as String: false,
    ]

    static func load() throws -> MacAgentCredentials? {
        var query = key
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data, data.count <= 128 * 1024 else {
            throw VaultFailure.unavailable
        }
        let record = try JSONDecoder().decode(MacAgentCredentials.self, from: data)
        let ids = Set(record.peers.map(\.id))
        guard record.peers.count <= 32, ids.count == record.peers.count else {
            throw VaultFailure.invalid
        }
        for peer in record.peers { try peer.validate() }
        return record
    }

    static func save(_ credentials: MacAgentCredentials, create: Bool = false) throws {
        let data = try JSONEncoder().encode(credentials)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let status: OSStatus
        if create {
            status = SecItemAdd(key.merging(attributes) { _, new in new } as CFDictionary, nil)
        } else {
            status = SecItemUpdate(key as CFDictionary, attributes as CFDictionary)
        }
        guard status == errSecSuccess else { throw VaultFailure.unavailable }
    }

    private enum VaultFailure: Error {
        case unavailable, invalid
    }
}

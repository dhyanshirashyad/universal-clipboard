import ClipboardCore
import Foundation
import Security

struct CompanionCredentials: Codable {
    let identity: DeviceIdentity.Record
    var peers: [TrustedPeer] = []
    var selectedID: String?
    var paused = false
}

enum KeychainVault {
    private static let key: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "org.uclip.companion") + ".credentials",
        kSecAttrAccount as String: "v1",
        kSecAttrSynchronizable as String: false,
    ]

    static func load() throws -> CompanionCredentials? {
        var query = key
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data, data.count <= 64 * 1024 else {
            throw VaultFailure.unavailable
        }
        let record = try JSONDecoder().decode(CompanionCredentials.self, from: data)
        let ids = Set(record.peers.map(\.id))
        guard record.peers.count <= 32, ids.count == record.peers.count,
              record.selectedID.map(ids.contains) ?? true else {
            throw VaultFailure.invalid
        }
        for peer in record.peers { try peer.validate() }
        return record
    }

    static func save(_ credentials: CompanionCredentials, create: Bool = false) throws {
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

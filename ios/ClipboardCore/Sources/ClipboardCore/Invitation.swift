import Foundation

public struct Endpoint: Codable, Equatable {
    public let host: String
    public let port: UInt16

    public init(host: String, port: UInt16) throws {
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        try require(port != 0 && octets.count == 4 && octets.allSatisfy {
            guard let octet = UInt8($0) else { return false }
            return String(octet) == $0
        }, "invalid_endpoint")
        self.host = host
        self.port = port
    }
}

public struct Invitation {
    public let endpoint: Endpoint
    let pin: String
    let fingerprint: Data

    public init(_ input: String) throws {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard value.utf8.count <= 512, let url = URLComponents(string: value),
              url.scheme == "uclip-pair", url.host == "v2", url.path.isEmpty,
              url.user == nil, url.password == nil, url.port == nil, url.fragment == nil,
              let items = url.queryItems, items.count == 4 else {
            throw WireFailure("invalid_invitation")
        }

        var fields: [String: String] = [:]
        for item in items {
            guard fields[item.name] == nil, let value = item.value else {
                throw WireFailure("invalid_invitation")
            }
            fields[item.name] = value
        }
        guard let host = fields["h"], let port = fields["p"].flatMap(UInt16.init),
              let pin = fields["pin"], (4...12).contains(pin.utf8.count),
              pin.utf8.allSatisfy({ (48...57).contains($0) }),
              let fingerprint = fields["fp"], fingerprint.utf8.count == 43,
              !fingerprint.contains("+"), !fingerprint.contains("/") else {
            throw WireFailure("invalid_invitation")
        }
        self.endpoint = try Endpoint(host: host, port: port)
        self.pin = pin
        self.fingerprint = try base64(fingerprint.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/") + "=", count: 32)
    }

    init(endpoint: Endpoint, pin: String, fingerprint: Data) {
        self.endpoint = endpoint
        self.pin = pin
        self.fingerprint = fingerprint
    }

    public static func build(host: String, port: UInt16, pin: String, fingerprint: Data) throws -> String {
        _ = try Endpoint(host: host, port: port)
        try require((4...12).contains(pin.utf8.count) && pin.utf8.allSatisfy { (48...57).contains($0) }, "invalid_pin")
        try require(fingerprint.count == 32, "invalid_fingerprint")
        let fp = fingerprint.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "uclip-pair://v2?h=\(host)&p=\(port)&pin=\(pin)&fp=\(fp)"
    }
}

public struct TrustedPeer: Codable, Identifiable {
    public let id: String
    public let name: String
    public let endpoint: Endpoint
    let fingerprint: Data
    let root: Data
    let publicKeyRaw: Data?

    init(id: String, name: String, endpoint: Endpoint, fingerprint: Data, root: Data, publicKeyRaw: Data? = nil) {
        self.id = id
        self.name = name
        self.endpoint = endpoint
        self.fingerprint = fingerprint
        self.root = root
        self.publicKeyRaw = publicKeyRaw
    }

    public func validate() throws {
        _ = try Endpoint(host: endpoint.host, port: endpoint.port)
        try require(isHex(id, count: 64) && !name.isEmpty && name.utf8.count <= 256
                    && fingerprint.count == 32 && root.count == 32
                    && (publicKeyRaw == nil || publicKeyRaw?.count == 32), "invalid_trust")
    }

    public func withEndpoint(_ endpoint: Endpoint) -> TrustedPeer {
        TrustedPeer(id: id, name: name, endpoint: endpoint, fingerprint: fingerprint, root: root, publicKeyRaw: publicKeyRaw)
    }
}

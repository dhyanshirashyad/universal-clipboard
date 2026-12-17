import Crypto
import Foundation
import Security
import SwiftASN1
import X509

struct DeviceCertificate {
    let der: Data
    let id: String
    let fingerprint: Data
    let publicKey: Curve25519.Signing.PublicKey

    init(der: Data, at time: Date = Date()) throws {
        try require((1...handshakeLimit).contains(der.count), "invalid_certificate")
        let certificate = try Certificate(derEncoded: Array(der))
        guard let publicKey = Curve25519.Signing.PublicKey(certificate.publicKey),
              certificate.signatureAlgorithm == .ed25519,
              certificate.issuer == certificate.subject,
              certificate.notValidBefore <= time, time <= certificate.notValidAfter,
              certificate.publicKey.isValidSignature(certificate.signature, for: certificate),
              let systemCertificate = SecCertificateCreateWithData(nil, der as CFData) else {
            throw WireFailure("invalid_certificate")
        }
        let id = hex(digest(publicKey.rawRepresentation))
        var commonName: CFString?
        guard SecCertificateCopyCommonName(systemCertificate, &commonName) == errSecSuccess,
              let commonName, commonName as String == id else {
            throw WireFailure("invalid_certificate")
        }
        self.der = der
        self.id = id
        self.publicKey = publicKey
        self.fingerprint = digest(der)
    }

    static func pinned(der: Data, fingerprint: Data) throws -> DeviceCertificate {
        try require(fingerprint.count == 32 && digest(der) == fingerprint, "wrong_certificate")
        return try DeviceCertificate(der: der)
    }
}

public struct DeviceIdentity {
    public struct Record: Codable {
        let seed: Data
        let certificate: Data
    }

    private let privateKey: Curve25519.Signing.PrivateKey
    let certificate: DeviceCertificate
    public var id: String { certificate.id }
    public var fingerprint: Data { certificate.fingerprint }
    public var record: Record { Record(seed: privateKey.rawRepresentation, certificate: certificate.der) }
    var pkcs8PrivateKeyDER: Data {
        let prefix = Data([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                           0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20])
        return prefix + privateKey.rawRepresentation
    }

    public init(record: Record) throws {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: record.seed)
        let certificate = try DeviceCertificate(der: record.certificate)
        try require(certificate.publicKey.rawRepresentation == key.publicKey.rawRepresentation, "invalid_identity")
        self.privateKey = key
        self.certificate = certificate
    }

    public static func generate(at now: Date = Date()) throws -> DeviceIdentity {
        let key = Curve25519.Signing.PrivateKey()
        let id = hex(digest(key.publicKey.rawRepresentation))
        let name = try DistinguishedName { CommonName(id) }
        let extensions = try Certificate.Extensions { Critical(BasicConstraints.notCertificateAuthority) }
        let certificate = try Certificate(
            version: .v3, serialNumber: .init(), publicKey: .init(key.publicKey),
            notValidBefore: now.addingTimeInterval(-300), notValidAfter: now.addingTimeInterval(3_650 * 86_400),
            issuer: name, subject: name, signatureAlgorithm: .ed25519, extensions: extensions,
            issuerPrivateKey: .init(key)
        )
        var serializer = DER.Serializer()
        try serializer.serialize(certificate)
        return try DeviceIdentity(record: Record(seed: key.rawRepresentation, certificate: Data(serializer.serializedBytes)))
    }

    func sign(_ message: Data) throws -> Data {
        try privateKey.signature(for: message)
    }
}

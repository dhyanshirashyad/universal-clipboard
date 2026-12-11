// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "ClipboardCore",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [.library(name: "ClipboardCore", targets: ["ClipboardCore"])],
    dependencies: [
        .package(url: "https://github.com/apple/swift-certificates.git", exact: "1.22.0"),
        .package(url: "https://github.com/apple/swift-asn1.git", exact: "1.7.6"),
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "5.2.0"),
    ],
    targets: [
        .target(name: "ClipboardCore", dependencies: [
            .product(name: "X509", package: "swift-certificates"),
            .product(name: "SwiftASN1", package: "swift-asn1"),
        ]),
        .testTarget(name: "ClipboardCoreTests", dependencies: ["ClipboardCore"]),
    ],
    swiftLanguageModes: [.v5]
)

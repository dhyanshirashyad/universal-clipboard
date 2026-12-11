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
        .package(url: "https://github.com/apple/swift-nio.git", exact: "2.106.0"),
        .package(url: "https://github.com/apple/swift-nio-ssl.git", exact: "2.38.1"),
        .package(url: "https://github.com/apple/swift-nio-transport-services.git", exact: "1.28.0"),
    ],
    targets: [
        .target(name: "ClipboardCore", dependencies: [
            .product(name: "X509", package: "swift-certificates"),
            .product(name: "SwiftASN1", package: "swift-asn1"),
            .product(name: "Crypto", package: "swift-crypto"),
            .product(name: "NIOCore", package: "swift-nio"),
            .product(name: "NIOTLS", package: "swift-nio"),
            .product(name: "NIOSSL", package: "swift-nio-ssl"),
            .product(name: "NIOTransportServices", package: "swift-nio-transport-services"),
        ]),
        .testTarget(name: "ClipboardCoreTests", dependencies: ["ClipboardCore"]),
    ],
    swiftLanguageModes: [.v5]
)

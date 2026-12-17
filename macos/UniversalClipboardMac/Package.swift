// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "UniversalClipboardMac",
    platforms: [.macOS(.v15)],
    products: [
        .executable(name: "UniversalClipboardMac", targets: ["UniversalClipboardMac"]),
    ],
    dependencies: [
        .package(path: "../../ios/ClipboardCore"),
    ],
    targets: [
        .executableTarget(
            name: "UniversalClipboardMac",
            dependencies: [
                .product(name: "ClipboardCore", package: "ClipboardCore"),
            ]
        ),
        .testTarget(
            name: "UniversalClipboardMacTests",
            dependencies: ["UniversalClipboardMac", .product(name: "ClipboardCore", package: "ClipboardCore")]
        ),
    ],
    swiftLanguageModes: [.v5]
)

// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "BitwardenLite",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "BitwardenLiteCore",
            targets: ["BitwardenLiteCore"]
        ),
        .executable(
            name: "BitwardenLite",
            targets: ["BitwardenLiteApp"]
        ),
        .executable(
            name: "bitwarden-lite-host",
            targets: ["BitwardenLiteHost"]
        ),
    ],
    targets: [
        .target(
            name: "BitwardenLiteCore",
            path: "Sources/BitwardenLiteCore"
        ),
        .executableTarget(
            name: "BitwardenLiteHost",
            dependencies: ["BitwardenLiteCore"],
            path: "Sources/BitwardenLiteHost"
        ),
        .executableTarget(
            name: "BitwardenLiteApp",
            dependencies: ["BitwardenLiteCore"],
            path: "Sources/BitwardenLiteApp"
        ),
        .testTarget(
            name: "BitwardenLiteCoreTests",
            dependencies: ["BitwardenLiteCore"],
            path: "Tests/BitwardenLiteCoreTests"
        ),
    ]
)

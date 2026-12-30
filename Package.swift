// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Portwatch",
    platforms: [.macOS(.v14)],
    products: [.executable(name: "Portwatch", targets: ["Portwatch"])],
    targets: [
        .target(name: "PortwatchCore"),
        .executableTarget(name: "Portwatch", dependencies: ["PortwatchCore"]),
        .testTarget(name: "PortwatchCoreTests", dependencies: ["PortwatchCore"]),
        .testTarget(name: "PortwatchUITests", dependencies: ["Portwatch"])
    ]
)

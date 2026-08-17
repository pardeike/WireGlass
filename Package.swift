// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "WireGlass",
    platforms: [
        .iOS(.v27),
        .macOS(.v27),
    ],
    products: [
        .library(name: "WireGlass", targets: ["WireGlass"]),
    ],
    targets: [
        .target(
            name: "WireGlass",
            linkerSettings: [
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("Security"),
            ]
        ),
        .testTarget(
            name: "WireGlassTests",
            dependencies: ["WireGlass"]
        ),
    ]
)

// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "swift-netstack",
    platforms: [
        .iOS(.v18),
        .macOS(.v15),
    ],
    products: [
        .library(name: "WendyNetStack", targets: ["WendyNetStack"])
    ],
    targets: [
        // Pure-Swift IPv4/TCP/UDP stack. No external dependencies.
        .target(name: "WendyNetStack"),
        .testTarget(
            name: "WendyNetStackTests",
            dependencies: ["WendyNetStack"]
        ),
    ]
)

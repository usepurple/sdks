// swift-tools-version:5.9
// purple for Mac apps: licensing that works offline, device identity, updates, a Beta toggle and Sparkle helpers.
import PackageDescription

let package = Package(
    name: "Purple",
    platforms: [.macOS(.v12)],
    products: [.library(name: "Purple", targets: ["Purple"])],
    targets: [
        .target(name: "Purple", path: "Sources/Purple"),
        .testTarget(name: "PurpleTests", dependencies: ["Purple"], path: "Tests/PurpleTests",
                    resources: [.copy("vectors.json"), .copy("protected.json")]),
    ]
)

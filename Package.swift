// swift-tools-version:5.9
// The Swift SDK, so Xcode and Swift Package Manager can add this repository directly:
//   .package(url: "https://github.com/usepurple/sdks", from: "1.0.0")
import PackageDescription

let package = Package(
    name: "Purple",
    platforms: [.macOS(.v12)],
    products: [.library(name: "Purple", targets: ["Purple"])],
    targets: [
        .target(name: "Purple", path: "swift/Sources/Purple"),
    ]
)

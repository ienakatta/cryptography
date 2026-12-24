// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "IenakattaCrypto",
    platforms: [.iOS(.v17), .macOS(.v14), .visionOS(.v1)],
    products: [
        .library(name: "IenakattaCrypto", targets: ["IenakattaCrypto"])
    ],
    targets: [
        .target(
            name: "IenakattaCrypto",
            path: "swift/Sources/IenakattaCrypto"
        ),
        .testTarget(
            name: "IenakattaCryptoTests",
            dependencies: ["IenakattaCrypto"],
            path: "swift/Tests/IenakattaCryptoTests",
            resources: [.copy("../../../test-vectors")]
        ),
    ]
)

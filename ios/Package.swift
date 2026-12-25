// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ProximityAttendance",
    platforms: [.iOS(.v15), .macOS(.v13)],
    products: [
        .library(name: "ProximityAttendance", targets: ["ProximityAttendance"]),
    ],
    targets: [
        .target(name: "ProximityAttendance"),
        .testTarget(name: "ProximityAttendanceTests", dependencies: ["ProximityAttendance"]),
    ]
)

// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "flutter_banking_security",
    platforms: [.iOS(.v14)],
    products: [.library(name: "flutter-banking-security", targets: ["flutter_banking_security"])],
    dependencies: [.package(name: "FlutterFramework", path: "../FlutterFramework")],
    targets: [.target(name: "flutter_banking_security", dependencies: [
        .product(name: "FlutterFramework", package: "FlutterFramework")
    ])]
)

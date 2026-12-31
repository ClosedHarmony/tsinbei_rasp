// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "tsinbei_rasp",
    platforms: [
        .iOS("15.0")
    ],
    products: [
        .library(name: "tsinbei-rasp", targets: ["tsinbei_rasp"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .binaryTarget(
            name: "rasp_core",
            path: "rasp_core.xcframework"
        ),
        .target(
            name: "tsinbei_rasp",
            dependencies: [
                .product(name: "FlutterFramework", package: "FlutterFramework"),
                "rasp_core"
            ],
            path: "Sources"
        )
    ]
)

// swift-tools-version: 6.0
//
// SecretSpace for iPhone. A Swift package and nothing else (no .xcodeproj):
// xtool builds the app from it on Linux / WSL, and `swift test` tests the
// core on any machine with a Swift toolchain.
import PackageDescription

let package = Package(
    name: "SecretSpace",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "SecretSpaceCore", targets: ["SecretSpaceCore"]),
    ],
    dependencies: [
        // HKDF, X25519, Ed25519, AES-GCM, SHA-256. On Apple platforms it is
        // CryptoKit itself; elsewhere the same API over BoringSSL.
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0" ..< "6.0.0"),
    ],
    targets: [
        // Argon2id: the reference C implementation (P-H-C/phc-winner-argon2,
        // tag 20190702, CC0 / Apache-2.0; see Sources/CArgon2/LICENSE).
        // Neither CryptoKit nor swift-crypto has Argon2. One thread per hash:
        // lanes are computed one after another, which gives the same bytes.
        .target(
            name: "CArgon2",
            exclude: ["LICENSE"],
            cSettings: [.define("ARGON2_NO_THREADS")]
        ),
        // HTTPS with a pinned certificate where Apple's URLSession trust
        // delegate does not exist (Linux, where the core is tested): libcurl,
        // opened at run time. Empty on Apple platforms.
        .target(
            name: "CCurlShim",
            linkerSettings: [.linkedLibrary("dl", .when(platforms: [.linux]))]
        ),
        // Everything that is not iPhone UI: formats, cryptography, accounts,
        // sync, sharing, recovery, import and export.
        .target(
            name: "SecretSpaceCore",
            dependencies: ["CArgon2", "CCurlShim", .product(name: "Crypto", package: "swift-crypto")]
        ),
        .testTarget(
            name: "SecretSpaceCoreTests",
            dependencies: ["SecretSpaceCore"],
            resources: [.copy("vectors.json"), .copy("merge-vectors.json")]
        ),
    ]
)

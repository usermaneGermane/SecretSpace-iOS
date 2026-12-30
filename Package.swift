// swift-tools-version: 6.0
//
// SecretSpace for iPhone. A Swift package and nothing else (no .xcodeproj):
// xtool builds the app from it on Linux / WSL (xtool.yml names the app's
// library product and its AutoFill extension), and `swift test` tests the
// core and the app's model on any machine with a Swift toolchain.
//
// The two iPhone targets (App/SecretSpace, App/SecretSpaceAutoFill) are
// SwiftUI and UIKit: every file in them is wrapped in `#if os(iOS)`, so on
// Linux and macOS they compile to empty modules and `swift build` / `swift
// test` keep working there.
import PackageDescription

let package = Package(
    name: "SecretSpace",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "SecretSpaceCore", targets: ["SecretSpaceCore"]),
        // Everything the app does that is not drawing: screens, state, unlock, sync.
        .library(name: "SecretSpaceModel", targets: ["SecretSpaceModel"]),
        // The iPhone app (xtool.yml: product) and its AutoFill extension (xtool.yml: extensions).
        .library(name: "SecretSpace", targets: ["SecretSpace"]),
        .library(name: "SecretSpaceAutoFill", targets: ["SecretSpaceAutoFill"]),
    ],
    dependencies: [
        // HKDF, X25519, Ed25519, AES-GCM, SHA-256, and ML-KEM-768 / ML-DSA-65
        // from seeds (post-quantum, DESIGN-PQC.md). On Apple platforms it is
        // CryptoKit itself (ML-KEM / ML-DSA from iOS 26 on); elsewhere the same
        // API over BoringSSL, which has them from swift-crypto 4.0.0 on.
        .package(url: "https://github.com/apple/swift-crypto.git", "4.0.0" ..< "6.0.0"),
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
        // The app without its screens (the Android app's AppState and the
        // logic of each screen): plain Swift, tested on Linux. The phone's own
        // services (Face ID, the Keychain, the clipboard, the camera, files)
        // are protocols here, implemented in SecretSpaceUI.
        .target(
            name: "SecretSpaceModel",
            dependencies: ["SecretSpaceCore"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        // What the app and its AutoFill extension share on an iPhone: the
        // desktop's look (colours, Manrope, cards), the building blocks of
        // every screen, and the phone's services (Face ID with a Secure
        // Enclave key, the clipboard, the camera). iOS only: empty elsewhere.
        .target(
            name: "SecretSpaceUI",
            dependencies: ["SecretSpaceModel"],
            path: "App/SecretSpaceUI",
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        // The SwiftUI app: its screens and @main. iOS only: empty elsewhere (see above).
        .target(
            name: "SecretSpace",
            dependencies: ["SecretSpaceUI"],
            path: "App/SecretSpace",
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        // "Passwords" in iOS settings: the credential provider extension. iOS only.
        .target(
            name: "SecretSpaceAutoFill",
            dependencies: ["SecretSpaceUI"],
            path: "App/SecretSpaceAutoFill",
            swiftSettings: [.swiftLanguageMode(.v5)],
            // Nothing calls the extension's code: iOS finds its class by the name in
            // NSExtensionPrincipalClass. The link xtool runs (-dead_strip, entry point
            // _NSExtensionMain) would drop it and leave an extension without a class,
            // so the class is named a root of the link here.
            linkerSettings: [
                .unsafeFlags(["-Xlinker", "-u", "-Xlinker", "_OBJC_CLASS_$_CredentialProviderViewController"],
                             .when(platforms: [.iOS])),
            ]
        ),
        .testTarget(
            name: "SecretSpaceModelTests",
            dependencies: ["SecretSpaceModel", "SecretSpaceCore"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "SecretSpaceCoreTests",
            // Crypto: the post-quantum tests check the design's steps with the primitives themselves.
            dependencies: ["SecretSpaceCore", .product(name: "Crypto", package: "swift-crypto")],
            resources: [.copy("vectors.json"), .copy("login-vectors.json"), .copy("merge-vectors.json"), .copy("autofill-matching.json"),
                        .copy("pc-site-match-cases.json")]
        ),
    ]
)

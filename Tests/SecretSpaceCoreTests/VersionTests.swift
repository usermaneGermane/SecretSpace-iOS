import Foundation
import XCTest
@testable import SecretSpaceCore

/// The version in the two Info.plists xtool builds with (xtool.yml: infoPath
/// for the app and for the AutoFill extension). xtool's own defaults are
/// CFBundleShortVersionString "1.0.0" and CFBundleVersion "1"; the keys in
/// these files win. iOS wants an extension's versions to be its app's.
final class VersionTests: XCTestCase {
    private static let support = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("App/Support")

    /// The string under `key` at the top of an Info.plist (read as text: the files carry comments).
    private func value(_ file: String, _ key: String) throws -> String? {
        let text = try String(contentsOf: Self.support.appendingPathComponent(file), encoding: .utf8)
        let marker = "<key>\(key)</key>"
        let parts = text.components(separatedBy: marker)
        XCTAssertLessThanOrEqual(parts.count, 2, "\(key) named once in \(file)")
        guard parts.count == 2 else { return nil }
        let after = parts[1].trimmingCharacters(in: .whitespacesAndNewlines)
        guard after.hasPrefix("<string>"), let end = after.range(of: "</string>") else { return nil }
        return String(after[after.index(after.startIndex, offsetBy: 8)..<end.lowerBound])
    }

    /// 5.1.2 → "50102": major * 10000 + minor * 100 + patch, so a newer version always has a bigger build number.
    static func buildNumber(_ version: String) -> String? {
        let parts = version.split(separator: ".").map { Int($0) }
        guard parts.count == 3, parts.allSatisfy({ $0 != nil && $0! >= 0 && $0! < 100 }) else { return nil }
        return String(parts[0]! * 10000 + parts[1]! * 100 + parts[2]!)
    }

    func testBothInfoPlistsCarryTheAppsVersionAndTheSameBuildNumber() throws {
        let files = ["SecretSpace-Info.plist", "AutoFill-Info.plist"]
        for file in files {
            XCTAssertEqual(try value(file, "CFBundleShortVersionString"), AppVersion.VERSION, file)
            XCTAssertEqual(try value(file, "CFBundleVersion"), Self.buildNumber(AppVersion.VERSION), file)
        }
        XCTAssertEqual(try value(files[0], "CFBundleVersion"), try value(files[1], "CFBundleVersion"))
        XCTAssertEqual(try value(files[0], "CFBundleShortVersionString"), try value(files[1], "CFBundleShortVersionString"))
    }

    func testTheBuildNumberGrowsWithTheVersion() {
        XCTAssertEqual(Self.buildNumber("5.1.2"), "50102")
        XCTAssertEqual(Self.buildNumber("5.10.0"), "51000")
        let order = ["5.1.2", "5.1.10", "5.2.0", "5.10.0", "6.0.0"].map { Int(Self.buildNumber($0)!)! }
        XCTAssertEqual(order, order.sorted())
        XCTAssertNil(Self.buildNumber("5.1"))
        XCTAssertNil(Self.buildNumber("5.100.0"))
    }

    /// xtool.yml and the free-account build name these two files.
    func testXtoolBuildsWithThesePlists() throws {
        let root = Self.support.deletingLastPathComponent().deletingLastPathComponent()
        let full = try String(contentsOf: root.appendingPathComponent("xtool.yml"), encoding: .utf8)
        XCTAssertTrue(full.contains("infoPath: App/Support/SecretSpace-Info.plist"))
        XCTAssertTrue(full.contains("infoPath: App/Support/AutoFill-Info.plist"))
        let free = try String(contentsOf: root.appendingPathComponent("xtool-free.yml"), encoding: .utf8)
        XCTAssertTrue(free.contains("infoPath: App/Support/SecretSpace-Info.plist"))
    }
}

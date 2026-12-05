import Foundation
import XCTest
@testable import SecretSpaceCore

/// iOS moves an app's data folder when the app is updated: a certificate path
/// saved by the earlier install must still lead to the certificate.
final class CertificatePathTests: XCTestCase {
    var root: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("ss-ca-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root.appendingPathComponent("servers"), withIntermediateDirectories: true)
        try Data("cert".utf8).write(to: root.appendingPathComponent("servers/10.10.10.3.crt"))
        AccountServer.appRoot = root
    }

    override func tearDownWithError() throws {
        AccountServer.appRoot = nil
        try? FileManager.default.removeItem(at: root)
    }

    func testAPathFromAnEarlierInstallFindsTheCertificateInTodaysFolder() throws {
        let old = "/var/mobile/Containers/Data/Application/OLD-UUID/Library/Application Support/SecretSpace/servers/10.10.10.3.crt"
        let server = try AccountServer("https://10.10.10.3:59872", caFile: old)
        XCTAssertEqual(server.caFile, root.appendingPathComponent("servers/10.10.10.3.crt").path)
    }

    func testAPathThatStillExistsIsKept() throws {
        let here = root.appendingPathComponent("servers/10.10.10.3.crt").path
        XCTAssertEqual(try AccountServer("https://h", caFile: here).caFile, here)
    }

    func testNoCertificateAnywhereKeepsWhatWasStored() throws {
        let old = "/gone/servers/other-host.crt"
        XCTAssertEqual(try AccountServer("https://h", caFile: old).caFile, old)
        XCTAssertEqual(try AccountServer("https://h", caFile: "").caFile, "")
    }
}

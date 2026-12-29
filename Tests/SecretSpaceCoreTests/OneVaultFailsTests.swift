import Foundation
import XCTest
@testable import SecretSpaceCore

/// SEC-64: one vault that cannot be synced stopped every vault after it. Now
/// it is left alone and named, and the others are synced.
final class OneVaultFailsTests: XCTestCase {
    /// The lab server, with `fails` thrown for the requests it is given for.
    private final class Failing: AccountServer {
        var sent: [String] = []
        let fails: (String, String) -> Error?

        init(_ fails: @escaping (String, String) -> Error? = { _, _ in nil }) throws {
            self.fails = fails
            try super.init(Lab.url, caFile: Lab.ca)
        }

        override func request(_ method: String, _ path: String, _ body: JSON? = nil,
                              headers: [String: String] = [:],
                              signed: SignedBody? = nil) throws -> JSON {
            sent.append("\(method) \(path)")
            if let e = fails(method, path) { throw e }
            return try super.request(method, path, body, headers: headers, signed: signed)
        }
    }

    private func reader(_ tag: String) throws -> (open: OpenAccount, one: String, two: String) {
        try Lab.need()
        let open = try Lab.signIn("dave", tag: tag)
        let one = try open.createVault("One \(tag)"), two = try open.createVault("Two \(tag)")
        try Lab.sync(open)
        for id in [open.account.personalId, one, two] { try open.add(id, "New \(tag)", "me", "pw") }
        return (open, one, two)
    }

    private func onServer(_ tag: String, _ vault: String) -> Bool {
        Lab.sitesIn(Lab.pcVaults("dave")[vault]).contains("New \(tag)")
    }

    func testAKeyThatIsNotTrustedStopsItsVaultOnly() throws {
        let (open, one, two) = try reader("untrusted")
        // This phone holds a newer key than the server offers: a server that lies, or an old backup of it.
        let key = try open.account.vaultFile(one).vaultKey, record = open.account.vaultRecord(one)
        try open.account.holdNewerKey(one, 7)
        let server = try Failing()
        let report = try open.sync(server: server) { _, _ in nil }
        XCTAssertEqual(report.failed.map { $0.id }, [one])
        XCTAssertEqual(report.failed.first?.name, "One untrusted")
        XCTAssertTrue(report.failed.first?.reason.contains("older key") ?? false)
        XCTAssertEqual(server.sent.filter { $0.contains(one) }, [], "nothing of it is asked for or sent, no new key")
        XCTAssertTrue(onServer("untrusted", "Two untrusted"))
        XCTAssertTrue(onServer("untrusted", "Personal"))
        XCTAssertFalse(onServer("untrusted", "One untrusted"))
        XCTAssertTrue(server.sent.contains { $0.hasPrefix("PUT") && $0.contains(two) })

        // asked for by itself (signing in), it is still thrown
        let session = try AccountSync.loggedIn(open.account)
        defer { session.logout() }
        assertThrows(KeyNotTrusted.self) { try AccountSync.reconcileVaults(open.account, session) }

        // the reason gone: the next sync takes it along
        try open.account.holdKeyAgain(one, key, record)
        XCTAssertTrue(try Lab.sync(open).failed.isEmpty)
        XCTAssertTrue(onServer("untrusted", "One untrusted"))
    }

    func testAnErrorWithOneVaultsEntriesStopsThatVaultOnly() throws {
        let (open, one, two) = try reader("entries")
        let server = try Failing { m, p in m == "PUT" && p.hasSuffix(one) ? SyncError("The server is full.") : nil }
        let report = try open.sync(server: server) { _, _ in nil }
        XCTAssertEqual(report.failed.map { [$0.name, $0.reason] }, [["One entries", "The server is full."]])
        XCTAssertTrue(onServer("entries", "Two entries"))
        XCTAssertEqual(Set(sites(open.entries(one))), ["New entries"], "the phone's own copy keeps it")
        XCTAssertFalse(server.sent.contains { $0.contains(one) && $0.hasSuffix("/rotate") })
        XCTAssertTrue(server.sent.contains { $0.hasPrefix("PUT") && $0.contains(two) })
        try Lab.sync(open)
        XCTAssertTrue(onServer("entries", "One entries"))
    }

    func testNoServerAndNoLoginStillEndTheSync() throws {
        let (open, one, two) = try reader("ends")
        for error in [ServerUnreachable(Lab.url, "away"), LoginFailed("no")] as [SyncError] {
            let server = try Failing { m, p in m == "PUT" && p.contains("/vaults/") ? error : nil }
            assertThrows(type(of: error)) { try open.sync(server: server) { _, _ in nil } }
            XCTAssertEqual(server.sent.filter { $0.hasPrefix("PUT") && ($0.contains(one) || $0.contains(two)) }.count, 0,
                           "the first vault already ended it")
        }
    }
}

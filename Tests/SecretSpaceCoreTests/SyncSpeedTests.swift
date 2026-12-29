import Foundation
import XCTest
@testable import SecretSpaceCore

/// A faster sync (5.1.4, the PC's tests/test_sync_logins.py and
/// test_sync_speed.py), against the real server of tools/lab_server.py:
///
/// - one sync is one login: the session from the start of a sync is used for
///   every vault in it, a session that ends half-way is logged in again once,
///   and the sync ends with one logout and leaves no session open;
/// - a shared vault's member list is asked for once per sync, never kept from
///   one sync to the next;
/// - a vault in step on both sides is not downloaded: /v2/me (asked once per
///   sync) lists each vault's revision, and when that is the revision this
///   phone last agreed with the server, under the same key and members, and
///   the vault here is exactly the agreed state, the GET is skipped. Anything
///   else downloads, as before -- and the result is the same either way.
final class SyncSpeedTests: XCTestCase {
    /// The server as it is, every request kept as "METHOD path"; `before`
    /// runs ahead of each one; `hideListing` makes /v2/me's vaults unknown to
    /// VaultSync (every vault is downloaded, as before 5.1.4).
    final class Counting: AccountServer {
        var sent: [String] = []
        var before: ((String, String) -> Void)? = nil
        var hideListing = false

        init() throws { try super.init(Lab.url, caFile: Lab.ca) }

        override func request(_ method: String, _ path: String, _ body: JSON? = nil,
                              headers: [String: String] = [:],
                              signed: SignedBody? = nil) throws -> JSON {
            before?(method, path)
            sent.append("\(method) \(path)")
            return try super.request(method, path, body, headers: headers, signed: signed)
        }

        override func listed(_ vaultId: String) -> JSON? { hideListing ? nil : super.listed(vaultId) }

        func count(_ call: String) -> Int { sent.filter { $0 == call }.count }

        /// The vault downloads among the requests: GET /v2/vaults/<id>.
        var blobGets: [String] {
            sent.filter { $0.hasPrefix("GET /v2/vaults/") && $0.split(separator: "/").count == 4 }
                .map { String($0.dropFirst("GET /v2/vaults/".count)) }
        }
    }

    /// A phone of a new account (`who`, made on a PC that stays in the lab)
    /// with its personal vault, Team (shared with `who`b as an editor) and two
    /// more, each with an entry, synced twice: in step everywhere.
    private struct Four {
        let open: OpenAccount
        let folder: URL
        let password: String
        let partner: String
        let team: String
        var personal: String { open.account.personalId }
    }

    nonisolated(unsafe) private static var made = 0

    private func four(_ tag: String) throws -> Four {
        Self.made += 1
        let who = "spd\(tag)\(Self.made)"
        let partner = who + "b"
        let made = Lab.pc("new_account", ["who": who])
        Lab.pc("new_account", ["who": partner])
        let folder = tempDir("speed-\(who)")
        let store = AccountStore(folder, secrets: cheap)
        let signed = try AccountSync.signIn(store, Lab.url, Lab.ca, who, made["password"] as! String,
                                            made["secret_key_text"] as? String)
        let open = OpenAccount(signed.account)
        open.load()
        try open.add(open.account.personalId, "Mail", "me", "m41l")
        let team = try open.createVault("Team")
        try open.add(team, "Team router", "me", "r0uter")
        for name in ["Home", "Work"] {
            try open.add(try open.createVault(name), "\(name) router", "me", "pw-\(name)")
        }
        try Lab.sync(open)
        try open.share(team, try open.lookUp(partner), AccountStore.ROLE_EDITOR)
        Lab.pc("sync", ["who": partner])
        try Lab.sync(open)
        try Lab.sync(open)
        return Four(open: open, folder: folder, password: made["password"] as! String, partner: partner, team: team)
    }

    /// One press of Sync through `server`.
    @discardableResult
    private func fullSync(_ open: OpenAccount, _ server: AccountServer,
                          file: StaticString = #filePath, line: UInt = #line) throws -> OpenAccount.SyncReport {
        try open.sync(server: server) { _, result in
            XCTFail("no conflicts expected: \(result.conflicts)", file: file, line: line)
            return nil
        }
    }

    private func connections() -> Int { Lab.pc("connections")["connections"] as? Int ?? -1 }

    private func sessions() -> Set<String> { Set((Lab.pc("sessions")["sessions"] as? PyList)?.items.map { $0 as! String } ?? []) }

    // ===================================================================== one login per sync
    func testASyncOfFourVaultsLogsInOnceAndOutOnce() throws {
        try Lab.need()
        let f = try four("a")
        XCTAssertEqual(f.open.account.vaultIds().count, 4)
        let before = sessions()
        let spy = try Counting()
        try fullSync(f.open, spy)
        XCTAssertEqual(spy.count("GET /health"), 1, "\(spy.sent)")
        XCTAssertEqual(spy.count("POST /v2/login"), 1)
        XCTAssertEqual(spy.count("POST /v2/logout"), 1)
        XCTAssertTrue(sessions().subtracting(before).isEmpty, "nothing left open")
    }

    func testEachMemberListIsAskedForOncePerSync() throws {
        try Lab.need()
        let f = try four("m")
        let spy = try Counting()
        try fullSync(f.open, spy)
        let lists = spy.sent.filter { $0.hasPrefix("GET ") && $0.hasSuffix("/members") }
        XCTAssertEqual(spy.count("GET /v2/vaults/\(f.team)/members"), 1, "\(lists)")
        XCTAssertEqual(lists.count, Set(lists).count, "each at most once: \(lists)")
        // The next sync asks again: nothing is kept from one sync to the next.
        spy.sent.removeAll()
        try fullSync(f.open, spy)
        XCTAssertEqual(spy.count("GET /v2/vaults/\(f.team)/members"), 1)
    }

    func testASessionThatEndsHalfWayIsLoggedInAgain() throws {
        try Lab.need()
        let f = try four("r")
        // A change here, so the vault is downloaded and the ended session is met there.
        try f.open.add(f.personal, "Changed meanwhile", "me", "x")
        let spy = try Counting()
        var ended = false
        spy.before = { method, path in
            if !ended && method == "GET" && path == "/v2/vaults/\(f.personal)" {
                ended = true
                Lab.pc("end_sessions")
            }
        }
        try fullSync(f.open, spy)
        XCTAssertTrue(ended)
        XCTAssertEqual(spy.count("POST /v2/login"), 2, "\(spy.sent)")
        XCTAssertEqual(spy.count("POST /v2/logout"), 1)
        XCTAssertEqual(sessions(), [])
        XCTAssertNotNil(Entries.accountsOf(try f.open.account.vaultFile(nil).load()).first {
            Py.eq($0["site"], "Changed meanwhile")
        })
    }

    func testALoginThatIsRefusedAgainIsNotTriedAThirdTime() throws {
        try Lab.need()
        let f = try four("x")
        try f.open.add(f.personal, "Changed meanwhile", "me", "x")
        let spy = try Counting()
        let kept = f.open.account.loginKey
        spy.before = { method, path in
            if method == "GET" && path == "/v2/vaults/\(f.personal)" && f.open.account.loginKey == kept {
                Lab.pc("end_sessions")
                f.open.account.loginKey = Data(repeating: 1, count: 32)
            }
        }
        defer { f.open.account.loginKey = kept }
        _ = assertThrows(LoginFailed.self) { try self.fullSync(f.open, spy) }
        XCTAssertEqual(spy.count("POST /v2/login"), 2, "\(spy.sent)")
    }

    func testAChangeToAVaultsMembersDropsTheListKept() throws {
        try Lab.need()
        let f = try four("d")
        let spy = try Counting()
        let session = try AccountSync.loggedIn(f.open.account, spy)
        do {
            defer { session.logout() }
            let first = try session.membersOnce(f.team)
            XCTAssertEqual(try session.membersOnce(f.team).dumps(), first.dumps())
            XCTAssertEqual(spy.count("GET /v2/vaults/\(f.team)/members"), 1)
            _ = try session.vaultLog(f.team)                   // a GET changes nothing
            _ = try session.putVault(f.team, try f.open.account.vaultFile(f.team).encryptForServer(
                try f.open.account.vaultFile(f.team).load()), try session.getVault(f.team).revision)
            _ = try session.membersOnce(f.team)                // a new blob is not a change of members
            XCTAssertEqual(spy.count("GET /v2/vaults/\(f.team)/members"), 1)
            try session.putMember(f.team, f.partner, AccountStore.ROLE_READER)
            _ = try session.membersOnce(f.team)
            XCTAssertEqual(spy.count("GET /v2/vaults/\(f.team)/members"), 2)
        }
        XCTAssertTrue(session.membersKept.isEmpty)
    }

    func testTheMembershipCheckAtUnlockAlwaysAsksTheServer() throws {
        try Lab.need()
        let f = try four("u")
        let spy = try Counting()
        try AccountSync.checkMembership(f.open.account, spy)
        try AccountSync.checkMembership(f.open.account, spy)
        XCTAssertEqual(spy.count("GET /v2/me"), 2)
        XCTAssertEqual(spy.count("POST /v2/logout"), 2)
    }

    // ===================================================================== unchanged vaults are not downloaded
    func testASyncWithNothingChangedDownloadsNoVault() throws {
        try Lab.need()
        let f = try four("n")
        let spy = try Counting()
        let opened = connections()
        try fullSync(f.open, spy)
        let connected = connections() - opened
        XCTAssertEqual(spy.blobGets, [], "\(spy.sent)")
        XCTAssertEqual(spy.count("GET /v2/me"), 1)              // asked once, as before
        let skipping = spy.sent.count
        // The same sync with every vault downloaded (as before 5.1.4).
        let all = try Counting()
        all.hideListing = true
        try fullSync(f.open, all)
        XCTAssertEqual(Set(all.blobGets), Set(f.open.account.vaultIds()))
        print("SYNC-SPEED requests for a sync with nothing changed, 4 vaults: \(skipping) with the skip " +
              "(\(connected) TCP connections), " +
              "\(all.sent.count) with every vault downloaded: \(spy.sent)")
    }

    func testAVaultMovedOnBySomeoneElseIsDownloaded() throws {
        try Lab.need()
        let f = try four("o")
        Lab.pc("add", ["who": f.partner, "name": "Team", "site": "Partner's printer", "password": "pr1nt"])
        let spy = try Counting()
        try fullSync(f.open, spy)
        XCTAssertEqual(spy.blobGets, [f.team], "\(spy.sent)")
        f.open.load()
        XCTAssertTrue(sites(Entries.accountsOf(try f.open.account.vaultFile(f.team).load())).contains("Partner's printer"))
    }

    func testAVaultChangedHereIsDownloaded() throws {
        try Lab.need()
        let f = try four("h")
        try f.open.add(f.personal, "New here", "me", "x")
        let spy = try Counting()
        try fullSync(f.open, spy)
        XCTAssertEqual(spy.blobGets, [f.personal], "\(spy.sent)")
        XCTAssertEqual(spy.count("PUT /v2/vaults/\(f.personal)"), 1)
    }

    /// Key generation, members or revision not as this phone knows them: download, whatever the reason.
    func testAVaultWhoseListingDiffersIsDownloaded() throws {
        try Lab.need()
        let f = try four("l")
        for field in ["key_generation", "members", "revision"] {
            let spy = try Counting()
            let session = try AccountSync.loggedIn(f.open.account, spy)
            defer { session.logout() }
            try AccountSync.reconcileVaults(f.open.account, session)
            let there = session.listedKept[f.team]!
            session.listedKept[f.team] = there.with((field, .int(Int64((there.int(field) ?? 0) + 1))))
            spy.sent.removeAll()
            let one = try VaultSync(f.open.account, session, f.team)
            try one.prepare(try one.file.load())
            XCTAssertEqual(spy.blobGets, [f.team], field)
            XCTAssertFalse(one.skipped, field)
            // ... and the others, listed as they are, are not.
            spy.sent.removeAll()
            let two = try VaultSync(f.open.account, session, f.personal)
            try two.prepare(try two.file.load())
            XCTAssertEqual(spy.blobGets, [], field)
            XCTAssertTrue(two.skipped, field)
        }
    }

    /// No /v2/me in this session (Change key from the Members screen, one vault's sync): download as before.
    func testWithoutAListingTheVaultIsDownloaded() throws {
        try Lab.need()
        let f = try four("w")
        let spy = try Counting()
        let session = try AccountSync.loggedIn(f.open.account, spy)
        defer { session.logout() }
        let one = try VaultSync(f.open.account, session, f.personal)
        try one.prepare(try one.file.load())
        XCTAssertEqual(spy.blobGets, [f.personal])
        XCTAssertFalse(one.skipped)
    }

    func testAnythingSentAboutAVaultDropsItsListing() throws {
        try Lab.need()
        let f = try four("s")
        let spy = try Counting()
        let session = try AccountSync.loggedIn(f.open.account, spy)
        do {
            defer { session.logout() }
            _ = try session.me()
            XCTAssertNotNil(session.listed(f.team))
            try session.putMember(f.team, f.partner, AccountStore.ROLE_READER)
            XCTAssertNil(session.listed(f.team))
            XCTAssertNotNil(session.listed(f.personal))
        }
        XCTAssertTrue(session.listedKept.isEmpty)
    }

    /// A base agreed with another server, or one whose origin carries more (as
    /// the PC marks a base its account conversion rewrote), is not trusted.
    func testABaseFromAnotherServerOrAConversionIsNotTrusted() throws {
        try Lab.need()
        let f = try four("c")
        let file = try f.open.account.vaultFile(f.personal)
        let base = file.loadBase()!
        let origin = base.remove(Disk.BASE_ORIGIN_KEY) as! Obj
        let converted = origin.copy()
        converted["converted"] = true
        let elsewhere = origin.copy()
        elsewhere["url"] = "https://127.0.0.2:1"
        for changed in [converted, elsewhere] {
            try file.saveBase(base, changed)
            let spy = try Counting()
            try fullSync(f.open, spy)
            XCTAssertTrue(spy.blobGets.contains(f.personal), "\(changed): \(spy.sent)")
        }
    }

    /// The seal logic runs for a skipped vault too: when this account owes a
    /// seal, the vault is downloaded and the seal pushed, as before.
    func testASealOwedStillGetsMade() throws {
        try Lab.need()
        guard AccountCrypto.pqAvailable else { throw XCTSkip("no ML-DSA before iOS 26") }
        let f = try four("p")
        XCTAssertTrue(f.open.account.pqReady)
        let file = try f.open.account.vaultFile(f.personal)
        // This phone's own lines, unsealed here and in the agreed base (as an app that sealed nothing).
        let data = try file.load()
        XCTAssertFalse(Changelog.sealsOf(data).isEmpty)
        data.remove(Changelog.SEALS_KEY)
        try file.save(data)
        let base = file.loadBase()!
        let origin = base.remove(Disk.BASE_ORIGIN_KEY) as! Obj
        base.remove(Changelog.SEALS_KEY)
        try file.saveBase(base, origin)
        f.open.load()
        let spy = try Counting()
        let session = try AccountSync.loggedIn(f.open.account, spy)
        defer { session.logout() }
        try AccountSync.reconcileVaults(f.open.account, session)
        let one = try VaultSync(f.open.account, session, f.personal)
        let local = try one.file.load()
        try one.prepare(local)
        XCTAssertTrue(one.hasWork())
        XCTAssertFalse(one.skipped)
        XCTAssertEqual(spy.blobGets, [f.personal])
        try one.commit(local)
        XCTAssertFalse(Changelog.sealsOf(try file.load()).isEmpty, "the seal was made")
    }

    /// What a sync leaves behind: each vault's entries, log and seals here, and its revision there.
    private func snapshot(_ account: Account) throws -> [String: String] {
        let session = try AccountSync.loggedIn(account)
        defer { session.logout() }
        var revisions: [String: Int] = [:]
        for v in try session.me()["vaults"]?.arrayValue ?? [] { revisions[v.text("id") ?? ""] = v.int("revision") }
        var out: [String: String] = [:]
        for id in account.vaultIds() {
            let data = try account.vaultFile(id).load()
            let entries = Entries.accountsOf(data).sorted { Py.text($0, "id") < Py.text($1, "id") }
            out[id] = [Py.dumps(PyList(entries.map { $0 as Any? }), sortKeys: true),
                       Changelog.linesOf(data).map { $0["id"] as! String }.sorted().joined(separator: ","),
                       "\(Changelog.sealsOf(data).count)", "\(revisions[id] ?? -1)"].joined(separator: "\n")
        }
        return out
    }

    private func copyFolder(_ from: URL, _ to: URL) throws {
        if FileManager.default.fileExists(atPath: to.path) { try FileManager.default.removeItem(at: to) }
        try FileManager.default.copyItem(at: from, to: to)
    }

    /// The same start -- one vault changed here, one there, two untouched --
    /// synced with the skip and without it: the same end, here and there.
    func testSkippingEndsWhereAFullDownloadEnds() throws {
        try Lab.need()
        let f = try four("e")
        Lab.pc("add", ["who": f.partner, "name": "Team", "site": "From the partner", "password": "p"])
        try f.open.add(f.personal, "From the phone", "me", "x")

        let store = URL(fileURLWithPath: Lab.file!).deletingLastPathComponent().appendingPathComponent("store")
        let saved = tempDir("speed-saved")
        try copyFolder(f.folder, saved.appendingPathComponent("phone"))
        try copyFolder(store, saved.appendingPathComponent("store"))
        defer { try? FileManager.default.removeItem(at: saved) }

        let spy = try Counting()
        try fullSync(f.open, spy)
        XCTAssertEqual(Set(spy.blobGets), [f.team, f.personal], "\(spy.sent)")
        let withSkip = try snapshot(f.open.account)

        try copyFolder(saved.appendingPathComponent("phone"), f.folder)
        try copyFolder(saved.appendingPathComponent("store"), store)
        let again = OpenAccount(try AccountStore(f.folder, secrets: cheap).unlock(f.open.account.username, f.password))
        again.load()
        let all = try Counting()
        all.hideListing = true
        try fullSync(again, all)
        XCTAssertEqual(Set(all.blobGets), Set(again.account.vaultIds()))
        let without = try snapshot(again.account)
        XCTAssertEqual(withSkip.keys.sorted(), without.keys.sorted())
        for (id, state) in withSkip { XCTAssertEqual(state, without[id], id) }
    }
}

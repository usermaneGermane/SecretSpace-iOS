import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// What the app does with an open account: edits, readers, moves, the archive, and Sync.
final class OpenAccountTests: XCTestCase {
    private func local() throws -> OpenAccount { try localAccount().1 }

    func testEveryChangeIsWrittenAndSigned() throws {
        let open = try local()
        let p = open.account.personalId
        let bank = try open.add(p, "Bank", "me", "pw-1", url: "https://bank.example")
        let id = bank["id"] as! String
        try open.add(p, "Mail", "me", "m")
        XCTAssertTrue(try open.edit(p, id, ["password": "pw-2"]))
        XCTAssertFalse(try open.edit(p, id, ["password": "pw-2"]))     // nothing changed
        try open.archive(p, id)
        XCTAssertEqual(sites(open.entries(p)), ["Mail"])
        XCTAssertEqual(sites(open.entries(p, archived: true)), ["Bank"])
        try open.restore(p, id)

        // what is on disk is what is shown, and every line checks out
        let again = OpenAccount(open.account)
        again.load()
        assertPy(again.data[p], open.data[p])
        let lines = Changelog.linesOf(again.data[p])
        XCTAssertEqual(lines.map { $0["action"] as! String }, ["added", "added", "edited", "archived", "restored"])
        let key = try ac.signingKeyOf(open.account.keyset)
        let hex = try open.account.vaultFile(p).hex
        XCTAssertTrue(lines.allSatisfy { Changelog.check($0, hex, key) == Changelog.OK })
        XCTAssertEqual((open.find(p, id)!["history"] as! PyList).objs.first!["password"] as? String, "pw-1")

        try open.purge(p, id)
        XCTAssertNil(open.find(p, id))
    }

    func testSearchAndOrderAsOnThePc() throws {
        let open = try local()
        let p = open.account.personalId
        try open.change(p) { d in
            let list = Entries.accountList(d)
            list.append(Obj([("id", "1"), ("site", "b"), ("username", "x"), ("password", ""), ("updated_at", "2026-01-02T00:00:00Z")]))
            list.append(Obj([("id", "2"), ("site", "A"), ("username", "x"), ("password", ""), ("updated_at", "2026-01-02T00:00:00Z")]))
            list.append(Obj([("id", "3"), ("site", "c"), ("username", "x"), ("password", ""), ("url", "https://shop")]))
            list.append(Obj([("id", "4"), ("site", "d"), ("username", "x"), ("password", ""), ("updated_at", "2026-01-03T00:00:00Z")]))
        }
        XCTAssertEqual(sites(open.entries(p)), ["d", "A", "b", "c"])                    // newest first, undated last
        XCTAssertEqual(sites(open.entries(p, order: "modified_asc")), ["A", "b", "d", "c"])
        XCTAssertEqual(sites(open.entries(p, order: "name_asc")), ["A", "b", "c", "d"])
        XCTAssertEqual(sites(open.entries(p, order: "name_desc")), ["d", "c", "b", "A"])
        XCTAssertEqual(sites(open.entries(p, query: "SHOP")), ["c"])
        try open.change(p) { d in Entries.accountsOf(d)[0]["notes"] = "shop list" }
        XCTAssertEqual(sites(open.entries(p, query: "SHOP")), ["c"], "notes are not searched, as on the PC")
    }

    func testAReadersVaultAndANewerAppsAreNotChanged() throws {
        let open = try local()
        let team = try open.account.createVault("Team").hex
        open.load()
        try open.account.markVault(team, ("role", .string(AccountStore.ROLE_READER)))
        let before = try open.account.vaultFile(team).path.readString()
        let e = assertThrows(ReadOnlyVault.self) { try open.add(team, "x", "y", "z") }
        XCTAssertTrue(e?.message.contains("reading only") ?? false)
        XCTAssertEqual(try open.account.vaultFile(team).path.readString(), before)

        let p = open.account.personalId
        try open.change(p) { $0["needs_app"] = Obj([("level", 9), ("ios", "2.0")]) }
        open.load()
        XCTAssertFalse(open.account.canWrite(p))
        XCTAssertEqual(open.vaults().first { $0.personal }!.newerAppText, "SecretSpace 2.0 or newer")
        assertThrows(ReadOnlyVault.self) { try open.add(p, "x", "y", "z") }
    }

    func testAnEntryMovesAndTheOriginalGoesOnceTheCopyIsThere() throws {
        let open = try local()
        let p = open.account.personalId
        let team = try open.account.createVault("Team").hex
        open.load()
        let bank = try open.add(p, "Bank", "me", "pw")
        let copy = try XCTUnwrap(try open.move(p, bank["id"] as! String, team))
        XCTAssertEqual(sites(open.entries(team)), ["Bank"])
        XCTAssertEqual(open.entries(team).first!["id"] as? String, copy["id"] as? String)
        XCTAssertTrue(open.entries(p).isEmpty && open.entries(p, archived: true).isEmpty, "no server: gone at once")
        XCTAssertEqual(Changelog.linesOf(open.data[p]).last!["action"] as? String, "moved")
    }

    func testOldArchivedEntriesGoWhenTheVaultSaysSo() throws {
        let open = try local()
        let p = open.account.personalId
        try open.change(p) { d in
            let list = Entries.accountList(d)
            list.append(Obj([("id", "old"), ("site", "Old"), ("username", ""), ("password", ""), ("archived_at", "2026-01-01T00:00:00Z")]))
            list.append(Obj([("id", "new"), ("site", "New"), ("username", ""), ("password", ""), ("archived_at", "2026-03-01T00:00:00Z")]))
            list.append(Obj([("id", "odd"), ("site", "Odd"), ("username", ""), ("password", ""), ("archived_at", "long ago")]))
        }
        let when = Date(timeIntervalSince1970: UTC.parse("2026-03-15T00:00:00Z")!)
        XCTAssertEqual(try open.autoPurge(now: when), 0)       // off by default
        try open.setPurgeDays(p, 30)
        XCTAssertEqual(open.purgeDays(p), 30)
        XCTAssertEqual(try open.autoPurge(now: when), 1)
        XCTAssertEqual(sites(open.entries(p, archived: true)).sorted(), ["New", "Odd"])
    }

    // ------------------------------------------------------------------ with the lab server
    func testSyncAsksAboutAConflictAndThePcAgrees() throws {
        try Lab.need()
        let open = try Lab.signIn("erin", tag: "erin-phone", secrets: cheap)
        let p = open.account.personalId
        let bank = open.entries(p).first { Py.eq($0["site"], "Bank") }!
        let id = bank["id"] as! String
        try open.edit(p, id, ["password": "from-the-phone"])
        try open.add(p, "New on the phone", "me", "n")
        Lab.pc("edit", Obj([("who", "erin"), ("site", "Bank"), ("fields", Obj([("password", "from-the-pc")]))]))

        var asked: Merge.Result? = nil
        let report = try open.sync { name, result in
            XCTAssertEqual(name, "Personal")
            asked = result
            return Dictionary(uniqueKeysWithValues: result.conflicts.map { ($0.id, Merge.KEEP_REMOTE) })
        }
        XCTAssertEqual(asked?.conflicts.count, 1)
        XCTAssertEqual(open.find(p, id)!["password"] as? String, "from-the-pc")
        XCTAssertEqual(report.changes.count, 1)
        XCTAssertTrue(report.changes.first?.hasPrefix("Personal: ") ?? false)
        let onPc = (Lab.pc("sync", ["who": "erin"])["vaults"] as! Obj)["Personal"] as! Obj
        let pcBank = Entries.accountsOf(onPc["data"] as! Obj).first { Py.eq($0["site"], "Bank") }!
        XCTAssertEqual(pcBank["password"] as? String, "from-the-pc")
        XCTAssertTrue((pcBank["history"] as! PyList).objs.contains { Py.eq($0["password"], "from-the-phone") },
                      "the phone's version is kept as an earlier one")
        XCTAssertTrue(Entries.accountsOf(onPc["data"] as! Obj).contains { Py.eq($0["site"], "New on the phone") })

        // left for later: nothing is written, the next Sync asks again
        Lab.pc("edit", Obj([("who", "erin"), ("site", "Bank"), ("fields", Obj([("password", "pc-again")]))]))
        try open.edit(p, id, ["password": "phone-again"])
        let later = try open.sync { _, _ in nil }
        XCTAssertEqual(later.leftForLater, ["Personal"])
        XCTAssertEqual(open.find(p, id)!["password"] as? String, "phone-again")
        let third = try open.sync { _, r in Dictionary(uniqueKeysWithValues: r.conflicts.map { ($0.id, Merge.KEEP_LOCAL) }) }
        XCTAssertTrue(third.leftForLater.isEmpty)
        XCTAssertEqual(open.find(p, id)!["password"] as? String, "phone-again")
    }
}

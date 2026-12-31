import Foundation
import XCTest
@testable import SecretSpaceCore

/// 6.0.1, rule one: no change of the user's is ever lost, whatever a sync is doing at that moment. The server of these
/// tests stops at each step and lets the user save something there.
final class LostEditTests: XCTestCase {
    private func start() throws -> (AccountStore, OpenAccount, EvilServer) {
        let (store, open) = try localAccount()
        return (store, open, try EvilServer(open))
    }

    @discardableResult
    private func sync(_ open: OpenAccount, _ server: EvilServer) throws -> OpenAccount.SyncReport {
        try open.sync(server: server) { _, result in XCTFail("asked about \(result.conflicts.count)"); return nil }
    }

    /// `work`, once, at the first `method` on a path ending in `end`.
    private func once(_ server: EvilServer, after: Bool = false, _ method: String, _ end: String, _ work: @escaping () throws -> Void) {
        var done = false
        let hook: (String, String) throws -> Void = { m, p in
            if done || m != method || !p.hasSuffix(end) { return }
            done = true
            try work()
        }
        if after { server.after = hook } else { server.before = hook }
    }

    private func onDisk(_ store: AccountStore, _ id: String) throws -> [String] {
        let again = OpenAccount(try store.unlock("dana", "pw"))
        XCTAssertEqual(again.load(), [], "every vault can be read")
        return sites(Entries.accountsOf(again.data[id] ?? Obj())).sorted()
    }

    private func here(_ open: OpenAccount, _ id: String) -> [String] { sites(Entries.accountsOf(open.data[id] ?? Obj())).sorted() }

    /// Something saved here, something new on the server, so that the next sync downloads, merges and pushes.
    private func bothSides(_ open: OpenAccount, _ server: EvilServer) throws -> String {
        let id = open.account.personalId
        try open.add(id, "Old", "me", "1")
        try sync(open, server)
        try open.add(id, "Mine", "me", "2")
        try server.elsewhere(id) { Entries.addAccount($0, "Theirs", "me", "3") }
        return id
    }

    func testAnEntrySavedWhileTheVaultIsDownloaded() throws {
        for after in [false, true] {
            let (store, open, server) = try start()
            let id = try bothSides(open, server)
            once(server, after: after, "GET", "/v2/vaults/\(id)") { try open.add(id, "Meanwhile", "me", "4") }
            try sync(open, server)
            let all = ["Meanwhile", "Mine", "Old", "Theirs"]
            XCTAssertEqual(here(open, id), all, "after: \(after)")
            XCTAssertEqual(try onDisk(store, id), all, "after: \(after)")
            try sync(open, server)
            XCTAssertEqual(sites(Entries.accountsOf(try server.holds(id))).sorted(), all)
        }
    }

    func testAnEntrySavedWhileTheVaultIsSent() throws {
        for after in [false, true] {
            let (store, open, server) = try start()
            let id = try bothSides(open, server)
            once(server, after: after, "PUT", "/v2/vaults/\(id)") { try open.add(id, "Meanwhile", "me", "4") }
            try sync(open, server)
            let all = ["Meanwhile", "Mine", "Old", "Theirs"]
            XCTAssertEqual(here(open, id), all, "after: \(after)")
            XCTAssertEqual(try onDisk(store, id), all, "after: \(after)")
            try sync(open, server)
            XCTAssertEqual(sites(Entries.accountsOf(try server.holds(id))).sorted(), all, "the next sync brings it")
        }
    }

    /// Archive, delete and an edit of an entry the sync has in hand, not only new ones.
    func testEveryKindOfChangeWhileTheVaultIsDownloaded() throws {
        let (_, open, server) = try start()
        let id = open.account.personalId
        for name in ["Edited", "Archived", "Deleted"] { try open.add(id, name, "me", "1") }
        try sync(open, server)
        func entry(_ name: String) -> Obj { Entries.accountsOf(open.data[id]!).first { Py.text($0, "site") == name }! }
        try open.archive(id, Py.text(entry("Deleted"), "id"))
        try sync(open, server)
        try server.elsewhere(id) { Entries.addAccount($0, "Theirs", "me", "3") }
        once(server, after: true, "GET", "/v2/vaults/\(id)") {
            try open.edit(id, Py.text(entry("Edited"), "id"), ["password": "new"])
            try open.archive(id, Py.text(entry("Archived"), "id"))
            try open.purge(id, Py.text(entry("Deleted"), "id"))
        }
        try sync(open, server)
        for data in [open.data[id]!, try server.holds(id)] {
            let all = Entries.accountsOf(data)
            XCTAssertEqual(sites(all).sorted(), ["Archived", "Edited", "Theirs"])
            XCTAssertEqual(all.first { Py.text($0, "site") == "Edited" }.map { Py.text($0, "password") }, "new")
            XCTAssertTrue(Entries.isArchived(all.first { Py.text($0, "site") == "Archived" }!))
        }
    }

    /// The question is up, and the vault is changed elsewhere in it: asked once, answered once, nothing lost.
    func testAnEntrySavedWhileTheQuestionWaits() throws {
        let (store, open, server) = try start()
        let id = open.account.personalId
        let entry = Py.text(try open.add(id, "Both", "me", "1"), "id")
        try sync(open, server)
        try open.edit(id, entry, ["password": "here"])
        try server.elsewhere(id) { try Entries.updateEntry(Entries.findEntry($0, entry)!, ["password": "there"]) }
        var asked = 0
        try open.sync(server: server) { _, result in
            asked += 1
            if asked == 1 { try open.add(id, "Meanwhile", "me", "4") }
            return Dictionary(uniqueKeysWithValues: result.conflicts.map { ($0.id, Merge.KEEP_LOCAL) })
        }
        XCTAssertEqual(asked, 1)
        XCTAssertEqual(here(open, id), ["Both", "Meanwhile"])
        XCTAssertEqual(try onDisk(store, id), ["Both", "Meanwhile"])
        XCTAssertEqual(Py.text(open.find(id, entry), "password"), "here")
        XCTAssertEqual(sites(Entries.accountsOf(try server.holds(id))).sorted(), ["Both", "Meanwhile"])
    }

    /// The very entry in question is changed once more: the answer was about another version, so it is asked again.
    func testAnotherVersionOfTheEntryIsAskedAboutAgain() throws {
        let (_, open, server) = try start()
        let id = open.account.personalId
        let entry = Py.text(try open.add(id, "Both", "me", "1"), "id")
        try sync(open, server)
        try open.edit(id, entry, ["password": "here"])
        try server.elsewhere(id) { try Entries.updateEntry(Entries.findEntry($0, entry)!, ["password": "there"]) }
        var seen: [String] = []
        try open.sync(server: server) { _, result in
            seen.append(Py.text(result.conflicts[0].local, "password"))
            if seen.count == 1 { try open.edit(id, entry, ["password": "here, later"]) }
            return [entry: Merge.KEEP_LOCAL]
        }
        XCTAssertEqual(seen, ["here", "here, later"])
        XCTAssertEqual(Py.text(open.find(id, entry), "password"), "here, later")
    }

    /// A vault gets its new key at a sync (owner decision U), and an entry is saved at each step of it.
    func testAnEntrySavedWhileTheVaultGetsANewKey() throws {
        for (after, method, end) in [(true, "GET", "/members"), (false, "POST", "/rotate"), (true, "POST", "/rotate")] {
            let (store, open, server) = try start()
            let id = try open.createVault("Team")
            try open.add(id, "Router", "me", "1")
            try sync(open, server)
            server.vaults[id]!.members = [("dana", "owner", "classic")]
            once(server, after: after, method, "/v2/vaults/\(id)\(end)") { try open.add(id, "Meanwhile", "me", "4") }
            XCTAssertEqual(try sync(open, server).upgraded, ["Team"])
            XCTAssertEqual(server.vaults[id]!.generation, 1)
            XCTAssertEqual(here(open, id), ["Meanwhile", "Router"], "\(method) \(end) \(after)")
            XCTAssertEqual(try onDisk(store, id), ["Meanwhile", "Router"], "\(method) \(end) \(after)")
            server.after = nil
            server.before = nil
            try sync(open, server)
            XCTAssertEqual(sites(Entries.accountsOf(try server.holds(id))).sorted(), ["Meanwhile", "Router"])
        }
    }

    /// A vault renamed once more while its first new name is on the way.
    func testANameGivenWhileTheOldOneIsSent() throws {
        let (_, open, server) = try start()
        let id = try open.createVault("One")
        try sync(open, server)
        try open.renameVault(id, "Two")
        once(server, "PUT", "/v2/vaults/\(id)/name") { try open.renameVault(id, "Three") }
        try sync(open, server)
        XCTAssertEqual(try open.account.vaultFile(id).name, "Three")
        XCTAssertTrue(open.account.vaultRecord(id).flag("rename_pending"), "the server hears of it at the next sync")
    }

    /// Another device changed the vault, and the entry whose form is open here with it: Save goes into that entry.
    func testAFormOpenedBeforeASyncSavesIntoItsEntry() throws {
        let (_, open, server) = try start()
        let id = open.account.personalId
        let first = Py.text(try open.add(id, "First", "me", "1"), "id")
        try open.add(id, "Second", "me", "2")
        try sync(open, server)
        try server.elsewhere(id) { data in
            try Entries.updateEntry(Entries.findEntry(data, first)!, ["notes": "from the PC"])
            Entries.addAccount(data, "A new one", "me", "3")
        }
        try sync(open, server)
        try open.edit(id, first, ["password": "typed"])
        XCTAssertEqual(Py.text(open.find(id, first), "password"), "typed")
        XCTAssertEqual(Py.text(open.find(id, first), "notes"), "from the PC")
        XCTAssertEqual(here(open, id), ["A new one", "First", "Second"])
    }

    /// iOS may end the app between any two writes. The one that hurt: the vault's key changed, its file not yet.
    func testAKeyChangeCutOffHalfWayLeavesAVaultThatOpens() throws {
        let (store, open, _) = try start()
        let id = try open.createVault("Team")
        try open.add(id, "Router", "me", "1")
        let account = open.account
        account.store.writeFile = { url, text in
            try Disk.writeText(url, text)
            throw IOError("the app was ended here")
        }
        let wrapped = try account.wrapForSelf(AccountCrypto.newVaultKey(), try id.fromHex())
        XCTAssertThrowsError(try account.rekeyVault(id, wrapped, 1))
        XCTAssertEqual(try onDisk(store, id), ["Router"])
    }

    /// An account object left from before a lock (a sync still at work with it) writes last: what the new one wrote stays.
    func testAnAccountLeftFromBeforeALockWritesNothingAway() throws {
        let (store, open, _) = try start()
        let old = open.account
        let new = try store.unlock("dana", "pw")
        try new.setInfo("sync_after_change", .bool(false))
        let id = try new.createVault("Team").hex
        try new.renameVault(id, "Crew")
        try old.setInfo("sync_on_unlock", .bool(true))
        for account in [old, new, try store.unlock("dana", "pw")] {
            XCTAssertEqual(account.info["sync_after_change"], .bool(false))
            XCTAssertEqual(account.info["sync_on_unlock"], .bool(true))
            XCTAssertEqual(try account.vaultFile(id).name, "Crew")
        }
    }

    /// Two threads for real: one saves an entry after the other, one syncs all the time.
    func testSavingAndSyncingAtTheSameTime() throws {
        let (store, open, server) = try start()
        let id = open.account.personalId
        try sync(open, server)
        let ended = DispatchSemaphore(value: 0)
        let lock = NSLock()
        nonisolated(unsafe) var saving = true
        nonisolated(unsafe) let phone = open, there = server
        Thread.detachNewThread {
            while lock.withLock({ saving }) { _ = try? phone.sync(server: there) { _, _ in nil } }
            ended.signal()
        }
        let names = (0..<60).map { String(format: "%03d", $0) }
        for name in names { try open.add(id, name, "me", "1") }
        lock.withLock { saving = false }
        XCTAssertEqual(ended.wait(timeout: .now() + 60), .success)
        XCTAssertEqual(here(open, id), names)
        XCTAssertEqual(try onDisk(store, id), names)
        try sync(open, server)
        XCTAssertEqual(sites(Entries.accountsOf(try server.holds(id))).sorted(), names)
    }
}

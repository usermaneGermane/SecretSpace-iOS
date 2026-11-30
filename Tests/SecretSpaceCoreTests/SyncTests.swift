import Foundation
import XCTest
@testable import SecretSpaceCore

/// The phone and carol's PC take turns on one account through a real
/// server (tools/lab_server.py): each change made on one side arrives on the
/// other, a conflict is settled here and the PC agrees, and a vault shared
/// by bob takes an edit from the phone, signed so bob can check it.
final class SyncTests: XCTestCase {
    private func entries(_ data: Obj) -> [String: Obj] {
        var out: [String: Obj] = [:]
        for e in Entries.accountsOf(data) { out[e["site"] as! String] = e }
        return out
    }

    /// What the app does on Save: change, note who did, write.
    private func edit(_ account: Account, _ vaultId: String?, _ change: (Obj) throws -> Void) throws {
        let file = try account.vaultFile(vaultId)
        let data = try file.load()
        let before = Py.deepCopyObj(data)
        try change(data)
        try Changelog.record(data, before, account.username, account.keyset, file.hex, file.fmt)
        try file.save(data)
    }

    @discardableResult
    private func sync(_ account: Account, _ vaultId: String?, _ choices: [String: String]? = nil,
                      expectConflicts: Int = 0, line: UInt = #line) throws -> Merge.Result {
        let session = try VaultSync(account, nil, vaultId)
        defer { session.close() }
        let result = try session.prepare(try session.file.load())
        XCTAssertEqual(result.conflicts.count, expectConflicts, "conflicts: \(result.conflicts)", line: line)
        if session.hasWork() { try session.commit(try session.file.load(), choices) }
        return result
    }

    private func pcVault(_ reply: Obj, _ name: String) -> Obj { (reply["vaults"] as! Obj)[name] as! Obj }

    func testThePhoneAndThePcTakeTurns() throws {
        try Lab.need()
        let carol = Lab.person("carol")
        let home = tempDir("carol-phone")
        let store = AccountStore(home, secrets: cheap)
        let phone = try AccountSync.signIn(store, Lab.url, Lab.ca, "carol", carol["password"]!, carol["secret_key_text"]!).account
        let family = try phone.vaultIds().first { try phone.vaultFile($0).name == "Family" }!
        XCTAssertEqual(phone.vaultRole(family), AccountStore.ROLE_EDITOR)

        // 1. Changes made on the phone reach the PC, with who made them.
        try edit(phone, nil) { data in
            let e = entries(data)
            try Entries.updateEntry(e["Bank"]!, ["password": "bank-from-phone"])
            Entries.addAccount(data, "Phone entry", "me", "ph0ne")
            Entries.archiveAccount(data, e["Shop"]!["id"] as! String)
        }
        let pushed = try sync(phone, nil)
        XCTAssertTrue(pushed.needsPush)
        var onPc = pcVault(Lab.pc("carol_sync"), "Personal")
        var pcEntries = entries(onPc["data"] as! Obj)
        XCTAssertEqual(pcEntries["Bank"]!["password"] as? String, "bank-from-phone")
        XCTAssertEqual(pcEntries["Bank"]!["updated_by"] as? String, "carol")
        let revisions = (pcEntries["Bank"]!["history"] as! PyList).objs
        XCTAssertTrue(revisions.contains { Py.eq($0["password"], "bank-0") && Py.eq($0["by"], "carol") }, "\(revisions)")
        XCTAssertNotNil(pcEntries["Phone entry"])
        XCTAssertTrue(Entries.isArchived(pcEntries["Shop"]!))
        let log = (onPc["log"] as! PyList).items
        XCTAssertFalse(log.isEmpty)
        XCTAssertTrue(log.allSatisfy { Py.eq($0, Changelog.OK) }, "the PC checks every line's signature")

        // 2. The PC changes Mail and Bank; the phone changes Bank too: one conflict, Mail just arrives.
        Lab.pc("carol_edit")
        try edit(phone, nil) { data in try Entries.updateEntry(entries(data)["Bank"]!, ["password": "bank-phone-2"]) }
        let both = try sync(phone, nil, nil, expectConflicts: 1)
        XCTAssertEqual(both.conflicts.first?.kind, "edit")
        XCTAssertEqual(both.conflicts.first?.site, "Bank")
        XCTAssertGreaterThanOrEqual(both.stats["updated"]!, 1)          // Mail, from the PC
        // that sync kept both (the default); settle it properly in a second round
        var data = try phone.loadVault()
        XCTAssertEqual(Entries.accountsOf(data).filter { Py.eq($0["site"], "Bank") }.count, 2, "keep both = two live entries")
        try edit(phone, nil) { d in
            let copyOfPc = Entries.accountsOf(d).first { Py.eq($0["site"], "Bank") && Py.eq($0["password"], "bank-from-pc") }!
            Entries.archiveAccount(d, copyOfPc["id"] as! String)
        }
        try sync(phone, nil)
        data = try phone.loadVault()
        XCTAssertEqual(entries(data)["Mail"]!["username"] as? String, "mail-from-pc")

        onPc = pcVault(Lab.pc("carol_sync"), "Personal")
        pcEntries = entries(onPc["data"] as! Obj)
        let live = Entries.accountsOf(onPc["data"] as! Obj).filter { Py.eq($0["site"], "Bank") && !Entries.isArchived($0) }
        XCTAssertEqual(live.map { $0["password"] as? String }, ["bank-phone-2"], "the PC ends with the phone's choice")
        XCTAssertEqual(pcEntries["Mail"]!["username"] as? String, "mail-from-pc")

        // 3. The other way to settle: choose a side, and the loser becomes a revision.
        Lab.pc("carol_edit")                                  // Bank back to bank-from-pc on the PC
        try edit(phone, nil) { d in
            let bank = Entries.accountsOf(d).first { Py.eq($0["site"], "Bank") && !Entries.isArchived($0) }!
            try Entries.updateEntry(bank, ["password": "bank-phone-3"])
        }
        let third = try VaultSync(phone)
        do {
            defer { third.close() }
            let result = try third.prepare(try phone.loadVault())
            XCTAssertEqual(result.conflicts.count, 1)
            // a change while the question is open is not lost: the commit refuses
            try edit(phone, nil) { d in Entries.addAccount(d, "Typed meanwhile", "me", "x") }
            let e = assertThrows(SyncError.self) {
                try third.commit(try phone.loadVault(), [result.conflicts[0].id: Merge.KEEP_LOCAL])
            }
            XCTAssertTrue(e?.message.contains("changed while the sync was open") ?? false)
        }
        let fourth = try VaultSync(phone)
        do {
            defer { fourth.close() }
            let result = try fourth.prepare(try phone.loadVault())
            try fourth.commit(try phone.loadVault(), [result.conflicts[0].id: Merge.KEEP_LOCAL])
        }
        onPc = pcVault(Lab.pc("carol_sync"), "Personal")
        let bank = Entries.accountsOf(onPc["data"] as! Obj).first { Py.eq($0["site"], "Bank") && !Entries.isArchived($0) }!
        XCTAssertEqual(bank["password"] as? String, "bank-phone-3")
        XCTAssertTrue((bank["history"] as! PyList).objs.contains { Py.eq($0["password"], "bank-from-pc") })
        XCTAssertNotNil(entries(onPc["data"] as! Obj)["Typed meanwhile"])

        // 4. bob's vault: the phone, an editor, adds an entry; bob's PC takes it and checks the signature.
        try edit(phone, family) { d in Entries.addAccount(d, "Router", "admin", "r0uter") }
        try sync(phone, family)
        let onBob = pcVault(Lab.pc("bob_sync"), "Family")
        let router = entries(onBob["data"] as! Obj)["Router"]!
        XCTAssertEqual(router["updated_by"] as? String, "carol")
        XCTAssertTrue((onBob["log"] as! PyList).items.allSatisfy { Py.eq($0, Changelog.OK) }, "bob checks carol's signature")

        // 5. In the end the PC finds nothing to merge in the phone's folder.
        for id in phone.vaultIds() { try sync(phone, id) }
        let folder = Lab.pc("check_folder", Obj([("home", home.path), ("username", "carol"),
                                                 ("password", carol["password"]!)]))["nothing_to_merge"] as! Obj
        XCTAssertEqual(Set(folder.keys), ["Personal", "Family"])
        XCTAssertTrue(folder.values.allSatisfy { Py.eq($0, true) }, "\(folder)")
    }
}

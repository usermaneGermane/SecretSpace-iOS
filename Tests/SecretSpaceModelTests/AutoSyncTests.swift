import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// 6.0.1: a sync by itself after every change, against the lab server; the test lets the seconds pass.
final class AutoSyncTests: XCTestCase {
    /// An account of its own, on a PC and on this phone.
    private func person(_ who: String, queued: Bool = false) throws -> Phone {
        try Lab.need()
        let made = Lab.pc("new_account", ["who": who])
        let phone = Phone(who, queued: queued)
        phone.model.signIn(url: Lab.url, certificate: Lab.certificate, username: who, password: made["password"] as! String,
                           kit: made["secret_key_text"] as! String)
        phone.worker.drain()
        XCTAssertNotNil(phone.model.open, phone.model.message ?? "")
        phone.worker.pass(2)
        phone.worker.drain()
        phone.model.message = nil
        return phone
    }

    private func add(_ m: AppModel, _ site: String, _ password: String = "1") {
        let id = m.open!.account.personalId
        m.change { try $0.add(id, site, "me", password) }
    }

    private func onServer(_ who: String) -> [String] { Lab.sitesIn(Lab.pcVaults(who)["Personal"]).sorted() }
    private func logins() -> Int { Int(Py.str(Lab.pc("connections")["connections"]))! }
    private func away(_ m: AppModel) throws {
        try m.open!.account.setInfo("server", .object([("url", .string("https://127.0.0.1:9")), ("ca_file", .string(Lab.s("ca_file")))]))
    }
    private func back(_ m: AppModel) throws {
        try m.open!.account.setInfo("server", .object([("url", .string(Lab.url)), ("ca_file", .string(Lab.s("ca_file")))]))
    }

    func testAChangeGoesToTheServerASecondLaterAndQuietly() throws {
        let phone = try person("as1"), m = phone.model
        XCTAssertTrue(m.syncAfterChange, "on unless turned off")
        phone.clock.now += 3600
        let line = m.accountLine
        add(m, "Bank")
        XCTAssertNil(m.message)
        XCTAssertEqual(m.accountLine, line)
        phone.worker.pass(0.9)
        XCTAssertTrue(m.open!.hasUnsynced)
        phone.worker.pass(0.2)
        XCTAssertFalse(m.open!.hasUnsynced)
        XCTAssertNil(m.message)
        XCTAssertNil(m.busy)
        XCTAssertNotEqual(m.accountLine, line, "only the time in the account's line moves")
        XCTAssertTrue(m.accountLine.hasPrefix("Synced "), m.accountLine)
        XCTAssertEqual(onServer("as1"), ["Bank"])
        XCTAssertEqual(phone.worker.waiting, 0, "a sync's own writes start no other")
    }

    func testChangesInARowAreOneSyncAndNoSyncRunsWithNothingToSend() throws {
        let phone = try person("as2"), m = phone.model
        let before = logins()
        for i in 0..<5 { add(m, "S\(i)"); phone.worker.pass(0.5) }
        XCTAssertEqual(logins(), before, "each change starts the second again")
        phone.worker.pass(1)
        XCTAssertFalse(m.open!.hasUnsynced)
        let after = logins()
        XCTAssertGreaterThan(after, before)
        m.syncSoon()
        phone.worker.pass(600)
        XCTAssertEqual(logins(), after, "nothing to send: the server is not asked")
    }

    /// Every way to change something in a vault.
    func testEveryKindOfChangeStartsOne() throws {
        let phone = try person("as3"), m = phone.model
        let id = m.open!.account.personalId
        add(m, "Bank")
        phone.worker.pass(1)
        let entry = Py.text(m.entry("Bank")!, "id")
        func goes(_ what: String, _ change: () -> Void) {
            change()
            XCTAssertNil(m.message, what)
            XCTAssertTrue(m.open!.hasUnsynced, what)
            phone.worker.pass(1)
            XCTAssertFalse(m.open!.hasUnsynced, what)
            XCTAssertNil(m.notSynced, what)
        }
        goes("edit") { m.change { try $0.edit(id, entry, ["password": "2"]) } }
        goes("archive") { m.change { try $0.archive(id, entry) } }
        goes("restore") { m.restore(id, entry) }
        goes("an earlier version") {
            let version = (m.open!.find(id, entry)!["history"] as! PyList).objs.first!
            m.revert(id, entry, Py.text(version, "rid"))
        }
        goes("archive to delete") { m.change { try $0.archive(id, entry) } }
        goes("delete") { m.purge(id, entry) }
        goes("a new vault") { m.newVault("Shed") }
    }

    func testTurnedOffNothingGoesByItselfAndTurnedOnItDoes() throws {
        let phone = try person("as4"), m = phone.model
        m.setSyncAfterChange(false)
        XCTAssertFalse(m.syncAfterChange)
        add(m, "Bank")
        phone.worker.pass(600)
        XCTAssertTrue(m.open!.hasUnsynced)
        m.lock()
        m.unlock(username: "as4", password: "as4's pass", kit: nil)
        XCTAssertFalse(m.syncAfterChange, "kept with the account")
        phone.worker.pass(600)
        XCTAssertTrue(m.open!.hasUnsynced)
        m.setSyncAfterChange(true)
        phone.worker.pass(1)
        XCTAssertFalse(m.open!.hasUnsynced)
    }

    func testAnAccountOnThisPhoneOnlyNeverTries() {
        let phone = Phone("as-local")
        makeLocalAccount(phone)
        XCTAssertFalse(phone.model.syncAfterChange)
        add(phone.model, "Bank")
        XCTAssertEqual(phone.worker.waiting, 0)
    }

    func testItWaitsForAnOpenFormAndAnOpenDialog() throws {
        let phone = try person("as5"), m = phone.model
        let id = m.open!.account.personalId
        add(m, "Bank")
        m.screen = .edit(vaultId: id, entryId: nil)
        phone.worker.pass(30)
        XCTAssertTrue(m.open!.hasUnsynced)
        m.screen = .vault
        m.dialogOpen = true
        phone.worker.pass(30)
        XCTAssertTrue(m.open!.hasUnsynced)
        m.dialogOpen = false
        phone.worker.pass(1)
        XCTAssertFalse(m.open!.hasUnsynced)
    }

    /// The user goes on working while a sync they started runs: what they save is kept and goes with the next.
    func testAChangeDuringASyncIsSavedAndGoesAfterIt() throws {
        let phone = try person("as6", queued: true), m = phone.model
        let id = m.open!.account.personalId
        m.sync()
        XCTAssertNotNil(m.busy)
        let form = EntryForm(m, vaultId: id, entryId: nil)
        m.screen = .edit(vaultId: id, entryId: nil)
        form.site = "Bank"
        form.password = "1"
        XCTAssertTrue(form.canSave(m))
        form.save(m)
        XCTAssertFalse(form.canSave(m), "one press is one entry")
        phone.worker.drain()
        XCTAssertNil(m.busy)
        XCTAssertEqual(m.screen, .vault)
        XCTAssertEqual(m.listed(), ["Bank"])
        phone.worker.pass(1)
        phone.worker.drain()
        XCTAssertFalse(m.open!.hasUnsynced)
        XCTAssertEqual(onServer("as6"), ["Bank"])
    }

    /// A form that was open while a sync brought another device's change writes only what was typed in it.
    func testAFormKeepsWhatASyncBroughtForTheOtherFields() throws {
        let phone = try person("as7"), m = phone.model
        let id = m.open!.account.personalId
        add(m, "Bank")
        phone.worker.pass(1)
        XCTAssertEqual(onServer("as7"), ["Bank"])
        let entry = Py.text(m.entry("Bank")!, "id")
        let form = EntryForm(m, vaultId: id, entryId: entry)
        m.screen = .edit(vaultId: id, entryId: entry)
        form.notes = "typed here"
        Lab.pc("edit", Obj([("who", "as7"), ("site", "Bank"), ("fields", Obj([("password", "from the PC")]))]))
        try m.open!.sync { _, _ in nil }
        form.save(m)
        XCTAssertEqual(m.screen, .entry(vaultId: id, entryId: entry))
        XCTAssertEqual(Py.text(m.entry("Bank")!, "password"), "from the PC")
        XCTAssertEqual(Py.text(m.entry("Bank")!, "notes"), "typed here")
    }

    /// Save that fails leaves the form with what was typed.
    func testAFormThatCannotBeSavedStays() throws {
        let phone = Phone("as-form")
        makeLocalAccount(phone)
        let m = phone.model, id = m.open!.account.personalId
        add(m, "Bank")
        let entry = Py.text(m.entry("Bank")!, "id")
        let form = EntryForm(m, vaultId: id, entryId: entry)
        m.screen = .edit(vaultId: id, entryId: entry)
        form.password = "typed"
        try m.open!.archive(id, entry)
        try m.open!.purge(id, entry)
        form.save(m)
        XCTAssertNotNil(m.message)
        XCTAssertEqual(m.screen, .edit(vaultId: id, entryId: entry))
        XCTAssertEqual(form.password, "typed")
        XCTAssertTrue(form.canSave(m))
    }

    func testAServerThatIsAwayIsTriedAgainInFiveMinutesWithoutAPopUp() throws {
        let phone = try person("as8"), m = phone.model
        try away(m)
        add(m, "Bank")
        phone.worker.pass(1)
        XCTAssertNil(m.message)
        XCTAssertNil(m.serverAway)
        XCTAssertNil(m.busy)
        XCTAssertEqual(m.accountLine, "Not synced yet, will try again")
        phone.worker.pass(200)
        try back(m)
        XCTAssertTrue(m.open!.hasUnsynced)
        phone.worker.pass(100)
        XCTAssertFalse(m.open!.hasUnsynced)
        XCTAssertTrue(m.accountLine.hasPrefix("Synced "), m.accountLine)
        XCTAssertNil(m.message)
        XCTAssertEqual(onServer("as8"), ["Bank"])
    }

    func testWhatWaitedFromBeforeGoesAfterTheNextUnlock() throws {
        let phone = try person("as9"), m = phone.model
        add(m, "Bank")
        m.lock()                                            // before the second is over
        phone.worker.pass(600)
        XCTAssertNil(m.open)
        let again = phone.restarted()                       // and the app was ended
        again.model.unlock(username: "as9", password: "as9's pass", kit: nil)
        XCTAssertFalse(again.model.syncOnUnlock)
        again.worker.pass(1)
        XCTAssertFalse(again.model.open!.hasUnsynced)
        XCTAssertNil(again.model.message)
        XCTAssertEqual(onServer("as9"), ["Bank"])
    }

    func testLeavingTheAppSendsAtOnce() throws {
        let phone = try person("as10"), m = phone.model
        add(m, "Bank")
        m.wentAway()
        XCTAssertFalse(m.open!.hasUnsynced, "not a second later: iOS may have stopped the app by then")
    }

    /// Changes on both sides of one entry: no question by itself, said once, and Sync asks.
    func testAQuestionWaitsForAPressOfSync() throws {
        let phone = try person("as11"), m = phone.model
        let id = m.open!.account.personalId
        add(m, "Bank")
        phone.worker.pass(1)
        XCTAssertEqual(onServer("as11"), ["Bank"])
        let entry = Py.text(m.entry("Bank")!, "id")
        Lab.pc("edit", Obj([("who", "as11"), ("site", "Bank"), ("fields", Obj([("password", "there")]))]))
        m.change { try $0.edit(id, entry, ["password": "here"]) }
        phone.worker.pass(1)
        XCTAssertNil(m.question)
        XCTAssertTrue(m.message?.contains("press Sync to decide") == true, m.message ?? "nothing said")
        XCTAssertEqual(m.accountLine, "Not synced yet")
        XCTAssertEqual(Py.text(m.entry("Bank")!, "password"), "here")
        m.message = nil
        add(m, "Mail")
        phone.worker.pass(600)
        XCTAssertNil(m.message, "said once")
        XCTAssertNil(m.question)
        m.questionAsked = { q in
            q.answer(Dictionary(uniqueKeysWithValues: q.result.conflicts.map { ($0.id, Merge.KEEP_LOCAL) }))
        }
        m.sync()
        XCTAssertFalse(m.open!.hasUnsynced)
        XCTAssertTrue(m.accountLine.hasPrefix("Synced "), m.accountLine)
        XCTAssertEqual(onServer("as11"), ["Bank", "Mail"])
    }

    /// A server that refuses the login: said once, and not tried again by itself (it counts such tries).
    func testALoginThatIsRefusedIsNotRepeated() throws {
        let phone = try person("as12"), m = phone.model
        Lab.pc("forget_login", ["who": "as12"])
        add(m, "Bank")
        phone.worker.pass(1)
        XCTAssertNil(m.loginQuestion, "no question by itself")
        XCTAssertTrue(m.message?.contains("Press Sync") == true, m.message ?? "nothing said")
        XCTAssertEqual(m.accountLine, "Not synced yet")
        m.message = nil
        let before = logins()
        add(m, "Mail")
        phone.worker.pass(1200)
        XCTAssertEqual(logins(), before)
        XCTAssertNil(m.message)
        m.sync()
        XCTAssertNotNil(m.loginQuestion)
        m.answerLogin(registerAgain: true)
        XCTAssertFalse(m.open!.hasUnsynced)
        add(m, "Shop")
        phone.worker.pass(1)
        XCTAssertFalse(m.open!.hasUnsynced, "it goes by itself again")
    }

    /// The master password was changed on another device: three edits are one refused login, not three.
    func testThreeEditsAfterARefusedLoginAreOneLogin() throws {
        let phone = try person("as15"), m = phone.model
        let other = Phone("as15-other")
        other.model.signIn(url: Lab.url, certificate: Lab.certificate, username: "as15", password: "as15's pass",
                           kit: m.open!.account.secretKeyText)
        other.model.changePassword(current: "as15's pass", new: "the new pass")
        let says = "The server did not accept this account's login. If the master password was changed on another " +
            "device, lock SecretSpace, enter the new password and choose “Changed it on another device?”."
        var before = logins()
        add(m, "One")
        phone.worker.pass(1)
        XCTAssertGreaterThan(logins(), before, "one login was tried")
        XCTAssertEqual(m.message, says)
        XCTAssertEqual(m.accountLine, "Not synced yet")
        m.message = nil
        before = logins()
        add(m, "Two")
        phone.worker.pass(5)
        add(m, "Three")
        phone.worker.pass(1200)
        m.setSyncAfterChange(false)
        m.setSyncAfterChange(true)
        phone.worker.pass(5)
        XCTAssertEqual(logins(), before, "and no other")
        XCTAssertNil(m.message, "said once")
        m.sync()
        XCTAssertGreaterThan(logins(), before)
        before = logins()
        add(m, "Four")
        phone.worker.pass(1200)
        XCTAssertEqual(logins(), before, "a press of Sync that is refused changes nothing about it")

        // The check after an unlock is the one login of that unlock.
        m.lock()
        m.message = nil
        m.unlock(username: "as15", password: "as15's pass", kit: nil)
        XCTAssertEqual(m.message, says)
        before = logins()
        add(m, "Five")
        phone.worker.pass(1200)
        XCTAssertEqual(logins(), before)

        // And the way out that the message names.
        m.lock()
        m.unlock(username: "as15", password: "the new pass", kit: nil)
        m.takeNewPassword(username: "as15", new: "the new pass", old: "as15's pass", kit: "")
        XCTAssertFalse(m.open!.hasUnsynced, m.message ?? "")
        add(m, "Six")
        phone.worker.pass(1)
        XCTAssertFalse(m.open!.hasUnsynced, "it goes by itself again")
        XCTAssertEqual(m.listed().sorted(), ["Five", "Four", "One", "Six", "Three", "Two"])
    }

    /// The lock counts from the user's last touch: a sync by itself is none.
    func testItDoesNotHoldOffTheLock() throws {
        let phone = try person("as13"), m = phone.model
        add(m, "Bank")
        m.wentAway()
        phone.clock.now += 24 * 3600
        m.cameBack()
        XCTAssertNil(m.open)
        phone.worker.pass(600)
        XCTAssertNil(m.message)
    }

    func testAutoFillNeverSyncs() throws {
        let phone = try person("as14")
        phone.model.lock()
        let fill = Phone("as14-fill", root: phone.root, settings: phone.settings, keys: phone.keys, inExtension: true)
        fill.model.unlock(username: "as14", password: "as14's pass", kit: nil)
        XCTAssertNotNil(fill.model.open)
        fill.model.syncSoon()
        XCTAssertEqual(fill.worker.waiting, 0)
    }
}

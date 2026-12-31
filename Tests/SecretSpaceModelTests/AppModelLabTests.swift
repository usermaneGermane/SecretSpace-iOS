import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// The app's model against the lab server (tools/lab_server.py), with the
/// PC's own code on the other devices: signing in, a new account on the
/// server, the unlock with its membership check or its sync, Sync with its
/// questions, sharing and members, the server, the master password and
/// recovery (Android's AppState and its screens).
final class AppModelLabTests: XCTestCase {
    private func nora(_ tag: String, queued: Bool = false) throws -> Phone {
        try Lab.need()
        let phone = Phone("nora-\(tag)", queued: queued)
        Lab.signIn("nora", phone)
        return phone
    }

    /// "Synced 09:00": the account's line after a sync at the test's clock.
    private func justSynced(_ phone: Phone) -> String {
        "Synced " + Times.short(UTC.stamp(phone.clock.now), now: Date(timeIntervalSince1970: phone.clock.now))
    }

    // ------------------------------------------------------------------ getting in
    func testSigningInKeepsTheServersCertificateAndOpensTheAccount() throws {
        let phone = try nora("sign-in")
        let m = phone.model
        XCTAssertEqual(m.screen, .vault)
        XCTAssertEqual(m.whereText, justSynced(phone))
        XCTAssertEqual(Set(m.listed()).isSuperset(of: ["Bank", "Mail"]), true)
        let ca = m.open!.account.server!.text("ca_file")!
        XCTAssertTrue(ca.hasPrefix(phone.root.appendingPathComponent("servers").path), "a copy in the app's own files: \(ca)")
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: ca)), try Data(contentsOf: Lab.certificate))
        m.lock()
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertNotNil(m.open, "the master password alone opens it on this phone now")
    }

    func testAPhoneWithoutTheKitIsAskedForItAndAnotherCertificateIsRefused() throws {
        try Lab.need()
        let phone = Phone("nora-nokit")
        let m = phone.model
        let p = Lab.person("nora")
        var asked = false
        m.signIn(url: Lab.url, certificate: Lab.certificate, username: "nora", password: p["password"]!, kit: " ") { asked = true }
        XCTAssertTrue(asked)
        XCTAssertNil(m.open)
        m.signIn(url: Lab.url, certificate: URL(fileURLWithPath: Lab.s("impostor_ca_file")), username: "nora",
                 password: p["password"]!, kit: p["secret_key_text"]!)
        XCTAssertNil(m.open, "another certificate: refused")
        XCTAssertNotNil(m.message)
        m.signIn(url: Lab.url, certificate: Lab.certificate, username: "nora", password: "wrong", kit: p["secret_key_text"]!)
        XCTAssertNil(m.open)
        Lab.signIn("nora", phone)
    }

    func testANewAccountIsMadeOnTheServerAndSynced() throws {
        try Lab.need()
        let phone = Phone("lena")
        let m = phone.model
        XCTAssertTrue(AppModel.canStartCreate(onServer: true, url: Lab.url, username: "lena", password: "lena pw", again: "lena pw"))
        m.startCreate(url: Lab.url, certificate: Lab.certificate, code: Lab.s("sign_up_code"), username: "lena", password: "lena pw")
        XCTAssertEqual(m.screen, .createKit, m.message ?? "")
        XCTAssertTrue(m.newKit()!.text.contains(Lab.url))
        XCTAssertNil(m.kitSaved(true))
        let words = m.creating!.made.recoveryPhrase.split(separator: " ").map(String.init)
        XCTAssertNil(m.createChecked(Dictionary(uniqueKeysWithValues: NewAccount.CHECK_WORDS.map { ($0, words[$0 - 1]) }),
                                     code: Lab.s("sign_up_code")))
        XCTAssertEqual(m.message, "Account “lena” created and on the server")
        XCTAssertNotNil(m.open?.account.server)
        XCTAssertEqual(m.screen, .vault)
    }

    func testAPhoneOnlyAccountGoesOnTheServerAndCanLeaveItAgain() throws {
        try Lab.need()
        let phone = Phone("kim")
        makeLocalAccount(phone, "kim", password: "kim pw")
        let m = phone.model
        let form = EntryForm(m, vaultId: m.open!.account.personalId, entryId: nil)
        form.site = "Kim's site"
        form.save(m)
        m.screen = .connect
        m.connect(url: Lab.url, certificate: Lab.certificate, code: Lab.s("sign_up_code"))
        XCTAssertTrue(m.message!.hasPrefix("Account created on the server. "), m.message!)
        XCTAssertEqual(m.screen, .vault)
        XCTAssertEqual(m.whereText, justSynced(phone))
        XCTAssertTrue(m.serverNote.hasPrefix("Changes go both ways each time you sync."))

        // Settings → Sync server → the server's admin page, as its /health says (5.1.2)
        m.checkAdminPage()
        let health = try AccountServer(Lab.url, caFile: m.open!.account.server!.text("ca_file")!).health()
        let expected = AdminPage.from(serverUrl: Lab.url, health: health)
        XCTAssertNotEqual(expected, .hidden, "the lab server lists admin-web")
        XCTAssertEqual(m.adminPage, expected)
        if case .link(let link) = expected {
            XCTAssertTrue(link.hasPrefix("https://") && link.hasSuffix("/admin"), link)
            XCTAssertTrue(m.openAdminPage())
            XCTAssertEqual(phone.links.opened, [link])
        } else {
            XCTAssertFalse(m.openAdminPage())
            XCTAssertEqual(m.message, AdminPage.OFF_TEXT)
            XCTAssertEqual(phone.links.opened, [])
        }

        m.screen = .connect
        m.saveConnection(url: Lab.url + "/", certificate: nil, code: " ")
        XCTAssertEqual(m.message, "Nothing changed")
        XCTAssertEqual(m.screen, .settings)
        m.saveConnection(url: Lab.url, certificate: Lab.certificate, code: "")
        XCTAssertTrue(m.message!.hasPrefix("Sync settings changed. "), m.message!)

        // on another phone, signed in from the server: the entry is there
        let other = Phone("kim-2")
        other.model.signIn(url: Lab.url, certificate: Lab.certificate, username: "kim", password: "kim pw",
                           kit: m.open!.account.secretKeyText)
        XCTAssertEqual(other.model.listed(), ["Kim's site"])

        m.disconnect()
        XCTAssertEqual(m.message, "This phone no longer syncs the account. The server's copy is kept.")
        XCTAssertEqual(m.whereText, "On this phone only")
        m.checkAdminPage()
        XCTAssertEqual(m.adminPage, .hidden, "no server, no admin page")
    }

    // ------------------------------------------------------------------ after the unlock
    func testAVaultThisAccountWasRemovedFromGoesAtTheUnlock() throws {
        let phone = try nora("removed")
        let m = phone.model
        Lab.pc("make_vault", Obj([("who", "bob"), ("name", "Bob's bin for nora"), ("site", "Bin"), ("password", "b1n")]))
        Lab.pc("share", Obj([("who", "bob"), ("name", "Bob's bin for nora"), ("to", "nora"), ("role", AccountStore.ROLE_EDITOR)]))
        m.sync()
        XCTAssertTrue(m.message!.contains("New from the server: Bob's bin for nora"), m.message!)
        let bin = m.vault(named: "Bob's bin for nora")!
        m.openVault(bin.id)
        XCTAssertEqual(m.listed(), ["Bin"])
        XCTAssertEqual(m.listing()!.title, "Bob's bin for nora (shared, editor)")
        XCTAssertFalse(m.syncOnUnlock)
        m.lock()
        Lab.pc("remove", Obj([("who", "bob"), ("name", "Bob's bin for nora"), ("member", "nora")]))
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertEqual(m.message, "No longer shared with you, so removed from this device: Bob's bin for nora")
        XCTAssertNil(m.vault(named: "Bob's bin for nora"))
        XCTAssertEqual(m.vaultId, m.open!.account.personalId, "the vault on screen was the one removed")
        XCTAssertFalse(m.checking)
    }

    func testSyncWaitsWhileTheMembershipCheckRuns() throws {
        let phone = try nora("checking", queued: true)
        phone.worker.drain()
        let m = phone.model
        XCTAssertNotNil(m.open)
        m.lock()
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertEqual(m.busy, "Unlocking…")
        XCTAssertTrue(phone.worker.step(), "the unlock")
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.busy)
        XCTAssertTrue(m.checking, "the membership check waits to run")
        m.sync()
        XCTAssertEqual(m.message, "A sync is already running")
        XCTAssertNil(m.busy, "no sync was started")
        phone.worker.drain()
        XCTAssertFalse(m.checking)
        m.message = nil
        m.sync()
        XCTAssertEqual(m.busy, "Syncing…")
        phone.worker.drain()
        XCTAssertNil(m.busy)
        XCTAssertNotNil(m.message)
        XCTAssertNotEqual(m.message, "A sync is already running")
    }

    /// SEC-62: a sync leaves the rest of the app usable, says so in the account's own line, and refuses in words.
    func testTheAppIsUsableWhileASyncRuns() throws {
        let phone = try nora("while-syncing", queued: true)
        phone.worker.drain()
        let m = phone.model
        XCTAssertEqual(m.accountLine, justSynced(phone))
        m.sync()
        XCTAssertEqual(m.accountLine, "Syncing…")
        XCTAssertEqual(m.whereText, justSynced(phone))
        m.message = nil
        m.screen = .settings
        XCTAssertNil(m.message)
        m.readImport(file("x", named: "x.csv"), vaultId: m.vaultId!, vaultName: "Personal") { _ in XCTFail("no import beside a sync") }
        XCTAssertEqual(m.message, "“Syncing…” is still running. Try again when it is done.")

        // Members, opened meanwhile: its list comes after the sync, and is asked for once.
        m.message = nil
        let members = MembersModel(m, vaultId: m.open!.account.personalId)
        members.loadWhenFree()
        XCTAssertNil(m.message, "it waits, and says nothing")
        XCTAssertTrue(phone.worker.step(), "the sync")
        XCTAssertNil(m.busy)
        members.loadWhenFree()
        XCTAssertEqual(m.busy, "Asking the server…")
        phone.worker.drain()
        members.loadWhenFree()
        XCTAssertNil(m.busy, "not a second time")
        XCTAssertEqual(m.accountLine, justSynced(phone))
    }

    /// SEC-64: a vault that cannot be synced is named with its reason, and the account's line does not say "Synced" now.
    func testAVaultThatFailsIsNamedInTheSummary() throws {
        let phone = try nora("one-fails")
        let m = phone.model
        let id = try m.open!.createVault("Nora's odd one")
        m.sync()
        let before = m.settings.lastSynced("nora")
        phone.clock.now += 3600
        let key = try m.open!.account.vaultFile(id).vaultKey, record = m.open!.account.vaultRecord(id)
        try m.open!.account.holdNewerKey(id, 7)
        m.sync()
        XCTAssertTrue(m.syncTrouble?.failed.first?.hasPrefix("“Nora's odd one” was not synced: The server offers an older key") ?? false)
        XCTAssertEqual(m.syncTrouble?.failed.count, 1)
        XCTAssertNil(m.message, "nothing of the sync before beside the dialog")
        XCTAssertEqual(m.settings.lastSynced("nora"), before)
        XCTAssertFalse(m.offline)
        m.setSyncOnUnlock(true)
        m.lock()
        XCTAssertNil(m.syncTrouble, "nothing over the lock screen")
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertEqual(m.syncTrouble?.failed.count, 1, "said after the sync at unlock too")
        try m.open!.account.holdKeyAgain(id, key, record)
        m.setSyncOnUnlock(false)
        m.syncTroubleAgain()
        XCTAssertNil(m.syncTrouble)
        XCTAssertNotEqual(m.settings.lastSynced("nora"), before)
    }

    func testLockedWhileASyncRunsNothingShowsOverTheLockScreen() throws {
        let phone = try nora("lock-syncing", queued: true)
        phone.worker.drain()
        let m = phone.model
        m.sync()
        phone.worker.drain()
        let mail = m.entry("Mail")!
        let form = EntryForm(m, vaultId: m.open!.account.personalId, entryId: mail["id"] as? String)
        form.password = "locked-phone"
        form.save(m)
        phone.worker.drain()
        Lab.pc("edit", Obj([("who", "nora"), ("site", "Mail"), ("fields", Obj([("password", "locked-pc")]))]))
        var questions = 0
        m.questionAsked = { q in questions += 1; q.answer(nil) }
        m.sync()
        m.lock()
        m.message = nil
        phone.worker.drain()
        XCTAssertEqual(questions, 0, "no question over the lock screen")
        XCTAssertNil(m.question)
        XCTAssertNil(m.message)
        XCTAssertNil(m.busy)
        XCTAssertEqual(m.screen, .unlock(username: "nora"))
        // the question was only put off: the next Sync asks it
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        phone.worker.drain()
        m.sync()
        phone.worker.drain()
        XCTAssertEqual(questions, 1)
    }

    func testAMembershipCheckThatCannotReachTheServerSaysNothing() throws {
        let phone = try nora("unreachable")
        let m = phone.model
        try m.open!.account.setInfo("server", .object([("url", .string("https://127.0.0.1:9")),
                                                       ("ca_file", .string(Lab.s("ca_file")))]))
        m.lock()
        m.message = nil
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.message)
        XCTAssertFalse(m.checking)
        XCTAssertTrue(m.whereText.hasPrefix("Offline · synced "), m.whereText)
        XCTAssertNil(m.serverAway)

        // SEC-63: "Sync when I unlock" away from home says it in the line only ...
        m.setSyncOnUnlock(true)
        m.setSyncAfterChange(false)         // or it would say "Not synced yet": nothing is agreed with this address
        m.lock()
        m.message = nil
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertNil(m.message)
        XCTAssertNil(m.serverAway)
        XCTAssertTrue(m.whereText.hasPrefix("Offline · synced "), m.whereText)
        // ... a press of Sync gets the dialog, and no message
        m.sync()
        XCTAssertNil(m.message)
        XCTAssertTrue(m.serverAway!.hasPrefix("https://127.0.0.1:9\n"), m.serverAway!)
        // the server is back: Try again goes through
        try m.open!.account.setInfo("server", .object([("url", .string(Lab.url)), ("ca_file", .string(Lab.s("ca_file")))]))
        phone.clock.now += 3600
        m.serverAwayAgain()
        XCTAssertNil(m.serverAway)
        XCTAssertEqual(m.message, "Up to date")
        XCTAssertEqual(m.whereText, justSynced(phone))
        m.sync()
        m.lock()
        XCTAssertFalse(m.offline)
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertFalse(m.removeAccount(password: "nora's pass"), "an account on a server is logged out of instead")
        m.logOut(password: "nora's pass")
        XCTAssertNil(m.open, m.logOutAsk?.why.joined(separator: "; ") ?? m.message ?? "")
        XCTAssertNil(phone.settings.string("synced:nora"), "nothing about a removed account stays")
    }

    func testWithSyncWhenIUnlockTheUnlockSyncsAndLeavesQuestionsForSync() throws {
        let phone = try nora("at-unlock")
        let m = phone.model
        m.setSyncOnUnlock(true)
        XCTAssertTrue(m.syncOnUnlock)
        m.lock()
        Lab.pc("make_vault", Obj([("who", "bob"), ("name", "Bob's tray for nora"), ("site", "Tray"), ("password", "tr4y")]))
        Lab.pc("share", Obj([("who", "bob"), ("name", "Bob's tray for nora"), ("to", "nora"), ("role", AccountStore.ROLE_READER)]))
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertNotNil(m.open)
        XCTAssertTrue(m.message!.contains("New from the server: Bob's tray for nora"), m.message!)
        XCTAssertEqual(m.vault(named: "Bob's tray for nora")?.canWrite, false)

        // the same entry changed here and on nora's PC
        let vid = m.open!.account.personalId
        let mail = m.entry("Mail")!
        let form = EntryForm(m, vaultId: vid, entryId: mail["id"] as? String)
        form.password = "mail-from-phone"
        form.save(m)
        Lab.pc("edit", Obj([("who", "nora"), ("site", "Mail"), ("fields", Obj([("password", "mail-from-pc")]))]))
        m.lock()
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        XCTAssertEqual(m.message, "Synced. Changes on both sides wait in Personal: press Sync to decide.")
        XCTAssertNil(m.question, "no question at the unlock")
        XCTAssertNil(m.busy)
    }

    func testSyncAsksAboutEntriesChangedOnBothSides() throws {
        let phone = try nora("question")
        let m = phone.model
        let vid = m.open!.account.personalId
        func clash(_ phoneValue: String, _ pcValue: String) {
            let bank = m.entry("Bank")!
            let form = EntryForm(m, vaultId: vid, entryId: bank["id"] as? String)
            form.password = phoneValue
            form.save(m)
            Lab.pc("edit", Obj([("who", "nora"), ("site", "Bank"), ("fields", Obj([("password", pcValue)]))]))
        }
        clash("bank-phone-1", "bank-pc-1")
        var asked: [Question] = []
        m.questionAsked = { q in
            asked.append(q)
            XCTAssertTrue(m.question === q, "the screen shows it")
            q.answer(nil)                                   // Later
        }
        m.sync()
        XCTAssertEqual(asked.count, 1)
        XCTAssertEqual(m.message, "Personal: left for the next Sync")
        XCTAssertNil(m.question)
        XCTAssertEqual(Py.text(m.entry("Bank"), "password"), "bank-phone-1")

        let q = asked[0]
        XCTAssertEqual(AppModel.questionTitle(q), "“Personal”: 1 to decide")
        let c = q.result.conflicts[0]
        XCTAssertEqual(c.site, "Bank")
        XCTAssertEqual(AppModel.conflictKind(c), "Changed here and on another device.")
        XCTAssertEqual(AppModel.conflictDiffers(c), "Differs in: password")
        XCTAssertTrue(AppModel.conflictSide("Here", c.local).hasPrefix("Here: me · changed "), AppModel.conflictSide("Here", c.local))
        XCTAssertTrue(AppModel.conflictSide("On the server", c.remote).contains(" · by nora"))
        XCTAssertEqual(AppModel.conflictSide("Here", nil), "Here: deleted")

        m.questionAsked = { _ in m.answerQuestion([:]) }        // Done, nothing chosen: keep both
        m.sync()
        XCTAssertTrue(m.message!.hasPrefix("Personal: "), m.message!)
        let banks = m.open!.entries(vid).filter { Py.text($0, "site").hasPrefix("Bank") }.map { Py.text($0, "password") }
        XCTAssertEqual(Set(banks), ["bank-phone-1", "bank-pc-1"])

        m.questionAsked = { q in m.answerQuestion([q.result.conflicts[0].id: Merge.KEEP_REMOTE]) }
        m.sync()
        XCTAssertEqual(m.message, "Up to date")
    }

    func testLockingWhileAQuestionWaitsLeavesTheVaultForLater() throws {
        let phone = try nora("lock-question")
        let m = phone.model
        let vid = m.open!.account.personalId
        let mail = m.entry("Mail")!
        let form = EntryForm(m, vaultId: vid, entryId: mail["id"] as? String)
        form.username = "nora-phone"
        form.save(m)
        Lab.pc("edit", Obj([("who", "nora"), ("site", "Mail"), ("fields", Obj([("username", "nora-pc")]))]))
        m.questionAsked = { _ in m.lock() }
        m.sync()
        XCTAssertNil(m.open)
        XCTAssertNil(m.question)
        XCTAssertNil(m.message, "the lock screen names no vault (SEC-62)")
        m.unlock(username: "nora", password: "nora's pass", kit: nil)
        var again = 0
        m.questionAsked = { q in again += 1; q.answer(nil) }
        m.sync()
        XCTAssertEqual(again, 1, "it was left for this Sync")
        XCTAssertEqual(m.message, "Personal: left for the next Sync")
    }

    // ------------------------------------------------------------------ sharing
    func testAVaultIsSharedAfterTheFingerprintIsComparedThenItsMembersChange() throws {
        let phone = try nora("share")
        let m = phone.model
        m.newVault("Nora's porch")
        let porch = m.vault(named: "Nora's porch")!
        m.showMembers(porch.id)
        XCTAssertEqual(m.message, "Press Sync once, so the vault is on the server.")
        m.sync()
        m.showMembers(porch.id)
        XCTAssertEqual(m.screen, .members(vaultId: porch.id))

        let members = MembersModel(m, vaultId: porch.id)
        XCTAssertEqual(members.title, "Members of “Nora's porch”")
        XCTAssertTrue(members.isOwner)
        members.reload()
        XCTAssertEqual(members.members?.map { $0.username }, ["nora"])
        XCTAssertEqual(members.countText, "1 member")
        XCTAssertEqual(MembersModel.detail(members.members![0]).0, "Owner  ·  post-quantum")  // the server says how it is wrapped (5.0: always hybrid)

        members.lookUp("bob", role: AccountStore.ROLE_EDITOR)
        guard case .fingerprint(let keys, let role)? = members.ask else { return XCTFail("no fingerprint asked: \(m.message ?? "")") }
        XCTAssertEqual(role, AccountStore.ROLE_EDITOR)
        XCTAssertEqual(keys.fingerprint, Lab.s("bob_fingerprint"))
        let texts = MembersModel.fingerprintTexts(keys, sharing: true)
        XCTAssertEqual(texts.title, "Is this bob?")
        XCTAssertEqual(texts.yes, "It matches — share")
        XCTAssertNil(texts.warning)
        members.confirmFingerprint(keys, role: role)
        XCTAssertEqual(m.message, "“Nora's porch” is now shared with bob")
        XCTAssertEqual(Set(members.members!.map { $0.username }), ["nora", "bob"])
        _ = Lab.pcVaults("bob")                                       // bob's PC learns of the vault
        XCTAssertEqual((Lab.pc("members", ["who": "bob", "name": "Nora's porch"])["members"] as? PyList)?.items.map { Py.str($0) }, ["bob", "nora"])

        members.setRole("bob", AccountStore.ROLE_READER)
        XCTAssertEqual(members.members!.first { $0.username == "bob" }?.role, AccountStore.ROLE_READER)
        XCTAssertTrue(members.removeText("bob").hasPrefix("Remove bob from “Nora's porch”?"))
        members.changeKey()
        XCTAssertNil(members.ask)
        XCTAssertNil(members.checks, "bob was confirmed when the vault was shared")
        XCTAssertFalse(members.mustCheck)

        // A shared vault from before 5.4 has no list of confirmed members: the key change asks first, then goes on.
        func generation() -> Int { m.open!.account.vaultRecord(porch.id).int("key_generation") ?? 0 }
        let before = generation()
        try m.open!.account.markVault(porch.id, ("confirmed_members", .emptyObject))
        members.reload()
        XCTAssertTrue(members.mustCheck)
        XCTAssertTrue(MembersModel.detail(members.members!.first { $0.username == "bob" }!, owner: true).0
            .hasSuffix("not confirmed for this vault"))
        XCTAssertTrue(members.changeKeyText.contains("Not confirmed for this vault on this phone: bob"))
        members.changeKey()
        XCTAssertEqual(members.checks?.map { $0.username }, ["bob"])
        XCTAssertEqual(members.checks?.first?.keys?.fingerprint, Lab.s("bob_fingerprint"))
        XCTAssertFalse(members.checkDone)
        members.finishCheck()
        XCTAssertEqual(generation(), before, "nothing before bob is confirmed or removed")
        members.toggleLeaving("bob")
        XCTAssertEqual(members.checkAction, "Remove bob and change the key")
        members.toggleLeaving("bob")
        members.confirmMember("bob")
        XCTAssertTrue(members.checkDone)
        XCTAssertEqual(members.checkAction, "Change key")
        members.finishCheck()
        XCTAssertNil(members.checks)
        XCTAssertEqual(generation(), before + 1)
        XCTAssertFalse(members.mustCheck)

        // Only looked at: "Done" takes the mark away and changes no key.
        try m.open!.account.markVault(porch.id, ("check_members", .bool(true)))
        members.startCheck()
        XCTAssertEqual(members.checkAction, "Done")
        members.finishCheck()
        XCTAssertFalse(m.open!.account.vaultRecord(porch.id).flag("check_members"))
        XCTAssertEqual(generation(), before + 1)

        members.remove("bob")
        XCTAssertEqual(members.members!.map { $0.username }, ["nora"])

        XCTAssertTrue(m.canSeeServerLog(porch.id))
        var lines: [(String, String)] = []
        m.loadServerLog(porch.id) { lines = $0 }
        XCTAssertFalse(lines.isEmpty, m.message ?? "")
        XCTAssertTrue(lines.contains { $0.1.hasPrefix("nora ") }, "\(lines)")
    }

    func testAMemberChecksTheOwnersFingerprint() throws {
        let phone = try nora("check")
        let m = phone.model
        Lab.pc("make_vault", Obj([("who", "bob"), ("name", "Bob's shelf for nora"), ("site", "Shelf"), ("password", "sh3lf")]))
        Lab.pc("share", Obj([("who", "bob"), ("name", "Bob's shelf for nora"), ("to", "nora"), ("role", AccountStore.ROLE_READER)]))
        m.sync()
        let shelf = m.vault(named: "Bob's shelf for nora")!
        XCTAssertEqual(m.vaultActions(shelf), [.open, .activity, .members("Members"), .delete("Leave")])
        XCTAssertEqual(m.deleteVaultDialog(shelf.id, shelf.name).action, "Leave vault")
        let members = MembersModel(m, vaultId: shelf.id)
        XCTAssertFalse(members.isOwner)
        XCTAssertEqual(members.intro, "You are a reader of this vault. Its owners manage the members.")
        members.reload()
        let bob = members.members!.first { $0.username == "bob" }!
        if !bob.verified {
            XCTAssertEqual(MembersModel.detail(bob).0, "Owner  ·  post-quantum  ·  fingerprint not checked on this phone")
            XCTAssertTrue(MembersModel.detail(bob).1)
            members.lookUp("bob", role: nil)
            guard case .fingerprint(let keys, let r)? = members.ask, r == nil else { return XCTFail("no fingerprint asked") }
            XCTAssertEqual(MembersModel.fingerprintTexts(keys, sharing: false).yes, "It matches")
            members.confirmFingerprint(keys, role: nil)
        }
        XCTAssertTrue(members.members!.first { $0.username == "bob" }!.verified)
        XCTAssertEqual(MembersModel.detail(members.members!.first { $0.username == "bob" }!).0,
                       "Owner  ·  post-quantum  ·  fingerprint checked on this phone")
        m.deleteVault(shelf.id, shelf.name, password: "nora's pass")
        XCTAssertEqual(m.message, "You left “Bob's shelf for nora”")
        XCTAssertNil(m.vault(named: "Bob's shelf for nora"))
    }

    // ------------------------------------------------------------------ the master password and recovery
    func testThePasswordChangesOnTheServerAndTheWordsRecoverTheAccountFromIt() throws {
        try Lab.need()
        let jill = Lab.person("jill")
        let phone = Phone("jill")
        Lab.signIn("jill", phone)
        let m = phone.model
        XCTAssertEqual(m.passwordNote, "A new one is changed on the server first; your other devices then sign in again with it.")
        m.changePassword(current: jill["password"]!, new: "jill's new pass")
        XCTAssertEqual(m.message, "Master password changed, here and on the server. Your other devices sign in again with " +
                       "the new one.")

        // A phone that never had the account: the words and the server.
        let fresh = Phone("jill-recover")
        let r = fresh.model
        XCTAssertFalse(r.recoverHere("jill"))
        r.startRecovery(username: "jill", phrase: jill["phrase"]!, url: Lab.url, certificate: Lab.certificate)
        XCTAssertEqual(r.screen, .recoverPassword, r.message ?? "")
        XCTAssertEqual(r.recoverPasswordNote(), "Choose a new master password for “jill”. The server is changed first; " +
                       "your other devices then sign in again with it.")
        r.prepareRecovery(password: "jill's third pass")
        XCTAssertTrue(r.recoveryKit()!.text.contains(Lab.url))
        let newKit = r.recovered!.secretKeyText
        r.finishRecovery()
        XCTAssertEqual(r.message, "Account recovered. Use the new master password from now on; your other devices sign in " +
                       "again with it and the new Emergency Kit.")
        XCTAssertEqual(r.listed(), ["Shed"])

        let third = Phone("jill-third")
        third.model.signIn(url: Lab.url, certificate: Lab.certificate, username: "jill", password: "jill's third pass",
                           kit: newKit)
        XCTAssertNotNil(third.model.open, third.model.message ?? "")
    }
}

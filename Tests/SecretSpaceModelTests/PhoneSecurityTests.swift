import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// The phone-only half of the 5.4 security release: what asks for the master
/// password again, the lock's clock, unencrypted server addresses, and how
/// secrets are typed.
final class PhoneSecurityTests: XCTestCase {
    // ------------------------------------------------------------------ the master password first
    func testAnOpenPhoneAloneGivesNoExportNoKitAndNoNewPhrase() {
        let phone = Phone("ask-first")
        let old = makeLocalAccount(phone)
        let m = phone.model
        let vault = m.open!.account.personalId
        for wrong in ["", "nope"] {
            for json in [false, true] {
                m.message = nil
                m.exportFile(vault, json: json, password: wrong) { _ in XCTFail("exported without the master password") }
                XCTAssertEqual(m.message, "That is not the master password.")
            }
            m.message = nil
            m.accountKit(password: wrong) { _ in XCTFail("the Secret Key without the master password") }
            XCTAssertEqual(m.message, "That is not the master password.")
            m.message = nil
            m.screen = .settings
            m.startNewPhrase(password: wrong)
            XCTAssertEqual(m.message, "That is not the master password.")
            XCTAssertNil(m.newPhrase)
            XCTAssertEqual(m.screen, .settings)
        }
        m.lock()
        m.startRecovery(username: "dana", phrase: old, url: "", certificate: nil)
        XCTAssertNotNil(m.recovering, "the old words still work: nothing was changed")
    }

    func testNothingIsHandedOverAfterALockWhileThePasswordWasChecked() {
        let phone = Phone("ask-lock")
        makeLocalAccount(phone)
        let m = phone.model
        phone.worker.queued = true
        m.accountKit(password: "pw") { _ in XCTFail("locked meanwhile") }
        m.lock()
        phone.worker.drain()
        XCTAssertNil(m.open)
    }

    // ------------------------------------------------------------------ the lock's clock
    func testSettingTheTimeBackDoesNotKeepTheAppOpen() {
        let phone = Phone("clock-back")
        makeLocalAccount(phone)
        let m = phone.model
        m.wentAway()
        phone.clock.now += 3600
        phone.clock.setTimeOfDay(1_800_000_000 - 86_400)
        m.cameBack()
        XCTAssertNil(m.open, "an hour away is an hour away, whatever the time of day says")
    }

    func testSettingTheTimeForwardDoesNotEndTheDelayAfterWrongPasswords() {
        let phone = Phone("clock-forward")
        makeLocalAccount(phone)
        let m = phone.model
        m.lock()
        for _ in 1...4 { m.unlock(username: "dana", password: "nope", kit: nil) }
        phone.clock.setTimeOfDay(phone.clock.now + 86_400)
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNil(m.open)
        XCTAssertEqual(m.message, "Too many wrong tries. Wait 5 seconds, then try again.")
        let again = phone.restarted()
        again.clock.uptime = 2                      // the phone was restarted
        XCTAssertEqual(again.model.lockout.remaining("dana"), 3)
    }

    func testATimeThatCannotBeCountsAsOver() {
        let phone = Phone("clock-odd")
        makeLocalAccount(phone)
        let m = phone.model
        m.wentAway()
        phone.clock.uptime -= 1
        m.cameBack()
        XCTAssertNil(m.open)
    }

    func testAPickerHoldsOffTheLockOnlyForAWhile() {
        let phone = Phone("picker")
        makeLocalAccount(phone)
        let m = phone.model
        func away(_ seconds: Double) {
            if m.open == nil { m.unlock(username: "dana", password: "pw", kit: nil) }
            m.away = true                           // the picker is in front, and stays there
            m.wentAway()
            phone.clock.now += seconds
            m.cameBack()
        }
        away(AppModel.PICKER_SECONDS - 1)
        XCTAssertNotNil(m.open)
        away(AppModel.PICKER_SECONDS)
        XCTAssertNil(m.open, "a picker left open does not keep the app open")
        m.settings.setLockMinutes(10)
        away(9 * 60)
        XCTAssertNotNil(m.open, "never sooner than the time chosen in Settings")
        away(10 * 60)
        XCTAssertNil(m.open)

        m.home()
        m.startCreate(url: nil, certificate: nil, code: "", username: "erik", password: "pw")
        XCTAssertNotNil(m.creating)
        m.away = true
        m.wentAway()
        phone.clock.now += AppModel.DROP_NEW_ACCOUNT_SECONDS + 1
        m.cameBack()
        XCTAssertNil(m.creating, "nor a new account half made")
    }

    func testACopiedPasswordClearsAlsoWhenTheTimeWasSetBack() {
        let phone = Phone("clip-back")
        makeLocalAccount(phone)
        let start = phone.clock.now
        for shown in [0, start + 5] {           // long ago, or only a little: 5 seconds seem to have passed, not 31
            phone.clock.now = start
            phone.model.copy("Password", "s3cret", sensitive: true)
            phone.clock.now += 31
            phone.clock.setTimeOfDay(shown)
            phone.model.cameBack()
            XCTAssertNil(phone.pasteboard.string, "\(shown)")
        }
    }

    // ------------------------------------------------------------------ an unencrypted address
    /// Each way to enter a server address, with the address given.
    private func entrances(_ m: AppModel, _ url: String) -> [(String, () -> Void)] {
        [("create", { m.startCreate(url: url, certificate: nil, code: "c", username: "erik", password: "pw") }),
         ("sign in", { m.signIn(url: url, certificate: nil, username: "erik", password: "pw", kit: "") }),
         ("recover", { m.startRecovery(username: "erik", phrase: "a b c", url: url, certificate: nil) }),
         ("connect", { m.connect(url: url, certificate: nil, code: "c") }),
         ("save connection", { m.saveConnection(url: url, certificate: nil, code: "c") })]
    }

    func testAnUnencryptedAddressIsAskedAboutBeforeAnythingIsSent() {
        let phone = Phone("plain", queued: false)
        makeLocalAccount(phone)
        let m = phone.model
        phone.worker.queued = true
        for (name, enter) in entrances(m, " http://nas.example:1 ") {
            enter()
            XCTAssertEqual(m.plainHttp?.url, "http://nas.example:1", name)
            XCTAssertNil(m.busy, name)
            XCTAssertEqual(phone.worker.jobs.count, 0, "\(name): nothing may run before the user agreed")
            m.plainHttpCancel()
            XCTAssertNil(m.plainHttp, name)
            XCTAssertEqual(phone.worker.jobs.count, 0, "\(name): nor after Cancel")
        }
        for (name, enter) in entrances(m, "https://127.0.0.1:1") + entrances(m, "http://127.0.0.1:1") {
            enter()
            XCTAssertNil(m.plainHttp, name)
            XCTAssertEqual(phone.worker.jobs.count, 1, "\(name): encrypted, or this phone itself: no question")
            phone.worker.drain()
        }
        phone.worker.drain()
        entrances(m, "http://nas.example:1")[1].1()
        m.plainHttpContinue()
        XCTAssertNil(m.plainHttp)
        XCTAssertEqual(m.busy, "Signing in…")
        m.lock()
        XCTAssertTrue(AppModel.plainHttpText.contains("lock you out there, or delete what it holds"))
    }

    // ------------------------------------------------------------------ what the sync leaves to the user
    func testAVaultNotOnTheServerAnyMoreIsTheUsersToDecide() throws {
        let phone = Phone("gone")
        makeLocalAccount(phone)
        let m = phone.model
        m.newVault("Attic")
        m.newVault("Cellar")
        let account = m.open!.account
        try account.setServer("https://127.0.0.1:1")
        let ids = [m.vault(named: "Attic")!.id, m.vault(named: "Cellar")!.id]
        for (id, taken) in zip(ids, [false, true]) {
            try account.markVault(id, ("on_server", .bool(true)), ("gone_from_server", .bool(true)), ("id_taken", .bool(taken)))
        }
        let report = OpenAccount.SyncReport()
        let changes = AccountSync.VaultChanges()
        changes.gone = ["Attic", "Cellar"]
        report.vaultList = changes
        XCTAssertEqual(m.vaultListLines(report).first, "Attic: not on the server, kept on this phone only (see Vaults)")
        XCTAssertEqual(m.goneVaults, ids)
        XCTAssertTrue(m.goneText(ids[0]).contains("deleted on another device, or the server lost it"))
        XCTAssertTrue(m.goneText(ids[1]).contains("another vault with the same ID"))
        XCTAssertEqual(m.vaultActions(m.vault(named: "Attic")!), [.open, .activity, .members("Share"), .putBack, .delete("Delete")])

        m.putVaultBack(ids[1], "Cellar")
        XCTAssertEqual(m.goneVaults, [ids[0]])
        XCTAssertNotEqual(m.vault(named: "Cellar")!.id, ids[1], "the server has another vault with that id")
        m.deleteVault(ids[0], "Attic", password: "nope")
        XCTAssertEqual(m.goneVaults, [ids[0]])
        m.deleteVault(ids[0], "Attic", password: "pw")
        XCTAssertEqual(m.goneVaults, [])
        XCTAssertNil(m.vault(named: "Attic"))
    }

    func testAVaultWhoseMembersWaitForACheckSaysSo() throws {
        let phone = Phone("check-mark")
        makeLocalAccount(phone)
        let m = phone.model
        m.newVault("Team")
        let account = m.open!.account
        try account.setServer("https://127.0.0.1:1")
        let id = m.vault(named: "Team")!.id
        try account.markVault(id, ("on_server", .bool(true)), ("check_members", .bool(true)))
        let team = m.vault(named: "Team")!
        XCTAssertEqual(m.vaultActions(team), [.open, .activity, .checkMembers, .members("Share"), .rename, .delete("Delete")])
        XCTAssertTrue(m.open!.vaultStatus(id).1)
        m.openVault(id)
        XCTAssertEqual(m.listing()?.notes, ["Check the members of this vault (Vaults → Check members)."])
        let report = OpenAccount.SyncReport()
        report.vaultList = AccountSync.VaultChanges()
        report.toCheck = ["Team"]
        XCTAssertEqual(m.vaultListLines(report), ["Team: check its members (see Vaults)"])
    }

    // ------------------------------------------------------------------ typing secrets
    /// The screens compile for iOS only, so their source is looked at: every text field of the app is one of the two
    /// in Parts.swift, neither lets the keyboard correct or learn, and the recovery words are typed in a secure one.
    func testNoFieldLetsTheKeyboardLearnAndTheWordsUseASecureOne() throws {
        let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("App")
        var sources: [String: String] = [:]
        for case let file as URL in FileManager.default.enumerator(at: app, includingPropertiesForKeys: nil)!
            where file.pathExtension == "swift" {
            sources[file.lastPathComponent] = try String(contentsOf: file, encoding: .utf8)
        }
        for (name, text) in sources where name != "Parts.swift" {
            for raw in ["TextField(", "SecureField(", "TextEditor(", ".searchable(", "UITextView("] {
                XCTAssertFalse(text.contains(raw), "\(name) has a \(raw) of its own: use Field")
            }
        }
        let parts = try XCTUnwrap(sources["Parts.swift"])
        let field = parts.components(separatedBy: "public struct Field: View")[1].components(separatedBy: "\n}\n")[0]
        XCTAssertTrue(field.contains(".autocorrectionDisabled()\n"), "for every field, notes too")
        let words = parts.components(separatedBy: "private struct SecureInput")[1].components(separatedBy: "\n}\n")[0]
        for needed in ["isSecureTextEntry = true", "autocorrectionType = .no", "spellCheckingType = .no",
                       "inlinePredictionType = .no"] {
            XCTAssertTrue(words.contains(needed), needed)
        }
        XCTAssertTrue(sources["SettingsScreens.swift"]!.contains("WordsField(\"Recovery phrase\""))
        XCTAssertTrue(sources["CreateScreens.swift"]!.contains("WordsField(\"Word "))
    }
}

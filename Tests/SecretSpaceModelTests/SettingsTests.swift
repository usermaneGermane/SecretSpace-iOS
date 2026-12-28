import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// Settings: the phone's own settings, Face ID, the update check, the master
/// password, the recovery phrase, recovery, import and export (Android's
/// Prefs, Biometric, More.kt, Password.kt, Transfer.kt), on this phone only.
final class SettingsTests: XCTestCase {
    func testThePhonesSettingsStartAsOnAndroidAndAreKept() {
        let store = MemoryStore()
        let s = PhoneSettings(store)
        XCTAssertEqual(s.appearance, "system")
        XCTAssertEqual(s.sortOrder, "modified_desc")
        XCTAssertEqual(s.lockMinutes, 1)
        XCTAssertFalse(s.checkUpdates)
        XCTAssertTrue(s.isDark(system: true))
        XCTAssertFalse(s.isDark(system: false))
        s.setAppearance("dark")
        XCTAssertTrue(s.isDark(system: false))
        s.setAppearance("light")
        XCTAssertFalse(s.isDark(system: true))
        s.setLockMinutes(10)
        s.setCheckUpdates(true)
        let again = PhoneSettings(store)
        XCTAssertEqual(again.appearance, "light")
        XCTAssertEqual(again.lockMinutes, 10)
        XCTAssertTrue(again.checkUpdates)
        store.values = ["appearance": "purple", "sort_order": "random", "lock_minutes": 7]
        let odd = PhoneSettings(store)
        XCTAssertEqual(odd.appearance, "system", "a value the app does not know is not used")
        XCTAssertEqual(odd.sortOrder, "modified_desc")
        XCTAssertEqual(odd.lockMinutes, 1)
        XCTAssertEqual(PhoneSettings.lockLabel(0), "As soon as I leave the app")
        XCTAssertEqual(PhoneSettings.lockLabel(1), "After 1 minute away")
        XCTAssertEqual(PhoneSettings.lockLabel(30), "After 30 minutes away")
    }

    // ------------------------------------------------------------------ Face ID
    func testFaceIDIsOffUntilTurnedOnWithTheMasterPassword() {
        let phone = Phone("bio-on")
        makeLocalAccount(phone)
        let m = phone.model
        XCTAssertFalse(m.biometricsOn)
        XCTAssertEqual(m.biometricsNote, "Your fingerprint or the phone's passcode opens this account, also when SecretSpace " +
                       "starts — so can anyone who knows the phone's passcode. The master password stays sealed in this " +
                       "iPhone's Keychain, for this phone only.")
        m.turnOnBiometrics(password: "nope")
        XCTAssertEqual(m.message, "That is not the master password.")
        XCTAssertFalse(m.biometricsOn)
        phone.keys.answer = .cancels
        var result: Bool? = nil
        m.turnOnBiometrics(password: "pw") { result = $0 }
        XCTAssertEqual(result, false)
        XCTAssertFalse(m.biometricsOn, "cancelled: stays off")
        phone.keys.answer = .proves
        m.turnOnBiometrics(password: "pw") { result = $0 }
        XCTAssertEqual(result, true)
        XCTAssertEqual(m.message, "Unlock with fingerprint is on")
        XCTAssertEqual(phone.keys.prompts.last, "Confirm it is you, to turn this on for “dana”")
        XCTAssertTrue(m.biometricsOn)
        XCTAssertFalse(m.away)
        m.lock()
        XCTAssertTrue(m.biometrics.canOpen("dana"))
        m.unlockWithBiometrics(username: "dana")
        XCTAssertNotNil(m.open)
        XCTAssertEqual(phone.keys.prompts.last, "Unlock SecretSpace")
        m.turnOffBiometrics()
        XCTAssertFalse(m.biometricsOn)
        XCTAssertNil(phone.keys.keys["dana"], "the key goes too")
        XCTAssertNil(phone.keys.kept["dana"], "and the sealed copy kept on the phone")
        XCTAssertFalse(phone.restarted().model.biometrics.canOpen("dana"))
    }

    func testFaceIDOpensTheAccountRightAfterTheAppStarts() {
        let phone = Phone("bio-start")
        makeLocalAccount(phone)
        phone.model.turnOnBiometrics(password: "pw")
        XCTAssertNotNil(phone.keys.kept["dana"], "turning it on keeps the sealed copy on the phone")
        XCTAssertNotEqual(phone.keys.kept["dana"], Data("pw".utf8), "sealed, never the password itself")
        XCTAssertFalse(phone.settings.values.values.contains { $0 is Data }, "nothing of it in the settings")
        let again = phone.restarted()
        XCTAssertTrue(again.model.biometrics.isOn("dana"))
        XCTAssertTrue(again.model.biometrics.canOpen("dana"), "a new process opens the kept copy")
        again.model.unlockWithBiometrics(username: "dana")
        XCTAssertNotNil(again.model.open)
        XCTAssertEqual(phone.keys.prompts.last, "Unlock SecretSpace")
    }

    func testAnUnlockWithThePasswordKeepsItForTheNextStart() {
        let phone = Phone("bio-remember")
        makeLocalAccount(phone)
        phone.model.turnOnBiometrics(password: "pw")
        phone.model.lock()
        phone.model.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(phone.model.open)
        XCTAssertNotNil(phone.keys.kept["dana"])
        let again = phone.restarted()
        again.model.unlockWithBiometrics(username: "dana")
        XCTAssertNotNil(again.model.open)
    }

    func testLockingKeepsTheSealedCopy() {
        let phone = Phone("bio-lock")
        makeLocalAccount(phone)
        let m = phone.model
        m.turnOnBiometrics(password: "pw")
        m.lock()
        XCTAssertNotNil(phone.keys.kept["dana"], "a lock is not a reason to drop it")
        XCTAssertTrue(m.biometrics.canOpen("dana"))
        XCTAssertTrue(phone.restarted().model.biometrics.canOpen("dana"))
    }

    func testOffForAnAccountItIsNotOnFor() {
        let phone = Phone("bio-off")
        makeLocalAccount(phone)
        phone.model.lock()
        phone.model.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNil(phone.keys.kept["dana"], "off: nothing kept")
        XCTAssertFalse(phone.restarted().model.biometrics.canOpen("dana"))
    }

    func testAKeychainThatRefusesKeepsItOff() {
        let phone = Phone("bio-refuse")
        makeLocalAccount(phone)
        phone.keys.refuseToKeep = true
        var result: Bool? = nil
        phone.model.turnOnBiometrics(password: "pw") { result = $0 }
        XCTAssertEqual(result, false)
        XCTAssertEqual(phone.model.message, "The phone's key store refused: the Keychain refused")
        XCTAssertFalse(phone.model.biometricsOn)
        XCTAssertNil(phone.keys.keys["dana"])
    }

    func testANewFaceOrPasscodeTurnsItOff() {
        let phone = Phone("bio-new")
        makeLocalAccount(phone)
        let m = phone.model
        m.turnOnBiometrics(password: "pw")
        m.lock()
        phone.keys.answer = .invalidated
        m.unlockWithBiometrics(username: "dana")
        XCTAssertNil(m.open)
        XCTAssertEqual(m.message, "A fingerprint or the screen lock changed on this phone, so unlocking with it was turned " +
                       "off. Enter the master password, then turn it on again in Settings.")
        XCTAssertFalse(m.biometrics.isOn("dana"))
        XCTAssertNil(phone.keys.kept["dana"], "the sealed copy goes with it")
        XCTAssertFalse(phone.restarted().model.biometrics.canOpen("dana"))

        phone.keys.answer = .proves
        m.unlock(username: "dana", password: "pw", kit: nil)
        m.turnOnBiometrics(password: "pw")
        m.lock()
        phone.keys.answer = .unavailable
        m.unlockWithBiometrics(username: "dana")
        XCTAssertEqual(m.message, "Unlocking with fingerprint is not available any more. Enter the master password.")
        XCTAssertFalse(m.biometrics.isOn("dana"))
        XCTAssertNil(phone.keys.kept["dana"])
    }

    func testAPasswordChangedOnAnotherDeviceIsForgotten() {
        let phone = Phone("bio-changed")
        makeLocalAccount(phone)
        let m = phone.model
        m.turnOnBiometrics(password: "pw")
        m.lock()
        phone.keys.answer = .wrongBytes
        m.unlockWithBiometrics(username: "dana")
        XCTAssertNil(m.open)
        XCTAssertEqual(m.message, "The master password was changed. Enter the new one.")
        XCTAssertFalse(m.biometrics.canOpen("dana"))
        XCTAssertTrue(m.biometrics.isOn("dana"), "still on: the next unlock with the password seals it again")
        XCTAssertNil(phone.keys.kept["dana"], "the stale copy is dropped from the phone too")
        XCTAssertFalse(phone.restarted().model.biometrics.canOpen("dana"), "so the next start does not offer it")
        phone.keys.answer = .proves
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(m.open)
        XCTAssertNotNil(phone.keys.kept["dana"], "the right password, sealed again")
        XCTAssertTrue(phone.restarted().model.biometrics.canOpen("dana"))
    }

    func testAPasswordChangedOnAnotherDeviceIsForgottenAfterARestart() {
        let phone = Phone("bio-changed-start")
        makeLocalAccount(phone)
        phone.model.turnOnBiometrics(password: "pw")
        let again = phone.restarted()
        phone.keys.answer = .wrongBytes
        again.model.unlockWithBiometrics(username: "dana")
        XCTAssertNil(again.model.open)
        XCTAssertEqual(again.model.message, "The master password was changed. Enter the new one.")
        XCTAssertFalse(again.model.biometrics.canOpen("dana"))
        XCTAssertNil(phone.keys.kept["dana"])
    }

    func testAPhoneWithoutFaceIDSaysWhy() {
        let keys = FakeKeyVault()
        keys.unavailableBecause = "Set up Face ID or a passcode in the iPhone's settings first."
        let phone = Phone("bio-none", keys: keys)
        makeLocalAccount(phone)
        XCTAssertEqual(phone.model.biometricsNote, "Set up Face ID or a passcode in the iPhone's settings first.")
        keys.refuseToMake = true
        keys.unavailableBecause = nil
        phone.model.turnOnBiometrics(password: "pw")
        XCTAssertEqual(phone.model.message, "The phone's key store refused: no secure hardware")
    }

    func testTheMasterPasswordChangeKeepsFaceIDWorking() {
        let phone = Phone("password")
        makeLocalAccount(phone)
        let m = phone.model
        m.turnOnBiometrics(password: "pw")
        XCTAssertEqual(AppModel.passwordProblem(current: "pw", new: "", again: ""), nil)
        XCTAssertEqual(AppModel.passwordProblem(current: "pw", new: "new", again: "ne"), "The two new passwords are not the same.")
        XCTAssertEqual(AppModel.passwordProblem(current: "pw", new: "pw", again: "pw"), "That is the current one.")
        XCTAssertFalse(AppModel.canChangePassword(current: "pw", new: "pw", again: "pw"))
        XCTAssertTrue(AppModel.canChangePassword(current: "pw", new: "new", again: "new"))
        XCTAssertEqual(m.passwordNote, "The vaults stay as they are: only the lock on the account's keys changes.")
        var done = false
        m.changePassword(current: "nope", new: "new") { done = true }
        XCTAssertEqual(m.message, "That is not the current master password.")
        XCTAssertFalse(done)
        let before = phone.keys.kept["dana"]
        m.changePassword(current: "pw", new: "new") { done = true }
        XCTAssertTrue(done)
        XCTAssertEqual(m.message, "Master password changed")
        XCTAssertNotNil(phone.keys.kept["dana"])
        XCTAssertNotEqual(phone.keys.kept["dana"], before, "the kept copy is replaced with the new password")
        let again = phone.restarted()
        again.model.unlockWithBiometrics(username: "dana")
        XCTAssertNotNil(again.model.open, "after a restart Face ID gives the new password too")
        m.lock()
        m.unlockWithBiometrics(username: "dana")
        XCTAssertNotNil(m.open, "Face ID gives the new password")
        m.lock()
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNil(m.open)
        m.unlock(username: "dana", password: "new", kit: nil)
        XCTAssertNotNil(m.open)
    }

    // ------------------------------------------------------------------ the phrase and recovery
    func testANewPhraseIsShownThenSavedAndTheOldOneOpensNothing() {
        let phone = Phone("phrase")
        let old = makeLocalAccount(phone)
        let m = phone.model
        m.screen = .settings
        m.startNewPhrase(password: "pw")
        XCTAssertEqual(m.screen, .newPhrase)
        XCTAssertEqual(m.newPhraseNote, "Write these 12 words on paper, in order. When you save them, the old words stop working.")
        m.dropNewPhrase()
        XCTAssertNil(m.newPhrase)
        XCTAssertEqual(m.screen, .settings)
        m.startNewPhrase(password: "pw")
        let fresh = m.newPhrase!.recoveryPhrase
        m.saveNewPhrase()
        XCTAssertEqual(m.message, "New recovery phrase saved. The old one opens nothing any more.")
        XCTAssertEqual(m.screen, .settings)
        m.lock()
        m.startRecovery(username: "dana", phrase: old, url: "https://", certificate: nil)
        XCTAssertNil(m.recovering)
        XCTAssertNotNil(m.message)
        m.startRecovery(username: "dana", phrase: fresh, url: "https://", certificate: nil)
        XCTAssertNotNil(m.recovering, m.message ?? "")
    }

    func testAForgottenPasswordIsRecoveredWithTheWords() {
        let phone = Phone("recover")
        let phrase = makeLocalAccount(phone)
        let m = phone.model
        m.lock()
        XCTAssertTrue(m.recoverHere("dana"))
        XCTAssertFalse(m.recoverHere("nobody"))
        m.screen = .recover(username: "dana")
        m.startRecovery(username: "dana", phrase: phrase, url: "https://", certificate: nil)
        XCTAssertEqual(m.screen, .recoverPassword)
        XCTAssertEqual(m.recoverPasswordNote(), "Choose a new master password for “dana”.")
        m.prepareRecovery(password: "fresh")
        XCTAssertEqual(m.screen, .recoverKit)
        let kit = m.recoveryKit()!
        XCTAssertTrue(kit.text.contains(m.recovered!.secretKeyText))
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(m.open, "nothing is changed before Recover")
        m.lock()
        m.screen = .recoverKit
        m.finishRecovery()
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.recovering)
        XCTAssertNil(m.recovered)
        XCTAssertEqual(m.message, "Account recovered. Use the new master password from now on.")
        m.lock()
        m.unlock(username: "dana", password: "fresh", kit: nil)
        XCTAssertNotNil(m.open)
    }

    func testMistypedWordsAreSaidAndCancellingGoesHome() {
        let phone = Phone("recover-bad")
        makeLocalAccount(phone)
        let m = phone.model
        m.lock()
        m.startRecovery(username: "dana", phrase: "these are not the words", url: "", certificate: nil)
        XCTAssertNil(m.recovering)
        XCTAssertFalse((m.message ?? "").isEmpty)
        m.cancelRecovery()
        XCTAssertEqual(m.screen, .unlock(username: "dana"))
    }

    // ------------------------------------------------------------------ the server's admin page
    func testAnAccountWithoutAServerHasNoAdminPageAndOnlyHttpsIsOpened() {
        let phone = Phone("admin-page")
        makeLocalAccount(phone)
        let m = phone.model
        m.checkAdminPage()
        XCTAssertEqual(m.adminPage, .hidden, "on this phone only: no link")
        XCTAssertFalse(m.openAdminPage())
        XCTAssertEqual(m.message, "Could not open the server's admin page")
        // even a link, without a server: nothing opened
        m.adminPage = .link("https://10.10.10.3/admin")
        XCTAssertFalse(m.openAdminPage())
        m.adminPage = .off
        XCTAssertFalse(m.openAdminPage())
        XCTAssertEqual(m.message, "The server's admin page is off")
        XCTAssertEqual(phone.links.opened, [])
    }

    func testOnlyAnHttpsAdminPageReachesTheBrowser() throws {
        let phone = Phone("admin-https")
        makeLocalAccount(phone)
        let m = phone.model
        try m.open!.account.setServer("https://10.10.10.3:59872", caFile: "")
        for refused in ["http://10.10.10.3/admin", "javascript:alert(1)", "https:///admin"] {
            m.adminPage = .link(refused)
            XCTAssertFalse(m.openAdminPage(), refused)
        }
        XCTAssertEqual(phone.links.opened, [])
        m.adminPage = .link("https://10.10.10.3/admin")
        XCTAssertTrue(m.openAdminPage())
        XCTAssertEqual(phone.links.opened, ["https://10.10.10.3/admin"])
    }

    // ------------------------------------------------------------------ updates
    func testTheUpdateCheckSaysWhatItFound() {
        let phone = Phone("update")
        let m = phone.model
        XCTAssertEqual(phone.releases.asked, 0, "off until turned on")
        phone.releases.release = UpdateCheck.Release(version: AppVersion.VERSION, page: UpdateCheck.PAGE)
        m.checkForUpdate()
        XCTAssertEqual(m.message, "SecretSpace \(AppVersion.VERSION) is the newest version")
        XCTAssertNil(m.newerRelease)
        m.message = nil
        m.checkForUpdate(quiet: true)
        XCTAssertNil(m.message)
        phone.releases.release = UpdateCheck.Release(version: "99.0.0", page: "https://example/99")
        m.checkForUpdate(quiet: true)
        XCTAssertEqual(m.message, "SecretSpace 99.0.0 is available (you have \(AppVersion.VERSION)): Settings → Updates")
        XCTAssertEqual(m.newerRelease?.version, "99.0.0")
        phone.releases.error = IOError("could not reach GitHub (offline)")
        m.checkForUpdate()
        XCTAssertEqual(m.message, "Could not check for a new version: could not reach GitHub (offline)")
        m.message = nil
        m.checkForUpdate(quiet: true)
        XCTAssertNil(m.message)

        phone.settings.set("check_updates", true)
        let started = phone.restarted()
        XCTAssertEqual(started.releases.asked, 1, "asked at start when turned on")
    }

    // ------------------------------------------------------------------ import and export
    func testImportShowsWhatIsNewThenAddsItAndExportWritesPlainText() throws {
        let phone = Phone("import")
        makeLocalAccount(phone)
        let m = phone.model
        let vid = m.open!.account.personalId
        let csv = file("name,url,username,password,note,totp,extra\nGitHub,https://github.com,dana,pw1,n,,x\n" +
                       "Bank,,d.b,pw2,,,\nGitHub,https://github.com,dana,pw1,n,,x\n", named: "export.csv")
        var asked: AppModel.ImportAsk? = nil
        m.readImport(csv, vaultId: vid, vaultName: "Personal") { asked = $0 }
        let ask = try XCTUnwrap(asked, m.message ?? "")
        XCTAssertTrue(ask.message.hasPrefix("Found 2 new account(s) in “export.csv”.\n1 duplicate(s) will be skipped."),
                      ask.message)
        XCTAssertTrue(ask.message.hasSuffix("\n\nAdd them to “Personal”?"))
        m.importPlanned(ask)
        XCTAssertEqual(m.message, "Imported 2 account(s)")
        XCTAssertEqual(Set(m.listed()), ["GitHub", "Bank"])
        asked = nil
        m.readImport(csv, vaultId: vid, vaultName: "Personal") { asked = $0 }
        XCTAssertNil(asked)
        XCTAssertEqual(m.message, "Those entries are already in “Personal”")
        m.readImport(file("name,username,password\n", named: "empty.csv"), vaultId: vid, vaultName: "Personal") { asked = $0 }
        XCTAssertNil(asked)
        XCTAssertEqual(m.message, "No accounts found in that file")
        m.readImport(URL(fileURLWithPath: "/nonexistent/file.csv"), vaultId: vid, vaultName: "Personal") { asked = $0 }
        XCTAssertEqual(m.message, "Could not read the file: That file cannot be read.")

        var made: AppModel.ExportFile? = nil
        m.exportFile(vid, json: false, password: "pw") { made = $0 }
        let out = try XCTUnwrap(made)
        XCTAssertEqual(out.name, "dana-passwords.csv")
        XCTAssertEqual(out.count, 2)
        XCTAssertTrue(out.text.contains("GitHub"))
        m.exportFile(vid, json: true, password: "pw") { made = $0 }
        XCTAssertEqual(made?.name, "dana-passwords.json")
        XCTAssertEqual(made?.text.contains("Bank"), true)
        m.exported(out.count)
        XCTAssertEqual(m.message, "Exported 2 account(s) in plain text. Delete the file once you are done with it.")
        XCTAssertTrue(AppModel.exportWarning("Personal").hasPrefix("This writes every password of “Personal”"))
    }

    func testTheEmergencyKitOfTheOpenAccountCanBeSavedAgain() {
        let phone = Phone("kit-again")
        makeLocalAccount(phone)
        let m = phone.model
        var made: (name: String, text: String)? = nil
        m.accountKit(password: "pw") { made = $0 }
        let kit = made!
        XCTAssertEqual(kit.name, "SecretSpace Emergency Kit - dana.txt")
        XCTAssertTrue(kit.text.contains(m.open!.account.secretKeyText))
        let target = tempDir("kit").appendingPathComponent("k.txt")
        m.saveText(target, kit.text, done: "Emergency Kit saved — print it or keep it offline")
        XCTAssertEqual(m.message, "Emergency Kit saved — print it or keep it offline")
        XCTAssertEqual(try String(contentsOf: target, encoding: .utf8), kit.text)
    }
}

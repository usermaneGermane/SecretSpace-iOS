import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// The first screens, a new account on this phone, the unlock with its
/// delay after wrong passwords, locking and coming back (Android's AppState).
final class GettingInTests: XCTestCase {
    func testAPhoneWithoutAccountsWelcomesAndOneWithAnAccountAsksForItsPassword() {
        let phone = Phone("first")
        XCTAssertEqual(phone.model.screen, .welcome)
        makeLocalAccount(phone, "dana")
        XCTAssertEqual(phone.restarted().model.screen, .unlock(username: "dana"))
    }

    func testANewAccountOnThisPhoneGoesThroughItsFourSteps() {
        let phone = Phone("create")
        let m = phone.model
        m.screen = .create
        XCTAssertFalse(AppModel.canStartCreate(onServer: false, url: "", username: "dana", password: "pw", again: "px"))
        XCTAssertEqual(AppModel.againNote("pw", "px").0, "The two passwords differ.")
        XCTAssertTrue(AppModel.canStartCreate(onServer: false, url: "", username: "dana", password: "pw", again: "pw"))
        XCTAssertFalse(AppModel.canStartCreate(onServer: true, url: "https://", username: "dana", password: "pw", again: "pw"))

        m.startCreate(url: nil, certificate: nil, code: "", username: " dana ", password: "pw")
        XCTAssertEqual(m.screen, .createKit)
        XCTAssertNil(m.busy)
        let made = m.creating!.made
        XCTAssertEqual(made.username, "dana")
        XCTAssertTrue(m.store.listAccounts().isEmpty, "nothing is written before the last step")
        let kit = m.newKit()!
        XCTAssertEqual(kit.name, "SecretSpace Emergency Kit - dana.txt")
        XCTAssertTrue(kit.text.contains(made.secretKeyText))
        XCTAssertTrue(kit.text.contains("(none - this account is on this phone only)"))
        let saved = tempDir("kit").appendingPathComponent("kit.txt")
        m.saveKit(saved)
        XCTAssertEqual(m.message, "Emergency Kit saved — print it or keep it offline")
        XCTAssertEqual(try String(contentsOf: saved, encoding: .utf8).contains(made.secretKeyText), true)

        XCTAssertEqual(m.kitSaved(false), "Save or print the kit, then tick the box.")
        XCTAssertEqual(m.screen, .createKit)
        XCTAssertNil(m.kitSaved(true))
        XCTAssertEqual(m.screen, .createWords)
        m.screen = .createCheck
        XCTAssertEqual(AppModel.checkWordsHeading(), "Type words 3, 7 and 11 from your paper copy.")
        let words = made.recoveryPhrase.split(separator: " ").map(String.init)
        XCTAssertEqual(m.createChecked([3: words[2], 7: "wrong", 11: "nope"], code: ""),
                       "Word 7, 11 do not match. Look at your paper copy again.")
        XCTAssertEqual(m.createChecked([3: words[2], 7: words[6], 11: "nope"], code: ""),
                       "Word 11 does not match. Look at your paper copy again.")
        XCTAssertNil(m.open)
        XCTAssertNil(m.createChecked([3: words[2], 7: words[6], 11: words[10]], code: ""))
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.creating)
        XCTAssertEqual(m.screen, .vault)
        XCTAssertEqual(m.vaultId, m.open!.account.personalId)
        XCTAssertEqual(m.message, "Account “dana” created on this phone. To keep a copy on your server, see Settings → Sync server.")
        XCTAssertEqual(m.store.listAccounts(), ["dana"])
        XCTAssertEqual(m.whereText, "On this phone only")
    }

    func testANameTakenOrAPasswordMissingIsSaidAndNothingMoves() {
        let phone = Phone("taken")
        makeLocalAccount(phone, "dana")
        let m = phone.model
        m.lock()
        m.screen = .create
        m.startCreate(url: nil, certificate: nil, code: "", username: "dana", password: "pw")
        XCTAssertEqual(m.message, "There is already an account “dana”.")
        XCTAssertEqual(m.screen, .create)
        m.startCreate(url: nil, certificate: nil, code: "", username: "erik", password: "")
        XCTAssertEqual(m.message, "Master password is required.")
        XCTAssertNil(m.creating)
    }

    func testCancellingANewAccountGoesHome() {
        let phone = Phone("cancel")
        let m = phone.model
        m.startCreate(url: nil, certificate: nil, code: "", username: "dana", password: "pw")
        m.cancelCreate()
        XCTAssertNil(m.creating)
        XCTAssertEqual(m.screen, .welcome)
    }

    func testWrongPasswordsSlowTheNextTryDownAndTheRightOneResetsIt() {
        let phone = Phone("lockout")
        makeLocalAccount(phone, "dana")
        let m = phone.model
        m.lock()
        XCTAssertEqual(m.screen, .unlock(username: "dana"))
        for _ in 1...3 {
            m.unlock(username: "dana", password: "nope", kit: nil)
            XCTAssertEqual(m.message, "Wrong master password or Secret Key.")
        }
        m.unlock(username: "dana", password: "nope", kit: nil)
        XCTAssertEqual(m.message, "Wrong master password or Secret Key. Wait 5 seconds before the next try.")
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertEqual(m.message, "Too many wrong tries. Wait 5 seconds, then try again.")
        XCTAssertNil(m.open, "not even the right password opens it during the wait")
        phone.clock.now += 5
        m.message = nil
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.message)
        XCTAssertEqual(m.lockout.failures("dana"), 0)
    }

    func testAPhoneWithoutTheSecretKeyAsksForTheKit() {
        let phone = Phone("kit")
        makeLocalAccount(phone, "dana")
        let secret = phone.model.open!.account.secretKeyText
        /// The same files, opened by an app whose store has lost the Secret Key.
        final class Forgetful: SecretStore {
            func protect(_ secret: Data, username: String, password: String) throws -> JSON { try cheap.protect(secret, username: username, password: password) }
            func unprotect(_ record: JSON?, username: String, password: String) throws -> Data { throw SecretKeyUnavailable("gone") }
        }
        let again = Phone("kit2", root: phone.root, secrets: Forgetful())
        var asked = false
        again.model.unlock(username: "dana", password: "pw", kit: nil) { asked = true }
        XCTAssertTrue(asked)
        XCTAssertNil(again.model.open)
        again.model.unlock(username: "dana", password: "pw", kit: secret) { XCTFail("the kit was given") }
        XCTAssertNotNil(again.model.open)
    }

    func testTheAppLocksAfterTheChosenTimeAwayButNotForAPickerOrPrompt() {
        let phone = Phone("away")
        makeLocalAccount(phone)
        let m = phone.model
        XCTAssertEqual(m.settings.lockMinutes, 1)
        m.wentAway()
        phone.clock.now += 59
        m.cameBack()
        XCTAssertNotNil(m.open, "less than a minute")
        m.wentAway()
        phone.clock.now += 60
        m.away = true                      // the document picker was in front
        m.cameBack()
        XCTAssertNotNil(m.open, "a picker is not leaving the app")
        XCTAssertFalse(m.away, "the next leaving counts again")
        m.wentAway()
        phone.clock.now += 60
        m.cameBack()
        XCTAssertNil(m.open)
        XCTAssertEqual(m.screen, .unlock(username: "dana"))

        m.settings.setLockMinutes(0)
        m.unlock(username: "dana", password: "pw", kit: nil)
        m.wentAway()
        m.cameBack()
        XCTAssertNil(m.open, "0: as soon as it leaves the screen")
    }

    func testAHalfMadeAccountIsDroppedAfterTenMinutesAway() {
        let phone = Phone("drop")
        let m = phone.model
        m.startCreate(url: nil, certificate: nil, code: "", username: "dana", password: "pw")
        m.wentAway()
        phone.clock.now += 9 * 60
        m.cameBack()
        XCTAssertNotNil(m.creating, "the words are being written down")
        m.wentAway()
        phone.clock.now += 10 * 60 + 1
        m.cameBack()
        XCTAssertNil(m.creating)
        XCTAssertEqual(m.screen, .welcome)
    }

    func testLockingForgetsWhatIsOpenAndClearsACopiedPassword() {
        let phone = Phone("lock")
        makeLocalAccount(phone)
        let m = phone.model
        m.startNewPhrase(password: "pw")
        XCTAssertNotNil(m.newPhrase)
        m.copy("Password", "s3cret", sensitive: true)
        XCTAssertEqual(phone.pasteboard.string, "s3cret")
        m.lock()
        XCTAssertNil(m.open)
        XCTAssertNil(m.vaultId)
        XCTAssertNil(m.newPhrase)
        XCTAssertNil(phone.pasteboard.string)
        XCTAssertEqual(m.screen, .unlock(username: "dana"))
    }

    func testRemovingTheAccountNeedsItsPassword() {
        let phone = Phone("remove")
        makeLocalAccount(phone)
        let m = phone.model
        XCTAssertEqual(AppModel.removeAccountText, "This account is on this phone only: removing it deletes all its passwords for good.")
        XCTAssertFalse(m.removeAccount(password: "nope"))
        XCTAssertEqual(m.message, "That is not the master password.")
        XCTAssertNotNil(m.open)
        XCTAssertTrue(m.removeAccount(password: "pw"))
        XCTAssertNil(m.open)
        XCTAssertEqual(m.store.listAccounts(), [])
        XCTAssertEqual(m.screen, .welcome)
    }

    func testOnlyOneThingRunsAtATime() {
        let phone = Phone("busy", queued: true)
        let m = phone.model
        var ran = 0
        m.run("First…") { ran += 1 }
        m.run("Second…") { ran += 10 }
        XCTAssertEqual(m.busy, "First…")
        phone.worker.drain()
        XCTAssertEqual(ran, 1, "a second press while one runs is ignored")
        XCTAssertNil(m.busy)
        let before = m.version
        m.run("Failing…") { throw AppError("It went wrong.") }
        phone.worker.drain()
        XCTAssertEqual(m.message, "It went wrong.")
        XCTAssertEqual(m.version, before + 1, "the lists are drawn again after")
    }

    func testAnAccountOnThisPhoneHasNoSync() {
        let phone = Phone("nosync")
        makeLocalAccount(phone)
        phone.model.sync()
        XCTAssertEqual(phone.model.message, "This account is not on a server.")
    }
}

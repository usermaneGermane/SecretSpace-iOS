import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// 6.0: a server that says it forgot this account's login is put to the user, in the PC's words.
final class LoginQuestionTests: XCTestCase {
    func testTheWordsAreThePcsAndSayThisPhone() {
        XCTAssertEqual(LoginQuestion.title, "The server has forgotten this login")
        XCTAssertEqual(LoginQuestion.yes, "Register again")
        XCTAssertEqual(LoginQuestion.text.components(separatedBy: "\n\n").count, 3)
        for said in ["put back a backup from before the update to 6.0. Ask them first.", "choose “Register again”",
                     "choose “Cancel”: this may not be the real server.", "Your vaults stay on this phone either way."] {
            XCTAssertTrue(LoginQuestion.text.contains(said), said)
        }
        XCTAssertFalse(LoginQuestion.text.contains("computer"))
    }

    // ------------------------------------------------------------------ against the lab server
    /// An account of its own, signed in on this phone; then the server forgets its login.
    private func forgotten(_ who: String, queued: Bool = false) throws -> (Phone, password: String, kit: String) {
        try Lab.need()
        let made = Lab.pc("new_account", ["who": who])
        let phone = Phone(who, queued: queued), password = made["password"] as! String, kit = made["secret_key_text"] as! String
        phone.model.signIn(url: Lab.url, certificate: Lab.certificate, username: who, password: password, kit: kit)
        phone.worker.drain()
        XCTAssertNotNil(phone.model.open, phone.model.message ?? "")
        forget(who)
        return (phone, password, kit)
    }
    private func forget(_ who: String) { Lab.pc("forget_login", ["who": who]) }
    private func registered(_ who: String) -> Bool { (Lab.pc("login_record", ["who": who])["record"] as! Obj).contains("login_public") }

    func testSyncAsksCancelChangesNothingAndAYesIsOneTry() throws {
        let (phone, _, _) = try forgotten("lq1")
        let m = phone.model
        m.sync()
        XCTAssertNotNil(m.loginQuestion)
        XCTAssertNil(m.syncTrouble)
        m.answerLogin(registerAgain: false)
        XCTAssertNil(m.loginQuestion)
        XCTAssertEqual(m.message, LoginQuestion.notSynced)
        XCTAssertFalse(registered("lq1"))
        m.sync()
        XCTAssertNotNil(m.loginQuestion, "asked again: a no is not remembered as a yes")
        m.answerLogin(registerAgain: true)
        XCTAssertNil(m.loginQuestion)
        XCTAssertTrue(registered("lq1"), m.message ?? "")
        XCTAssertTrue(m.message?.hasPrefix("Synced") == true || m.message?.contains("Up to date") == true, m.message ?? "")
        forget("lq1")
        m.sync()
        XCTAssertNotNil(m.loginQuestion, "the yes counted once")
        m.lock()
        XCTAssertNil(m.loginQuestion, "not over the lock screen")
        m.answerLogin(registerAgain: true)                          // a press that comes too late
        XCTAssertFalse(registered("lq1"))
    }

    /// What runs by itself after an unlock, and a new master password: a message, no question.
    func testWhatRunsByItselfOnlySaysIt() throws {
        let (phone, password, _) = try forgotten("lq2")
        let m = phone.model
        m.setSyncOnUnlock(true)
        m.lock()
        m.message = nil
        m.unlock(username: "lq2", password: password, kit: nil)
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.loginQuestion)
        XCTAssertTrue(m.message?.contains("does not know this account's login any more") == true, m.message ?? "nothing said")
        XCTAssertFalse(registered("lq2"))
    }

    func testConnectingAndSigningInAsk() throws {
        let (phone, password, kit) = try forgotten("lq3")
        let m = phone.model
        m.disconnect()
        m.screen = .connect
        m.connect(url: Lab.url, certificate: Lab.certificate, code: "")
        XCTAssertNotNil(m.loginQuestion)
        XCTAssertNil(m.open?.account.server)
        m.answerLogin(registerAgain: true)
        XCTAssertNotNil(m.open?.account.server, m.message ?? "")
        XCTAssertTrue(registered("lq3"))

        forget("lq3")
        m.lock()
        m.signIn(url: Lab.url, certificate: Lab.certificate, username: "lq3", password: password, kit: kit)
        XCTAssertNil(m.open)
        XCTAssertNotNil(m.loginQuestion)
        m.message = nil
        m.answerLogin(registerAgain: false)
        XCTAssertNil(m.open)
        XCTAssertFalse(registered("lq3"))
        m.signIn(url: Lab.url, certificate: Lab.certificate, username: "lq3", password: password, kit: kit)
        m.answerLogin(registerAgain: true)
        XCTAssertNotNil(m.open, m.message ?? "")
        XCTAssertTrue(registered("lq3"))
    }

    /// Locked while the sync ran: its answer does not come up over the lock screen.
    func testAnAnswerThatComesAfterTheLockAsksNothing() throws {
        let (phone, _, _) = try forgotten("lq4", queued: true)
        let m = phone.model
        m.sync()
        m.lock()
        phone.worker.drain()
        XCTAssertNil(m.loginQuestion)
        XCTAssertFalse(registered("lq4"))
    }
}

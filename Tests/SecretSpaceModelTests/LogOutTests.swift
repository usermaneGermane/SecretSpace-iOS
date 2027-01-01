import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// 6.0.1: "Log out of this device" and "Changed it on another device?", against the lab server.
final class LogOutTests: XCTestCase {
    private var kits: [String: String] = [:]

    private func person(_ who: String, queued: Bool = false) throws -> Phone {
        try Lab.need()
        let made = Lab.pc("new_account", ["who": who])
        kits[who] = made["secret_key_text"] as? String
        let phone = Phone(who, queued: queued)
        signIn(who, phone)
        return phone
    }

    private func signIn(_ who: String, _ phone: Phone, password: String? = nil) {
        phone.model.signIn(url: Lab.url, certificate: Lab.certificate, username: who, password: password ?? "\(who)'s pass",
                           kit: kits[who]!)
        phone.worker.drain()
        XCTAssertNotNil(phone.model.open, phone.model.message ?? "")
        phone.model.message = nil
    }

    private func add(_ m: AppModel, _ site: String) {
        let id = m.open!.account.personalId
        m.change { try $0.add(id, site, "me", "1") }
    }

    private func onServer(_ who: String) -> [String] { Lab.sitesIn(Lab.pcVaults(who)["Personal"]).sorted() }
    private func server(_ m: AppModel, _ url: String) throws {
        try m.open!.account.setInfo("server", .object([("url", .string(url)), ("ca_file", .string(Lab.s("ca_file")))]))
    }

    // ------------------------------------------------------------------ log out
    func testLoggingOutSyncsFirstAndLeavesNothingBehind() throws {
        let phone = try person("lo1"), m = phone.model
        m.turnOnBiometrics(password: "lo1's pass")
        XCTAssertTrue(m.biometrics.canOpen("lo1"))
        add(m, "Bank")                                      // still only here
        var right = 0
        m.logOut(password: "nope") { right += 1 }
        XCTAssertEqual(m.message, "That is not the master password.")
        XCTAssertNotNil(m.open)
        XCTAssertEqual(right, 0)
        m.logOut(password: "lo1's pass") { right += 1 }
        XCTAssertEqual(right, 1)
        XCTAssertNil(m.open)
        XCTAssertNil(m.logOutAsk)
        XCTAssertEqual(m.message, "Logged out. Your account is still on the server.")
        XCTAssertEqual(m.store.listAccounts(), [])
        XCTAssertEqual(m.screen, .welcome)
        XCTAssertFalse(m.biometrics.isOn("lo1"))
        XCTAssertNil(phone.keys.kept["lo1"], "the Keychain's copy too")
        XCTAssertNil(phone.keys.keys["lo1"])
        XCTAssertNil(phone.settings.string("synced:lo1"))
        XCTAssertEqual(onServer("lo1"), ["Bank"])
        phone.worker.pass(600)
        XCTAssertEqual(m.message, "Logged out. Your account is still on the server.")
        signIn("lo1", phone)
        XCTAssertEqual(m.listed(), ["Bank"], "and back in")
    }

    func testAServerThatIsAwayAsksAndCancelKeepsEverything() throws {
        let phone = try person("lo2"), m = phone.model
        try server(m, "https://127.0.0.1:9")
        add(m, "Bank")
        add(m, "Mail")
        m.logOut(password: "lo2's pass")
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.serverAway, "one dialog, not two")
        XCTAssertTrue(m.logOutAsk!.why[0].contains("can't be reached"), "\(m.logOutAsk!.why)")
        XCTAssertEqual(m.logOutAsk!.lost, ["“Personal”: 2 entries changed here"])
        m.logOutCancel()
        XCTAssertNil(m.logOutAsk)
        XCTAssertEqual(m.listed().sorted(), ["Bank", "Mail"])
        XCTAssertEqual(m.store.listAccounts(), ["lo2"])
        m.logOutAnyway()
        XCTAssertNotNil(m.open, "nothing was asked")
        m.logOut(password: "lo2's pass")
        m.logOutAnyway()
        XCTAssertNil(m.open)
        XCTAssertEqual(m.store.listAccounts(), [])
        XCTAssertEqual(m.message, "Logged out. Your account is still on the server.")
    }

    /// The server is away and nothing waits here: still not sure, so still asked.
    func testNotKnowingIsNotNothing() throws {
        let phone = try person("lo3"), m = phone.model
        try server(m, "https://127.0.0.1:9")
        m.logOut(password: "lo3's pass")
        XCTAssertNotNil(m.open)
        XCTAssertFalse(m.logOutAsk!.why.isEmpty)
        XCTAssertEqual(AppModel.lostText(LogOutAsk(why: [], lost: [], account: m.open!)),
                       "This phone knows of nothing that is only here, but it could not check that with your server.")
        m.lock()
        XCTAssertNil(m.logOutAsk, "not over the lock screen")
    }

    func testACancelledQuestionAndAForgottenLoginStopIt() throws {
        let phone = try person("lo4"), m = phone.model
        let id = m.open!.account.personalId
        add(m, "Bank")
        phone.worker.pass(1)
        XCTAssertEqual(onServer("lo4"), ["Bank"])
        let entry = Py.text(m.entry("Bank")!, "id")
        Lab.pc("edit", Obj([("who", "lo4"), ("site", "Bank"), ("fields", Obj([("password", "there")]))]))
        m.change { try $0.edit(id, entry, ["password": "here"]) }
        var asked = 0
        m.questionAsked = { q in
            asked += 1
            q.answer(nil)
        }
        m.logOut(password: "lo4's pass")
        XCTAssertEqual(asked, 1)
        XCTAssertNotNil(m.open)
        XCTAssertEqual(m.logOutAsk?.lost, ["“Personal”: 1 entry changed here"])
        m.logOutCancel()
        XCTAssertEqual(Py.text(m.entry("Bank")!, "password"), "here")

        Lab.pc("forget_login", ["who": "lo4"])
        m.logOut(password: "lo4's pass")
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.loginQuestion)
        XCTAssertNotNil(m.logOutAsk)
    }

    /// A vault that could not be synced: the others were, and it is named with what is in it.
    func testAVaultThatFailsIsNamed() throws {
        let phone = try person("lo5"), m = phone.model
        let id = try m.open!.createVault("Shed")
        m.sync()
        try m.open!.account.holdNewerKey(id, 7)
        try m.open!.add(id, "Lock", "me", "1")
        m.logOut(password: "lo5's pass")
        XCTAssertNotNil(m.open)
        XCTAssertNil(m.syncTrouble)
        XCTAssertTrue(m.logOutAsk!.why.contains { $0.contains("Shed") }, "\(m.logOutAsk!.why)")
        XCTAssertTrue(m.logOutAsk!.lost.contains { $0.hasPrefix("“Shed”") }, "\(m.logOutAsk!.lost)")
    }

    func testLockedMeanwhileNothingIsRemoved() throws {
        let phone = try person("lo6", queued: true), m = phone.model
        m.logOut(password: "lo6's pass")
        m.lock()
        phone.worker.drain()
        XCTAssertEqual(m.store.listAccounts(), ["lo6"])
        XCTAssertNil(m.logOutAsk)
    }

    func testAnAccountOnThisPhoneOnlyIsRemovedAsBefore() {
        let phone = Phone("lo-local")
        makeLocalAccount(phone)
        phone.model.logOut(password: "pw")
        XCTAssertNotNil(phone.model.open)
        XCTAssertTrue(phone.model.removeAccount(password: "pw"))
        XCTAssertNil(phone.model.open)
    }

    // ------------------------------------------------------------------ the password was changed on another device
    /// `who` on two phones, the password changed on the other one; this one is locked with something not synced.
    private func changedElsewhere(_ who: String) throws -> Phone {
        let phone = try person(who), m = phone.model
        m.turnOnBiometrics(password: "\(who)'s pass")
        m.setSyncAfterChange(false)
        add(m, "Only here")
        m.lock()
        let other = Phone("\(who)-other")
        signIn(who, other)
        add(other.model, "From the other")
        other.model.changePassword(current: "\(who)'s pass", new: "the new pass")
        other.model.sync()
        XCTAssertNil(m.otherDeviceServer(who), "not before a wrong password")
        m.unlock(username: who, password: "the new pass", kit: nil)
        XCTAssertNil(m.open)
        XCTAssertEqual(m.otherDeviceServer(who), Lab.url)
        m.message = nil
        return phone
    }

    private func folder(_ phone: Phone) -> [String: Data] {
        var all: [String: Data] = [:]
        for case let url as URL in FileManager.default.enumerator(at: phone.root, includingPropertiesForKeys: nil)!
        where !url.hasDirectoryPath && !url.path.contains("unlock_failures") {
            all[url.path] = try? Data(contentsOf: url)
        }
        return all
    }

    func testTheNewPasswordComesWithTheOldOneAndNothingHereIsLost() throws {
        let phone = try changedElsewhere("od1"), m = phone.model
        let before = folder(phone)
        var done = 0
        m.takeNewPassword(username: "od1", new: "the new pass", old: "not the old", kit: "") { done += 1 }
        XCTAssertTrue(m.message?.hasPrefix("The old master password is not right.") == true, m.message ?? "")
        XCTAssertEqual(folder(phone), before)
        m.takeNewPassword(username: "od1", new: "not the new", old: "od1's pass", kit: "") { done += 1 }
        XCTAssertTrue(m.message?.hasPrefix("Your server does not accept this new master password.") == true, m.message ?? "")
        XCTAssertEqual(folder(phone), before)
        XCTAssertNil(m.open)
        XCTAssertEqual(done, 0)
        m.message = nil
        m.takeNewPassword(username: "od1", new: "the new pass", old: "od1's pass", kit: "") { done += 1 }
        XCTAssertEqual(done, 1)
        XCTAssertNotNil(m.open, m.message ?? "")
        XCTAssertEqual(m.listed().sorted(), ["From the other", "Only here"])
        XCTAssertFalse(m.open!.hasUnsynced, "synced, though sync after a change is off")
        XCTAssertFalse(m.syncAfterChange, "this phone's settings stay")
        XCTAssertNil(m.otherDeviceServer("od1"))
        m.lock()
        m.unlock(username: "od1", password: "od1's pass", kit: nil)
        XCTAssertNil(m.open, "the old one is over")
        m.unlockWithBiometrics(username: "od1")
        XCTAssertNotNil(m.open, "Face ID holds the new one: \(m.message ?? "")")
    }

    func testTheSecretKeyDoesInsteadOfTheOldPassword() throws {
        let phone = try changedElsewhere("od2"), m = phone.model
        m.takeNewPassword(username: "od2", new: "the new pass", old: "", kit: kits["od2"]!)
        XCTAssertNotNil(m.open, m.message ?? "")
        XCTAssertEqual(m.listed().sorted(), ["From the other", "Only here"])
    }

    /// Recovered with the 12 words on another device: a new password and a new Secret Key. The one kept here never does.
    func testAfterARecoveryTheNewSecretKeyIsAskedFor() throws {
        try Lab.need()
        let maker = Phone("od5"), m = maker.model, name = "od5"
        m.startCreate(url: Lab.url, certificate: Lab.certificate, code: Lab.s("sign_up_code"), username: name, password: "first pass")
        let phrase = m.creating!.made.recoveryPhrase
        let words = phrase.split(separator: " ").map(String.init)
        XCTAssertNil(m.kitSaved(true))
        XCTAssertNil(m.createChecked(Dictionary(uniqueKeysWithValues: NewAccount.CHECK_WORDS.map { ($0, words[$0 - 1]) }),
                                     code: Lab.s("sign_up_code")))
        XCTAssertNotNil(m.open, m.message ?? "")
        m.setSyncAfterChange(false)
        m.sync()
        add(m, "Only here")
        m.lock()

        let r = Phone("od5-other").model
        r.startRecovery(username: name, phrase: phrase, url: Lab.url, certificate: Lab.certificate)
        r.prepareRecovery(password: "second pass")
        let newKey = r.recovered!.secretKeyText
        r.finishRecovery()
        XCTAssertNotNil(r.open, r.message ?? "")

        m.unlock(username: name, password: "second pass", kit: nil)
        XCTAssertFalse(m.askNewKey, "not before the server refused")
        let before = folder(maker)
        m.takeNewPassword(username: name, new: "second pass", old: "first pass", kit: "")
        XCTAssertNil(m.open)
        XCTAssertTrue(m.askNewKey)
        XCTAssertEqual(folder(maker), before)
        m.takeNewPassword(username: name, new: "second pass", old: "first pass", kit: newKey)
        XCTAssertNotNil(m.open, m.message ?? "")
        XCTAssertFalse(m.askNewKey)
        XCTAssertEqual(m.listed(), ["Only here"])
        XCTAssertFalse(m.open!.hasUnsynced)
        m.lock()
        m.unlock(username: name, password: "second pass", kit: nil)
        XCTAssertNotNil(m.open, "the new Secret Key is kept here now")
    }

    func testWithTheServerAwayNothingChangesAndItIsSaid() throws {
        let phone = try person("od3"), m = phone.model
        try server(m, "https://127.0.0.1:9")
        m.lock()
        m.unlock(username: "od3", password: "another", kit: nil)
        XCTAssertEqual(m.otherDeviceServer("od3"), "https://127.0.0.1:9")
        let before = folder(phone)
        m.takeNewPassword(username: "od3", new: "another", old: "od3's pass", kit: "")
        XCTAssertTrue(m.message?.hasPrefix("Your server cannot be reached.") == true, m.message ?? "")
        XCTAssertNil(m.open)
        XCTAssertEqual(folder(phone), before)
        m.unlock(username: "od3", password: "od3's pass", kit: nil)
        XCTAssertNotNil(m.open)
    }

    func testAForgottenLoginIsAskedAboutHereToo() throws {
        let phone = try changedElsewhere("od4"), m = phone.model
        Lab.pc("forget_login", ["who": "od4"])
        m.takeNewPassword(username: "od4", new: "the new pass", old: "od4's pass", kit: "")
        XCTAssertNil(m.open)
        XCTAssertNotNil(m.loginQuestion)
        m.answerLogin(registerAgain: true)
        XCTAssertNotNil(m.open, m.message ?? "")
    }

    func testItIsNotOfferedForAnAccountOnThisPhoneOnly() {
        let phone = Phone("od-local")
        makeLocalAccount(phone)
        let m = phone.model
        m.lock()
        m.unlock(username: "dana", password: "wrong", kit: nil)
        XCTAssertNil(m.open)
        XCTAssertNil(m.otherDeviceServer("dana"))
    }
}

import Foundation
import XCTest
@testable import SecretSpaceCore

/// An account made on the phone: the kit and words first, then the server, then this phone.
final class NewAccountTests: XCTestCase {
    private func newStore() -> AccountStore { AccountStore(tempDir("phone"), secrets: cheap) }
    private func prepare(_ store: AccountStore, _ name: String, _ pw: String = "pw") throws -> NewAccount {
        try NewAccount.prepare(store, name, pw, passes: 1, memoryKib: 64, lanes: 1)
    }

    func testNothingIsWrittenUntilTheServerHasIt() throws {
        let store = newStore()
        let made = try prepare(store, "dana")
        XCTAssertTrue(made.secretKeyText.hasPrefix("A4-"), made.secretKeyText)
        XCTAssertEqual(made.recoveryPhrase.split(separator: " ").count, 12)
        XCTAssertFalse(store.accountsDir.exists)
        assertThrows(ValueError.self) { try prepare(store, "dana", "") }
        assertThrows(ValueError.self) { try prepare(store, "../x") }
    }

    func testTheWordsTypedBackAreChecked() throws {
        let made = try prepare(newStore(), "dana")
        let words = made.recoveryPhrase.split(separator: " ").map(String.init)
        var typed: [Int: String] = [:]
        for n in NewAccount.CHECK_WORDS { typed[n] = " " + words[n - 1].uppercased() }
        XCTAssertEqual(made.phraseMismatches(typed), [])
        XCTAssertEqual(made.phraseMismatches([3: words[2], 7: "nope", 11: words[10]]), [7])
    }

    func testTheKitHoldsTheSecretKeyAndNotTheWords() throws {
        let made = try prepare(newStore(), "dana")
        let kit = made.emergencyKitText("https://10.0.0.1:59872/", created: "2026-01-02T03:04:05Z")
        XCTAssertTrue(kit.contains("Secret Key:   \(made.secretKeyText)"))
        XCTAssertTrue(kit.contains("Server:       https://10.0.0.1:59872\n"))
        XCTAssertTrue(kit.contains("Account:      dana"))
        let words = made.recoveryPhrase.split(separator: " ").map(String.init)
        XCTAssertFalse((0...9).contains { kit.contains(words[$0..<($0 + 3)].joined(separator: " ")) }, "no run of the words")
    }

    func testAnAccountOnThisPhoneOnlyNeedsNoServer() throws {
        let store = newStore()
        let made = try prepare(store, "gail", "gail's pass")
        let kit = made.emergencyKitText(nil, created: "2026-01-02T03:04:05Z")
        XCTAssertTrue(kit.contains("Server:       (none - this account is on this phone only)\n"))
        let account = try made.createHere(store)
        XCTAssertNil(account.server)
        XCTAssertEqual(try account.fingerprint, made.fingerprint)
        assertThrows(StateError.self) { try made.createHere(store) }
        assertThrows(StateError.self) { try prepare(store, "gail") }

        let open = OpenAccount(try store.unlock("gail", "gail's pass"))
        open.load()
        try open.add(open.account.personalId, "Kept here", "gail", "pw1")
        let reopened = OpenAccount(try store.unlock("gail", "gail's pass"))
        reopened.load()
        XCTAssertEqual(sites(reopened.entries(reopened.account.personalId)), ["Kept here"])
        let sync = assertThrows(SyncError.self) { try reopened.sync { _, _ in nil } }
        XCTAssertTrue(sync?.message.contains("not on a sync server") ?? false)
    }

    func testAnotherServerStartsTheVaultsAfresh() throws {
        let store = newStore()
        let account = try prepare(store, "hal").createHere(store)
        let team = try account.createVault("Team").hex
        try account.setServer("https://10.0.0.1:59872/", caFile: "/ca.crt")
        XCTAssertEqual(account.server?.text("url"), "https://10.0.0.1:59872")
        try account.markVault(team, ("on_server", .bool(true)), ("role", .string(AccountStore.ROLE_READER)))
        try account.setServer("http://10.0.0.1:59872", caFile: "")          // the same server, HTTPS turned off: kept
        XCTAssertTrue(account.vaultRecord(team).flag("on_server"))
        XCTAssertEqual(account.vaultRole(team), AccountStore.ROLE_READER)
        try account.setServer(nil)                                   // none: the vault is this phone's own again
        XCTAssertNil(account.server)
        XCTAssertFalse(account.vaultRecord(team).flag("on_server"))
        XCTAssertEqual(account.vaultRole(team), AccountStore.ROLE_OWNER)
        XCTAssertEqual(try account.vaultFile(team).name, "Team", "the name and key are kept")
        XCTAssertNil(try store.unlock("hal", "pw").server, "and it is on disk")
    }

    // ------------------------------------------------------------------ with the lab server
    func testAnAccountMadeOnThePhoneOpensOnAPc() throws {
        try Lab.need()
        let store = newStore()
        let made = try prepare(store, "frank", "frank's pass")

        let none = assertThrows(LoginFailed.self) { try made.createOn(store, Lab.url, Lab.ca, "") }
        XCTAssertTrue(none?.message.contains("sign-up code") ?? false)
        let wrong = assertThrows(LoginFailed.self) { try made.createOn(store, Lab.url, Lab.ca, "not-the-code") }
        XCTAssertEqual(wrong?.message, "The server did not accept that sign-up code.")
        XCTAssertFalse(store.accountExists("frank"), "nothing written while the server refuses")

        // the same Secret Key and words, tried again with the right code
        let account = try made.createOn(store, Lab.url, Lab.ca, " " + Lab.s("sign_up_code") + " ")
        XCTAssertEqual(try account.fingerprint, made.fingerprint)
        XCTAssertTrue(store.accountExists("frank"))
        assertThrows(StateError.self) { try made.createOn(store, Lab.url, Lab.ca, Lab.s("sign_up_code")) }

        // it opens again with the password only, and syncs
        let open = OpenAccount(try store.unlock("frank", "frank's pass"))
        open.load()
        try open.add(open.account.personalId, "Made on the phone", "frank", "s3cret")
        try Lab.sync(open)

        let onPc = Lab.pc("pc_sign_in", Obj([("who", "frank"), ("password", "frank's pass"),
                                             ("secret_key_text", made.secretKeyText), ("phrase", made.recoveryPhrase)]))
        XCTAssertEqual(onPc["fingerprint"] as? String, made.fingerprint)
        XCTAssertEqual(onPc["phrase_opens_it"] as? Bool, true, "the 12 words open the server's copy on a PC")
        let personal = (onPc["vaults"] as! Obj)["Personal"] as! Obj
        let entries = Entries.accountsOf(personal["data"] as! Obj)
        XCTAssertEqual(sites(entries), ["Made on the phone"])
        XCTAssertEqual(entries.first?["password"] as? String, "s3cret")
        XCTAssertTrue((personal["log"] as! PyList).items.allSatisfy { Py.eq($0, Changelog.OK) },
                      "the phone's change log checks out on the PC")

        // the name is taken now: another phone's new "frank" is refused, and writes nothing
        let other = self.newStore()
        let again = try prepare(other, "frank", "another pass")
        let taken = assertThrows(SyncError.self) { try again.createOn(other, Lab.url, Lab.ca, Lab.s("sign_up_code")) }
        XCTAssertTrue(taken?.message.contains("already has an account called \u{201C}frank\u{201D}") ?? false)
        XCTAssertFalse(other.accountExists("frank"))
    }

    func testAnAccountOnThisPhoneOnlyGoesOnAServerLater() throws {
        try Lab.need()
        let store = newStore()
        let made = try prepare(store, "ivy", "ivy's pass")
        try made.createHere(store)
        let open = OpenAccount(try store.unlock("ivy", "ivy's pass"))
        open.load()
        try open.add(open.account.personalId, "Before the server", "ivy", "first")
        let team = try open.account.createVault("Ivy's team").hex
        open.load()
        try open.add(team, "Shared later", "ivy", "second")

        let none = assertThrows(LoginFailed.self) { try AccountSync.connect(open.account, Lab.url, Lab.ca, "") }
        XCTAssertTrue(none?.message.contains("sign-up code") ?? false)
        let wrong = assertThrows(LoginFailed.self) { try AccountSync.connect(open.account, Lab.url, Lab.ca, "nope") }
        XCTAssertEqual(wrong?.message, "The server did not accept that sign-up code.")
        XCTAssertNil(try store.unlock("ivy", "ivy's pass").server, "nothing remembered while refused")

        XCTAssertEqual(try AccountSync.connect(open.account, Lab.url, Lab.ca, Lab.s("sign_up_code")), "created")
        XCTAssertEqual(try store.unlock("ivy", "ivy's pass").server?.text("url"), Lab.url)
        try Lab.sync(open)

        let onPc = Lab.pc("pc_sign_in", Obj([("who", "ivy"), ("password", "ivy's pass"),
                                             ("secret_key_text", made.secretKeyText), ("phrase", made.recoveryPhrase)]))
        XCTAssertEqual(onPc["fingerprint"] as? String, made.fingerprint)
        XCTAssertEqual(onPc["phrase_opens_it"] as? Bool, true)
        let vaults = onPc["vaults"] as! Obj
        XCTAssertEqual(Lab.sitesIn(vaults["Personal"]), ["Before the server"])
        XCTAssertEqual(Lab.sitesIn(vaults["Ivy's team"]), ["Shared later"], "a vault made before connecting goes there too")

        // stop syncing, then connect again: the server has it already, so no code is needed
        try open.account.setServer(nil)
        XCTAssertEqual(try AccountSync.connect(open.account, Lab.url, Lab.ca, ""), "joined")
        open.load()
        try Lab.sync(open)
        XCTAssertEqual(sites(open.entries(open.account.personalId)), ["Before the server"])

        // a phone-only account whose name is taken on the server is refused, and stays phone-only
        let other = self.newStore()
        let twin = try prepare(other, "ivy", "another pass").createHere(other)
        let taken = assertThrows(SyncError.self) { try AccountSync.connect(twin, Lab.url, Lab.ca, Lab.s("sign_up_code")) }
        XCTAssertTrue(taken?.message.contains("already has an account called \u{201C}ivy\u{201D}") ?? false)
        XCTAssertNil(try other.unlock("ivy", "another pass").server)
    }
}

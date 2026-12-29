import Foundation
import XCTest
@testable import SecretSpaceCore

/// A new master password, recovery with the 12 words, a new phrase, and the delay after wrong passwords.
final class RecoveryTests: XCTestCase {
    /// An account on this phone only, with a phrase the test knows and one entry.
    private func local() throws -> (AccountStore, String, OpenAccount) {
        let phrase = AccountCrypto.newRecoveryPhrase()
        let (store, open) = try localAccount(phrase: phrase)
        try open.add(open.account.personalId, "Bank", "me", "b4nk")
        return (store, phrase, open)
    }

    private func sitesOf(_ account: Account) throws -> [String] { sites(Entries.accountsOf(try account.loadVault())) }

    func testANewPasswordOnThePhone() throws {
        let (store, _, open) = try local()
        try AccountSync.changePassword(open.account, "pw-2")
        assertThrows(CryptoError.self) { try store.unlock("dana", "pw") }
        XCTAssertEqual(try sitesOf(try store.unlock("dana", "pw-2")), ["Bank"])
        XCTAssertTrue(open.account.checkPassword("pw-2"))
        assertThrows(ValueError.self) { try AccountSync.changePassword(open.account, "") }
    }

    func testTheWordsOpenAnAccountWhoseMasterPasswordIsForgotten() throws {
        let (store, phrase, open) = try local()
        let oldKit = open.account.secretKeyText
        let rest = phrase.split(separator: " ").dropFirst().joined(separator: " ")
        assertThrows(CryptoError.self) { try Recovery.openWithPhrase(store, "dana", "abandon " + rest) }
        assertThrows(ValueError.self) { try Recovery.openWithPhrase(store, "  ", phrase) }
        assertThrows(ValueError.self) { try Recovery.openWithPhrase(store, "nobody", phrase) }

        let opened = try Recovery.openWithPhrase(store, " dana ", phrase)
        XCTAssertTrue(opened.local)
        XCTAssertNil(opened.server)
        let pending = try Recovery.prepare(opened, "new-pw", passes: 1, memoryKib: 64, lanes: 1)
        XCTAssertNotEqual(pending.recoveryPhrase, phrase)
        XCTAssertNotEqual(pending.secretKeyText, oldKit, "the old Secret Key is sealed under the forgotten password")
        assertThrows(CryptoError.self) { try store.unlock("dana", "new-pw") }       // nothing written yet

        let account = try pending.save(store)
        XCTAssertEqual(try sitesOf(account), ["Bank"], "the same keys: the vaults open as they were")
        XCTAssertEqual(try sitesOf(try store.unlock("dana", "new-pw")), ["Bank"])
        assertThrows(CryptoError.self) { try store.unlock("dana", "pw") }
        assertThrows(CryptoError.self) { try Recovery.openWithPhrase(store, "dana", phrase) }   // the old words open nothing
        _ = try Recovery.openWithPhrase(store, "dana", pending.recoveryPhrase)

        let fresh = Recovery.NewPhrase(account)
        try fresh.save()
        assertThrows(CryptoError.self) { try Recovery.openWithPhrase(store, "dana", pending.recoveryPhrase) }
        _ = try Recovery.openWithPhrase(store, "dana", fresh.recoveryPhrase)
    }

    func testWrongPasswordsCostTime() throws {
        final class Clock: @unchecked Sendable { var now = 1_000.0 }
        let clock = Clock()
        let file = tempDir("lock").appendingPathComponent("unlock_failures.json")
        let lock = Lockout(file, uptime: { clock.now })
        XCTAssertEqual((1...8).map { Lockout.penaltyFor($0) }, [0, 0, 0, 5, 15, 60, 300, 300])
        for _ in 0..<3 { XCTAssertEqual(try lock.recordFailure("dana"), 0) }
        XCTAssertEqual(lock.remaining("dana"), 0)
        XCTAssertEqual(try lock.recordFailure("dana"), 5)
        XCTAssertEqual(lock.remaining("dana"), 5)
        clock.now += 3
        XCTAssertEqual(lock.remaining("dana"), 2)
        XCTAssertEqual(lock.remaining("someone else"), 0)
        XCTAssertEqual(try lock.recordFailure("dana"), 15)
        try lock.reset("dana")
        XCTAssertEqual(lock.remaining("dana"), 0)
        XCTAssertEqual(lock.failures("dana"), 0)

        // the phone restarts during a delay: its clock starts again, and only the time since then counts
        for _ in 0..<7 { try lock.recordFailure("dana") }
        XCTAssertEqual(lock.remaining("dana"), 300)
        clock.now += 100
        XCTAssertEqual(lock.remaining("dana"), 200)
        clock.now = 20
        XCTAssertEqual(lock.remaining("dana"), 280, "a restart shortens nothing")
        clock.now = 300
        XCTAssertEqual(lock.remaining("dana"), 0, "and never makes it longer than the delay itself")
        clock.now = 1_110
        XCTAssertEqual(lock.remaining("dana"), 0, "also when the uptime passes the moment of the last wrong try")

        // values that cannot be, and a file from before 5.4 (a time of day): the delay runs, once, never for ever
        for entry in [#"{"failures": 7, "wait": 1e300, "at": 300}"#, #"{"failures": 7, "until": 1}"#,
                      #"{"failures": 7, "until": 99999999999}"#] {
            clock.now = 300
            try Disk.writeText(file, #"{"dana": "# + entry + "}")
            XCTAssertEqual(lock.remaining("dana"), 300, entry)
            clock.now += 299
            XCTAssertEqual(lock.remaining("dana"), 1, entry)
            clock.now += 1
            XCTAssertEqual(lock.remaining("dana"), 0, entry)
        }
        XCTAssertGreaterThan(Uptime.seconds, 0)
        XCTAssertLessThan(Uptime.seconds, Date().timeIntervalSince1970 / 2, "not the time of day")
    }

    func testWhichAddressesAreUnencrypted() {
        for url in ["http://10.10.10.3:59872", " HTTP://nas.local/ ", "http://127.evil.example", "http://localhost.evil.example",
                    "http://localhost@evil.example", "http://127.0.0.1.evil.example", "http://[fe80::1]:1", "http:// bad host"] {
            XCTAssertTrue(Servers.isPlainRemote(url), url)
        }
        for url in ["https://10.10.10.3", "HTTPS://nas", "http://localhost:8080", "http://127.0.0.1:59872", "http://[::1]:1",
                    "", "nas.local"] {
            XCTAssertFalse(Servers.isPlainRemote(url), url)
        }
    }

    // ------------------------------------------------------------------ with the lab server
    /// A PC that does not have gus signs in with these, and opens his account with the phrase.
    private func pcSignIn(_ password: String, _ kit: String, _ phrase: String) -> Obj {
        Lab.pc("pc_sign_in", Obj([("who", "gus"), ("password", password), ("secret_key_text", kit), ("phrase", phrase)]))
    }

    private func pcSites(_ reply: Obj) -> Set<String> { Set(Lab.sitesIn((reply["vaults"] as! Obj)["Personal"])) }

    func testOnAServerTheServerIsChangedFirst() throws {
        try Lab.need()
        let gus = Lab.person("gus")
        let store = AccountStore(tempDir("gus-phone"))
        let account = try AccountSync.signIn(store, Lab.url, Lab.ca, "gus", gus["password"]!, gus["secret_key_text"]!).account
        let open = OpenAccount(account)
        open.load()
        try open.add(account.personalId, "Boat", "me", "b0at")
        try Lab.sync(open)

        // a new master password: the server has it, so a PC signs in with it (same kit, same phrase)
        try AccountSync.changePassword(account, "gus's new pass")
        try Lab.sync(open)                                         // the new login key works
        var onPc = pcSignIn("gus's new pass", gus["secret_key_text"]!, gus["phrase"]!)
        XCTAssertEqual(pcSites(onPc), ["Bike", "Boat"])
        XCTAssertEqual(onPc["phrase_opens_it"] as? Bool, true)

        // a phone without the account recovers it from the server with the words
        let other = AccountStore(tempDir("gus-new-phone"))
        assertThrows(ValueError.self) { try Recovery.openWithPhrase(other, "gus", gus["phrase"]!) }
        let opened = try Recovery.openWithPhrase(other, "gus", gus["phrase"]!, url: Lab.url, caFile: Lab.ca)
        XCTAssertFalse(opened.local)
        let pending = try Recovery.prepare(opened, "gus's third pass")
        let recovered = try pending.save(other)
        XCTAssertEqual(Set(try sitesOf(recovered)), ["Bike", "Boat"])
        onPc = pcSignIn("gus's third pass", pending.secretKeyText, pending.recoveryPhrase)
        XCTAssertEqual(pcSites(onPc), ["Bike", "Boat"])
        XCTAssertEqual(onPc["phrase_opens_it"] as? Bool, true)
        assertThrows(CryptoError.self) {
            try Recovery.openWithPhrase(AccountStore(tempDir("x")), "gus", gus["phrase"]!, url: Lab.url, caFile: Lab.ca)
        }

        // the first phone: its login no longer works; the words it has are old, but the server has the new copy
        assertThrows(SyncError.self) { try open.sync { _, _ in nil } }
        _ = try Recovery.openWithPhrase(store, "gus", pending.recoveryPhrase)

        // a new phrase on the recovered phone reaches the server
        let fresh = Recovery.NewPhrase(recovered)
        try fresh.save()
        onPc = pcSignIn("gus's third pass", pending.secretKeyText, fresh.recoveryPhrase)
        XCTAssertEqual(onPc["phrase_opens_it"] as? Bool, true)
    }
}

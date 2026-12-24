import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// account.json's names (5.1.8, SEC-48): sealed, moved over at an unlock, and never lost quietly.
final class SealedInfoTests: XCTestCase {
    private var home: URL!
    private var store: AccountStore!
    private var keys: FakeDeviceKeys!
    private var locked: AccountStore { AccountStore(home, secrets: DeviceSecretStore(keys, password: cheap)) }
    private var file: URL { home.appendingPathComponent("accounts/alex/account.json") }

    override func setUpWithError() throws {
        home = tempDir("sealed")
        store = AccountStore(home, secrets: cheap)
        keys = FakeDeviceKeys()
    }

    private func onDisk() throws -> JSON { try JSON.parse(try Data(contentsOf: file)) }
    private func text() throws -> String { try file.readString() }
    private func write(_ info: JSON) throws { try Disk.writeText(file, Disk.prettyJson(info)) }
    private func scheme() throws -> String? { try onDisk().obj("secret_key")?.text("scheme") }

    /// alex with a second vault, bob-b (a "-" is never in base64) known and compared, and settings; the file as 5.1.7 left it when `old`.
    @discardableResult
    private func account(old: Bool) throws -> Account {
        let account = try NewAccount.prepare(store, "alex", "pw", passes: 1, memoryKib: 64, lanes: 1).createHere(store)
        _ = try account.createVault("Family Smith")
        try account.rememberContact("bob-b", ac.randomBytes(32), ac.randomBytes(32), true)
        try account.setServer("https://10.0.0.9:1")
        try account.setPqPublished(true)
        if old { try write(account.info.with(("format", .int(2)))) }
        return account
    }

    private func assertWhole(_ account: Account, line: UInt = #line) throws {
        XCTAssertFalse(account.namesDamaged, line: line)
        XCTAssertEqual(try account.vaultIds().map { try account.vaultFile($0).name }, ["Personal", "Family Smith"], line: line)
        XCTAssertEqual(account.contact("bob-b")?.verified, true, line: line)
        XCTAssertTrue(account.pqKeysSeen, line: line)
        XCTAssertEqual(account.server?.text("url"), "https://10.0.0.9:1", line: line)
    }

    private func assertSealed(line: UInt = #line) throws {
        XCTAssertEqual(Set(try onDisk().keys).union([SealedInfo.DAMAGED]), SealedInfo.CLEAR.union([SealedInfo.FIELD]), line: line)
        XCTAssertEqual(try onDisk().int("format"), 3, line: line)
        for name in ["bob-b", "Family", "fingerprints_seen", "vaults", "verified", "pq_", "public_key", "members"] {
            XCTAssertFalse(try text().contains(name), name, line: line)
        }
        let all = try XCTUnwrap(FileManager.default.enumerator(at: home, includingPropertiesForKeys: nil))
        var seen = 0
        for case let url as URL in all where url.isFile {          // nowhere else in the app's files
            let bytes = try Data(contentsOf: url)
            seen += 1
            for name in ["bob-b", "Family"] {
                XCTAssertNil(bytes.range(of: Data(name.utf8)), "\(name) in \(url.lastPathComponent)", line: line)
            }
        }
        XCTAssertGreaterThan(seen, 2, line: line)
    }

    func testWhatIsWrittenNamesNobody() throws {
        try account(old: false)
        try assertSealed()
        try assertWhole(try store.unlock("alex", "pw"))
    }

    /// The bytes the design says, made with the PC's code (seal_account_info): Android's test has the same ones.
    func testTheBlobIsTheOneOfTheDesign() throws {
        let key = try SealedInfo.key(["personal_vault_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="])
        let info = try JSON.parse(#"{"format":3,"username":"Mária","server":null,"vaults":{"ab":{"name":"Wörk"}},"# +
                                  #""fingerprints_seen":{"bob ✓":{"verified":true}}}"#)
        // (made here, non-ASCII letters are written as \\u escapes inside: the same JSON, other bytes)
        let stored = SealedInfo.clear(info).with(("sealed", .object([
            ("v", .int(1)), ("nonce", .string("AAECAwQFBgcICQoL")),
            ("ciphertext", .string("bhmVjI/rF8E9T6QGRt/LN/znqCkAA44csgbKybxhe7pATwAFgXkoPIsnFWkkrz8z8jmYl328Lfh/N0OSzdlRIX/Dkq" +
                               "xaQ64BhUYMTzo+pYccVtfkYD/Z0yk4d0TbyvugshDG1w==")),
        ])))
        let ours = try SealedInfo.seal(info, key, "Mária")
        XCTAssertEqual(ours.keys, stored.keys)
        XCTAssertNotEqual(ours["sealed"], try SealedInfo.seal(info, key, "Mária")["sealed"], "a new nonce every time")
        XCTAssertEqual(try SealedInfo.open(stored, key, "Mária").dumps(sortKeys: true), info.dumps(sortKeys: true))
        XCTAssertEqual(try SealedInfo.open(stored, key, "Ma\u{301}ria").dumps(sortKeys: true), info.dumps(sortKeys: true),
                       "the same name, written in another way")
        assertThrows(NamesDamaged.self, "bound to the account") { try SealedInfo.open(stored, key, "Maria") }
        assertThrows(NamesDamaged.self) { try SealedInfo.open(stored, ac.randomBytes(32), "Mária") }
        // seal() opens what it made before it goes to the disk
        XCTAssertNoThrow(try SealedInfo.check(stored, holds: info, key, "Mária"))
        assertThrows(StateError.self) { try SealedInfo.check(stored, holds: info.with(("vaults", .emptyObject)), key, "Mária") }
        assertThrows(StateError.self) { try SealedInfo.check(stored, holds: info, ac.randomBytes(32), "Mária") }
    }

    func testAFieldThisVersionDoesNotKnowIsSealedToo() throws {
        try account(old: true)
        try write(try onDisk().with(("from_later", .string("bob-b"))))
        _ = try store.unlock("alex", "pw")
        try assertSealed()
        XCTAssertEqual(try store.unlock("alex", "pw").info.text("from_later"), "bob-b")
    }

    // ------------------------------------------------------------------ the move at an unlock
    func testAnOldFileIsMovedOverAtItsUnlockOnce() throws {
        try account(old: true)
        let before = try onDisk(), first = try text()
        assertThrows(CryptoError.self) { try store.unlock("alex", "wrong") }
        XCTAssertEqual(try text(), first, "a wrong password moves nothing")
        try assertWhole(try store.unlock("alex", "pw"))
        try assertSealed()
        XCTAssertEqual(try onDisk()["secret_key"], before["secret_key"])
        let after = try text()
        let again = try store.unlock("alex", "pw")
        try assertWhole(again)
        XCTAssertEqual(again.info.without("format").dumps(sortKeys: true), before.without("format").dumps(sortKeys: true))
        XCTAssertEqual(try text(), after, "nothing written the second time")
    }

    /// With 5.1.7's change of the Secret Key: both at one unlock, or either one first.
    func testItWorksWithTheSecretKeysUpgradeInEitherOrder() throws {
        try account(old: true)
        let both = try locked.unlock("alex", "pw")                      // from 5.1.6: both at once
        XCTAssertTrue(both.secretKeyUpgraded)
        try assertWhole(both); try assertSealed(); XCTAssertEqual(try scheme(), "device")
        try assertWhole(try locked.unlock("alex", "pw"))
        try both.setInfo("sync_on_unlock", .bool(true))                 // and the open account keeps both
        try assertSealed(); XCTAssertEqual(try scheme(), "device")

        try FileManager.default.removeItem(at: file.deletingLastPathComponent())
        try account(old: true)
        keys.locked = true                                              // the names first, the key at a later unlock
        XCTAssertFalse(try locked.unlock("alex", "pw").secretKeyUpgraded)
        try assertSealed(); XCTAssertEqual(try scheme(), "password")
        keys.locked = false
        let names = try onDisk()["sealed"]
        XCTAssertTrue(try locked.unlock("alex", "pw").secretKeyUpgraded)
        try assertSealed(); XCTAssertEqual(try scheme(), "device"); XCTAssertEqual(try onDisk()["sealed"], names)
        try assertWhole(try locked.unlock("alex", "pw"))

        let old = try locked.unlock("alex", "pw").info.with(("format", .int(2)))
        try write(old)                                                  // from 5.1.7: the key first
        XCTAssertFalse(try locked.unlock("alex", "pw").secretKeyUpgraded)
        try assertSealed(); XCTAssertEqual(try onDisk()["secret_key"], old["secret_key"])
        try assertWhole(try locked.unlock("alex", "pw"))
    }

    /// An account opened before the Secret Key's record was renewed must not put its old one back.
    func testAnOpenAccountDoesNotUndoANewRecord() throws {
        let account = try account(old: false)
        XCTAssertTrue(try locked.unlock("alex", "pw").secretKeyUpgraded)
        try account.setInfo("x", .int(1))
        XCTAssertEqual(try scheme(), "device")
        try assertWhole(try locked.unlock("alex", "pw"))
    }

    func testAMoveThatFailsKeepsTheOldFileAndUnlocks() throws {
        try account(old: true)
        let before = try text()
        let full = AccountStore(home, secrets: cheap)
        full.writeFile = { _, _ in throw IOError("full") }
        try assertWhole(try full.unlock("alex", "pw"))
        XCTAssertEqual(try text(), before)
        try assertWhole(try store.unlock("alex", "pw"))
        try assertSealed()
    }

    // ------------------------------------------------------------------ the AutoFill extension
    func testTheExtensionReadsBothAndWritesNothing() throws {
        let fill = AccountStore(home, secrets: DeviceSecretStore(keys, password: cheap, upgrades: false), readOnly: true)
        for old in [true, false] {
            if home.appendingPathComponent("accounts").exists {
                try FileManager.default.removeItem(at: home.appendingPathComponent("accounts"))
            }
            try account(old: old)
            let before = try text()
            let account = try fill.unlock("alex", "pw")
            try assertWhole(account)
            // removed from a vault: gone from this session, and the app settles it on the disk
            let family = try XCTUnwrap(account.vaultIds().last), path = try account.vaultFile(family).path
            try account.vaultFile(family).save(Entries.emptyVault())
            try account.deleteVault(family)
            XCTAssertEqual(account.vaultIds(), [account.personalId])
            XCTAssertTrue(path.exists)
            assertThrows(StateError.self) { try fill.unlock("alex", "pw").changePassword("other") }
            assertThrows(StateError.self) { try fill.deleteAccount("alex") }
            XCTAssertNoThrow(try fill.unlock("alex", "pw", secretKeyText: account.secretKeyText))     // the kit, typed there
            XCTAssertEqual(try text(), before)
            XCTAssertNoThrow(try store.unlock("alex", "pw"))
        }
        try write(try broken(try onDisk())["flipped"]!)
        let before = try text()
        let account = try fill.unlock("alex", "pw")
        try account.forgetNames()
        XCTAssertTrue(account.namesDamaged, "the user decides in the app")
        XCTAssertEqual(try text(), before)
    }

    // ------------------------------------------------------------------ damage
    /// Every way the blob can be broken; what is left opens, and nothing takes it for "nobody known yet".
    private func broken(_ good: JSON) throws -> [String: JSON] {
        let names = try XCTUnwrap(good.obj("sealed")), sealed = try ac.unb64(names.text("ciphertext"), "x")
        var flipped = sealed
        flipped[5] ^= 1
        func with(_ name: String, _ value: JSON) -> JSON { good.with(("sealed", names.with((name, value)))) }
        return ["flipped": with("ciphertext", .string(ac.b64(flipped))), "cut": with("ciphertext", .string(ac.b64(Data(sealed.prefix(10))))),
                "empty": with("ciphertext", .string("")), "no base64": with("ciphertext", .string("?")),
                "nonce": with("nonce", .string(ac.b64(Data(count: 12)))), "short nonce": with("nonce", .string("AAAA")),
                "version": with("v", .int(0)), "gone": good.without("sealed"), "null": good.with(("sealed", .null)),
                "called old": good.with(("format", .int(2)), ("sealed", .null)),
                "replaced by clear ones": good.without("sealed").with(("vaults", .emptyObject), ("fingerprints_seen", .emptyObject))]
    }

    func testDamageIsReportedAndNothingIsWrittenOverIt() throws {
        try account(old: false)
        for (how, bad) in try broken(try onDisk()) {
            try write(bad)
            let before = try text()
            let account = try store.unlock("alex", "pw")
            XCTAssertTrue(account.namesDamaged, how)
            XCTAssertEqual(account.vaultIds(), [account.personalId], how)
            try account.saveVault(try account.loadVault())              // the Personal vault goes on working
            let key = ac.randomBytes(32)
            for (what, work) in [
                ("setInfo", { try account.setInfo("x", .int(1)) }), ("createVault", { _ = try account.createVault("New") }),
                ("contact", { try account.rememberContact("bob-b", key, key, false) }), ("server", { try account.setServer(nil) }),
                ("login", { _ = try AccountSync.loggedIn(account) }),
                ("connect", { _ = try AccountSync.connect(account, "https://127.0.0.1:9", "", "") }),
                ("membership", { _ = try OpenAccount(account).checkMembership() }),
            ] as [(String, () throws -> Void)] {
                let e = assertThrows(NamesDamaged.self, "\(how), \(what)", work)
                XCTAssertEqual(e?.message.contains("damaged"), true)
            }
            XCTAssertEqual(try text(), before, how)
        }
    }

    func testAClearFieldBesideTheBlobIsNotBelieved() throws {
        let account = try account(old: false)
        try write(try onDisk().with(("fingerprints_seen", .emptyObject), ("vaults", .emptyObject), ("pq_keys_seen", .null)))
        try assertWhole(try store.unlock("alex", "pw"))
        try write(try onDisk().with(("format", .int(2))))               // called an old file, the blob still there
        try assertWhole(try store.unlock("alex", "pw"))
        try account.setInfo("x", .int(1))
        try assertSealed()
    }

    func testAnotherAccountsBlobDoesNotPass() throws {
        try account(old: false)
        _ = try NewAccount.prepare(store, "eve", "pw", passes: 1, memoryKib: 64, lanes: 1).createHere(store)
        let eve = try XCTUnwrap(try store.readAnyInfo("eve")["sealed"])
        try write(try onDisk().with(("sealed", eve)))
        XCTAssertTrue(try store.unlock("alex", "pw").namesDamaged)
    }

    func testANewPasswordKeepsTheNamesAsTheyAre() throws {
        try account(old: false)
        let good = try onDisk()
        try store.unlock("alex", "pw").changePassword("new pw")
        XCTAssertEqual(try onDisk()["sealed"], good["sealed"])
        XCTAssertNotEqual(try onDisk()["secret_key"], good["secret_key"])
        XCTAssertEqual(try store.unlock("alex", "new pw").vaultIds().count, 2)
        try write(try broken(try onDisk())["flipped"]!)
        let bad = try onDisk()["sealed"]
        try store.unlock("alex", "new pw").changePassword("third")      // also while they are damaged
        XCTAssertEqual(try onDisk()["sealed"], bad)
        XCTAssertTrue(try store.unlock("alex", "third").namesDamaged)
    }

    func testOnlyTheUserStartsTheListsAgain() throws {
        try account(old: false)
        let bad = try broken(try onDisk())["flipped"]!
        try write(bad)
        let account = try store.unlock("alex", "pw")
        try account.forgetNames()
        XCTAssertFalse(account.namesDamaged)
        try assertSealed()
        XCTAssertEqual(try onDisk()["sealed_damaged"], bad["sealed"], "kept: the keys of a vault on this phone only are in it")
        _ = try account.createVault("New")
        let again = try store.unlock("alex", "pw")
        XCTAssertFalse(again.namesDamaged)
        XCTAssertEqual(again.vaultIds().count, 2)
        XCTAssertNil(again.contact("bob-b"))
        XCTAssertNotNil(again.server)
        let whole = try text()
        try again.forgetNames()                                         // nothing to forget: nothing happens
        XCTAssertEqual(try text(), whole)
        XCTAssertEqual(again.vaultIds().count, 2)
    }

    /// Signing in again is not how the known contacts are forgotten.
    func testSigningInAgainKeepsDamageDamaged() throws {
        try Lab.need()
        let open = try Lab.signIn("erin", tag: "damaged-names")
        let store = open.account.store, path = try store.path("erin", AccountStore.ACCOUNT_FILE)
        let bad = try broken(try store.readAnyInfo("erin"))["flipped"]!
        try Disk.writeText(path, Disk.prettyJson(bad))
        let signed = try AccountSync.signIn(store, Lab.url, Lab.ca, "erin", Lab.person("erin")["password"]!)
        XCTAssertTrue(signed.account.namesDamaged)
        XCTAssertEqual(signed.changes.added, [])
        XCTAssertEqual(try store.readAnyInfo("erin")["sealed"], bad["sealed"])
        try signed.account.forgetNames()
        XCTAssertNoThrow(try AccountSync.loggedIn(signed.account).logout())
    }

    // ------------------------------------------------------------------ other versions
    /// 5.1.7 takes formats 1 and 2 only, and refuses this one by name before it writes anything.
    func testAnOlderAppRefusesTheFile() throws {
        try account(old: false)
        XCTAssertFalse([AccountStore.ACCOUNT_FORMAT, AccountStore.OLD_ACCOUNT_FORMAT].contains(try onDisk().int("format") ?? 2))
    }

    func testALaterVersionsFileIsNotCalledDamaged() throws {
        try account(old: false)
        let good = try onDisk()
        for later in [good.with(("format", .int(4))), good.with(("sealed", good.obj("sealed")!.with(("v", .int(2)))))] {
            try write(later)
            let e = assertThrows(StateError.self) { try store.unlock("alex", "pw") }
            XCTAssertEqual(e?.message.contains("newer SecretSpace"), true)
        }
    }

    func testWhatIsNeededBeforeAnUnlockIsInTheClear() throws {
        try account(old: false)
        XCTAssertEqual(try store.readAnyInfo("alex").obj("server")?.text("url"), "https://10.0.0.9:1")
        XCTAssertEqual(try store.storedSecret("alex", "pw"), try ac.parseSecretKey(try store.unlock("alex", "pw").secretKeyText))
    }
}

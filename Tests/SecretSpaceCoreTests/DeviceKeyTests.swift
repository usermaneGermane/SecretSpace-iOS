import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// The Keychain as the tests want it: working, locked, refusing, lying.
final class FakeDeviceKeys: DeviceKeys {
    struct Refused: Error {}
    var items: [String: Data] = [:]
    var locked = false          // errSecInteractionNotAllowed: every call fails, the items stay
    var refusesToAdd = false
    var keepsWrong = false      // what reads back is not what was added
    var losesAdded = false
    private(set) var added = 0, deleted = 0

    func read(_ username: String) throws -> Data? {
        if locked { throw Refused() }
        return items[username]
    }

    func add(_ username: String, _ key: Data) throws {
        if locked || refusesToAdd || items[username] != nil { throw Refused() }
        added += 1
        if losesAdded { return }
        items[username] = keepsWrong ? Data(key.reversed()) : key
    }

    func delete(_ username: String) {
        deleted += 1
        if !locked { items[username] = nil }
    }
}

/// SEC-47: the stored Secret Key needs the master password and this phone's device key.
final class DeviceKeyTests: XCTestCase {
    private let secret = Data((0..<16).map { UInt8($0) })

    private func scheme(_ record: JSON?) -> String? { record?.text("scheme") }
    private func file(_ store: AccountStore) throws -> URL { try store.path("dana", AccountStore.ACCOUNT_FILE) }
    private func stored(_ store: AccountStore) throws -> JSON? { try store.readAnyInfo("dana")["secret_key"] }

    /// `localAccount`'s files, opened by an app that has a device key store.
    private func account(_ keys: DeviceKeys, upgrades: Bool = true) throws -> (old: AccountStore, new: AccountStore) {
        let (old, _) = try localAccount()
        return (old, AccountStore(old.home, secrets: DeviceSecretStore(keys, password: cheap, upgrades: upgrades)))
    }

    // ------------------------------------------------------------------ the record
    func testTheRecordNeedsThePasswordAndTheDeviceKey() throws {
        let keys = FakeDeviceKeys(), store = DeviceSecretStore(keys, password: cheap)
        let record = try store.protect(secret, username: "dana", password: "pw")
        XCTAssertEqual(record.keys, ["scheme", "v", "salt", "nonce", "passes", "memory_kib", "lanes", "sealed", "device_key"])
        XCTAssertEqual(scheme(record), "device")
        XCTAssertEqual(try store.unprotect(record, username: "dana", password: "pw"), secret)

        // Made by hand, as the design says: HKDF(Argon2id(password) || device key), the account as AAD.
        let deviceKey = try XCTUnwrap(keys.items["dana"])
        XCTAssertEqual(deviceKey.count, 32)
        let stretched = try ac.argon2id(ac.nfkc("pw"), salt: try ac.unb64(record.text("salt"), ""), passes: 1, memoryKib: 64, lanes: 1)
        let nonce = try ac.unb64(record.text("nonce"), ""), sealed = try ac.unb64(record.text("sealed"), "")
        let aad = PasswordSecretStore.context("dana")
        let key = ac.hkdf(stretched + deviceKey, salt: Data(),
                          info: Data("SecretSpace 5 Secret Key, password and device key, 1".utf8))
        XCTAssertEqual(ac.gcmOpen(key: key, nonce: nonce, sealed: sealed, aad: aad), secret)
        // What a thief of the files has: the right password alone opens nothing.
        XCTAssertNil(ac.gcmOpen(key: stretched, nonce: nonce, sealed: sealed, aad: aad))
        XCTAssertNil(ac.gcmOpen(key: DeviceSecretStore.finish(stretched, Data()), nonce: nonce, sealed: sealed, aad: aad))
        // ... and the device key alone neither.
        XCTAssertNil(ac.gcmOpen(key: DeviceSecretStore.finish(Data(), deviceKey), nonce: nonce, sealed: sealed, aad: aad))
        // The key itself is not in the record, whole or in part.
        let text = record.dumps()
        XCTAssertFalse(text.contains(deviceKey.hex) || text.contains(ac.b64(deviceKey)))
        XCTAssertFalse(deviceKey.hex.contains(try XCTUnwrap(record.text("device_key"))))
        XCTAssertEqual(record.text("device_key")?.count, 16)
    }

    func testAWrongPasswordReadsAsBefore() throws {
        let store = DeviceSecretStore(FakeDeviceKeys(), password: cheap)
        let record = try store.protect(secret, username: "dana", password: "pw")
        let e = assertThrows(CryptoError.self) { try store.unprotect(record, username: "dana", password: "px") }
        XCTAssertEqual(e?.message, "Wrong master password or Secret Key.")
    }

    func testTheKeyIsReusedPerAccountAndNeverReplaced() throws {
        let keys = FakeDeviceKeys(), store = DeviceSecretStore(keys, password: cheap)
        let first = try store.protect(secret, username: "dana", password: "pw")
        let key = keys.items["dana"]
        let second = try store.protect(secret, username: "dana", password: "new")
        XCTAssertEqual(keys.added, 1)
        XCTAssertEqual(keys.items["dana"], key)
        XCTAssertEqual(try store.unprotect(first, username: "dana", password: "pw"), secret)
        XCTAssertEqual(try store.unprotect(second, username: "dana", password: "new"), secret)
        _ = try store.protect(secret, username: "erik", password: "pw")
        XCTAssertNotEqual(keys.items["erik"], key)

        // A damaged item stays as it is too: the password scheme is used instead.
        keys.items["dana"] = Data([1, 2, 3])
        XCTAssertEqual(scheme(try store.protect(secret, username: "dana", password: "pw")), "password")
        XCTAssertEqual(keys.items["dana"], Data([1, 2, 3]))
        assertThrows(SecretKeyUnavailable.self) { try store.unprotect(first, username: "dana", password: "pw") }
    }

    func testWithoutAWorkingKeychainThePasswordSchemeIsUsed() throws {
        for (what, breakIt) in [("locked", { $0.locked = true }), ("refuses", { $0.refusesToAdd = true }),
                                ("wrong bytes", { $0.keepsWrong = true }), ("lost", { $0.losesAdded = true })]
            as [(String, (FakeDeviceKeys) -> Void)] {
            let keys = FakeDeviceKeys()
            breakIt(keys)
            let store = DeviceSecretStore(keys, password: cheap)
            let record = try store.protect(secret, username: "dana", password: "pw")
            XCTAssertEqual(scheme(record), "password", what)
            XCTAssertEqual(try store.unprotect(record, username: "dana", password: "pw"), secret, what)
            XCTAssertEqual(try cheap.unprotect(record, username: "dana", password: "pw"), secret, what)
        }
    }

    func testALostAnotherAndAnUnreadableKeyAreToldApart() throws {
        let keys = FakeDeviceKeys(), store = DeviceSecretStore(keys, password: cheap)
        let record = try store.protect(secret, username: "dana", password: "pw")
        let key = keys.items["dana"]

        keys.locked = true
        // also with a wrong password: nothing can be said about the password yet
        for password in ["pw", "px"] {
            assertThrows(DeviceKeyUnreadable.self) { try store.unprotect(record, username: "dana", password: password) }
        }
        keys.locked = false
        XCTAssertEqual(keys.items["dana"], key)
        XCTAssertEqual(keys.deleted, 0)
        XCTAssertEqual(try store.unprotect(record, username: "dana", password: "pw"), secret)

        keys.items["dana"] = nil
        assertThrows(SecretKeyUnavailable.self, "lost") { try store.unprotect(record, username: "dana", password: "pw") }
        keys.items["dana"] = ac.randomBytes(32)
        assertThrows(SecretKeyUnavailable.self, "another") { try store.unprotect(record, username: "dana", password: "pw") }
        keys.items["dana"] = key
        assertThrows(SecretKeyUnavailable.self, "damaged") {
            try store.unprotect(record.with(("sealed", .string("%"))), username: "dana", password: "pw")
        }
    }

    func testPasswordRecordsAndUnknownOnesAreAsBefore() throws {
        let store = DeviceSecretStore(FakeDeviceKeys(), password: cheap)
        let old = try cheap.protect(secret, username: "dana", password: "pw")
        XCTAssertEqual(try store.unprotect(old, username: "dana", password: "pw"), secret)
        assertThrows(CryptoError.self) { try store.unprotect(old, username: "dana", password: "px") }
        assertThrows(SecretKeyUnavailable.self) { try store.unprotect(nil, username: "dana", password: "pw") }
        for other in ["dpapi", "later"] {
            assertThrows(SecretKeyUnavailable.self) {
                try store.unprotect(.object([("scheme", .string(other))]), username: "dana", password: "pw")
            }
        }
        // 5.1.6 and the PC, given a "device" record: the Emergency Kit, not "wrong password".
        let record = try store.protect(secret, username: "dana", password: "pw")
        assertThrows(SecretKeyUnavailable.self) { try cheap.unprotect(record, username: "dana", password: "pw") }
    }

    // ------------------------------------------------------------------ the upgrade at an unlock
    func testAnUnlockUpgradesAnOldRecordOnce() throws {
        let keys = FakeDeviceKeys()
        let (old, new) = try account(keys)
        let before = try old.unlock("dana", "pw").info
        XCTAssertEqual(scheme(before["secret_key"]), "password")

        let opened = try new.unlock("dana", "pw")
        XCTAssertTrue(opened.secretKeyUpgraded)
        XCTAssertEqual(scheme(try new.readAnyInfo("dana")["secret_key"]), "device")
        // nothing else that account.json says changed
        func rest(_ info: JSON) -> String { info.without("secret_key").without("format").dumps(sortKeys: true) }
        XCTAssertEqual(rest(try new.unlock("dana", "pw").info), rest(before))
        // The open account writes account.json later: the new record must be the one it carries.
        try opened.setInfo("sync_on_unlock", .bool(false))
        XCTAssertEqual(scheme(try stored(new)), "device")

        let bytes = try Data(contentsOf: try file(new))
        let again = try new.unlock("dana", "pw")
        XCTAssertFalse(again.secretKeyUpgraded)
        XCTAssertEqual(try Data(contentsOf: try file(new)), bytes, "nothing written the second time")
        XCTAssertEqual(again.secretKeyText, opened.secretKeyText)
        assertThrows(CryptoError.self) { try new.unlock("dana", "px") }
        assertThrows(SecretKeyNeeded.self, "a copy of the files elsewhere") { try old.unlock("dana", "pw") }
    }

    func testAWrongPasswordUpgradesNothing() throws {
        let keys = FakeDeviceKeys()
        let (_, new) = try account(keys)
        let bytes = try Data(contentsOf: try file(new))
        assertThrows(CryptoError.self) { try new.unlock("dana", "px") }
        XCTAssertEqual(try Data(contentsOf: try file(new)), bytes)
        XCTAssertEqual(keys.added, 0)
    }

    func testAFailedUpgradeLeavesTheOldRecordAndUnlocks() throws {
        for breakIt in [{ $0.locked = true }, { $0.refusesToAdd = true }, { $0.keepsWrong = true }, { $0.losesAdded = true }]
            as [(FakeDeviceKeys) -> Void] {
            let keys = FakeDeviceKeys()
            breakIt(keys)
            let (_, new) = try account(keys)
            let bytes = try Data(contentsOf: try file(new))
            XCTAssertFalse(try new.unlock("dana", "pw").secretKeyUpgraded)
            XCTAssertEqual(try Data(contentsOf: try file(new)), bytes)
        }
    }

    /// Reads right while the record is made, then gives another key: the check before writing catches it.
    func testARecordThatDoesNotOpenAgainIsNotWritten() throws {
        final class Fickle: DeviceKeys {
            var reads = 0
            var kept = AccountCrypto.randomBytes(32)
            func read(_ username: String) throws -> Data? {
                reads += 1
                return reads == 1 ? kept : AccountCrypto.randomBytes(32)
            }
            func add(_ username: String, _ key: Data) throws { XCTFail("there is one") }
            func delete(_ username: String) { XCTFail("never deleted") }
        }
        let keys = Fickle()
        let (_, new) = try account(keys)
        let bytes = try Data(contentsOf: try file(new))
        XCTAssertFalse(try new.unlock("dana", "pw").secretKeyUpgraded)
        XCTAssertGreaterThan(keys.reads, 1, "the new record was tried")
        XCTAssertEqual(try Data(contentsOf: try file(new)), bytes)
    }

    /// Another process (AutoFill, the app) wrote account.json while the new record was made.
    func testAnUpgradeKeepsWhatAnotherProcessWroteMeanwhile() throws {
        final class Meddling: DeviceKeys {
            let keys = FakeDeviceKeys()
            var meanwhile: () throws -> Void = {}
            func read(_ username: String) throws -> Data? { try keys.read(username) }
            func add(_ username: String, _ key: Data) throws { try meanwhile(); try keys.add(username, key) }
            func delete(_ username: String) { keys.delete(username) }
        }
        let keys = Meddling()
        let (old, new) = try account(keys)
        try old.writeStored("dana", try old.unlock("dana", "pw").info.with(("format", .int(2))))     // as 5.1.6 left it
        // another setting: kept, and the record upgraded
        keys.meanwhile = { try old.writeStored("dana", try old.readAnyInfo("dana").with(("other", .int(7)))) }
        let opened = try new.unlock("dana", "pw")
        XCTAssertTrue(opened.secretKeyUpgraded)
        XCTAssertEqual(try new.readAnyInfo("dana").int("format"), 3)
        XCTAssertEqual(try new.unlock("dana", "pw").info.int("other"), 7)
        XCTAssertEqual(opened.info.int("other"), 7)
        XCTAssertEqual(scheme(try stored(new)), "device")

        // another Secret Key record: that one stays
        let theirs = try cheap.protect(secret, username: "dana", password: "theirs")
        try old.writeStored("dana", try old.readAnyInfo("dana").with(
            ("secret_key", try cheap.protect(try ac.parseSecretKey(opened.secretKeyText), username: "dana", password: "pw"))))
        keys.keys.items = [:]
        keys.meanwhile = { try old.writeStored("dana", try old.readAnyInfo("dana").with(("secret_key", theirs))) }
        XCTAssertFalse(try new.unlock("dana", "pw").secretKeyUpgraded)
        XCTAssertEqual(try stored(new)?.dumps(sortKeys: true), theirs.dumps(sortKeys: true))
    }

    func testAnUpgradeThatCannotBeWrittenStillUnlocks() throws {
        let keys = FakeDeviceKeys()
        let (old, new) = try account(keys)
        let folder = try new.accountDir("dana")
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path) }
        if (try? Disk.writeText(folder.appendingPathComponent("probe"), "x")) != nil { throw XCTSkip("running as root") }
        let opened = try new.unlock("dana", "pw")
        XCTAssertFalse(opened.secretKeyUpgraded)
        XCTAssertEqual(scheme(opened.info["secret_key"]), "password")
        XCTAssertNoThrow(try old.unlock("dana", "pw"))
    }

    func testTheAutoFillExtensionReadsBothAndRewritesNothing() throws {
        let keys = FakeDeviceKeys()
        let (_, fill) = try account(keys, upgrades: false)
        let bytes = try Data(contentsOf: try file(fill))
        XCTAssertFalse(try fill.unlock("dana", "pw").secretKeyUpgraded)
        XCTAssertEqual(try Data(contentsOf: try file(fill)), bytes)
        XCTAssertEqual(keys.added, 0)
        let app = AccountStore(fill.home, secrets: DeviceSecretStore(keys, password: cheap))
        XCTAssertTrue(try app.unlock("dana", "pw").secretKeyUpgraded)
        XCTAssertNoThrow(try fill.unlock("dana", "pw"))
    }

    // ------------------------------------------------------------------ the callers
    func testALostKeyAsksForTheKitWhichMakesANewOne() throws {
        let keys = FakeDeviceKeys()
        let (_, new) = try account(keys)
        let kit = try new.unlock("dana", "pw").secretKeyText
        let lost = keys.items["dana"]
        keys.items["dana"] = nil
        assertThrows(SecretKeyNeeded.self) { try new.unlock("dana", "pw") }
        assertThrows(SecretKeyNeeded.self) { try new.storedSecret("dana", "pw") }
        XCTAssertNoThrow(try new.unlock("dana", "pw", secretKeyText: kit))
        XCTAssertNotNil(keys.items["dana"])
        XCTAssertNotEqual(keys.items["dana"], lost)
        XCTAssertEqual(scheme(try stored(new)), "device")
        XCTAssertNoThrow(try new.unlock("dana", "pw"))
    }

    func testALockedKeychainChangesNothingAndIsNotALostKey() throws {
        let keys = FakeDeviceKeys()
        let (_, new) = try account(keys)
        _ = try new.unlock("dana", "pw")
        let bytes = try Data(contentsOf: try file(new)), items = keys.items
        keys.locked = true
        assertThrows(DeviceKeyUnreadable.self) { try new.unlock("dana", "pw") }
        assertThrows(DeviceKeyUnreadable.self) { try new.storedSecret("dana", "pw") }
        keys.locked = false
        XCTAssertEqual(try Data(contentsOf: try file(new)), bytes)
        XCTAssertEqual(keys.items, items)
        XCTAssertEqual(keys.deleted, 0)
        XCTAssertNoThrow(try new.unlock("dana", "pw"))
    }

    func testChangingThePasswordKeepsTheDeviceKeyAndWorksWithoutTheKeychain() throws {
        let keys = FakeDeviceKeys()
        let (_, new) = try account(keys)
        let open = try new.unlock("dana", "pw")
        let key = keys.items["dana"]
        try open.changePassword("two")
        XCTAssertEqual(scheme(try stored(new)), "device")
        XCTAssertEqual(keys.items["dana"], key)
        assertThrows(CryptoError.self) { try new.unlock("dana", "pw") }
        let second = try new.unlock("dana", "two")

        keys.locked = true
        try second.changePassword("three")
        XCTAssertEqual(scheme(try stored(new)), "password")
        XCTAssertNoThrow(try new.unlock("dana", "three"))
        keys.locked = false
        XCTAssertTrue(try new.unlock("dana", "three").secretKeyUpgraded, "upgraded at the next unlock")
        XCTAssertEqual(keys.items["dana"], key)
    }

    func testANewAccountAndARecoveredOneUseTheDeviceKey() throws {
        let keys = FakeDeviceKeys()
        let store = AccountStore(tempDir("new"), secrets: DeviceSecretStore(keys, password: cheap))
        let made = try NewAccount.prepare(store, "dana", "pw", passes: 1, memoryKib: 64, lanes: 1)
        XCTAssertTrue(keys.items.isEmpty, "nothing is kept before the last step")
        _ = try made.createHere(store)
        XCTAssertEqual(scheme(try stored(store)), "device")
        XCTAssertFalse(try store.unlock("dana", "pw").secretKeyUpgraded)

        let opened = try Recovery.openWithPhrase(store, "dana", made.recoveryPhrase)
        let pending = try Recovery.prepare(opened, "new", passes: 1, memoryKib: 64, lanes: 1)
        _ = try pending.save(store)
        XCTAssertEqual(scheme(try stored(store)), "device")
        XCTAssertNoThrow(try store.unlock("dana", "new"))
        XCTAssertEqual(keys.added, 1)
    }

    func testRemovingTheAccountDeletesItsKeyOnly() throws {
        let keys = FakeDeviceKeys()
        let (_, new) = try account(keys)
        _ = try new.unlock("dana", "pw")
        keys.items["erik"] = ac.randomBytes(32)
        assertThrows(NotFoundError.self) { try new.deleteAccount("erik") }
        XCTAssertNotNil(keys.items["erik"], "no account removed, no key deleted")
        try new.deleteAccount("dana")
        XCTAssertNil(keys.items["dana"])
        XCTAssertNotNil(keys.items["erik"])
    }

    func testSigningInFromAServerUsesTheDeviceKey() throws {
        try Lab.need()
        let keys = FakeDeviceKeys()
        let open = try Lab.signIn("erin", tag: "device-key", secrets: DeviceSecretStore(keys))
        let store = open.account.store
        XCTAssertEqual(scheme(try store.readAnyInfo("erin")["secret_key"]), "device")
        // again without the kit: the Secret Key comes from this phone
        XCTAssertNoThrow(try AccountSync.signIn(store, Lab.url, Lab.ca, "erin", Lab.person("erin")["password"]!))
        keys.locked = true
        assertThrows(DeviceKeyUnreadable.self) {
            try AccountSync.signIn(store, Lab.url, Lab.ca, "erin", Lab.person("erin")["password"]!)
        }
    }

    // ------------------------------------------------------------------ the iPhone's side, read as text (it compiles for iOS only)
    func testTheKeychainItemIsForThisDeviceOnlyAndSharedWithTheExtension() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        func source(_ path: String) throws -> String { try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8) }
        let services = try source("App/SecretSpaceUI/PhoneServices.swift")
        let from = try XCTUnwrap(services.range(of: "final class KeychainDeviceKeys"))
        let to = try XCTUnwrap(services.range(of: "\n}", range: from.upperBound..<services.endIndex))
        let item = String(services[from.lowerBound..<to.upperBound])
        XCTAssertTrue(item.contains("kSecAttrAccessibleWhenUnlockedThisDeviceOnly"))
        XCTAssertTrue(item.contains("kSecAttrSynchronizable as String: false"))
        XCTAssertTrue(item.contains("AppGroup.available ? AppGroup.id : nil"))
        XCTAssertFalse(item.contains("SecItemUpdate"))
        XCTAssertEqual(item.components(separatedBy: "SecItemDelete").count, 2, "deleted in delete() only")
        XCTAssertTrue(try source("App/SecretSpaceAutoFill/CredentialProvider.swift").contains("inExtension: true"))
        for file in ["SecretSpace", "AutoFill"] {
            XCTAssertTrue(try source("App/Support/\(file).entitlements").contains("<string>group.io.github.usermanegermane.secretspace</string>"))
        }
    }
}

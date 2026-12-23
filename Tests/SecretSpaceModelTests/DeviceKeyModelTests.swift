import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// SEC-47 as the app shows it: the one notice, a lost key, a locked Keychain, removing the account.
final class DeviceKeyModelTests: XCTestCase {
    final class Keys: DeviceKeys {
        struct Refused: Error {}
        var items: [String: Data] = [:]
        var locked = false
        func read(_ username: String) throws -> Data? { if locked { throw Refused() }; return items[username] }
        func add(_ username: String, _ key: Data) throws { if locked { throw Refused() }; items[username] = key }
        func delete(_ username: String) { items[username] = nil }
    }

    private func newer(_ phone: Phone, _ keys: Keys) -> Phone {
        Phone("newer", root: phone.root, settings: phone.settings, keys: phone.keys, secrets: DeviceSecretStore(keys, password: cheap))
    }

    func testTheNoticeComesOnceAfterTheUpgrade() {
        let old = Phone("notice"), keys = Keys()
        makeLocalAccount(old)
        XCTAssertFalse(old.model.showsDeviceKeyNotice)
        let m = newer(old, keys).model
        XCTAssertFalse(m.showsDeviceKeyNotice, "nothing is open yet")
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(m.open, m.message ?? "")
        XCTAssertEqual(m.showsDeviceKeyNotice, !m.showsIos26Notice)
        m.dismissIos26Notice()
        XCTAssertTrue(m.showsDeviceKeyNotice)
        XCTAssertTrue(AppModel.deviceKeyNoticeText.contains("Emergency Kit"))
        // not dismissed: it is still due after a restart
        let second = newer(old, keys).model
        second.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertTrue(second.showsDeviceKeyNotice)
        second.dismissDeviceKeyNotice()
        XCTAssertFalse(second.showsDeviceKeyNotice)
        let third = newer(old, keys).model
        third.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(third.open)
        third.settings.setDeviceKeyNoticeDue()          // a second account's upgrade
        XCTAssertFalse(third.showsDeviceKeyNotice)
    }

    func testANewAccountGetsNoNotice() {
        let phone = Phone("fresh", secrets: DeviceSecretStore(Keys(), password: cheap))
        makeLocalAccount(phone)
        phone.model.lock()
        phone.model.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(phone.model.open)
        XCTAssertFalse(phone.model.showsDeviceKeyNotice)
    }

    func testALockedKeychainIsNoWrongPasswordAndKeepsFaceId() {
        let keys = Keys(), phone = Phone("locked", secrets: DeviceSecretStore(keys, password: cheap))
        makeLocalAccount(phone)
        let m = phone.model
        m.turnOnBiometrics(password: "pw")
        XCTAssertTrue(m.biometrics.canOpen("dana"))
        m.lock()
        keys.locked = true
        for _ in 0..<5 { m.unlock(username: "dana", password: "pw", kit: nil) { XCTFail("the key is not lost") } }
        XCTAssertNil(m.open)
        XCTAssertTrue(m.message?.contains("Keychain did not answer") ?? false, m.message ?? "")
        XCTAssertEqual(m.lockout.failures("dana"), 0)
        m.unlockWithBiometrics(username: "dana")
        XCTAssertNil(m.open)
        XCTAssertTrue(m.biometrics.canOpen("dana"), "the sealed password stays")
        keys.locked = false
        m.unlockWithBiometrics(username: "dana")
        XCTAssertNotNil(m.open, m.message ?? "")
    }

    func testALostKeyAsksForTheKit() {
        let keys = Keys(), phone = Phone("lost", secrets: DeviceSecretStore(keys, password: cheap))
        makeLocalAccount(phone)
        let m = phone.model, kit = m.open!.account.secretKeyText
        m.lock()
        keys.items = [:]
        var asked = false
        m.unlock(username: "dana", password: "pw", kit: nil) { asked = true }
        XCTAssertTrue(asked)
        XCTAssertEqual(m.lockout.failures("dana"), 0)
        m.unlock(username: "dana", password: "pw", kit: kit)
        XCTAssertNotNil(m.open, m.message ?? "")
        XCTAssertNotNil(keys.items["dana"])
    }

    func testRemovingTheAccountDeletesItsDeviceKey() {
        let keys = Keys(), phone = Phone("remove", secrets: DeviceSecretStore(keys, password: cheap))
        makeLocalAccount(phone)
        XCTAssertNotNil(keys.items["dana"])
        XCTAssertFalse(phone.model.removeAccount(password: "nope"))
        XCTAssertNotNil(keys.items["dana"])
        XCTAssertTrue(phone.model.removeAccount(password: "pw"))
        XCTAssertNil(keys.items["dana"])
    }
}

import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// SEC-48 as the app shows it: the dialog about a damaged vault list, and the AutoFill extension, which writes nothing.
final class DamagedNamesModelTests: XCTestCase {
    private func file(_ phone: Phone) -> URL { phone.root.appendingPathComponent("accounts/dana/account.json") }

    private func firstFile(_ phone: Phone) throws -> URL {
        let all = try XCTUnwrap(FileManager.default.enumerator(at: phone.root, includingPropertiesForKeys: nil))
        for case let url as URL in all where url.lastPathComponent == "account.json" { return url }
        return file(phone)
    }

    /// dana with a second vault; its account.json, and how it reads with the blob damaged.
    private func damaged(_ phone: Phone) throws -> URL {
        makeLocalAccount(phone)
        _ = try phone.model.open!.account.createVault("Family Smith")
        phone.model.lock()
        let path = try firstFile(phone)
        let good = try JSON.parse(try Data(contentsOf: path))
        try Disk.writeText(path, Disk.prettyJson(good.with(("sealed", good.obj("sealed")!.with(("ciphertext", .string("AAAA")))))))
        return path
    }

    func testTheDialogComesAtEveryUnlockUntilTheUserDecides() throws {
        let phone = Phone("damaged"), m = phone.model
        let path = try damaged(phone), bad = try Data(contentsOf: path)
        for _ in 0..<2 {
            m.unlock(username: "dana", password: "pw", kit: nil)
            XCTAssertNotNil(m.open, m.message ?? "")
            XCTAssertTrue(m.namesNotice)
            XCTAssertFalse(m.showsIos26Notice || m.showsDeviceKeyNotice, "one dialog at a time")
            XCTAssertTrue(m.namesNoticeText.contains("lost"))
            m.namesNoticeLater()
            XCTAssertFalse(m.namesNotice)
            XCTAssertEqual(try Data(contentsOf: path), bad, "Not now changes nothing")
            m.lock()
        }
        m.unlock(username: "dana", password: "pw", kit: nil)
        m.lock()
        XCTAssertFalse(m.namesNotice, "nothing about it on the lock screen")
        m.unlock(username: "dana", password: "pw", kit: nil)
        m.forgetNames()
        XCTAssertFalse(m.namesNotice)
        XCTAssertFalse(try XCTUnwrap(m.open).account.namesDamaged)
        m.lock()
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(m.open)
        XCTAssertFalse(m.namesNotice)
    }

    func testTheExtensionOpensOldAndNewFilesAndWritesNothing() throws {
        let phone = Phone("extension")
        makeLocalAccount(phone)
        let account = phone.model.open!.account
        _ = try account.createVault("Family Smith")
        let path = try firstFile(phone), sealed = try Data(contentsOf: path)
        let clear = Data(Disk.prettyJson(account.info.with(("format", .int(2)))).utf8)
        for bytes in [sealed, clear] {
            try bytes.write(to: path)
            let fill = Phone("fill", root: phone.root, settings: phone.settings, keys: phone.keys, inExtension: true).model
            fill.unlock(username: "dana", password: "pw", kit: nil)
            XCTAssertEqual(fill.open?.vaults().count, 2, fill.message ?? "")
            XCTAssertFalse(fill.namesNotice)
            XCTAssertEqual(try Data(contentsOf: path), bytes)
        }
        let app = Phone("app", root: phone.root, settings: phone.settings, keys: phone.keys).model
        app.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertFalse(try path.readString().contains("Family Smith"), "the app seals it")
    }
}

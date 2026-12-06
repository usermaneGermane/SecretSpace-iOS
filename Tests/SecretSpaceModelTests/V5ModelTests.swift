import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// SecretSpace 5.0 on the screens (the PC's tests/test_v5.py, its UI checks;
/// Android's V5ScreensTest): the Activity marks, the Settings status line in
/// place of the switch, no "Upgrade to post-quantum" card, the sync summary
/// naming upgraded vaults -- and owner decision I (DESIGN-PQC.md §14): before
/// iOS 26 a dialog says once, and Settings says for good, that the vaults
/// other than the personal one need iOS 26; a sync names them as skipped.
final class V5ModelTests: XCTestCase {
    override func tearDown() {
        AccountCrypto.pqHiddenForTests = false
        super.tearDown()
    }

    private func row(_ state: String, _ pq: String) -> OpenAccount.ActivityRow {
        OpenAccount.ActivityRow(at: "2026-12-06T10:00:00Z", by: "bob", what: "added “x”", state: state, pq: pq)
    }

    func testActivityMarksSealedNotSealedYetAndClassic() throws {
        guard AccountCrypto.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
        XCTAssertEqual(AppModel.activityMark(row(Changelog.OK, OpenAccount.PQ_SEALED)), "  · post-quantum")
        XCTAssertEqual(AppModel.activityMark(row(Changelog.OK, OpenAccount.PQ_NOT_SEALED)), "  · not sealed yet")
        XCTAssertEqual(AppModel.activityMark(row(Changelog.OK, OpenAccount.PQ_CLASSIC)), "  · classic")
        XCTAssertEqual(AppModel.activityLine(row(Changelog.OK, OpenAccount.PQ_SEALED)), "bob added “x”  · post-quantum")
        // a line whose own signature does not check gets no post-quantum word at all
        XCTAssertEqual(AppModel.activityMark(row(Changelog.BAD, OpenAccount.PQ_SEALED)), "")
        XCTAssertEqual(AppModel.activityMark(row(Changelog.UNKNOWN, OpenAccount.PQ_NOT_SEALED)), "")
        // "not sealed yet" is muted, never a warning
        XCTAssertTrue(AppModel.activityMuted(row(Changelog.OK, OpenAccount.PQ_NOT_SEALED)))
        XCTAssertFalse(AppModel.activityMuted(row(Changelog.OK, OpenAccount.PQ_SEALED)))
        XCTAssertFalse(AppModel.activityMuted(row(Changelog.BAD, OpenAccount.PQ_NOT_SEALED)))
        // before iOS 26 no line is marked (no seal is checked there)
        AccountCrypto.pqHiddenForTests = true
        XCTAssertEqual(AppModel.activityMark(row(Changelog.OK, OpenAccount.PQ_CLASSIC)), "")
    }

    /// A file of this repository, as text.
    private func source(_ path: String) throws -> String {
        let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        return try String(contentsOf: repo.appendingPathComponent(path), encoding: .utf8)
    }

    /// The body of a declaration, up to the next top-level one.
    private func body(_ text: String, _ declaration: String) -> String {
        guard let start = text.range(of: declaration) else { XCTFail("no \(declaration)"); return "" }
        let rest = text[start.upperBound...]
        let next = rest.range(of: "\n/// ") ?? rest.range(of: "\nstruct ") ?? rest.range(of: "\nprivate struct ")
        return String(text[start.lowerBound..<(next?.lowerBound ?? text.endIndex)])
    }

    func testSettingsShowsAStatusLineAndNoSwitch() throws {
        let pq = body(try source("App/SecretSpace/SettingsScreens.swift"), "private struct PqSettings")
        XCTAssertFalse(pq.contains("SwitchRow("))
        XCTAssertTrue(pq.contains("model.pqHint"))
        XCTAssertTrue(pq.contains("model.pqStatus"))
        XCTAssertFalse(try source("App/SecretSpace/SettingsScreens.swift").contains("setPqProtection"))
    }

    func testTheMembersUpgradeCardIsGone() throws {
        let screens = try source("App/SecretSpace/VaultsScreens.swift")
        XCTAssertFalse(screens.contains("MainButton(\"Upgrade to post-quantum\""))
        XCTAssertFalse(screens.contains(".upgrade"))
        XCTAssertFalse(try source("Sources/SecretSpaceModel/MembersScreen.swift").contains("membersAndUpgrade"))
        // ... and adding a person without PQ keys is refused before the fingerprint is compared
        let members = try source("Sources/SecretSpaceModel/MembersScreen.swift")
        XCTAssertTrue(members.contains("AccountSync.noPqKeys("))
        XCTAssertTrue(screens.contains("members.fingerprintNote(keys)"))
    }

    func testTheSyncSummaryNamesUpgradedAndSkippedVaults() throws {
        let phone = Phone("v5-summary")
        makeLocalAccount(phone)
        let m = phone.model
        let report = OpenAccount.SyncReport()
        report.vaultList = AccountSync.VaultChanges()
        XCTAssertEqual(m.vaultListLines(report), [])
        report.upgraded = ["Team", "Home"]
        XCTAssertEqual(m.vaultListLines(report), ["New post-quantum key for: Team, Home"])
        report.upgraded = []
        report.vaultList!.needIos26 = ["Team"]
        report.vaultList!.needIos26New = 2
        XCTAssertEqual(m.vaultListLines(report), ["Not synced (needs iOS 26): Team, 2 new vaults. " +
                                                  AccountCrypto.PQ_VAULTS_NEED_IOS])
        XCTAssertTrue(try source("App/SecretSpace/VaultScreen.swift").contains(".dialog(model.showsIos26Notice)"))
    }

    // ===================================================================== owner decision I: before iOS 26
    func testBeforeIos26TheNoticeIsShownOnceAndRemembered() throws {
        AccountCrypto.pqHiddenForTests = true
        let phone = Phone("v5-notice")
        let m = phone.model
        XCTAssertFalse(m.showsIos26Notice, "no account open: nothing to say yet")
        makeLocalAccount(phone)
        XCTAssertTrue(m.showsIos26Notice)
        XCTAssertEqual(AppModel.ios26NoticeTitle, "Some vaults need iOS 26")
        XCTAssertTrue(AppModel.ios26NoticeText.hasPrefix(AccountCrypto.PQ_VAULTS_NEED_IOS))
        XCTAssertTrue(AccountCrypto.PQ_VAULTS_NEED_IOS.contains("personal"))
        m.dismissIos26Notice()
        XCTAssertFalse(m.showsIos26Notice)
        // remembered on this phone: locked and opened again, or the app started again, it does not come back
        m.lock()
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(m.open, m.message ?? "")
        XCTAssertFalse(m.showsIos26Notice)
        let again = phone.restarted()
        again.model.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(again.model.open, again.model.message ?? "")
        XCTAssertFalse(again.model.showsIos26Notice)
        // ... while Settings says it for good
        XCTAssertEqual(again.model.pqHint, AccountCrypto.PQ_VAULTS_NEED_IOS)
        XCTAssertEqual(again.model.pqStatus, "Needs iOS 26")
    }

    func testOnIos26ThereIsNoNotice() throws {
        guard AccountCrypto.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
        let phone = Phone("v5-no-notice")
        makeLocalAccount(phone)
        XCTAssertFalse(phone.model.showsIos26Notice)
        XCTAssertEqual(phone.model.pqStatus, "On")
        XCTAssertTrue(phone.model.pqHint.hasPrefix("Always on."))
    }

    func testBeforeIos26EverythingElseWorksOnAPhoneOnlyAccount() throws {
        AccountCrypto.pqHiddenForTests = true
        let phone = Phone("v5-old-works")
        makeLocalAccount(phone)
        let m = phone.model
        let open = try XCTUnwrap(m.open)
        try open.add(open.account.personalId, "Mail", "me", "m4il")
        let box = try open.createVault("Box")
        try open.add(box, "Bank", "me", "b4nk")
        m.lock()
        m.unlock(username: "dana", password: "pw", kit: nil)
        XCTAssertNotNil(m.open, m.message ?? "")
        XCTAssertEqual(m.entry("Mail").map { Py.text($0, "site") }, "Mail")
        XCTAssertEqual(m.entry("Bank", in: box).map { Py.text($0, "site") }, "Bank")
        // its own fingerprint is the first one, labelled so
        let members = MembersModel(m, vaultId: box)
        XCTAssertEqual(members.ownFingerprintLabel, "Your fingerprint")
    }

    func testTheFingerprintDialogCarriesThe50Note() throws {
        guard AccountCrypto.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
        let phone = Phone("v5-fp-note")
        makeLocalAccount(phone)
        let members = MembersModel(phone.model, vaultId: phone.model.open!.account.personalId)
        XCTAssertEqual(members.ownFingerprintLabel, "Your fingerprint (v2, with your post-quantum keys)")
        let ks = AccountCrypto.newKeyset()
        let keys = AccountSync.ContactKeys(username: "bob", publicKey: try AccountCrypto.publicKeyOf(ks),
                                           signingKey: try AccountCrypto.signingKeyOf(ks), fingerprint: "", status: "new",
                                           verified: false, mlkemPublic: try AccountCrypto.mlkemPublicOf(ks),
                                           mldsaPublic: try AccountCrypto.mldsaPublicOf(ks))
        XCTAssertTrue(members.fingerprintNote(keys).contains("changed in SecretSpace 5.0"))
    }
}

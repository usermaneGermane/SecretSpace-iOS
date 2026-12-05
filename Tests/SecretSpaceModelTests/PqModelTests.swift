import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// Post-quantum protection on the screens (DESIGN-PQC.md, owner decisions D1
/// and D2): the Settings switch and the line under it, the Members marks, and
/// the fingerprint dialog's warning (Android's More.kt PqSettings, Members.kt
/// memberDetail; the PC's sharing_ui.member_detail and dialogs.pq_hint).
final class PqModelTests: XCTestCase {
    private func member(_ role: String, me: Bool, verified: Bool, wrap: String) -> AccountSync.Member {
        AccountSync.Member(username: "x", role: role, addedBy: "", addedAt: "", me: me, verified: verified, wrap: wrap)
    }

    /// The PC's test_the_members_window_marks, as Android's MemberDetailTest.
    func testTheWrapIsMarkedWhenKnown() {
        XCTAssertEqual(MembersModel.detail(member("owner", me: true, verified: false, wrap: "pq")).0, "Owner  ·  post-quantum")
        XCTAssertFalse(MembersModel.detail(member("owner", me: true, verified: false, wrap: "pq")).1)
        XCTAssertEqual(MembersModel.detail(member("editor", me: false, verified: false, wrap: "classic")).0,
                       "Editor  ·  classic  ·  fingerprint not checked on this phone")
        XCTAssertTrue(MembersModel.detail(member("editor", me: false, verified: false, wrap: "classic")).1)
        XCTAssertEqual(MembersModel.detail(member("editor", me: false, verified: true, wrap: "")).0,
                       "Editor  ·  fingerprint checked on this phone")
        XCTAssertEqual(MembersModel.detail(member("reader", me: false, verified: true, wrap: "something new")).0,
                       "Reader  ·  fingerprint checked on this phone")
    }

    func testTheFingerprintDialogSaysWhenThePqKeysDidNotCheckOut() throws {
        let keys = AccountSync.ContactKeys(username: "bob", publicKey: Data(count: 32), signingKey: Data(count: 32),
                                           fingerprint: "0000", status: "new", verified: false, mlkemPublic: nil,
                                           mldsaPublic: nil,
                                           pqWarning: "The server's post-quantum keys for “bob” do not check out; they were ignored.")
        XCTAssertEqual(MembersModel.fingerprintTexts(keys, sharing: true).pqWarning,
                       "The server's post-quantum keys for “bob” do not check out; they were ignored. The vault key goes " +
                       "to them the classic way.")
        let fine = AccountSync.ContactKeys(username: "bob", publicKey: Data(count: 32), signingKey: Data(count: 32),
                                           fingerprint: "0000", status: "new", verified: false, mlkemPublic: nil,
                                           mldsaPublic: nil, pqWarning: "")
        XCTAssertNil(MembersModel.fingerprintTexts(fine, sharing: true).pqWarning)
    }

    /// Settings on an account on this phone only: the choice is kept, for when it goes on a server.
    func testTheSwitchIsOffByDefaultAndKeptOnAPhoneOnlyAccount() throws {
        guard AccountCrypto.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
        let phone = Phone("pq-switch")
        makeLocalAccount(phone)
        let m = phone.model
        XCTAssertFalse(m.pqOn)
        XCTAssertTrue(m.pqCanSwitch)
        XCTAssertEqual(m.pqHint, "Off. Turn it on once every device of this account is updated: an older SecretSpace " +
                       "cannot open vault keys protected this way.")
        m.setPqProtection(true)
        XCTAssertTrue(m.pqOn)
        XCTAssertFalse(m.pqPublishing)
        XCTAssertNil(m.pqRefused)
        XCTAssertEqual(m.pqHint, "On. Your keys are published when this account goes on a server.")
        m.setPqProtection(false)
        XCTAssertFalse(m.pqOn)
        XCTAssertTrue(m.pqHint.hasPrefix("Off."))
    }
}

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

    /// Step 2b (DESIGN-PQC.md §13): Activity marks a line its author's seal checks ("· post-quantum"), and a
    /// muted note under the list counts the seals that did not check out; such a line is not marked, never bad.
    func testActivityMarksSealedLinesAndNotesIgnoredSeals() throws {
        guard AccountCrypto.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
        let phone = Phone("pq-seals")
        makeLocalAccount(phone)
        let m = phone.model
        let open = try XCTUnwrap(m.open)
        let vid = open.account.personalId
        try open.add(vid, "Router", "me", "r0uter")
        try open.add(vid, "Mail", "me", "m4il")
        let file = try open.account.vaultFile(vid)
        let data = try file.load()
        let lines = Changelog.linesOf(data)
        XCTAssertEqual(lines.count, 2)
        let good = try XCTUnwrap(try Changelog.makeSeal(open.account.keyset, file.hex, "dana", [lines[0]]))
        let other = try XCTUnwrap(try Changelog.makeSeal(open.account.keyset, file.hex, "dana", [lines[1]]))
        var raw = [UInt8](Data(base64Encoded: other["sig_pq"] as! String)!)
        raw[10] ^= 1
        let sig = AccountCrypto.b64(Data(raw))
        let broken = other.copy()
        broken["id"] = Changelog.sealIdOf(sig)
        broken["sig_pq"] = sig
        data[Changelog.SEALS_KEY] = PyList([good, broken])
        try file.save(data)
        open.load()
        let rows = m.activity(vid)                                         // newest first
        XCTAssertEqual(rows.map { $0.state }, [Changelog.OK, Changelog.OK])
        XCTAssertEqual(rows.map { AppModel.activityLine($0) },
                       ["dana added \u{201C}Mail\u{201D}", "dana added \u{201C}Router\u{201D}  · post-quantum"])
        XCTAssertEqual(m.ignoredSealsNote(vid, rows), "1 post-quantum seal(s) by dana did not check out and were " +
                       "ignored. The lines above are judged by their own signatures.")
        XCTAssertNil(m.ignoredSealsNote(vid, []))
        XCTAssertEqual(m.unknownSigners(rows, vid), [])                     // own seals: nothing to fetch
        // the mark only ever stands beside a good signature
        let bad = OpenAccount.ActivityRow(at: "", by: "eve", what: "did x", state: Changelog.BAD, pq: true)
        XCTAssertEqual(AppModel.activityLine(bad), "eve did x")
        // before iOS 26: no mark, no note
        AccountCrypto.pqHiddenForTests = true
        defer { AccountCrypto.pqHiddenForTests = false }
        let before = m.activity(vid)
        XCTAssertEqual(before.map { AppModel.activityLine($0) },
                       ["dana added \u{201C}Mail\u{201D}", "dana added \u{201C}Router\u{201D}"])
        XCTAssertNil(m.ignoredSealsNote(vid, before))
    }
}

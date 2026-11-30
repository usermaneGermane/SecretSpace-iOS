import Foundation
import XCTest
@testable import SecretSpaceCore

/// The membership check right after every unlock (owner, 2026-11-30; the
/// PC's test_membership_at_unlock.py): a vault this account was removed from
/// goes from the phone at once -- always, not only with "Sync when I unlock"
/// -- and nothing else changes until a sync. Against the lab server, with
/// bob's PC (the PC's own code) sharing and removing.
final class MembershipAtUnlockTests: XCTestCase {
    private func sitesOf(_ open: OpenAccount, _ id: String) -> Set<String> { Set(sites(Entries.accountsOf(open.data[id]!))) }

    /// hank on a fresh phone, signed in and synced.
    private func hank(_ tag: String) throws -> OpenAccount {
        try Lab.need()
        return try Lab.signIn("hank", tag: "hank-\(tag)")
    }

    /// A vault of bob's, made on his PC, shared with hank, and on hank's phone after a sync.
    private func bobShares(_ open: OpenAccount, _ name: String, _ site: String,
                           role: String = AccountStore.ROLE_EDITOR) throws -> String {
        Lab.pc("make_vault", Obj([("who", "bob"), ("name", name), ("site", site), ("password", "pw-\(site)")]))
        Lab.pc("share", Obj([("who", "bob"), ("name", name), ("to", "hank"), ("role", role)]))
        XCTAssertTrue(try Lab.sync(open).vaultList!.added.contains(name))
        return open.vaults().first { $0.name == name }!.id
    }

    func testAMemberStillInTheVaultKeepsIt() throws {
        let open = try hank("still")
        let id = try bobShares(open, "Bob's porch", "Porch")
        XCTAssertEqual(try open.checkMembership(), [])
        XCTAssertTrue(open.account.vaultIds().contains(id))
        XCTAssertEqual(sitesOf(open, id), ["Porch"])
    }

    func testARemovedMemberLosesTheVaultAtTheCheck() throws {
        let open = try hank("removed")
        let id = try bobShares(open, "Bob's bin", "Bin")
        let file = try open.account.vaultFile(id).path
        XCTAssertTrue(file.exists)
        Lab.pc("remove", Obj([("who", "bob"), ("name", "Bob's bin"), ("member", "hank")]))
        XCTAssertEqual(try open.checkMembership(), ["Bob's bin"])
        XCTAssertFalse(open.account.vaultIds().contains(id))
        XCTAssertNil(open.data[id], "nothing of it is left in memory either")
        XCTAssertFalse(file.exists, "nor on the phone's disk")
        XCTAssertEqual(try open.checkMembership(), [])
        let after = try Lab.sync(open).vaultList!                 // the sync after has nothing left to do
        XCTAssertEqual(after.removed, [])
        XCTAssertEqual(after.gone, [])
        XCTAssertEqual(after.uploaded, [])
    }

    func testAVaultDeletedByItsOwnerGoesFromAMember() throws {
        let open = try hank("deleted")
        let id = try bobShares(open, "Bob's crate box", "Crate box")
        Lab.pc("delete_vault", ["who": "bob", "name": "Bob's crate box"])
        XCTAssertEqual(try AccountSync.checkMembership(open.account), ["Bob's crate box"])
        XCTAssertFalse(open.account.vaultIds().contains(id))
    }

    func testAnOwnersCopyIsLeftForTheSyncToMark() throws {
        let open = try hank("co-owner")
        let id = try bobShares(open, "Bob's attic", "Attic", role: AccountStore.ROLE_OWNER)
        Lab.pc("delete_vault", ["who": "bob", "name": "Bob's attic"])
        XCTAssertEqual(try open.checkMembership(), [])
        XCTAssertTrue(open.account.vaultIds().contains(id))
        XCTAssertEqual(sitesOf(open, id), ["Attic"])
        XCTAssertEqual(try Lab.sync(open).vaultList!.gone, ["Bob's attic"])    // the sync marks it, as before
    }

    func testAVaultMadeHereAndNotYetSentStays() throws {
        let open = try hank("made-here")
        let id = try open.createVault("Hank's draft")
        XCTAssertEqual(try open.checkMembership(), [])
        XCTAssertTrue(open.account.vaultIds().contains(id))
        XCTAssertNotNil(open.data[id])
    }

    /// A new entry on either side waits for a sync.
    func testNothingElseIsTakenOrSent() throws {
        let open = try hank("nothing-else")
        let id = try bobShares(open, "Bob's tray", "Tray")
        Lab.pc("add", Obj([("who", "bob"), ("name", "Bob's tray"), ("site", "Printer"), ("password", "pr1nt")]))
        try open.add(id, "Fax", "me", "f4x")
        XCTAssertEqual(try open.checkMembership(), [])
        XCTAssertEqual(sitesOf(open, id), ["Tray", "Fax"])
        let again = OpenAccount(open.account)
        again.load()
        XCTAssertEqual(sitesOf(again, id), ["Tray", "Fax"])
        XCTAssertEqual(Set(Lab.sitesIn(Lab.pcVaults("bob")["Bob's tray"])), ["Tray", "Printer"])
    }

    func testAnUnreachableServerChangesNothing() throws {
        let open = try hank("unreachable")
        let id = try bobShares(open, "Bob's lid", "Lid")
        Lab.pc("remove", Obj([("who", "bob"), ("name", "Bob's lid"), ("member", "hank")]))
        // Written as it is, not with setServer: a new address would forget what is on the server.
        try open.account.setInfo("server", .object([("url", .string("https://127.0.0.1:9")),
                                                    ("ca_file", .string(Lab.ca))]))
        assertThrows(ServerUnreachable.self) { try open.checkMembership() }
        XCTAssertTrue(open.account.vaultIds().contains(id))
        XCTAssertTrue(try open.account.vaultFile(id).path.exists)
        XCTAssertEqual(sitesOf(open, id), ["Lid"])
    }
}

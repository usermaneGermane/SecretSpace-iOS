import Foundation
import XCTest
@testable import SecretSpaceCore

/// The Members screen: the phone shares a vault with bob, whose PC (the
/// PC's own code, through the lab server) gets it; a role is changed, the
/// key is changed, and bob is removed with a new key in the same step.
final class SharingTests: XCTestCase {
    func testThePhoneSharesAVaultWithBob() throws {
        try Lab.need()
        let open = try Lab.signIn("dave", tag: "dave-sharing")

        XCTAssertEqual(open.whyNotShare(open.account.personalId), "The Personal vault is yours alone. Make another vault to share.")
        let team = try open.createVault("Dave's team")
        XCTAssertEqual(open.whyNotShare(team), "Press Sync once, so the vault is on the server.")
        try open.add(team, "Alarm", "me", "4l4rm")
        try Lab.sync(open)
        XCTAssertEqual(open.whyNotShare(team), "")

        // bob's fingerprint, as bob reads it out from his PC
        let bob = try open.lookUp(" bob ")
        XCTAssertEqual(bob.status, "new")
        XCTAssertEqual(bob.fingerprint, Lab.s("bob_fingerprint"))
        assertThrows(SyncError.self) { try open.lookUp("dave") }                 // your own account
        assertThrows(SyncError.self) { try open.lookUp("nobody-here") }

        try open.share(team, bob, AccountStore.ROLE_EDITOR)
        var members: [String: AccountSync.Member] = [:]
        for m in try open.members(team) { members[m.username] = m }
        XCTAssertEqual(Set(members.keys), ["dave", "bob"])
        XCTAssertTrue(members["dave"]!.me)
        XCTAssertTrue(members["bob"]!.verified, "compared before sharing")
        XCTAssertEqual(members["bob"]!.role, AccountStore.ROLE_EDITOR)
        XCTAssertTrue(open.vaultStatus(team) == ("Shared with 1 other person.", false))
        var onBob = Lab.pcVaults("bob")["Dave's team"] as! Obj
        XCTAssertEqual(onBob["role"] as? String, "editor")
        XCTAssertEqual(Lab.sitesIn(onBob), ["Alarm"])

        // a reader now
        try open.setRole(team, "bob", AccountStore.ROLE_READER)
        XCTAssertEqual((Lab.pcVaults("bob")["Dave's team"] as! Obj)["role"] as? String, "reader")

        // a new key, nobody removed: bob still reads what is written afterwards
        try open.add(team, "Gate", "me", "g4te")
        try open.changeKey(team)
        XCTAssertEqual(try open.account.vaultFile(team).generation, 1)
        onBob = Lab.pcVaults("bob")["Dave's team"] as! Obj
        XCTAssertEqual(Set(Lab.sitesIn(onBob)), ["Alarm", "Gate"])
        try Lab.sync(open)                                                // nothing left to merge after the rotation

        // bob removed: a new key in the same step, and his PC deletes its copy at its next sync
        try open.add(team, "Safe", "me", "s4fe")
        try open.changeKey(team, remove: ["bob"])
        XCTAssertEqual(try open.members(team).map { $0.username }, ["dave"])
        XCTAssertTrue(open.vaultStatus(team) == ("On the server \u{2014} your other devices get it when they sync.", false))
        XCTAssertFalse(Lab.pcVaults("bob").contains("Dave's team"), "a removed member's PC keeps no copy")
        assertThrows(SyncError.self) { try open.changeKey(team, remove: ["bob"]) }  // not a member any more

        // the phone's own copy opens with the new key, and dave's PC agrees
        let again = OpenAccount(open.account)
        again.load()
        XCTAssertEqual(Set(sites(Entries.accountsOf(again.data[team]!))), ["Alarm", "Gate", "Safe"])
        XCTAssertEqual(Set(Lab.sitesIn(Lab.pcVaults("dave")["Dave's team"])), ["Alarm", "Gate", "Safe"])
    }

    /// Owner 2026-11-28: a member removed on the PC keeps no copy on the phone; an owner's copy is kept.
    func testARemovedMemberKeepsNoCopyOnThePhone() throws {
        try Lab.need()
        let open = try Lab.signIn("dave", tag: "dave-removed")
        Lab.pc("make_vault", Obj([("who", "bob"), ("name", "Bob's box"), ("site", "Locker"), ("password", "l0ck")]))
        Lab.pc("share", Obj([("who", "bob"), ("name", "Bob's box"), ("to", "dave"), ("role", AccountStore.ROLE_EDITOR)]))
        Lab.pc("make_vault", Obj([("who", "bob"), ("name", "Bob's shelf"), ("site", "Shelf"), ("password", "sh3lf")]))
        Lab.pc("share", Obj([("who", "bob"), ("name", "Bob's shelf"), ("to", "dave"), ("role", AccountStore.ROLE_OWNER)]))
        let added = try Lab.sync(open).vaultList!.added
        XCTAssertTrue(added.contains("Bob's box") && added.contains("Bob's shelf"), "\(added)")
        let box = open.vaults().first { $0.name == "Bob's box" }!.id
        let shelf = open.vaults().first { $0.name == "Bob's shelf" }!.id
        let boxFile = try open.account.vaultFile(box).path
        XCTAssertTrue(boxFile.exists)

        // removed by bob: the phone's copy goes at the next sync, once
        Lab.pc("remove", Obj([("who", "bob"), ("name", "Bob's box"), ("member", "dave")]))
        let report = try Lab.sync(open)
        XCTAssertEqual(report.vaultList!.removed, ["Bob's box"])
        XCTAssertEqual(report.vaultList!.gone, [])
        XCTAssertFalse(open.account.vaultIds().contains(box))
        XCTAssertNil(open.data[box], "nothing of it is left in memory either")
        XCTAssertFalse(boxFile.exists, "nor on the phone's disk")
        XCTAssertFalse(try open.account.store.unlock("dave", Lab.person("dave")["password"]!).vaultIds().contains(box))
        XCTAssertEqual(try Lab.sync(open).vaultList!.removed, [])

        // a vault the phone's account owns too is kept when it disappears: it can be put back
        Lab.pc("delete_vault", ["who": "bob", "name": "Bob's shelf"])
        let after = try Lab.sync(open)
        XCTAssertEqual(after.vaultList!.gone, ["Bob's shelf"])
        XCTAssertEqual(after.vaultList!.removed, [])
        XCTAssertEqual(sites(Entries.accountsOf(open.data[shelf]!)), ["Shelf"])
        try open.putVaultBack(shelf)
        let back = try Lab.sync(open)                       // its id is free again on the server
        XCTAssertEqual(back.vaultList!.uploaded, ["Bob's shelf"])
        XCTAssertEqual(back.vaultList!.removed, [])
    }

    /// A removed member's copy, put back by 0.12, once made every Sync fail. Since 5.4 it does not go because the
    /// server refuses it (any server could say so of any vault): it stays, marked, and stops no sync.
    func testARemovedMembersPutBackCopyIsKeptAndStopsNoSync() throws {
        try Lab.need()
        let open = try Lab.signIn("dave", tag: "dave-put-back")
        Lab.pc("make_vault", Obj([("who", "bob"), ("name", "Bob's crate"), ("site", "Crate"), ("password", "cr4te")]))
        Lab.pc("share", Obj([("who", "bob"), ("name", "Bob's crate"), ("to", "dave"), ("role", AccountStore.ROLE_EDITOR)]))
        XCTAssertTrue(try Lab.sync(open).vaultList!.added.contains("Bob's crate"))
        let crate = open.vaults().first { $0.name == "Bob's crate" }!.id
        Lab.pc("remove", Obj([("who", "bob"), ("name", "Bob's crate"), ("member", "dave")]))
        try open.putVaultBack(crate)                    // what 0.12's Put back did to the kept copy
        let report = try Lab.sync(open)
        XCTAssertEqual(report.vaultList!.gone, ["Bob's crate"])
        XCTAssertEqual(report.vaultList!.removed, [])
        XCTAssertEqual(report.vaultList!.uploaded, [])
        XCTAssertEqual(report.failed.count, 0)
        XCTAssertEqual(sites(Entries.accountsOf(open.data[crate]!)), ["Crate"])
        XCTAssertTrue(open.vaultStatus(crate).1)
        XCTAssertEqual(try Lab.sync(open).vaultList!.gone, [])
        try open.deleteVault(crate)                     // the user's decision
        XCTAssertFalse(open.account.vaultIds().contains(crate))
    }
}

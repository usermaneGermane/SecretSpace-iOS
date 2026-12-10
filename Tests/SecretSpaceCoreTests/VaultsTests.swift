import Foundation
import XCTest
@testable import SecretSpaceCore

/// The Vaults screen: make, rename, delete, put back, leave -- on the phone
/// alone, and with dave's PC through a real server (tools/lab_server.py),
/// the PC's own code checking what arrives.
final class VaultsTests: XCTestCase {
    private func names(_ open: OpenAccount) -> [String] { open.vaults().map { $0.name } }

    func testOnAPhoneOnlyAccountVaultsComeAndGo() throws {
        let open = try localAccount().1
        let home = try open.createVault("  Home  ")
        XCTAssertEqual(names(open), ["Personal", "Home"])
        XCTAssertTrue(open.vaultStatus(home) == ("On this phone.", false))
        try open.add(home, "Router", "admin", "r0uter")
        assertThrows(ValueError.self) { try open.createVault("home") }      // the PC's rule: no two alike
        assertThrows(ValueError.self) { try open.createVault("Personal") }
        try open.renameVault(home, "House")
        XCTAssertFalse(open.account.vaultRecord(home).flag("rename_pending"), "no server: nothing to tell")

        // a fresh unlock reads the same
        let again = OpenAccount(open.account)
        again.load()
        XCTAssertEqual(names(again), ["Personal", "House"])
        XCTAssertEqual(sites(Entries.accountsOf(again.data[home]!)), ["Router"])

        try open.deleteVault(home)
        XCTAssertEqual(names(open), ["Personal"])
        let folder = try open.account.vaultFile(open.account.personalId).path.deletingLastPathComponent()
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: folder.path).contains { $0.hasPrefix(home) },
                       "its files are gone")
        assertThrows(ValueError.self) { try open.deleteVault(open.account.personalId) }
        assertThrows(ValueError.self) { try open.renameVault(open.account.personalId, "Mine") }
    }

    func testAllVaultsInOneList() throws {
        let open = try localAccount().1
        let p = open.account.personalId
        let home = try open.createVault("Home")
        try open.change(p) { d in Entries.accountList(d).append(Obj([("id", "1"), ("site", "Bank"), ("username", "me"),
                                                                     ("password", "x"), ("updated_at", "2026-01-01T00:00:00Z")])) }
        try open.change(home) { d in Entries.accountList(d).append(Obj([("id", "1"), ("site", "Alarm"), ("username", "me"),
                                                                        ("password", "y"), ("updated_at", "2026-02-01T00:00:00Z")])) }
        let shed = try open.add(home, "Shed", "you", "z")
        try open.archive(home, shed["id"] as! String)
        // newest first across vaults; the same id in two vaults stays two entries, each with its vault
        XCTAssertEqual(open.allEntries().map { "\($0.0)/\(Py.text($0.1, "site"))" }, ["\(home)/Alarm", "\(p)/Bank"])
        XCTAssertEqual(open.allEntries(order: "name_desc").map { "\($0.0)/\(Py.text($0.1, "site"))" }, ["\(p)/Bank", "\(home)/Alarm"])
        XCTAssertEqual(open.allEntries("ALA").map { Py.text($0.1, "site") }, ["Alarm"])
        XCTAssertTrue(open.allEntries("Shed").isEmpty, "archived entries are not in the list")
    }

    // ------------------------------------------------------------------ the short vault id (5.1.1)
    func testTheShortVaultIdIsTheFirstEightCharactersAsTheServerShowsThem() {
        XCTAssertEqual(AccountStore.SHORT_ID_LENGTH, 8)
        XCTAssertEqual(AccountStore.shortVaultId("4c7f7ed9a1b2c3d4e5f60718293a4b5c"), "4c7f7ed9")
        XCTAssertEqual(AccountStore.shortVaultId("  4c7f7ed9a1b2  "), "4c7f7ed9", "spaces around it do not count")
        XCTAssertEqual(AccountStore.shortVaultId("abc"), "abc", "a shorter id is shown whole")
        XCTAssertEqual(AccountStore.shortVaultId(""), "")
        XCTAssertEqual(AccountStore.shortVaultId("   "), "")
        XCTAssertEqual(AccountStore.shortVaultId(nil), "")
    }

    func testOnlyAVaultOnTheAccountsServerHasAServerId() throws {
        let open = try localAccount().1
        let p = open.account.personalId
        let home = try open.createVault("Home")
        // no server: nothing is on one, not even the personal vault
        XCTAssertEqual(open.account.serverVaultId(p), "")
        XCTAssertEqual(open.account.serverVaultId(home), "")

        try open.account.setServer("https://10.0.0.5:59872")
        XCTAssertEqual(open.account.serverVaultId(p), p, "the personal vault is there as soon as the account is")
        XCTAssertEqual(open.account.serverVaultId(home), "", "not synced yet")
        try open.account.markVault(home, ("on_server", .bool(true)))
        XCTAssertEqual(open.account.serverVaultId(home), home)
        try open.account.markVault(home, ("gone_from_server", .bool(true)))
        XCTAssertEqual(open.account.serverVaultId(home), "", "gone from the server")
        XCTAssertEqual(open.account.serverVaultId(""), "")
        XCTAssertEqual(open.account.serverVaultId(nil), "")
        XCTAssertEqual(open.account.serverVaultId("not-a-vault-of-this-account"), "")

        // another server: the vaults are this phone's own again until the next sync puts them there
        try open.account.markVault(home, ("gone_from_server", .bool(false)))
        XCTAssertEqual(open.account.serverVaultId(home), home)
        try open.account.setServer("https://elsewhere.example:59872")
        XCTAssertEqual(open.account.serverVaultId(home), "")
        XCTAssertEqual(open.account.serverVaultId(p), p)
        try open.account.setServer(nil)
        XCTAssertEqual(open.account.serverVaultId(p), "")
    }

    // ------------------------------------------------------------------ with the lab server
    private func members(_ who: String, _ name: String) -> [String] {
        ((Lab.pc("members", ["who": who, "name": name])["members"] as? PyList)?.items ?? []).compactMap { $0 as? String }
    }

    private func idOf(_ open: OpenAccount, _ name: String) -> String { open.vaults().first { $0.name == name }!.id }

    func testThePhoneAndThePcAgreeOnTheVaults() throws {
        try Lab.need()
        let open = try Lab.signIn("dave", tag: "dave-phone")

        // made on the phone: on the server at the next Sync, and on the PC
        let phone = try open.createVault("Phone")
        XCTAssertTrue(open.vaultStatus(phone) == ("On this phone until the next sync puts it on the server.", false))
        try open.add(phone, "Locker", "me", "l0cker")
        XCTAssertEqual(try Lab.sync(open).vaultList?.uploaded, ["Phone"])
        XCTAssertTrue(open.vaultStatus(phone) == ("On the server \u{2014} your other devices get it when they sync.", false))
        XCTAssertEqual(Lab.sitesIn(Lab.pcVaults("dave")["Phone"]), ["Locker"])

        // renamed on the phone: the PC has the new name only
        try open.renameVault(phone, "Phone things")
        try Lab.sync(open)
        let afterRename = Lab.pcVaults("dave")
        XCTAssertTrue(!afterRename.contains("Phone") && afterRename.contains("Phone things"), "\(afterRename.keys)")

        // made on the PC and deleted there: kept here, marked, not synced; put back, it is on the PC again
        Lab.pc("make_vault", Obj([("who", "dave"), ("name", "From PC"), ("site", "Desk"), ("password", "d3sk")]))
        XCTAssertEqual(try Lab.sync(open).vaultList?.added, ["From PC"])
        let fromPc = idOf(open, "From PC")
        Lab.pc("delete_vault", ["who": "dave", "name": "From PC"])
        XCTAssertEqual(try Lab.sync(open).vaultList?.gone, ["From PC"])
        XCTAssertTrue(open.vaultStatus(fromPc).1)
        XCTAssertEqual(sites(Entries.accountsOf(open.data[fromPc]!)), ["Desk"])
        XCTAssertFalse(Lab.pcVaults("dave").contains("From PC"))
        try open.putVaultBack(fromPc)
        XCTAssertEqual(try Lab.sync(open).vaultList?.uploaded, ["From PC"])
        XCTAssertEqual(Lab.sitesIn(Lab.pcVaults("dave")["From PC"]), ["Desk"])

        // bob's vault shared with dave: leaving it takes dave out, bob keeps it
        Lab.pc("make_vault", Obj([("who", "bob"), ("name", "For Dave"), ("site", "Garage"), ("password", "g4rage")]))
        Lab.pc("share", Obj([("who", "bob"), ("name", "For Dave"), ("to", "dave"), ("role", "reader")]))
        try Lab.sync(open)
        let forDave = idOf(open, "For Dave")
        XCTAssertTrue(open.vaultStatus(forDave) == ("Shared with you \u{2014} you are a reader.", false))
        assertThrows(ReadOnlyVault.self) { try open.renameVault(forDave, "Mine now") }
        XCTAssertEqual(members("bob", "For Dave"), ["bob", "dave"])
        try open.deleteVault(forDave)
        XCTAssertEqual(members("bob", "For Dave"), ["bob"])
        XCTAssertEqual(Lab.sitesIn(Lab.pcVaults("bob")["For Dave"]), ["Garage"])
        try Lab.sync(open)
        XCTAssertFalse(names(open).contains("For Dave"), "a sync does not bring it back")

        // deleted on the phone: deleted on the server, and the PC keeps its copy, marked
        try open.deleteVault(phone)
        XCTAssertTrue(open.data[phone] == nil && !names(open).contains("Phone things"))
        XCTAssertEqual((Lab.pcVaults("dave")["Phone things"] as? Obj)?["gone"] as? Bool, true)
        try Lab.sync(open)
        XCTAssertFalse(names(open).contains("Phone things"), "a sync does not bring it back")
    }
}

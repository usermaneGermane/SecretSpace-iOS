import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Signing in to a real server, with accounts the PC client made
/// (tools/lab_server.py starts both and sets SECRETSPACE_LAB). Without it
/// these are skipped -- except in CI, which sets SECRETSPACE_LAB_REQUIRED so
/// a lab that did not start fails instead of passing quietly.
final class SignInTests: XCTestCase {
    private func s(_ key: String) -> String { Lab.s(key) }
    private func freshStore() -> AccountStore { AccountStore(tempDir("phone"), secrets: cheap) }

    private func signIn(_ store: AccountStore, password: String? = nil, kit: String?? = .none, ca: String? = nil) throws
        -> AccountSync.SignedIn {
        let k: String? = kit ?? s("secret_key_text")
        return try AccountSync.signIn(store, s("url"), ca ?? s("ca_file"), s("username"), password ?? s("password"), k)
    }

    func testANewPhoneSignsInAndHasEverythingThePcHas() throws {
        try Lab.need()
        let store = AccountStore(URL(fileURLWithPath: s("phone_home")), secrets: cheap)
        let signed = try signIn(store)
        let account = signed.account
        let vaults = Py.native(Lab.lab["vaults"]) as! Obj
        var names: [String: String] = [:]
        for id in account.vaultIds() { names[try account.vaultFile(id).name] = id }
        XCTAssertEqual(Set(vaults.keys), Set(names.keys))
        for (name, data) in vaults { assertPy(try account.vaultFile(names[name]).load(), data, name) }
        assertPy(signed.personal, vaults["Personal"])
        XCTAssertEqual(signed.changes.added.sorted(), ["From Bob", "Team"])
        XCTAssertEqual(account.vaultRole(names["From Bob"]), "reader")
        XCTAssertFalse(account.canWrite(names["From Bob"]))
        XCTAssertEqual(account.vaultRole(names["Team"]), "owner")
        XCTAssertEqual(account.vaultRecord(names["From Bob"]!).text("key_signer"), "bob")
        let bob = try XCTUnwrap(account.contact("bob"))
        XCTAssertFalse(bob.verified)                       // seen, not compared by the user
        // 5.0: fingerprint v2, over his PQ keys too (taken with the vault key, checked by his signing key)
        XCTAssertEqual(ac.accountFingerprint(publicKey: bob.publicKey, signingKey: bob.signingKey,
                                             mlkemPublic: bob.mlkemPublic, mldsaPublic: bob.mldsaPublic), s("bob_fingerprint"))
        for id in account.vaultIds() { XCTAssertTrue(try account.vaultFile(id).basePath.exists) }

        // Next time the password alone opens it: the Secret Key is kept here.
        let again = try store.unlock(s("username"), s("password"))
        assertPy(try again.loadVault(), vaults["Personal"])
        assertThrows(CryptoError.self) { try store.unlock(s("username"), s("password") + "x") }

        // Signing in again on this phone needs no kit and keeps its files.
        let twice = try signIn(store, kit: .some(nil))
        XCTAssertTrue(twice.changes.added.isEmpty)
        XCTAssertNil(twice.personal)

        // A vault made on the phone goes onto the server with its first entry.
        let made = try again.createVault("Made on the phone")
        let data = try made.load()
        Entries.addAccount(data, "Phone \u{2713}", "me", "fr0m-the-phone")
        try made.save(data)
        let server = try AccountSync.loggedIn(again)
        XCTAssertEqual(try AccountSync.reconcileVaults(again, server).uploaded, ["Made on the phone"])
        server.logout()
        let sync = try VaultSync(again, nil, made.hex)
        try sync.prepare(try made.load())
        XCTAssertTrue(sync.firstPush && sync.hasWork())
        try sync.commit(try made.load())
        sync.close()
        try Disk.writeText(URL(fileURLWithPath: s("phone_made")),
                           Py.dumps(Obj([("name", made.name), ("data", try made.load())])))
    }

    func testAServerThatGoesBackToAnOlderKeyOrSwapsOneIsRefused() throws {
        try Lab.need()
        let account = try signIn(freshStore()).account
        let team = try account.vaultIds().first { try account.vaultFile($0).name == "Team" }!
        let record = account.vaultRecord(team)
        func reconcile() throws {
            let server = try AccountSync.loggedIn(account)
            defer { server.logout() }
            try AccountSync.reconcileVaults(account, server)
        }
        try reconcile()                                     // as it is: nothing to say

        // This phone holds generation 5; the server's 0 can only be a lie or an old backup.
        try account.markVault(team, ("key_generation", .int(5)))
        let older = assertThrows(KeyNotTrusted.self) { try reconcile() }
        XCTAssertTrue(older?.message.contains("older key") ?? false)

        // The same generation with another key: nothing honest does that.
        let other = try ac.wrapKey(recipientPublic: try ac.publicKeyOf(account.keyset), vaultKey: ac.newVaultKey(),
                                   vaultId: try team.fromHex(), member: account.username)
        try account.markVault(team, ("key_generation", record["key_generation"]!), ("wrapped_key", .string(other)))
        let swapped = assertThrows(KeyNotTrusted.self) { try reconcile() }
        XCTAssertTrue(swapped?.message.contains("not the one this phone holds") ?? false)
    }

    func testAWrongPasswordOrKitIsTheSameAnswer() throws {
        try Lab.need()
        let e = assertThrows(LoginFailed.self) { try signIn(freshStore(), password: "not it") }
        XCTAssertEqual(e?.message, "Wrong username, master password or Secret Key.")
        let other = ac.formatSecretKey(ac.newSecretKey())
        assertThrows(LoginFailed.self) { try signIn(freshStore(), kit: .some(other)) }
    }

    func testANewPhoneAsksForTheKit() throws {
        try Lab.need()
        let store = freshStore()
        assertThrows(SecretKeyNeeded.self) { try signIn(store, kit: .some(nil)) }
        XCTAssertTrue(store.listAccounts().isEmpty)
    }

    func testAnotherCertificateIsRefused() throws {
        try Lab.need()
        let e = assertThrows(SyncError.self) { try signIn(freshStore(), ca: s("impostor_ca_file")) }
        XCTAssertTrue(e?.message.contains("certificate was rejected") ?? false, e?.message ?? "")
        // and the right one still works afterwards (the pinning is per server, not stuck)
        XCTAssertNoThrow(try AccountServer(s("url"), caFile: s("ca_file")).checkApi())
    }

    func testNothingAnswersIsSaidSo() {
        assertThrows(ServerUnreachable.self) {
            try AccountSync.signIn(freshStore(), "http://127.0.0.1:9", "", "alice", "x", nil)
        }
    }

    func testAnUnreadableCertificateFileIsSaidSo() throws {
        let e = assertThrows(SyncError.self) {
            try AccountServer("https://127.0.0.1:9", caFile: tempDir("ca").appendingPathComponent("none.crt").path).health()
        }
        XCTAssertTrue(e?.message.contains("certificate file cannot be read") ?? false)
    }
}

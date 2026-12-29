import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Post-quantum protection, step 1, end to end (the PC's tests/test_pq.py,
/// parts D to F, as SecretSpace 5.0 has them: always on, no switch;
/// Android's PqSyncTest): publishing, contacts' PQ keys, only hybrid wraps
/// written, the Members marks -- against the real server
/// (tools/lab_server.py), with PCs running the PC's own code opening what the
/// phone wrapped. Every test makes its own accounts: PQ keys, once on a
/// server, stay there.
///
/// A server that lies or leaves the "wrap" field out of /members is stood in
/// for by an AccountServer that rewrites those answers (the PC's tests
/// monkeypatch the same); an account without PQ keys by the lab dropping
/// them from the server's record (drop_pq_keys).
final class PqSyncTests: XCTestCase {
    override func setUpWithError() throws {
        try Lab.need()
        guard ac.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
    }

    /// An account made on a PC, signed in on a fresh phone.
    private func phone(_ who: String) throws -> OpenAccount {
        let made = Lab.pc("new_account", ["who": who])
        let store = AccountStore(tempDir("pq-\(who)"), secrets: cheap)
        let signed = try AccountSync.signIn(store, Lab.url, Lab.ca, who, made["password"] as! String,
                                            made["secret_key_text"] as? String)
        let open = OpenAccount(signed.account)
        open.load()
        return open
    }

    /// An account on a PC only; without `pq` the server holds no PQ keys for it (an app before 5.0 never published them).
    @discardableResult
    private func pcAccount(_ who: String, pq: Bool = false) -> Obj {
        Lab.pc("new_account", ["who": who])
        if pq { return Lab.pc("pq_on", ["who": who]) }
        Lab.pc("drop_pq_keys", ["who": who])
        return Obj()
    }

    private func session<T>(_ open: OpenAccount, _ server: AccountServer? = nil, _ work: (AccountServer) throws -> T) throws -> T {
        let s = try AccountSync.loggedIn(open.account, server)
        defer { s.logout() }
        return try work(s)
    }

    /// A server that lies: `members` / `keys` rewrite those answers (the PC's tests monkeypatch the same).
    private final class Stand: AccountServer {
        let membersChange: ((JSON) -> JSON)?
        let keysChange: ((JSON) -> JSON)?
        var puts = 0

        init(members: ((JSON) -> JSON)? = nil, keys: ((JSON) -> JSON)? = nil) throws {
            membersChange = members
            keysChange = keys
            try super.init(Lab.url, caFile: Lab.ca)
        }

        override func members(_ vaultId: String) throws -> JSON {
            let found = try super.members(vaultId)
            return membersChange?(found) ?? found
        }

        override func publicKeys(_ username: String) throws -> JSON {
            let found = try super.publicKeys(username)
            return keysChange?(found) ?? found
        }

        override func putPqKeys(_ fields: [String: String]) throws {
            puts += 1
            try super.putPqKeys(fields)
        }
    }

    private func eachMember(_ listing: JSON, _ change: (JSON) -> JSON) -> JSON {
        listing.with(("members", .array((listing["members"]?.arrayValue ?? []).map(change))))
    }

    /// Each member's stored wrapped key on the server: "[first byte, length]".
    private func wraps(_ vaultId: String) -> [String: String] {
        let found = Lab.pc("wraps", ["vault": vaultId])["wraps"] as? Obj ?? Obj()
        var out: [String: String] = [:]
        for (k, v) in found { out[k] = Py.dumps(v) }
        return out
    }

    private let PQ = Py.dumps(PyList([3, 1181]))

    private func marks(_ open: OpenAccount, _ vaultId: String, _ server: AccountServer? = nil) throws -> [String: String] {
        var out: [String: String] = [:]
        for m in try session(open, server, { try AccountSync.listMembers(open.account, $0, vaultId) }) { out[m.username] = m.wrap }
        return out
    }

    private func due(_ open: OpenAccount, _ vaultId: String, _ server: AccountServer? = nil) throws -> Bool {
        try session(open, server) { try AccountSync.pqUpgradeDue(open.account, $0, vaultId) }
    }

    private func me(_ open: OpenAccount) throws -> JSON { try session(open) { try $0.me() } }

    private func generation(_ vaultId: String) -> Int {
        ((Lab.pc("members_get", ["vault": vaultId])["members"] as? Obj)?["key_generation"] as? Int) ?? 0
    }

    /// This phone forgets `who`'s PQ keys (as one that met them before they had any), keeping the rest.
    private func forgetPqKeys(_ open: OpenAccount, _ who: String) throws {
        let seen = open.account.contact(who)!
        try open.account.rememberContact(who, seen.publicKey, seen.signingKey, seen.verified)
    }

    private func heldKind(_ open: OpenAccount, _ vaultId: String) -> String {
        ac.wrapKind(open.account.vaultRecord(vaultId).text("wrapped_key") ?? "")
    }

    private func pcSites(_ who: String, _ vault: String) -> [String] { Lab.sitesIn(Lab.pcVaults(who)[vault]) }

    private func pcHeld(_ who: String, _ vault: String) -> String {
        Lab.pc("wrap_kind_held", ["who": who, "name": vault])["kind"] as? String ?? ""
    }

    /// A vault of `open`'s with one entry, on the server, shared with `with` as editors.
    private func team(_ open: OpenAccount, _ with: String...) throws -> String {
        let team = try open.createVault("Team")
        try open.add(team, "Router", "me", "r0uter")
        try Lab.sync(open)
        for who in with { try open.share(team, try open.lookUp(who), AccountStore.ROLE_EDITOR) }
        return team
    }

    // ===================================================================== D. publishing, contacts (5.0: always on)
    func testTheKeysArePublishedWithTheSignUpAndNeverAgain() throws {
        let a = try phone("ipqa2")
        XCTAssertTrue(a.account.pqEnabled && a.account.pqPublished && a.account.pqReady && a.account.pqKeysSeen)
        XCTAssertEqual(try me(a).text("mlkem_public"), ac.b64(try ac.mlkemPublicOf(a.account.keyset)))
        XCTAssertEqual(try me(a).text("mldsa_public"), ac.b64(try ac.mldsaPublicOf(a.account.keyset)))
        XCTAssertEqual(a.pqHint(), "Always on. Your post-quantum keys are on the server; vault keys are wrapped with " +
                       "X25519 + ML-KEM-768 and signed with Ed25519 + ML-DSA-65.")
        for _ in 0..<2 {
            let counting = try Stand()
            try session(a, counting) { try AccountSync.reconcileVaults(a.account, $0) }
            XCTAssertEqual(counting.puts, 0, "the server has them: not again")
        }
        // ... and the server refuses other keys for the account
        assertThrows(SyncError.self) { try self.session(a) { try $0.putPqKeys(try ac.signPqKeys(ac.newKeyset(), "ipqa2")) } }
    }

    func testAContactsPqKeysAreCheckedAndRemembered() throws {
        let a = try phone("ipqa5")
        let bob = pcAccount("ipqb5", pq: true)
        pcAccount("ipqc5")
        let keys = try a.lookUp("ipqb5")
        XCTAssertEqual(keys.mlkemPublic.map { ac.b64($0) }, bob["mlkem_public"] as? String)
        XCTAssertEqual(keys.mldsaPublic.map { ac.b64($0) }, bob["mldsa_public"] as? String)
        XCTAssertEqual(keys.pqWarning, "")
        XCTAssertTrue(keys.fingerprintV2)
        try a.trust(keys)
        XCTAssertEqual(a.account.contact("ipqb5")!.mlkemPublic.map { ac.b64($0) }, bob["mlkem_public"] as? String)
        let plain = try a.lookUp("ipqc5")
        XCTAssertNil(plain.mlkemPublic)
        XCTAssertEqual(plain.pqWarning, "")
        XCTAssertFalse(plain.fingerprintV2)
    }

    func testAForgedPqSignatureMeansNoPqKeys() throws {
        let a = try phone("ipqa6")
        pcAccount("ipqb6", pq: true)
        // A server that swaps in its own ML-KEM key (and signs with its own ML-DSA key) cannot make bob's
        // Ed25519 key vouch for it; one that only breaks the ML-DSA proof is caught as well.
        let forged = try ac.signPqKeys(ac.newKeyset(), "ipqb6")
        let swapped = try Stand(keys: { reply in
            reply.with(["mlkem_public", "mldsa_public", "pq_sig_mldsa"].map { ($0, .string(forged[$0]!)) })
        })
        let broken = try Stand(keys: { reply in
            var sig = [UInt8](Data(base64Encoded: reply.text("pq_sig_mldsa") ?? "") ?? Data())
            if sig.count > 100 { sig[100] ^= 1 }
            return reply.with(("pq_sig_mldsa", .string(ac.b64(Data(sig)))))
        })
        let vault = try a.createVault("Team")
        try Lab.sync(a)
        for liar in [swapped, broken] {
            let keys = try session(a, liar) { try AccountSync.lookupContact(a.account, $0, "ipqb6") }
            XCTAssertNil(keys.mlkemPublic)
            XCTAssertNil(keys.mldsaPublic)
            XCTAssertTrue(keys.pqWarning.contains("do not check out"), keys.pqWarning)
            try AccountSync.trustContact(a.account, keys, true)
            XCTAssertNil(a.account.contact("ipqb6")!.mlkemPublic)
            // ... and 5.0 does not share with keys like that
            let e = assertThrows(SyncError.self) {
                try self.session(a, liar) { try AccountSync.shareVault(a.account, $0, vault, keys, AccountStore.ROLE_EDITOR) }
            }
            XCTAssertTrue(e?.message.contains("no post-quantum keys") == true, e?.message ?? "")
        }
        // the honest answer is taken
        XCTAssertNotNil(try a.lookUp("ipqb6").mlkemPublic)
    }

    func testChangedPqKeysOfAKnownContactAreAChange() throws {
        let a = try phone("ipqa7")
        pcAccount("ipqb7", pq: true)
        try a.trust(try a.lookUp("ipqb7"))
        XCTAssertEqual(try a.lookUp("ipqb7").status, "known")
        let gone = try Stand(keys: { reply in                // PQ keys gone: a downgrade
            reply.with(["mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"].map { ($0, .string("")) })
        })
        let again = try session(a, gone) { try AccountSync.lookupContact(a.account, $0, "ipqb7") }
        XCTAssertEqual(again.status, "changed")
        XCTAssertFalse(again.verified)
    }

    /// A contact first seen without PQ keys who has them later is no change of keys -- but the fingerprint is another
    /// one now, so since 5.4 a new key waits until they are confirmed with it.
    func testAKnownContactsNewPqKeysAreNotedNotAChange() throws {
        let a = try phone("ipqa8n")
        pcAccount("ipqb8n", pq: true)
        let vault = try team(a, "ipqb8n")
        try forgetPqKeys(a, "ipqb8n")                         // as a phone that met bob before he had PQ keys
        XCTAssertNil(a.account.contact("ipqb8n")!.mlkemPublic)
        XCTAssertTrue(a.account.contact("ipqb8n")!.verified)
        XCTAssertEqual(try a.lookUp("ipqb8n").status, "known", "some where there were none is not a change")
        XCTAssertEqual(assertThrows(MembersNotConfirmed.self) { try a.changeKey(vault) }?.names, ["ipqb8n"])
        for check in try a.membersToCheck(vault) { try a.confirmMember(vault, check.keys!) }
        try a.changeKey(vault)
        let seen = a.account.contact("ipqb8n")!
        XCTAssertNotNil(seen.mlkemPublic)
        XCTAssertTrue(seen.verified, "noting the PQ keys keeps the compared fingerprint")
    }

    // ===================================================================== E. only hybrid wraps are written (5.0)
    func testOwnVaultsAreHybrid() throws {
        let a = try phone("ipqa8")
        let made = try a.createVault("Box")
        XCTAssertEqual(heldKind(a, made), "pq")
        try Lab.sync(a)
        XCTAssertEqual(wraps(made)["ipqa8"], PQ)
        // it syncs -- and the account's PC opens the vault the phone wrapped post-quantum
        try a.add(made, "Site", "me", "s1")
        try Lab.sync(a)
        XCTAssertEqual(pcSites("ipqa8", "Box"), ["Site"])
        XCTAssertEqual(pcHeld("ipqa8", "Box"), "pq")
    }

    /// A vault made by an older SecretSpace on this phone and never synced: its key never left, so it goes up hybrid.
    func testAVaultMadeHereWithAClassicKeyGoesUpHybrid() throws {
        let a = try phone("ipqa9")
        let made = try a.createVault("Box")
        let file = try a.account.vaultFile(made)
        try a.account.markVault(made, ("wrapped_key", .string(try a.account.wrapForSelf(file.vaultKey, file.id, pq: false))))
        XCTAssertEqual(heldKind(a, made), "classic")
        try Lab.sync(a)
        XCTAssertEqual(wraps(made)["ipqa9"], PQ)
        XCTAssertEqual(heldKind(a, made), "pq")
        XCTAssertEqual(Entries.accountsOf(try a.account.vaultFile(made).load()).count, 0)
    }

    func testShareWritesHybridAndRefusesAnAccountWithoutPqKeys() throws {
        let a = try phone("ipqa10")
        pcAccount("ipqb10", pq: true)
        pcAccount("ipqc10")
        let vault = try team(a, "ipqb10")
        let e = assertThrows(SyncError.self) { try a.share(vault, try a.lookUp("ipqc10"), AccountStore.ROLE_EDITOR) }
        XCTAssertTrue(e?.message.contains("has no post-quantum keys yet") == true, e?.message ?? "")
        XCTAssertEqual(e?.message, AccountSync.noPqKeys("ipqc10"))
        let w = wraps(vault)
        XCTAssertEqual(Set(w.keys), ["ipqa10", "ipqb10"])
        XCTAssertEqual(w["ipqb10"], PQ)
        XCTAssertEqual(w["ipqa10"], PQ)
        XCTAssertEqual(pcSites("ipqb10", "Team"), ["Router"])
        XCTAssertEqual(pcHeld("ipqb10", "Team"), "pq")
        XCTAssertEqual(try marks(a, vault), ["ipqa10": "pq", "ipqb10": "pq"])
    }

    func testChangeKeyWritesHybridForEveryone() throws {
        let a = try phone("ipqa12")
        pcAccount("ipqb12", pq: true)
        let vault = try team(a, "ipqb12")
        try a.add(vault, "Printer", "me", "pr1nt")
        try Lab.sync(a)
        try a.changeKey(vault)
        XCTAssertEqual(wraps(vault), ["ipqa12": PQ, "ipqb12": PQ])
        XCTAssertFalse(try due(a, vault))
        XCTAssertEqual(pcSites("ipqb12", "Team").sorted(), ["Printer", "Router"])
        XCTAssertEqual(pcHeld("ipqb12", "Team"), "pq")
        try a.account.markVault(vault, ("wrap_kinds", .emptyObject))
        XCTAssertEqual(try marks(a, vault), ["ipqa12": "pq", "ipqb12": "pq"])
        XCTAssertEqual(Set(sites(Entries.accountsOf(try a.account.vaultFile(vault).load()))), ["Printer", "Router"])
    }

    func testChangeKeyStopsForAMemberWithoutPqKeys() throws {
        let a = try phone("ipqa13")
        pcAccount("ipqb13", pq: true)
        let vault = try team(a, "ipqb13")
        Lab.pc("drop_pq_keys", ["who": "ipqb13"])
        try forgetPqKeys(a, "ipqb13")
        let before = generation(vault)
        let e = assertThrows(SyncError.self) { try a.changeKey(vault) }
        XCTAssertTrue(e?.message.contains("has no post-quantum keys yet") == true, e?.message ?? "")
        XCTAssertEqual(generation(vault), before)
    }

    // ===================================================================== F. the server's "wrap" per member, and without it
    func testTheServersWrapFieldMarksEveryMember() throws {
        let a = try phone("ipqa14")
        pcAccount("ipqb14", pq: true)
        let vault = try team(a, "ipqb14")
        try a.account.markVault(vault, ("wrap_kinds", .emptyObject))   // forget what this phone wrote
        XCTAssertEqual(try marks(a, vault), ["ipqa14": "pq", "ipqb14": "pq"])
        XCTAssertFalse(try due(a, vault))
    }

    func testTheServerFieldWinsOverWhatThisPhoneRemembers() throws {
        let a = try phone("ipqa15")
        pcAccount("ipqb15", pq: true)
        let vault = try team(a, "ipqb15")
        // A stale local note says bob is classic; the server says pq.
        try a.account.markVault(vault, ("wrap_kinds", .object([("ipqb15", .string("classic"))])))
        XCTAssertEqual(try marks(a, vault)["ipqb15"], "pq")
        XCTAssertFalse(try due(a, vault))
    }

    func testWithoutTheFieldOnlyThisPhonesKnowledgeCounts() throws {
        let a = try phone("ipqa16")
        pcAccount("ipqb16", pq: true)
        let vault = try team(a, "ipqb16")
        let old = try Stand(members: { listing in self.eachMember(listing) { $0.without("wrap") } })
        XCTAssertEqual(try marks(a, vault, old), ["ipqa16": "pq", "ipqb16": "pq"])     // wrote them
        XCTAssertFalse(try due(a, vault, old))
        try a.account.markVault(vault, ("wrap_kinds", .emptyObject))
        XCTAssertEqual(try marks(a, vault, old), ["ipqa16": "pq", "ipqb16": ""])       // unknown
        XCTAssertTrue(try due(a, vault, old), "unknown counts as not pq")
    }

    func testAnEmptyServerWrapIsUnknownNotThisPhonesGuess() throws {
        let a = try phone("ipqa17")
        pcAccount("ipqb17", pq: true)
        let vault = try team(a, "ipqb17")
        XCTAssertEqual(a.account.vaultRecord(vault).obj("wrap_kinds")?.text("ipqb17"), "pq")
        let blank = try Stand(members: { listing in
            self.eachMember(listing) { $0.text("username") == "ipqb17" ? $0.with(("wrap", .string(""))) : $0 }
        })
        XCTAssertEqual(try marks(a, vault, blank)["ipqb17"], "")
        XCTAssertTrue(try due(a, vault, blank))
    }

    /// Another server (not the same one at a new address) forgets what the old one had (accounts.set_server).
    func testAnotherServerForgetsThatItHadTheKeys() throws {
        let a = try phone("ipqa18")
        let vault = try team(a)
        XCTAssertTrue(a.account.pqPublished && a.account.pqKeysSeen)
        XCTAssertNotNil(a.account.vaultRecord(vault).obj("wrap_kinds"))
        try a.account.setServer("https://127.0.0.1:1", caFile: Lab.ca)
        XCTAssertFalse(a.account.pqPublished)
        XCTAssertFalse(a.account.pqKeysSeen)
        XCTAssertNil(a.account.vaultRecord(vault).obj("wrap_kinds"))
        XCTAssertTrue(a.account.pqEnabled && a.account.pqReady, "5.0: always on")
    }
}

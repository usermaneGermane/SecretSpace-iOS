import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Post-quantum protection, step 1, end to end (the PC's tests/test_pq.py,
/// parts D to F; Android's PqSyncTest): the switch and publishing, contacts'
/// PQ keys, which wraps are written, the Members marks and "Upgrade to
/// post-quantum" -- against the real server (tools/lab_server.py), with PCs
/// running the PC's own code opening what the phone wrapped. Every test makes
/// its own accounts: PQ keys, once on a server, stay there.
///
/// An older server is stood in for by an AccountServer that hides "pq1" from
/// /health, or the "wrap" field from /members (the PC's tests monkeypatch
/// the same two answers).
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

    /// An account on a PC only.
    @discardableResult
    private func pcAccount(_ who: String, pq: Bool = false) -> Obj {
        Lab.pc("new_account", ["who": who])
        return pq ? Lab.pc("pq_on", ["who": who]) : Obj()
    }

    private func session<T>(_ open: OpenAccount, _ server: AccountServer? = nil, _ work: (AccountServer) throws -> T) throws -> T {
        let s = try AccountSync.loggedIn(open.account, server)
        defer { s.logout() }
        return try work(s)
    }

    /// An older server, or one that lies: `hidePq` drops "pq1", `members` / `keys` rewrite those answers.
    private final class Stand: AccountServer {
        let hidePq: Bool
        let membersChange: ((JSON) -> JSON)?
        let keysChange: ((JSON) -> JSON)?
        var puts = 0

        init(hidePq: Bool = false, members: ((JSON) -> JSON)? = nil, keys: ((JSON) -> JSON)? = nil) throws {
            self.hidePq = hidePq
            membersChange = members
            keysChange = keys
            try super.init(Lab.url, caFile: Lab.ca)
        }

        override func health() throws -> JSON {
            let found = try super.health()
            if !hidePq { return found }
            let features = (found["features"]?.arrayValue ?? []).filter { $0.stringValue != AccountServer.FEATURE_PQ }
            return found.with(("features", .array(features)))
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
    private let CLASSIC = Py.dumps(PyList([2, 93]))

    private func marks(_ open: OpenAccount, _ vaultId: String, _ server: AccountServer? = nil) throws -> [String: String] {
        var out: [String: String] = [:]
        for m in try session(open, server, { try AccountSync.listMembers(open.account, $0, vaultId) }) { out[m.username] = m.wrap }
        return out
    }

    private func offered(_ open: OpenAccount, _ vaultId: String, _ server: AccountServer? = nil) throws -> Bool {
        try session(open, server) { try AccountSync.pqUpgradeOffered(open.account, $0, vaultId) }
    }

    private func me(_ open: OpenAccount) throws -> JSON { try session(open) { try $0.me() } }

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

    // ===================================================================== D. the switch, publishing, contacts
    func testTheSwitchIsOffByDefaultAndNothingIsPublished() throws {
        let a = try phone("ipqa1")
        XCTAssertFalse(a.account.pqEnabled)
        XCTAssertFalse(a.account.pqReady)
        XCTAssertTrue(a.pqHint().hasPrefix("Off."))
        try Lab.sync(a)
        XCTAssertEqual(try me(a).text("mlkem_public") ?? "", "")
        XCTAssertFalse(a.account.pqPublished)
    }

    func testTurningItOnPublishesOnce() throws {
        let a = try phone("ipqa2")
        XCTAssertEqual(try a.setPqProtection(true), "published")
        XCTAssertTrue(a.account.pqEnabled && a.account.pqPublished && a.account.pqReady)
        XCTAssertEqual(try me(a).text("mlkem_public"), ac.b64(try ac.mlkemPublicOf(a.account.keyset)))
        XCTAssertEqual(try me(a).text("mldsa_public"), ac.b64(try ac.mldsaPublicOf(a.account.keyset)))
        XCTAssertEqual(a.pqHint(), "On. New vault keys are protected against quantum computers.")
        for _ in 0..<2 {
            let counting = try Stand()
            try session(a, counting) { try AccountSync.reconcileVaults(a.account, $0) }
            XCTAssertEqual(counting.puts, 0, "the server has them: not again")
        }
        // ... and the server refuses other keys for the account
        assertThrows(SyncError.self) { try self.session(a) { try $0.putPqKeys(try ac.signPqKeys(ac.newKeyset(), "ipqa2")) } }
        // Turning it off only stops new hybrid wraps to oneself; the keys stay.
        XCTAssertEqual(try a.setPqProtection(false), "off")
        XCTAssertFalse(a.account.pqReady)
        XCTAssertTrue(a.account.pqPublished)
        XCTAssertTrue(a.pqHint().hasPrefix("Off."))
    }

    func testAServerWithoutPq1KeepsTheSwitchOff() throws {
        let a = try phone("ipqa3")
        let e = assertThrows(SyncError.self) { try AccountSync.setPqProtection(a.account, true, session: try Stand(hidePq: true)) }
        XCTAssertEqual(e?.message, AccountServer.PQ_TOO_OLD)
        XCTAssertFalse(a.account.pqEnabled)
        XCTAssertEqual(try me(a).text("mlkem_public") ?? "", "")
        // and a sync with such a server publishes nothing either
        try a.account.setPqEnabled(true)
        try session(a, try Stand(hidePq: true)) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(try me(a).text("mlkem_public") ?? "", "")
        XCTAssertFalse(a.account.pqReady)
    }

    func testTheSwitchOnPublishesAtTheNextSyncWhenSetOffline() throws {
        let a = try phone("ipqa4")
        try a.account.setPqEnabled(true)                    // e.g. turned on, then a sync
        XCTAssertFalse(a.account.pqPublished)
        XCTAssertEqual(a.pqHint(), "On. Your keys are published at the next sync.")
        try Lab.sync(a)
        XCTAssertTrue(a.account.pqPublished)
        XCTAssertEqual(try me(a).text("mlkem_public"), ac.b64(try ac.mlkemPublicOf(a.account.keyset)))
    }

    func testAContactsPqKeysAreCheckedAndRemembered() throws {
        let a = try phone("ipqa5")
        let bob = pcAccount("ipqb5", pq: true)
        pcAccount("ipqc5")
        let keys = try a.lookUp("ipqb5")
        XCTAssertEqual(keys.mlkemPublic.map { ac.b64($0) }, bob["mlkem_public"] as? String)
        XCTAssertEqual(keys.mldsaPublic.map { ac.b64($0) }, bob["mldsa_public"] as? String)
        XCTAssertEqual(keys.pqWarning, "")
        try a.trust(keys)
        XCTAssertEqual(a.account.contact("ipqb5")!.mlkemPublic.map { ac.b64($0) }, bob["mlkem_public"] as? String)
        let plain = try a.lookUp("ipqc5")
        XCTAssertNil(plain.mlkemPublic)
        XCTAssertEqual(plain.pqWarning, "")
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
        for liar in [swapped, broken] {
            let keys = try session(a, liar) { try AccountSync.lookupContact(a.account, $0, "ipqb6") }
            XCTAssertNil(keys.mlkemPublic)
            XCTAssertNil(keys.mldsaPublic)
            XCTAssertTrue(keys.pqWarning.contains("do not check out"), keys.pqWarning)
            try AccountSync.trustContact(a.account, keys, true)
            XCTAssertNil(a.account.contact("ipqb6")!.mlkemPublic)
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

    /// A contact first seen without PQ keys who turns them on later: a Change key remembers them, still checked.
    func testAKnownContactsNewPqKeysAreNotedNotAChange() throws {
        let a = try phone("ipqa8n")
        pcAccount("ipqb8n")
        let vault = try team(a, "ipqb8n")
        XCTAssertNil(a.account.contact("ipqb8n")!.mlkemPublic)
        XCTAssertTrue(a.account.contact("ipqb8n")!.verified)
        Lab.pc("pq_on", ["who": "ipqb8n"])
        XCTAssertEqual(try a.lookUp("ipqb8n").status, "known", "some where there were none is not a change")
        try a.changeKey(vault)
        let seen = a.account.contact("ipqb8n")!
        XCTAssertNotNil(seen.mlkemPublic)
        XCTAssertTrue(seen.verified, "noting the PQ keys keeps the compared fingerprint")
    }

    // ===================================================================== E. which wraps are written
    func testOwnVaultsAreHybridOnlyWhenTheSwitchIsOn() throws {
        let a = try phone("ipqa8")
        let classic = try a.createVault("Before")
        try Lab.sync(a)
        XCTAssertEqual(wraps(classic)["ipqa8"], CLASSIC)
        try a.setPqProtection(true)
        let made = try a.createVault("After")
        XCTAssertEqual(heldKind(a, made), "pq")
        try Lab.sync(a)
        XCTAssertEqual(wraps(made)["ipqa8"], PQ)
        XCTAssertEqual(heldKind(a, classic), "classic")
        // both still open and sync -- and the account's PC opens the vault the phone wrapped post-quantum
        try a.add(classic, "Site 1", "me", "s1")
        try a.add(made, "Site 2", "me", "s2")
        try Lab.sync(a)
        XCTAssertEqual(pcSites("ipqa8", "Before"), ["Site 1"])
        XCTAssertEqual(pcSites("ipqa8", "After"), ["Site 2"])
        XCTAssertEqual(pcHeld("ipqa8", "After"), "pq")
    }

    func testAVaultMadeHereGoesClassicToAServerWithoutPq1() throws {
        let a = try phone("ipqa9")
        try a.setPqProtection(true)
        let made = try a.createVault("Box")
        XCTAssertEqual(heldKind(a, made), "pq")
        try session(a, try Stand(hidePq: true)) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(wraps(made)["ipqa9"], CLASSIC)
        XCTAssertEqual(heldKind(a, made), "classic")
        XCTAssertEqual(Entries.accountsOf(try a.account.vaultFile(made).load()).count, 0)
    }

    func testShareWritesHybridToAPqContactAndClassicToOthers() throws {
        let a = try phone("ipqa10")
        pcAccount("ipqb10", pq: true)
        pcAccount("ipqc10")
        let vault = try team(a, "ipqb10", "ipqc10")
        let w = wraps(vault)
        XCTAssertEqual(w["ipqb10"], PQ)
        XCTAssertEqual(w["ipqc10"], CLASSIC)
        XCTAssertEqual(w["ipqa10"], CLASSIC)                   // the phone's own switch is off
        XCTAssertEqual(pcSites("ipqb10", "Team"), ["Router"])
        XCTAssertEqual(pcSites("ipqc10", "Team"), ["Router"])
        XCTAssertEqual(pcHeld("ipqb10", "Team"), "pq")
        XCTAssertEqual(try marks(a, vault), ["ipqa10": "classic", "ipqb10": "pq", "ipqc10": "classic"])
    }

    func testAServerWithoutPq1GetsClassicWraps() throws {
        let a = try phone("ipqa11")
        pcAccount("ipqb11", pq: true)
        let vault = try a.createVault("Team")
        try Lab.sync(a)
        let keys = try a.lookUp("ipqb11")
        XCTAssertNotNil(keys.mlkemPublic)
        try session(a, try Stand(hidePq: true)) {
            try AccountSync.shareVault(a.account, $0, vault, keys, AccountStore.ROLE_EDITOR)
        }
        XCTAssertEqual(wraps(vault)["ipqb11"], CLASSIC)
    }

    func testUpgradeIsOfferedOnlyWhenEveryoneIsReadyAndRotatesHybrid() throws {
        let a = try phone("ipqa12")
        pcAccount("ipqb12")
        let vault = try team(a, "ipqb12")
        XCTAssertFalse(try a.membersAndUpgrade(vault).upgrade, "nobody has PQ keys")
        try a.setPqProtection(true)
        XCTAssertFalse(try offered(a, vault), "bob has none")
        // bob's own vault, shared with the phone's account as an editor while its wraps are still classic
        Lab.pc("make_vault", Obj([("who", "ipqb12"), ("name", "Bob's"), ("site", "Locker"), ("password", "l0ck")]))
        Lab.pc("share", Obj([("who", "ipqb12"), ("name", "Bob's"), ("to", "ipqa12"), ("role", AccountStore.ROLE_EDITOR)]))
        try Lab.sync(a)
        Lab.pc("pq_on", ["who": "ipqb12"])
        XCTAssertTrue(try offered(a, vault))
        XCTAssertTrue(try a.membersAndUpgrade(vault).upgrade)
        XCTAssertFalse(try offered(a, a.account.personalId), "never the personal vault")
        try a.account.setPqEnabled(false)
        XCTAssertFalse(try offered(a, vault), "not once the phone's switch is off")
        try a.account.setPqEnabled(true)
        XCTAssertFalse(try offered(a, vault, try Stand(hidePq: true)), "not with a server without pq1")
        // Not for an editor: in bob's vault everyone has PQ keys and bob's own copy is still classic (the phone's
        // is hybrid: its switch was on when bob shared) -- only bob may upgrade it
        let bobs = a.vaults().first { $0.name == "Bob's" }!.id
        XCTAssertEqual(try marks(a, bobs), ["ipqa12": "pq", "ipqb12": "classic"])
        XCTAssertFalse(try offered(a, bobs))
        // Old classic wraps still open meanwhile.
        XCTAssertEqual(heldKind(a, vault), "classic")
        try a.add(vault, "Printer", "me", "pr1nt")
        try Lab.sync(a)
        // Pressing it is Change key, which now writes hybrid wraps for everyone.
        try a.changeKey(vault)
        XCTAssertEqual(wraps(vault), ["ipqa12": PQ, "ipqb12": PQ])
        XCTAssertFalse(try offered(a, vault))
        XCTAssertEqual(pcSites("ipqb12", "Team").sorted(), ["Printer", "Router"])
        XCTAssertEqual(pcHeld("ipqb12", "Team"), "pq")
        // after the upgrade every member shows pq, by the server's word alone
        try a.account.markVault(vault, ("wrap_kinds", .emptyObject))
        XCTAssertEqual(try marks(a, vault), ["ipqa12": "pq", "ipqb12": "pq"])
        // and the phone's own copy opens with the new key
        XCTAssertEqual(Set(sites(Entries.accountsOf(try a.account.vaultFile(vault).load()))), ["Printer", "Router"])
    }

    func testRotateStaysClassicForAMemberWithoutPqKeys() throws {
        let a = try phone("ipqa13")
        pcAccount("ipqb13")
        pcAccount("ipqc13")
        try a.setPqProtection(true)
        let vault = try team(a, "ipqb13", "ipqc13")
        Lab.pc("pq_on", ["who": "ipqb13"])
        XCTAssertFalse(try offered(a, vault), "carol has no PQ keys")
        try a.changeKey(vault)
        let w = wraps(vault)
        XCTAssertEqual([w["ipqa13"], w["ipqb13"], w["ipqc13"]], [PQ, PQ, CLASSIC])
        XCTAssertEqual(pcSites("ipqc13", "Team"), ["Router"])
        XCTAssertEqual(pcSites("ipqb13", "Team"), ["Router"])
    }

    // ===================================================================== F. the server's "wrap" per member, and without it
    func testTheServersWrapFieldMarksEveryMember() throws {
        let a = try phone("ipqa14")
        pcAccount("ipqb14", pq: true)
        pcAccount("ipqc14")
        try a.setPqProtection(true)
        let vault = try team(a, "ipqb14", "ipqc14")
        try a.changeKey(vault)                                   // the phone + bob hybrid, carol classic
        try a.account.markVault(vault, ("wrap_kinds", .emptyObject))   // forget what this phone wrote
        XCTAssertEqual(try marks(a, vault), ["ipqa14": "pq", "ipqb14": "pq", "ipqc14": "classic"])
    }

    func testTheServerFieldWinsOverWhatThisPhoneRemembers() throws {
        let a = try phone("ipqa15")
        pcAccount("ipqb15")
        try a.setPqProtection(true)
        let vault = try team(a, "ipqb15")
        Lab.pc("pq_on", ["who": "ipqb15"])
        // A stale local note says bob is pq; the server says classic.
        try a.account.markVault(vault, ("wrap_kinds", .object([("ipqb15", .string("pq"))])))
        XCTAssertEqual(try marks(a, vault)["ipqb15"], "classic")
        XCTAssertTrue(try offered(a, vault))
    }

    func testWithoutTheFieldOnlyThisPhonesKnowledgeCounts() throws {
        let a = try phone("ipqa16")
        pcAccount("ipqb16", pq: true)
        try a.setPqProtection(true)
        let vault = try team(a, "ipqb16")
        try a.changeKey(vault)
        let old = try Stand(members: { listing in self.eachMember(listing) { $0.without("wrap") } })
        XCTAssertEqual(try marks(a, vault, old), ["ipqa16": "pq", "ipqb16": "pq"])     // wrote them
        XCTAssertFalse(try offered(a, vault, old))
        try a.account.markVault(vault, ("wrap_kinds", .emptyObject))
        XCTAssertEqual(try marks(a, vault, old), ["ipqa16": "pq", "ipqb16": ""])       // unknown
        XCTAssertTrue(try offered(a, vault, old), "unknown counts as not pq")
    }

    func testAnEmptyServerWrapIsUnknownNotThisPhonesGuess() throws {
        let a = try phone("ipqa17")
        pcAccount("ipqb17", pq: true)
        try a.setPqProtection(true)
        let vault = try team(a, "ipqb17")
        try a.changeKey(vault)
        XCTAssertEqual(a.account.vaultRecord(vault).obj("wrap_kinds")?.text("ipqb17"), "pq")
        let blank = try Stand(members: { listing in
            self.eachMember(listing) { $0.text("username") == "ipqb17" ? $0.with(("wrap", .string(""))) : $0 }
        })
        XCTAssertEqual(try marks(a, vault, blank)["ipqb17"], "")
        XCTAssertTrue(try offered(a, vault, blank))
    }

    /// Another server (not the same one at a new address) forgets what the old one had (accounts.set_server).
    func testAnotherServerForgetsThatItHadTheKeys() throws {
        let a = try phone("ipqa18")
        try a.setPqProtection(true)
        let vault = try team(a)
        XCTAssertTrue(a.account.pqPublished)
        XCTAssertNotNil(a.account.vaultRecord(vault).obj("wrap_kinds"))
        try a.account.setServer("https://127.0.0.1:1", caFile: Lab.ca)
        XCTAssertFalse(a.account.pqPublished)
        XCTAssertFalse(a.account.pqReady)
        XCTAssertNil(a.account.vaultRecord(vault).obj("wrap_kinds"))
        XCTAssertTrue(a.account.pqEnabled, "the switch is the user's: it stays")
    }
}

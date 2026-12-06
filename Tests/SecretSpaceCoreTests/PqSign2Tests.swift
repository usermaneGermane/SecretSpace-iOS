import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Post-quantum protection, step 2a (DESIGN-PQC.md §11): an ML-DSA-65
/// signature (`key_sig_pq`) next to the Ed25519 `key_sig` on every wrapped
/// vault key, over the same AccountSync.keyMessage -- the PC's
/// tests/test_pq2.py and Android's PqSign2Test, against the real server
/// (tools/lab_server.py).
///
/// - written at create, share, Change key and set-key-sig when this account's
///   PQ is ready (switch on, keys published, iOS 26) AND the server has "pq2";
/// - checked whenever a vault key is taken: present -> it must verify with
///   the signer's checked ML-DSA key, or the key is refused (and before
///   iOS 26, where it cannot be checked, it is refused too); missing ->
///   Ed25519 alone, as before (the transition);
/// - back-filled during sync onto the copies this account signed before its
///   PQ was ready.
///
/// Both ways: what the phone signs is checked by the PC's code (the PCs take
/// those keys, and "pq_signed_by" runs the PC's verify_pq), and the phone
/// takes or refuses what PCs signed. A dishonest server is played by editing
/// its files (members_put, record_put), as the PC's tests do; an older server
/// by a `Stand` that hides "pq2" from /health or rewrites /members.
final class PqSign2Tests: XCTestCase {
    private static let v: JSON = {
        let url = Bundle.module.url(forResource: "vectors", withExtension: "json")!
        return try! JSON.parse(try! Data(contentsOf: url))
    }()

    private var kits: [String: Obj] = [:]

    override func setUpWithError() throws {
        guard ac.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
    }

    /// An account made on a PC, signed in on a fresh phone.
    private func phone(_ who: String) throws -> OpenAccount {
        let made = Lab.pc("new_account", ["who": who])
        kits[who] = made
        let store = AccountStore(tempDir("pq2-\(who)"), secrets: cheap)
        let signed = try AccountSync.signIn(store, Lab.url, Lab.ca, who, made["password"] as! String,
                                            made["secret_key_text"] as? String)
        let open = OpenAccount(signed.account)
        open.load()
        return open
    }

    /// The same account signed in on another, new phone (its switch: off there).
    private func anotherPhone(_ who: String) throws -> AccountSync.SignedIn {
        let made = kits[who]!
        let store = AccountStore(tempDir("pq2-\(who)-b"), secrets: cheap)
        return try AccountSync.signIn(store, Lab.url, Lab.ca, who, made["password"] as! String,
                                      made["secret_key_text"] as? String)
    }

    private func pcAccount(_ who: String) { Lab.pc("new_account", ["who": who]) }

    @discardableResult
    private func session<T>(_ open: OpenAccount, _ server: AccountServer? = nil, _ work: (AccountServer) throws -> T) throws -> T {
        let s = try AccountSync.loggedIn(open.account, server)
        defer { s.logout() }
        return try work(s)
    }

    /// The server as it is, but `hidePq2` drops "pq2" from /health (an older
    /// server) and `members` rewrites /members (a lying one). Every call is
    /// kept in `sent`: (method, path, body).
    private final class Stand: AccountServer {
        let hidePq2: Bool
        let membersChange: ((JSON) -> JSON)?
        var sent: [(String, String, JSON?)] = []

        init(hidePq2: Bool = false, members: ((JSON) -> JSON)? = nil) throws {
            self.hidePq2 = hidePq2
            membersChange = members
            try super.init(Lab.url, caFile: Lab.ca)
        }

        override func health() throws -> JSON {
            let found = try super.health()
            if !hidePq2 { return found }
            let features = (found["features"]?.arrayValue ?? []).filter { $0.stringValue != AccountServer.FEATURE_PQ2 }
            return found.with(("features", .array(features)))
        }

        override func members(_ vaultId: String) throws -> JSON {
            let found = try super.members(vaultId)
            return membersChange?(found) ?? found
        }

        override func request(_ method: String, _ path: String, _ body: JSON? = nil,
                              headers: [String: String] = [:]) throws -> JSON {
            sent.append((method, path, body))
            return try super.request(method, path, body, headers: headers)
        }

        /// Every call that carries or adds a post-quantum key signature.
        func pqSigCalls() -> [String] {
            sent.filter { call in
                call.1.contains("key-sig-pq") || call.2?["key_sig_pq"] != nil || call.2?["key_sigs_pq"] != nil
            }.map { "\($0.0) \($0.1)" }
        }

        /// Whose copies got a back-filled signature, sorted.
        func posted() -> [String] {
            sent.filter { $0.1.hasSuffix("/key-sig-pq") }.map { $0.2?.text("member") ?? "" }.sorted()
        }
    }

    private func eachMember(_ listing: JSON, _ change: (JSON) -> JSON) -> JSON {
        listing.with(("members", .array((listing["members"]?.arrayValue ?? []).map(change))))
    }

    // -- the server's files, as a liar edits them --------------------------------
    private func membersFile(_ vaultId: String) -> Obj { Lab.pc("members_get", ["vault": vaultId])["members"] as! Obj }

    private func entry(_ vaultId: String, _ member: String) -> Obj {
        (membersFile(vaultId)["members"] as! Obj)[member] as! Obj
    }

    private func editEntry(_ vaultId: String, _ member: String, _ change: (Obj) -> Void) {
        let members = membersFile(vaultId)
        change((members["members"] as! Obj)[member] as! Obj)
        Lab.pc("members_put", ["vault": vaultId, "members": members])
    }

    private func setPqSig(_ vaultId: String, _ member: String, _ value: String) {
        editEntry(vaultId, member) { $0["key_sig_pq"] = value }
    }

    /// What the signature on `member`'s entry covers, from the server's file.
    private func messageFor(_ vaultId: String, _ member: String) throws -> Data {
        let members = membersFile(vaultId)
        let e = (members["members"] as! Obj)[member] as! Obj
        return try AccountSync.keyMessage(vaultId, members["key_generation"] as? Int ?? 0, member,
                                          e["wrapped_key"] as! String, e["key_signer"] as! String)
    }

    /// Does `member`'s entry carry a key_sig_pq by `keyset` over the entry's own key message? (this port's check)
    private func pqSignedBy(_ vaultId: String, _ member: String, _ keyset: Keyset) throws -> Bool {
        let sig = pqSigOf(vaultId, member)
        if sig.isEmpty { return false }
        return ac.verifyPq(try ac.mldsaPublicOf(keyset), try messageFor(vaultId, member), sig)
    }

    /// The same, checked by the PC's own code (account_sync.key_message, account_crypto.verify_pq).
    private func pcSays(_ vaultId: String, _ member: String, _ signer: String) -> Obj {
        Lab.pc("pq_signed_by", ["vault": vaultId, "member": member, "who": signer])
    }

    private func pqSigOf(_ vaultId: String, _ member: String) -> String { entry(vaultId, member)["key_sig_pq"] as? String ?? "" }

    private func pcSites(_ who: String, _ vault: String) -> [String] { Lab.sitesIn(Lab.pcVaults(who)[vault]) }

    private func sites(_ account: Account, _ vaultId: String) throws -> [String] {
        SecretSpaceCoreTests.sites(Entries.accountsOf(try account.vaultFile(vaultId).load()))
    }

    private func idOf(_ open: OpenAccount, _ name: String) -> String { open.vaults().first { $0.name == name }!.id }

    /// A vault of `open`'s with one entry, on the server, shared with `with` as editors.
    private func team(_ open: OpenAccount, _ with: String...) throws -> String {
        let team = try open.createVault("Team")
        try open.add(team, "Router", "me", "r0uter")
        try Lab.sync(open)
        for who in with { try open.share(team, try open.lookUp(who), AccountStore.ROLE_EDITOR) }
        return team
    }

    /// `signer`'s vault "Team" (made on a PC, one entry), shared with `member` as an editor.
    private func pcTeam(_ signer: String, _ member: String) {
        Lab.pc("make_vault", ["who": signer, "name": "Team", "site": "Router", "password": "r0uter"])
        Lab.pc("share", ["who": signer, "name": "Team", "to": member, "role": AccountStore.ROLE_EDITOR])
    }

    private func meVault(_ s: AccountServer, _ id: String? = nil) throws -> JSON {
        try (s.me()["vaults"]?.arrayValue ?? []).first {
            id == nil ? $0.text("kind") != "personal" : $0.text("id") == id
        }!
    }

    // ===================================================================== A. the crypto
    func testSignAndVerifyRoundTripAndEveryTamperingIsNo() throws {
        let ks = ac.newKeyset()
        let other = ac.newKeyset()
        let message = Data("the message".utf8)
        let sig = try ac.signPq(ks, message)
        XCTAssertEqual(Data(base64Encoded: sig)!.count, 3309)
        let pub = try ac.mldsaPublicOf(ks)
        XCTAssertTrue(ac.verifyPq(pub, message, sig))
        XCTAssertTrue(ac.verifyPq(pub, message, try ac.signPq(ks, message)))
        var raw = [UInt8](Data(base64Encoded: sig)!)
        raw[100] ^= 1
        let cases: [(Data, Data, String)] = [
            (pub, Data("the messagE".utf8), sig),
            (pub, message, ac.b64(Data(raw))),
            (try ac.mldsaPublicOf(other), message, sig),
            (pub, message, ac.b64(Data(base64Encoded: sig)!.prefix(3308))),
            (pub, message, ""),
            (pub, message, "not base64 !"),
            (pub.prefix(pub.count - 1), message, sig),
            (Data(), message, sig),
        ]
        for (key, msg, signature) in cases { XCTAssertFalse(ac.verifyPq(key, msg, signature)) }   // never throws
    }

    func testThePqSignatureIsOverTheSameKeyMessageAsEd25519() throws {
        try Lab.need()
        let a = try phone("ik2a2")
        let hex = String(repeating: "ab", count: 16)
        let wrap = try a.account.wrapForSelf(ac.newVaultKey(), try hex.fromHex(), pq: false)
        XCTAssertEqual(try session(a) { try AccountSync.signKeyPq(a.account, $0, hex, 2, "bob", wrap) }, "",
                       "none while the switch is off")
        try a.setPqProtection(true)
        let sig = try session(a) { try AccountSync.signKeyPq(a.account, $0, hex, 2, "bob", wrap) }
        let message = try AccountSync.keyMessage(hex, 2, "bob", wrap, "ik2a2")
        XCTAssertTrue(ac.verifyPq(try ac.mldsaPublicOf(a.account.keyset), message, sig))
        XCTAssertTrue(ac.verify(signingKey: try ac.signingKeyOf(a.account.keyset), message: message,
                                signature: try AccountSync.signKey(a.account, hex, 2, "bob", wrap)))
    }

    // ===================================================================== B. what is written
    func testCreateIsDualSignedWhenPqIsReady() throws {
        try Lab.need()
        let a = try phone("ik2a3")
        try a.setPqProtection(true)
        let box = try a.createVault("Box")
        try a.add(box, "Bank", "me", "b4nk")
        try Lab.sync(a)
        XCTAssertTrue(ac.verify(signingKey: try ac.signingKeyOf(a.account.keyset), message: try messageFor(box, "ik2a3"),
                                signature: entry(box, "ik2a3")["key_sig"] as! String))
        XCTAssertTrue(try pqSignedBy(box, "ik2a3", a.account.keyset))
        let pcCheck = pcSays(box, "ik2a3", "ik2a3")
        XCTAssertEqual(pcCheck["ed25519"] as? Bool, true)
        XCTAssertEqual(pcCheck["pq"] as? Bool, true, "the PC's verify_pq takes the phone's signature")
        // and the account's PC takes the vault (its check_key verifies the phone's key_sig_pq)
        XCTAssertEqual(pcSites("ik2a3", "Box"), ["Bank"])
    }

    func testNothingPostQuantumIsSignedWhileTheSwitchIsOff() throws {
        try Lab.need()
        let a = try phone("ik2a4")
        let spy = try Stand()
        let box = try a.createVault("Box")
        try session(a, spy) { try AccountSync.reconcileVaults(a.account, $0) }
        try session(a, spy) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(pqSigOf(box, "ik2a4"), "")
        XCTAssertEqual(spy.pqSigCalls(), [])
    }

    /// The phone signs Change key; the member's PC, which trusted the phone's account before PQ, takes it.
    func testShareAndChangeKeyAreDualSignedAndTheMemberTakesThem() throws {
        try Lab.need()
        let a = try phone("ik2a5")
        pcAccount("ik2b5")
        let vault = try team(a, "ik2b5")
        XCTAssertEqual(pcSites("ik2b5", "Team"), ["Router"])              // bob trusts the phone's account, no PQ
        try a.setPqProtection(true)
        try a.changeKey(vault)
        for member in ["ik2a5", "ik2b5"] {
            XCTAssertTrue(try pqSignedBy(vault, member, a.account.keyset), member)
            XCTAssertEqual(pcSays(vault, member, "ik2a5")["pq"] as? Bool, true, member)
        }
        // bob's PC looks the phone account's PQ keys up (checked by its pinned signing key) and takes the new key
        XCTAssertEqual(pcSites("ik2b5", "Team"), ["Router"])
        XCTAssertEqual(membersFile(vault)["key_generation"] as? Int, 1)
    }

    /// The other way: a PC signs Change key; the phone, which knew that account before PQ, notes its PQ keys.
    func testAKnownContactsDualSignedNewKeyIsTakenAndItsPqKeysNoted() throws {
        try Lab.need()
        let b = try phone("ik2b6")
        pcAccount("ik2a6")
        pcTeam("ik2a6", "ik2b6")
        try Lab.sync(b)
        let vault = idOf(b, "Team")
        XCTAssertNil(b.account.contact("ik2a6")!.mldsaPublic)
        let alice = Lab.pc("pq_on", ["who": "ik2a6"])
        Lab.pc("change_key", ["who": "ik2a6", "name": "Team"])
        XCTAssertEqual(pcSays(vault, "ik2b6", "ik2a6")["pq"] as? Bool, true)
        XCTAssertEqual(try Lab.sync(b).vaultList!.rekeyed, ["Team"])
        XCTAssertEqual(try sites(b.account, vault), ["Router"])
        XCTAssertEqual(b.account.contact("ik2a6")!.mldsaPublic.map { ac.b64($0) }, alice["mldsa_public"] as? String)
    }

    func testAShareIsDualSignedAndANewContactTakesIt() throws {
        try Lab.need()
        // a PC's share, taken by the phone on first sight of its owner
        let b = try phone("ik2b7")
        pcAccount("ik2a7")
        let alice = Lab.pc("pq_on", ["who": "ik2a7"])
        pcTeam("ik2a7", "ik2b7")
        XCTAssertNil(b.account.contact("ik2a7"))
        XCTAssertEqual(try Lab.sync(b).vaultList!.added, ["Team"])
        let vault = idOf(b, "Team")
        XCTAssertFalse(pqSigOf(vault, "ik2b7").isEmpty)
        XCTAssertEqual(try sites(b.account, vault), ["Router"])
        XCTAssertEqual(b.account.contact("ik2a7")!.mldsaPublic.map { ac.b64($0) }, alice["mldsa_public"] as? String)
        // the phone's share, taken by a PC on first sight of the phone's account
        try b.setPqProtection(true)
        pcAccount("ik2c7")
        let mine = try b.createVault("Mine")
        try b.add(mine, "Printer", "me", "pr1nt")
        try Lab.sync(b)
        try b.share(mine, try b.lookUp("ik2c7"), AccountStore.ROLE_EDITOR)
        XCTAssertTrue(try pqSignedBy(mine, "ik2c7", b.account.keyset))
        XCTAssertEqual(pcSays(mine, "ik2c7", "ik2b7")["pq"] as? Bool, true)
        XCTAssertEqual(pcSites("ik2c7", "Mine"), ["Printer"])
    }

    func testASecondDeviceOfTheAccountTakesItsDualSignedVault() throws {
        try Lab.need()
        let a = try phone("ik2a8")
        try a.setPqProtection(true)
        let box = try a.createVault("Box")
        try a.add(box, "Bank", "me", "b4nk")
        try Lab.sync(a)
        XCTAssertTrue(try pqSignedBy(box, "ik2a8", a.account.keyset))
        let other = try anotherPhone("ik2a8").account
        XCTAssertFalse(other.pqEnabled)
        XCTAssertEqual(try sites(other, box), ["Bank"])
    }

    func testAServerWithoutPq2GetsNoPqSignatures() throws {
        try Lab.need()
        let a = try phone("ik2a9")
        pcAccount("ik2b9")
        try a.setPqProtection(true)
        let old = try Stand(hidePq2: true)
        let vault = try a.createVault("Team")
        try a.add(vault, "Router", "me", "r0uter")
        try session(a, old) { try AccountSync.reconcileVaults(a.account, $0) }
        let keys = try a.lookUp("ik2b9")
        try session(a, old) { try AccountSync.shareVault(a.account, $0, vault, keys, AccountStore.ROLE_EDITOR) }
        try session(a, old) { try AccountSync.changeKey(a.account, $0, vault, a.data[vault]!) }
        XCTAssertEqual(old.pqSigCalls(), [])
        for member in ["ik2a9", "ik2b9"] { XCTAssertEqual(pqSigOf(vault, member), "", member) }
        // the hybrid wraps of step 1 still happen (pq1)
        XCTAssertEqual(ac.wrapKind(entry(vault, "ik2a9")["wrapped_key"] as! String), "pq")
    }

    func testAnOldVaultSignedNowGetsBothSignatures() throws {
        try Lab.need()
        let a = try phone("ik2a10")
        let old = try a.createVault("Old")
        try Lab.sync(a)
        editEntry(old, "ik2a10") { e in for k in ["key_sig", "key_signer", "key_sig_pq"] { e.remove(k) } }
        try a.setPqProtection(true)
        try Lab.sync(a)                                         // set-key-sig with key_sig_pq
        XCTAssertEqual(entry(old, "ik2a10")["key_signer"] as? String, "ik2a10")
        XCTAssertTrue(try pqSignedBy(old, "ik2a10", a.account.keyset))
    }

    // ===================================================================== C. what is refused, and what is taken in the transition
    /// The phone's vault Box with a secret, dual-signed on the server.
    private func dual(_ who: String) throws -> (OpenAccount, String) {
        let a = try phone(who)
        try a.setPqProtection(true)
        let box = try a.createVault("Box")
        try a.add(box, "Bank", "me", "b4nk")
        try Lab.sync(a)
        XCTAssertTrue(try pqSignedBy(box, who, a.account.keyset))
        return (a, box)
    }

    func testAForgedPqSignatureIsRefusedAndNothingIsTaken() throws {
        try Lab.need()
        let (a, box) = try dual("ik2a11")
        let message = try messageFor(box, "ik2a11")
        // signed by a key that is not the account's (the server's own) ...
        setPqSig(box, "ik2a11", try ac.signPq(ac.newKeyset(), message))
        var e = assertThrows(KeyNotTrusted.self) { try self.anotherPhone("ik2a11") }
        XCTAssertTrue(e?.message.contains("post-quantum signature") == true, e?.message ?? "")
        // ... or the account's, but over another message (another generation)
        let other = try AccountSync.keyMessage(box, 7, "ik2a11", entry(box, "ik2a11")["wrapped_key"] as! String, "ik2a11")
        setPqSig(box, "ik2a11", try ac.signPq(a.account.keyset, other))
        e = assertThrows(KeyNotTrusted.self) { try self.anotherPhone("ik2a11") }
        XCTAssertTrue(e?.message.contains("post-quantum signature") == true, e?.message ?? "")
        // Ed25519 alone still holds, so only the PQ check stopped it; and the real one is taken.
        XCTAssertTrue(ac.verify(signingKey: try ac.signingKeyOf(a.account.keyset), message: message,
                                signature: entry(box, "ik2a11")["key_sig"] as! String))
        setPqSig(box, "ik2a11", try ac.signPq(a.account.keyset, message))
        XCTAssertEqual(try sites(try anotherPhone("ik2a11").account, box), ["Bank"])
    }

    func testAMissingPqSignatureIsTakenOnEd25519Alone() throws {
        try Lab.need()
        let (_, box) = try dual("ik2a12")
        setPqSig(box, "ik2a12", "")
        XCTAssertEqual(try sites(try anotherPhone("ik2a12").account, box), ["Bank"])
    }

    /// Before iOS 26 an iPhone cannot check ML-DSA: a key WITH key_sig_pq is
    /// refused, saying so (as the PC refuses where ML-DSA is missing); a key
    /// without one is still taken on Ed25519.
    func testBeforeIos26AKeyWithAPqSignatureIsRefusedSayingWhy() throws {
        try Lab.need()
        let (a, box) = try dual("ik2a28")
        try session(a) { s in
            let there = try meVault(s, box)
            XCTAssertFalse((there.text("key_sig_pq") ?? "").isEmpty)
            let e = assertThrows(KeyNotTrusted.self) {
                try AccountSync.checkKey(a.account, s, there, "Box", pqAvailable: false)
            }
            XCTAssertTrue(e?.message.contains("needs iOS 26") == true, e?.message ?? "")
            XCTAssertEqual(try AccountSync.checkKey(a.account, s, there, "Box"), "ik2a28")
            XCTAssertEqual(try AccountSync.checkKey(a.account, s, there.with(("key_sig_pq", .string(""))), "Box",
                                                    pqAvailable: false), "ik2a28")
        }
    }

    func testAForgedPqSignatureOnAShareIsRefusedAndTheContactNotKept() throws {
        try Lab.need()
        let b = try phone("ik2b13")
        pcAccount("ik2a13")
        Lab.pc("pq_on", ["who": "ik2a13"])
        pcTeam("ik2a13", "ik2b13")
        let vault = try session(b) { try meVault($0).text("id")! }
        setPqSig(vault, "ik2b13", try ac.signPq(ac.newKeyset(), try messageFor(vault, "ik2b13")))
        let e = assertThrows(KeyNotTrusted.self) { try Lab.sync(b) }
        XCTAssertTrue(e?.message.contains("post-quantum signature") == true, e?.message ?? "")
        XCTAssertFalse(b.account.vaultIds().contains(vault))
        XCTAssertNil(b.account.contact("ik2a13"), "nothing changed")
    }

    func testAPqSignatureByASignerWhosePqKeysDoNotCheckIsRefused() throws {
        try Lab.need()
        let b = try phone("ik2b14")
        pcAccount("ik2a14")
        Lab.pc("pq_on", ["who": "ik2a14"])
        pcTeam("ik2a14", "ik2b14")
        // The server withholds the signer's PQ keys: the phone cannot check its ML-DSA one.
        Lab.pc("record_put", ["who": "ik2a14", "fields": Obj(["mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"].map { ($0, "") })])
        let e = assertThrows(KeyNotTrusted.self) { try Lab.sync(b) }
        XCTAssertTrue(e?.message.contains("cannot check") == true, e?.message ?? "")
        XCTAssertEqual(b.account.vaultIds(), [b.account.personalId])
        XCTAssertNil(b.account.contact("ik2a14"), "a first-seen contact is kept only once the key checks out")
    }

    func testAKnownContactsPqKeysThatChangedAreRefused() throws {
        try Lab.need()
        let b = try phone("ik2b15")
        pcAccount("ik2a15")
        pcTeam("ik2a15", "ik2b15")
        try Lab.sync(b)
        let vault = idOf(b, "Team")
        Lab.pc("pq_on", ["who": "ik2a15"])
        Lab.pc("change_key", ["who": "ik2a15", "name": "Team"])
        // The server swaps in a whole new set of keys under the signer's name -- a signing key and PQ keys that
        // check out against EACH OTHER -- and signs the phone's new key with them. The phone pinned the real
        // signing key, so the account is "changed" and its PQ key is not taken.
        let fake = ac.newKeyset()
        let fields = Obj(try ac.signPqKeys(fake, "ik2a15").sorted { $0.key < $1.key }.map { ($0.key, $0.value) })
        fields["signing_key"] = ac.b64(try ac.signingKeyOf(fake))
        Lab.pc("record_put", ["who": "ik2a15", "fields": fields])
        setPqSig(vault, "ik2b15", try ac.signPq(fake, try messageFor(vault, "ik2b15")))
        let held = b.account.vaultRecord(vault).int("key_generation")
        assertThrows(KeyNotTrusted.self) { try Lab.sync(b) }
        XCTAssertEqual(b.account.vaultRecord(vault).int("key_generation"), held)
        XCTAssertNil(b.account.contact("ik2a15")!.mldsaPublic)
    }

    func testAnOldStyleRotateLeavesNoStalePqSignature() throws {
        try Lab.need()
        let a = try phone("ik2a16")
        pcAccount("ik2b16")
        let vault = try team(a, "ik2b16")
        XCTAssertEqual(pcSites("ik2b16", "Team"), ["Router"])
        try a.setPqProtection(true)
        try a.changeKey(vault)
        XCTAssertTrue(try pqSignedBy(vault, "ik2b16", a.account.keyset))
        // A rotate without key_sigs_pq (an app without step 2a, here: one that does not see pq2).
        try session(a, try Stand(hidePq2: true)) { try AccountSync.changeKey(a.account, $0, vault, a.data[vault]!) }
        for member in ["ik2a16", "ik2b16"] { XCTAssertEqual(pqSigOf(vault, member), "", member) }
        XCTAssertEqual(pcSites("ik2b16", "Team"), ["Router"])           // Ed25519 alone: taken
        XCTAssertEqual(membersFile(vault)["key_generation"] as? Int, 2)
    }

    // ===================================================================== D. back-fill
    func testBackFillSignsThisAccountsOwnSignedCopyOnce() throws {
        try Lab.need()
        let a = try phone("ik2a17")
        pcAccount("ik2b17")
        let mine = try a.createVault("Mine")
        try Lab.sync(a)
        // bob's vault shared with the phone's account: bob signed its copy, not the phone's account.
        Lab.pc("make_vault", ["who": "ik2b17", "name": "Theirs", "site": "Locker", "password": "l0ck"])
        Lab.pc("share", ["who": "ik2b17", "name": "Theirs", "to": "ik2a17", "role": AccountStore.ROLE_EDITOR])
        try Lab.sync(a)
        let theirs = idOf(a, "Theirs")
        XCTAssertEqual(pqSigOf(mine, "ik2a17"), "")
        try a.setPqProtection(true)
        let spy = try Stand()
        try session(a, spy) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(spy.sent.filter { $0.1.hasSuffix("/key-sig-pq") }.map { "\($0.1) \($0.2?.text("member") ?? "")" },
                       ["/v2/vaults/\(mine)/key-sig-pq ik2a17"])
        XCTAssertTrue(try pqSignedBy(mine, "ik2a17", a.account.keyset))
        XCTAssertEqual(pcSays(mine, "ik2a17", "ik2a17")["pq"] as? Bool, true)
        XCTAssertEqual(pqSigOf(theirs, "ik2a17"), "")
        XCTAssertEqual(entry(theirs, "ik2a17")["key_signer"] as? String, "ik2b17")
        // once: the next sync sends nothing
        let again = try Stand()
        try session(a, again) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(again.pqSigCalls(), [])
        // and the account's other devices take the back-filled key
        XCTAssertEqual(Set(try anotherPhone("ik2a17").account.vaultIds()), Set(a.account.vaultIds()))
    }

    func testBackFillWaitsForPqReadyAndPq2() throws {
        try Lab.need()
        let a = try phone("ik2a18")
        let mine = try a.createVault("Mine")
        try Lab.sync(a)
        try Lab.sync(a)                                         // switch off
        XCTAssertEqual(pqSigOf(mine, "ik2a18"), "")
        try a.setPqProtection(true)
        try session(a, try Stand(hidePq2: true)) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(pqSigOf(mine, "ik2a18"), "")
        try Lab.sync(a)
        XCTAssertTrue(try pqSignedBy(mine, "ik2a18", a.account.keyset))
    }

    func testBackFillSignsOnlyTheKeyThisDeviceHolds() throws {
        try Lab.need()
        let a = try phone("ik2a19")
        let mine = try a.createVault("Mine")
        try Lab.sync(a)
        try a.setPqProtection(true)                             // publishes, no sync
        let acct = a.account
        try session(a) { s in
            let there = try meVault(s, mine)
            // an Ed25519 signature that is not over this key: nothing is signed
            XCTAssertFalse(try AccountSync.backfillKeySigPq(acct, s, mine,
                there.with(("key_sig", .string(try ac.sign(acct.keyset, Data("x".utf8)))))))
            // a key that is not the one held here: nothing is signed
            XCTAssertFalse(try AccountSync.backfillKeySigPq(acct, s, mine, there.with(("key_generation", .int(5)))))
            // a key this account really signed once, but not the one held here now (a replayed older
            // generation, or another wrapped key): nothing is signed
            func signed(_ change: (String, JSON)) throws -> JSON {
                let e = there.with(change)
                return e.with(("key_sig", .string(try AccountSync.signKey(acct, mine, e.int("key_generation")!, "ik2a19",
                                                                          e.text("wrapped_key")!))))
            }
            XCTAssertFalse(try AccountSync.backfillKeySigPq(acct, s, mine, try signed(("key_generation", .int(5)))))
            let otherWrap = try acct.wrapForSelf(ac.newVaultKey(), try mine.fromHex())
            XCTAssertFalse(try AccountSync.backfillKeySigPq(acct, s, mine, try signed(("wrapped_key", .string(otherWrap)))))
            // someone else's signature: not ours to add to
            XCTAssertFalse(try AccountSync.backfillKeySigPq(acct, s, mine, there.with(("key_signer", .string("bob")))))
            XCTAssertEqual(pqSigOf(mine, "ik2a19"), "")
            XCTAssertTrue(try AccountSync.backfillKeySigPq(acct, s, mine, there))
        }
        XCTAssertTrue(try pqSignedBy(mine, "ik2a19", acct.keyset))
    }

    /// The phone's vault Team shared with dave and erin (PCs) while its PQ was off; dave has fetched it, erin not.
    private func sharedBeforePq(_ n: Int) throws -> (OpenAccount, String, [String]) {
        let names = ["ik2a\(n)", "ik2d\(n)", "ik2e\(n)"]
        let a = try phone(names[0])
        pcAccount(names[1])
        pcAccount(names[2])
        let vault = try team(a, names[1], names[2])
        Lab.pc("sync", ["who": names[1]])
        for member in names { XCTAssertEqual(pqSigOf(vault, member), "", member) }
        return (a, vault, names)
    }

    func testBackFillAlsoSignsTheCopiesThisAccountSignedForOthers() throws {
        try Lab.need()
        let (a, vault, names) = try sharedBeforePq(20)
        let (me, dave, erin) = (names[0], names[1], names[2])
        try a.setPqProtection(true)
        let spy = try Stand()
        try session(a, spy) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(spy.posted(), names.sorted())
        for member in names {
            XCTAssertTrue(try pqSignedBy(vault, member, a.account.keyset), member)
            XCTAssertEqual(pcSays(vault, member, me)["pq"] as? Bool, true, member)
        }
        let again = try Stand()
        try session(a, again) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(again.pqSigCalls(), [])                          // once
        // erin's first fetch and a new PC of dave take their dual-signed key
        XCTAssertEqual(pcSites(erin, "Team"), ["Router"])
        let newPc = Lab.pc("sign_in_again", ["who": dave, "contacts": [me]])
        XCTAssertEqual(Lab.sitesIn((newPc["vaults"] as? Obj)?["Team"]), ["Router"])
        XCTAssertEqual((newPc["mldsa"] as? Obj)?[me] as? String, ac.b64(try ac.mldsaPublicOf(a.account.keyset)))
    }

    func testBackFillNeverTouchesACopySomeoneElseSigned() throws {
        try Lab.need()
        let a = try phone("ik2a21")
        pcAccount("ik2d21")
        pcAccount("ik2e21")
        Lab.pc("make_vault", ["who": "ik2d21", "name": "Daves", "site": "Shed", "password": "sh3d"])
        Lab.pc("share", ["who": "ik2d21", "name": "Daves", "to": "ik2a21", "role": AccountStore.ROLE_OWNER])
        try Lab.sync(a)
        let vault = idOf(a, "Daves")
        try a.share(vault, try a.lookUp("ik2e21"), AccountStore.ROLE_EDITOR)    // the phone signs erin's
        try a.setPqProtection(true)
        let spy = try Stand()
        try session(a, spy) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(spy.posted(), ["ik2e21"])
        XCTAssertTrue(try pqSignedBy(vault, "ik2e21", a.account.keyset))
        for member in ["ik2d21", "ik2a21"] {                                    // dave signed these
            XCTAssertEqual(entry(vault, member)["key_signer"] as? String, "ik2d21", member)
            XCTAssertEqual(pqSigOf(vault, member), "", member)
        }
    }

    func testBackFillSignsNoCopyTheServerChanged() throws {
        try Lab.need()
        let (a, vault, names) = try sharedBeforePq(22)
        let (dave, erin) = (names[1], names[2])
        let otherWrap = try ac.wrapKey(recipientPublic: try a.lookUp(dave).publicKey, vaultKey: ac.newVaultKey(),
                                       vaultId: try vault.fromHex(), member: dave)
        let liar = try Stand(members: { listing in
            self.eachMember(listing) { m in
                guard m.text("username") == dave, let signed = m["signed"] else { return m }
                return m.with(("signed", signed.with(("wrapped_key", .string(otherWrap)))))
            }
        })
        try a.setPqProtection(true)
        try session(a, liar) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(liar.posted(), [names[0], erin].sorted())
        XCTAssertEqual(pqSigOf(vault, dave), "")
    }

    /// Step 2b's fix on the PC (DESIGN-PQC.md §13), held here too: a listed copy whose wrapped key is junk is skipped.
    func testBackFillSkipsAListedCopyWithAJunkWrappedKey() throws {
        try Lab.need()
        let (a, vault, names) = try sharedBeforePq(40)
        let (dave, erin) = (names[1], names[2])
        let liar = try Stand(members: { listing in
            self.eachMember(listing) { m in
                guard m.text("username") == dave, let signed = m["signed"] else { return m }
                return m.with(("signed", signed.with(("wrapped_key", .string("not base64 !")))))
            }
        })
        try a.setPqProtection(true)
        try session(a, liar) { try AccountSync.reconcileVaults(a.account, $0) }      // does not stop
        XCTAssertEqual(liar.posted(), [names[0], erin].sorted())
        XCTAssertEqual(pqSigOf(vault, dave), "")
    }

    func testTheOwnCopyIsSignedOnlyFromWhatThisDeviceHolds() throws {
        try Lab.need()
        let (a, vault, names) = try sharedBeforePq(23)
        let me = names[0]
        // The listing offers the phone "its" copy: a wrap it did sign once, but not the key this phone holds.
        // Its own copy goes by /v2/me and the held key.
        let generation = a.account.vaultRecord(vault).int("key_generation") ?? 0
        let stray = try a.account.wrapForSelf(ac.newVaultKey(), try vault.fromHex())
        let straySig = try AccountSync.signKey(a.account, vault, generation, me, stray)
        let liar = try Stand(members: { listing in
            self.eachMember(listing) { m in
                m.text("username") != me ? m : m.with(("signed", .object([
                    ("wrapped_key", .string(stray)), ("key_sig", .string(straySig)), ("key_sig_pq", .string("")),
                ])))
            }
        })
        try a.setPqProtection(true)
        try session(a, liar) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(liar.posted(), names.sorted())
        XCTAssertTrue(try pqSignedBy(vault, me, a.account.keyset))
    }

    func testBackFillWaitsWhenTheListingIsOfAnotherGeneration() throws {
        try Lab.need()
        let (a, _, names) = try sharedBeforePq(24)
        let liar = try Stand(members: { listing in
            listing.with(("key_generation", .int(Int64((listing.int("key_generation") ?? 0) + 1))))
        })
        try a.setPqProtection(true)
        try session(a, liar) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(liar.posted(), [names[0]])
    }

    func testAServerWithoutSignedCopiesBackFillsTheOwnCopyOnly() throws {
        try Lab.need()
        let (a, vault, names) = try sharedBeforePq(25)
        let liar = try Stand(members: { listing in self.eachMember(listing) { $0.without("signed") } })
        try a.setPqProtection(true)
        try session(a, liar) { try AccountSync.reconcileVaults(a.account, $0) }
        XCTAssertEqual(liar.posted(), [names[0]])
        XCTAssertTrue(try pqSignedBy(vault, names[0], a.account.keyset))
        for member in names.dropFirst() { XCTAssertEqual(pqSigOf(vault, member), "", member) }
    }

    func testTheBackFillEndpointRules() throws {
        try Lab.need()
        let a = try phone("ik2a26")
        let b = try phone("ik2b26")
        try a.setPqProtection(true)
        let vault = try a.createVault("Team")
        try Lab.sync(a)
        try a.share(vault, try a.lookUp("ik2b26"), AccountStore.ROLE_EDITOR)
        let message = try messageFor(vault, "ik2b26")
        let sig = pqSigOf(vault, "ik2b26")
        XCTAssertFalse(sig.isEmpty)
        // identical again: fine; another one: 409
        try session(a) { try $0.putKeySigPq(vault, "ik2b26", sig) }
        assertThrows(SyncError.self) {
            try self.session(a) { try $0.putKeySigPq(vault, "ik2b26", try ac.signPq(a.account.keyset, message)) }
        }
        setPqSig(vault, "ik2b26", "")
        // only the entry's key_signer may add it
        assertThrows(SyncError.self) {
            try self.session(b) { try $0.putKeySigPq(vault, "ik2b26", try ac.signPq(b.account.keyset, message)) }
        }
        // not without a key_sig
        editEntry(vault, "ik2b26") { $0["key_sig"] = "" }
        assertThrows(SyncError.self) { try self.session(a) { try $0.putKeySigPq(vault, "ik2b26", sig) } }
        XCTAssertEqual(pqSigOf(vault, "ik2b26"), "")
    }

    func testTheServerSaysPq2() throws {
        try Lab.need()
        let a = try phone("ik2a27")
        XCTAssertTrue(try session(a) { try $0.hasPq2() })
    }

    // ===================================================================== E. the vectors every port is held to
    func testThePqKeySigVectors() throws {
        let cases = Self.v["pq_key_sigs"]!.arrayValue!
        func s(_ c: JSON, _ key: String) -> String { c[key]!.stringValue! }
        func b(_ c: JSON, _ key: String) -> Data { Data(base64Encoded: s(c, key))! }
        func valid(_ c: JSON) -> Bool { if case .bool(let v)? = c["valid"] { return v }; return false }
        let good = cases.filter(valid)
        let bad = cases.filter { !valid($0) }
        XCTAssertEqual(cases.count, good.count + bad.count)
        XCTAssertTrue(good.count >= 3 && bad.count >= 5)
        for c in good {
            let message = try AccountSync.keyMessage(s(c, "vault_hex"), c.int("generation")!, s(c, "member"),
                                                     s(c, "wrapped"), s(c, "signer"))
            XCTAssertEqual(message, b(c, "message"))
            XCTAssertTrue(ac.verify(signingKey: b(c, "signing_key"), message: message, signature: s(c, "key_sig")))
        }
        for c in cases {
            XCTAssertEqual(ac.verifyPq(b(c, "mldsa_public"), b(c, "message"), s(c, "key_sig_pq")), valid(c), s(c, "why"))
        }
    }
}

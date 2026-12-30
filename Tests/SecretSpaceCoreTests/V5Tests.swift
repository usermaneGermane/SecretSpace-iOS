import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// SecretSpace 5.0: post-quantum only (DESIGN-PQC.md §14, "Clients 5.0.0"
/// items 1-9; owner decisions V, U and I) -- the PC's tests/test_v5.py and
/// Android's V5Test, against the real 5.0 server (tools/lab_server.py), with
/// PCs running the PC's own 5.0 code on the other side.
///
/// - 1: no switch: post-quantum is always on; keys are published at sign-up
///   and at the first sync of an account that has none on the server;
/// - 2: only hybrid wraps, always with key_sig_pq; every batch sealed;
/// - 3: key_sig_pq required when the signer's PQ keys are known here;
/// - 4: Activity marks: post-quantum / not sealed yet / classic;
/// - 5: an owner's sync upgrades its vaults by itself (U);
/// - 6: fingerprint v2;
/// - 7: sharing refuses accounts without PQ keys;
/// - 8: a direct jump from 4.14-style data (no PQ at all) works;
/// - I: an iPhone before iOS 26 (played with AccountCrypto.pqHiddenForTests):
///   the personal vault, entries and phone-only accounts work; the other
///   vaults are skipped at sync, saying why, and are no error.
///
/// Where a world from before post-quantum is needed, it is built with 5.0 and
/// then the server's files, the PCs' account files (the lab's to_4_14) and
/// this phone's account file are taken back to what SecretSpace 4.14 / the
/// iPhone app 0.1 left.
final class V5Tests: XCTestCase {
    private let PQ_FIELDS = ["mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"]

    /// Lab tests: a lab, and ML-KEM / ML-DSA here (iOS 26 / macOS 26, or swift-crypto off Apple platforms).
    private func needLab() throws {
        try Lab.need()
        try needPq()
    }

    private func needPq() throws {
        guard ac.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
    }

    override func tearDown() {
        ac.pqHiddenForTests = false
        super.tearDown()
    }

    /// A phone with one account on it: its folder, the master password, and the open account.
    private final class Phone {
        let store: AccountStore
        let password: String
        var open: OpenAccount
        init(_ store: AccountStore, _ password: String, _ open: OpenAccount) {
            self.store = store
            self.password = password
            self.open = open
        }
        var account: Account { open.account }
        var name: String { open.account.username }
    }

    /// An account made on a PC (that PC stays in the lab), signed in on a fresh phone.
    private func phone(_ who: String) throws -> Phone { try signIn(who, Lab.pc("new_account", ["who": who])) }

    private func signIn(_ who: String, _ made: Obj) throws -> Phone {
        let store = AccountStore(tempDir("v5-\(who)"), secrets: cheap)
        let password = made["password"] as! String
        let signed = try AccountSync.signIn(store, Lab.url, Lab.ca, who, password, made["secret_key_text"] as? String)
        let open = OpenAccount(signed.account)
        open.load()
        return Phone(store, password, open)
    }

    /// The same account unlocked again from its files on this phone.
    @discardableResult
    private func reopen(_ p: Phone) throws -> Phone {
        p.open = OpenAccount(try p.store.unlock(p.name, p.password))
        p.open.load()
        return p
    }

    private func newStore(_ tag: String) -> AccountStore { AccountStore(tempDir(tag), secrets: cheap) }

    private func newHere(_ store: AccountStore, _ name: String) throws -> Account {
        try NewAccount.prepare(store, name, "pw", passes: 1, memoryKib: 64, lanes: 1).createHere(store)
    }

    @discardableResult
    private func session<T>(_ open: OpenAccount, _ server: AccountServer? = nil, _ work: (AccountServer) throws -> T) throws -> T {
        let s = try AccountSync.loggedIn(open.account, server)
        defer { s.logout() }
        return try work(s)
    }

    /// The server as it is, every call kept in `sent`; `hidePqOnly` drops "pq-only" from /health (a 4.x server).
    private final class Spy: AccountServer {
        let hidePqOnly: Bool
        var sent: [(String, String, JSON?)] = []

        init(hidePqOnly: Bool = false) throws {
            self.hidePqOnly = hidePqOnly
            try super.init(Lab.url, caFile: Lab.ca)
        }

        override func health() throws -> JSON {
            let found = try super.health()
            if !hidePqOnly { return found }
            let features = (found["features"]?.arrayValue ?? []).filter { $0.stringValue != AccountServer.FEATURE_PQ_ONLY }
            return found.with(("features", .array(features)))
        }

        override func request(_ method: String, _ path: String, _ body: JSON? = nil,
                              headers: [String: String] = [:],
                              signed: SignedBody? = nil) throws -> JSON {
            sent.append((method, path, body))
            return try super.request(method, path, body, headers: headers, signed: signed)
        }

        /// Every wrapped key sent, from any request.
        func wrappedKeys() -> [String] {
            sent.compactMap { $0.2 }.flatMap { body -> [String] in
                var out: [String] = []
                if let one = body.text("wrapped_key"), !one.isEmpty { out.append(one) }
                out += (body.obj("wrapped_keys")?.objectValue ?? []).compactMap { $0.1.stringValue }
                return out
            }
        }
    }

    // -- the server's files ----------------------------------------------------
    private func membersFile(_ vaultId: String) -> Obj { Lab.pc("members_get", ["vault": vaultId])["members"] as! Obj }

    private func serverWraps(_ vaultId: String) -> [String: String] {
        var out: [String: String] = [:]
        for (name, e) in membersFile(vaultId)["members"] as! Obj { out[name] = ac.wrapKind((e as! Obj)["wrapped_key"] as! String) }
        return out
    }

    private func generation(_ vaultId: String) -> Int { membersFile(vaultId)["key_generation"] as? Int ?? 0 }

    /// Is `member`'s copy dual-signed by `signer`? Checked by the PC's own code (account_crypto.verify_pq).
    private func pqSigned(_ vaultId: String, _ member: String, _ signer: String) -> Bool {
        Lab.pc("pq_signed_by", ["vault": vaultId, "member": member, "who": signer])["pq"] as? Bool == true
    }

    private func stripPqSigs(_ vaultId: String, _ names: String...) {
        Lab.pc("strip_pq_sigs", names.isEmpty ? ["vault": vaultId] : ["vault": vaultId, "names": PyList(names)])
    }

    private func dropPqKeys(_ who: String) { Lab.pc("drop_pq_keys", ["who": who]) }

    /// This phone forgets `who`'s PQ keys (as one that met them before they had any), keeping the rest.
    private func forgetPqKeys(_ open: OpenAccount, _ who: String) throws {
        let seen = open.account.contact(who)!
        try open.account.rememberContact(who, seen.publicKey, seen.signingKey, seen.verified)
    }

    private func me(_ open: OpenAccount) throws -> JSON { try session(open) { try $0.me() } }

    private func listed(_ open: OpenAccount, _ vaultId: String) throws -> JSON {
        try session(open) { s in try (s.me()["vaults"]?.arrayValue ?? []).first { $0.text("id") == vaultId }! }
    }

    @discardableResult
    private func check(_ open: OpenAccount, _ there: JSON, heldFrom: String? = nil, ownPqKnown: Bool? = nil) throws -> String {
        try session(open) { try AccountSync.checkKey(open.account, $0, there, "Box", heldFrom: heldFrom, ownPqKnown: ownPqKnown) }
    }

    private func sitesOf(_ account: Account, _ vaultId: String) throws -> Set<String> {
        Set(sites(Entries.accountsOf(try account.vaultFile(vaultId).load())))
    }

    private func pcSites(_ who: String, _ vault: String) -> Set<String> { Set(Lab.sitesIn(Lab.pcVaults(who)[vault])) }

    /// A vault of `open`'s with one entry, on the server, shared with `with` as editors.
    private func team(_ open: OpenAccount, _ with: String...) throws -> String {
        let team = try open.createVault("Team")
        try open.add(team, "Router", "me", "r0uter")
        try Lab.sync(open)
        for who in with { try open.share(team, try open.lookUp(who), AccountStore.ROLE_EDITOR) }
        return team
    }

    private func idOf(_ open: OpenAccount, _ name: String) -> String { open.vaults().first { $0.name == name }!.id }

    private func errorText(_ e: Error?) -> String { e.map { messageOf($0) } ?? "" }

    // -- a world from before post-quantum (SecretSpace 4.14 / iPhone 0.1) --------------------------
    /// The server and the lab's PCs taken back to 4.14 (the lab's to_4_14: no PQ keys on the server,
    /// classic wraps signed with Ed25519 only), then `phones` too: nothing post-quantum remembered,
    /// their own copies classic. `pcs`: the members that are PCs. Returns the phones unlocked anew.
    private func to414(_ vaults: [String], _ pcs: [String], _ phones: Phone...) throws -> [Phone] {
        let keysets = Obj()
        for name in pcs { keysets[name] = nil as Any? }
        for p in phones { keysets[p.name] = Obj(p.account.keyset.sorted { $0.key < $1.key }.map { ($0.key, $0.value as Any?) }) }
        let ids = Obj()
        for id in vaults { ids[id] = nil as Any? }
        let classic = Lab.pc("to_4_14", ["keysets": keysets, "vaults": ids])["classic"] as? Obj ?? Obj()
        return try phones.map { p in
            let acct = p.account
            try acct.setInfo("pq_published", .bool(false))
            try acct.setInfo("pq_keys_seen", .bool(false))
            let records = (acct.info.obj("vaults")?.objectValue ?? []).map { (id, r) -> (String, JSON) in
                let record = r.without("wrap_kinds")
                if let mine = (classic[id] as? Obj)?[acct.username] as? String {
                    return (id, record.with(("wrapped_key", .string(mine))))
                }
                return (id, record)
            }
            try acct.setInfo("vaults", .object(records))
            let seen = (acct.info.obj("fingerprints_seen")?.objectValue ?? []).map {
                ($0.0, $0.1.without("mlkem_public").without("mldsa_public"))
            }
            try acct.setInfo("fingerprints_seen", .object(seen))
            return try reopen(p)
        }
    }

    // ===================================================================== 1. no switch
    func testPostQuantumIsAlwaysOnEvenForAnOldSwitchedOffFile() throws {
        try needPq()
        let store = newStore("v5-solo")
        let account = try newHere(store, "solo")
        try account.setInfo("pq_on", .bool(false))                       // what 0.2 - 0.4 wrote
        let again = try store.unlock("solo", "pw")
        XCTAssertTrue(again.pqEnabled && again.pqReady)
        XCTAssertEqual(again.info["pq_on"], .bool(false))                 // read, left as it is
        // the switch is gone from the code (the Kotlin test asks reflection; here the sources)
        for file in ["SecretSpaceCore/AccountSync.swift", "SecretSpaceCore/Accounts.swift", "SecretSpaceCore/OpenAccount.swift",
                     "SecretSpaceModel/MoreScreens.swift"] {
            let text = try source("Sources/" + file)
            XCTAssertFalse(text.contains("func setPqProtection"), file)
            XCTAssertFalse(text.contains("func setPqEnabled"), file)
        }
    }

    /// A file of this repository, as text.
    private func source(_ path: String) throws -> String {
        let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        return try String(contentsOf: repo.appendingPathComponent(path), encoding: .utf8)
    }

    func testSettingsShowsAStatusLine() throws {
        try needLab()
        let a = try phone("iv5a1").open
        XCTAssertTrue(a.pqHint().hasPrefix("Always on."))
        XCTAssertTrue(a.pqHint().contains("on the server"))
        try a.account.setPqPublished(false)
        XCTAssertEqual(a.pqHint(), "Always on. Your post-quantum keys are published at the next sync.")
    }

    func testSignUpCarriesThePqKeys() throws {
        try needLab()
        // made on the phone, straight on the server
        let store = newStore("v5-new")
        let made = try NewAccount.prepare(store, "iv5n2", "pw", passes: 1, memoryKib: 64, lanes: 1)
            .createOn(store, Lab.url, Lab.ca, Lab.s("sign_up_code"))
        XCTAssertTrue(made.pqPublished && made.pqKeysSeen)
        let open = OpenAccount(made)
        let mine = try me(open)
        XCTAssertEqual(mine.text("mlkem_public"), ac.b64(try ac.mlkemPublicOf(made.keyset)))
        XCTAssertEqual(mine.text("mldsa_public"), ac.b64(try ac.mldsaPublicOf(made.keyset)))
        // ... and checked as another account sees them (both signatures)
        let other = try phone("iv5o2").open
        let reply = try session(other) { try $0.publicKeys("iv5n2") }
        var fields: [String: String] = [:]
        for k in PQ_FIELDS { fields[k] = reply.text(k) ?? "" }
        let (kem, dsa) = try ac.verifyPqKeys(try ac.signingKeyOf(made.keyset), "iv5n2", fields)
        XCTAssertEqual(kem, try ac.mlkemPublicOf(made.keyset))
        XCTAssertEqual(dsa, try ac.mldsaPublicOf(made.keyset))
        // made on the phone only, then put on the server (Settings -> Sync server)
        let solo = try newHere(store, "iv5s2")
        XCTAssertFalse(solo.pqPublished)
        XCTAssertEqual(try AccountSync.connect(solo, Lab.url, Lab.ca, Lab.s("sign_up_code")), "created")
        XCTAssertTrue(solo.pqPublished && solo.pqKeysSeen)
        XCTAssertEqual(try me(OpenAccount(solo)).text("mldsa_public"), ac.b64(try ac.mldsaPublicOf(solo.keyset)))
    }

    func testTheServerRefusesASignUpWithoutPqKeys() throws {
        try needLab()
        let store = newStore("v5-bare")
        let bare = try newHere(store, "iv5b3")
        let files = try bare.sealedFiles()
        let body: JSON = .object([
            ("username", .string("iv5b3")), ("login_key", .string(ac.b64(bare.loginKey!))),
            ("login_public", .string(try ac.loginPublicOf(bare.loginSeed!))),
            ("keyset", .string(files["keyset"]!)), ("recovery", .string(files["recovery"]!)),
            ("public_key", .string(ac.b64(try ac.publicKeyOf(bare.keyset)))),
            ("signing_key", .string(try bare.signingKey)),
            ("recovery_proof", .string(ac.b64(try ac.recoveryProof(bare.keyset)))),
            ("personal_vault", .string(bare.personalId)),
        ])
        let server = try AccountServer(Lab.url, caFile: Lab.ca)
        try server.checkApi()
        assertThrows(SyncError.self) { try AccountSync.signUp(server, Lab.s("sign_up_code"), "iv5b3", body) }
        assertThrows(LoginFailed.self) { try server.login("iv5b3", bare.loginKey!, bare.loginSeed!) }      // nothing was made
    }

    func testKeysMissingOnTheServerArePublishedAtTheNextSync() throws {
        try needLab()
        let a = try phone("iv5a4").open
        dropPqKeys("iv5a4")
        try a.account.setPqPublished(false)
        XCTAssertEqual(try me(a).text("mlkem_public") ?? "", "")
        try Lab.sync(a)
        XCTAssertEqual(try me(a).text("mlkem_public"), ac.b64(try ac.mlkemPublicOf(a.account.keyset)))
        XCTAssertTrue(a.account.pqPublished)
    }

    func testJoiningAServerPublishesMissingKeys() throws {
        try needLab()
        let a = try phone("iv5a5").open
        dropPqKeys("iv5a5")
        try a.account.setServer(nil)                                      // as an account on this phone only
        XCTAssertEqual(try AccountSync.connect(a.account, Lab.url, Lab.ca, ""), "joined")
        XCTAssertEqual(try me(a).text("mldsa_public"), ac.b64(try ac.mldsaPublicOf(a.account.keyset)))
        XCTAssertTrue(a.account.pqPublished)
    }

    func testAServerWithoutPqOnlyIsRefused() throws {
        try needLab()
        let a = try phone("iv5a6").open
        let e = assertThrows(SyncError.self) { try self.session(a, try Spy(hidePqOnly: true)) { _ in } }
        XCTAssertTrue(errorText(e).contains("6.0.0 or newer"), errorText(e))
        XCTAssertEqual(AccountServer.MIN_SERVER, "6.0.0")
    }

    func testTheServerSaysPqOnlyAnd60AndRefusesAnOlderIphoneApp() throws {
        try needLab()
        let server = try AccountServer(Lab.url, caFile: Lab.ca)
        let health = try server.health()
        XCTAssertTrue((health["features"]?.arrayValue ?? []).contains(.string("pq-only")))
        XCTAssertEqual(health.obj("min_client")?.text("ios"), "6.0.0")
        XCTAssertEqual(AppVersion.VERSION, "6.0.0")
        // this app says ios/6.0.0 and is served; ios/5.4.0 is refused
        _ = try server.prelogin("iv5nobody")
        let e = assertThrows(SyncError.self) {
            try server.request("GET", "/v2/prelogin/iv5nobody", headers: [AccountServer.CLIENT_HEADER: "ios/5.4.0"])
        }
        XCTAssertTrue(errorText(e).contains("6.0.0 or newer"), errorText(e))
    }

    // ===================================================================== 2. writes: only hybrid, always key_sig_pq; every batch sealed
    func testCreateShareAndRotateWriteOnlyHybridDualSigned() throws {
        try needLab()
        let a = try phone("iv5a7").open
        Lab.pc("new_account", ["who": "iv5b7"])
        let spy = try Spy()
        let box = try a.createVault("Box")
        try a.add(box, "Bank", "me", "b4nk")
        try session(a, spy) { try AccountSync.reconcileVaults(a.account, $0) }
        try Lab.sync(a)
        let keys = try a.lookUp("iv5b7")
        try session(a, spy) { try AccountSync.shareVault(a.account, $0, box, keys, AccountStore.ROLE_EDITOR) }
        try session(a, spy) { try AccountSync.changeKey(a.account, $0, box, a.data[box]!) }
        let sent = spy.wrappedKeys()
        XCTAssertTrue(sent.count >= 4, "\(sent.count)")
        XCTAssertTrue(sent.allSatisfy { Data(base64Encoded: $0)?.count == 1181 })
        let rotate = spy.sent.first { $0.1.hasSuffix("/rotate") }!.2!
        XCTAssertEqual(rotate.obj("key_sigs_pq")?.keys.sorted(), ["iv5a7", "iv5b7"])
        XCTAssertNoThrow(try AccountSync.checkRotatePqSigs(rotate.objectValue!, ["iv5a7", "iv5b7"]))
        XCTAssertEqual(serverWraps(box), ["iv5a7": "pq", "iv5b7": "pq"])
        XCTAssertTrue(pqSigned(box, "iv5a7", "iv5a7"))
        XCTAssertTrue(pqSigned(box, "iv5b7", "iv5a7"))
        XCTAssertEqual(pcSites("iv5b7", "Box"), ["Bank"])
    }

    /// The server refuses a rotate without key_sigs_pq; this phone does not even send one
    /// (changeKey checks its body before the rotate; no lab needed).
    func testAChangeKeyWithoutPqSignaturesFailsHereBeforeItIsSent() throws {
        let body: [(String, JSON)] = [
            ("generation", .int(2)), ("remove", .array([])),
            ("wrapped_keys", .object([("ann", .string("w1")), ("bob", .string("w2"))])),
            ("key_sigs", .object([("ann", .string("s1")), ("bob", .string("s2"))])),
        ]
        let none = assertThrows(SyncError.self) { try AccountSync.checkRotatePqSigs(body, ["ann", "bob"]) }
        XCTAssertTrue(none?.message.contains("post-quantum signature") == true, none?.message ?? "")
        XCTAssertTrue(none?.message.contains("Nothing was changed") == true, none?.message ?? "")
        // an empty key_sigs_pq, one member left out, an empty or non-text signature: refused too
        for sigs: [(String, JSON)] in [[], [("ann", .string("p1"))], [("ann", .string("p1")), ("bob", .string(""))],
                                       [("ann", .string("p1")), ("bob", .null)]] {
            let e = assertThrows(SyncError.self) {
                try AccountSync.checkRotatePqSigs(body + [("key_sigs_pq", .object(sigs))], ["ann", "bob"])
            }
            XCTAssertTrue(e?.message.contains("bob") == true, e?.message ?? "")
        }
        assertThrows(SyncError.self) { try AccountSync.checkRotatePqSigs(body + [("key_sigs_pq", .string("p"))], ["ann"]) }
        assertThrows(SyncError.self) { try AccountSync.checkRotatePqSigs(body, []) }
        // every member who stays signed: it goes
        XCTAssertNoThrow(try AccountSync.checkRotatePqSigs(
            body + [("key_sigs_pq", .object([("ann", .string("p1")), ("bob", .string("p2"))]))], ["ann", "bob"]))
        // a removed member needs none
        XCTAssertNoThrow(try AccountSync.checkRotatePqSigs(body + [("key_sigs_pq", .object([("ann", .string("p1"))]))],
                                                           ["ann"]))
    }

    func testTheServerRefusesAClassicWrapAndAMissingPqSignature() throws {
        try needLab()
        let a = try phone("iv5a8").open
        let acct = a.account
        let vaultId = ac.newVaultId()
        let key = ac.newVaultKey()
        let classic = try ac.wrapKey(recipientPublic: try ac.publicKeyOf(acct.keyset), vaultKey: key, vaultId: vaultId,
                                     member: "iv5a8")
        let hybrid = try ac.wrapKeyPq(recipientPublic: try ac.publicKeyOf(acct.keyset),
                                      recipientMlkemPublic: try ac.mlkemPublicOf(acct.keyset), vaultKey: key,
                                      vaultId: vaultId, member: "iv5a8")
        let name = try ac.sealVaultName(vaultKey: key, vaultId: vaultId, name: "X")
        func create(_ wrapped: String, _ withPq: Bool) throws {
            try session(a) { s in
                let message = try AccountSync.keyMessage(vaultId.hex, 0, "iv5a8", wrapped, "iv5a8")
                try s.createVault(vaultId.hex, name, wrapped, try ac.sign(acct.keyset, message),
                                  withPq ? try ac.signPq(acct.keyset, message) : "")
            }
        }
        var e = assertThrows(SyncError.self) { try create(classic, true) }
        XCTAssertTrue(errorText(e).contains("not post-quantum"), errorText(e))
        e = assertThrows(SyncError.self) { try create(hybrid, false) }
        XCTAssertTrue(errorText(e).contains("post-quantum signature is missing"), errorText(e))
        try create(hybrid, true)
    }

    func testEveryBatchIsSealedWithNoSwitch() throws {
        try needLab()
        let a = try phone("iv5a9").open
        let box = try a.createVault("Box")
        try a.add(box, "One", "me", "1")
        try a.add(box, "Two", "me", "2")
        try Lab.sync(a)
        let data = try a.account.vaultFile(box).load()
        let seals = Changelog.sealsOf(data)
        XCTAssertEqual(seals.count, 1)
        let mine = try ac.mldsaPublicOf(a.account.keyset)
        XCTAssertTrue(Changelog.linesOf(data).allSatisfy { Changelog.pqChecked($0, seals, box, mine) })
    }

    // ===================================================================== 3. the key check
    func testOwnKeyWithoutPqSignatureIsRefusedOnceOwnKeysAreKnown() throws {
        try needLab()
        let a = try phone("iv5a10").open
        let box = try a.createVault("Box")
        try Lab.sync(a)
        stripPqSigs(box, "iv5a10")
        let there = try listed(a, box)
        XCTAssertTrue(a.account.pqPublished && a.account.pqKeysSeen)
        let e = assertThrows(KeyNotTrusted.self) { try self.check(a, there) }
        XCTAssertTrue(errorText(e).contains("requires it"), errorText(e))
        // Before this device knew its keys to be published (the first 5.0 sync of an older account): the
        // back-fill window, Ed25519 alone.
        XCTAssertEqual(try check(a, there, ownPqKnown: false), "iv5a10")
    }

    func testAServerHidingTheOwnKeysLaterDoesNotReopenTheWindow() throws {
        try needLab()
        let a = try phone("iv5a11").open
        let box = try a.createVault("Box")
        try Lab.sync(a)
        stripPqSigs(box, "iv5a11")
        dropPqKeys("iv5a11")
        // (another device of the account would now take the key on Ed25519 alone; this one has seen its keys there
        // and does not)
        try Lab.sync(a)                                                   // publishes them again, and back-fills
        XCTAssertTrue(pqSigned(box, "iv5a11", "iv5a11"))
        stripPqSigs(box, "iv5a11")
        try a.account.setPqPublished(false)                               // as if the server said otherwise
        XCTAssertTrue(a.account.pqKeysSeen)
        let e = assertThrows(KeyNotTrusted.self) { try self.check(a, try self.listed(a, box)) }
        XCTAssertTrue(errorText(e).contains("requires it"), errorText(e))
    }

    /// The PC's alice shares Team with the phone's bob, who takes it.
    private func pcTeam(_ owner: String, _ member: String) throws -> (Phone, String) {
        Lab.pc("new_account", ["who": owner])
        let b = try phone(member)
        Lab.pc("make_vault", ["who": owner, "name": "Team", "site": "Router", "password": "r0uter"])
        Lab.pc("share", ["who": owner, "name": "Team", "to": member, "role": AccountStore.ROLE_EDITOR])
        try Lab.sync(b.open)
        return (b, idOf(b.open, "Team"))
    }

    func testAPinnedContactsKeyWithoutPqSignatureIsRefused() throws {
        try needLab()
        let (b, team) = try pcTeam("iv5a12", "iv5b12")
        XCTAssertNotNil(b.account.contact("iv5a12")!.mldsaPublic)               // pinned with PQ keys
        stripPqSigs(team, "iv5b12")
        let there = try listed(b.open, team)
        var e = assertThrows(KeyNotTrusted.self) { try self.check(b.open, there, heldFrom: "iv5a12") }
        XCTAssertTrue(errorText(e).contains("requires it"), errorText(e))
        // A new vault from alice whom the phone has never met: her keys are looked up and checked, so known too.
        try b.account.setInfo("fingerprints_seen", .emptyObject)
        let fresh = try reopen(b).open
        e = assertThrows(KeyNotTrusted.self) { try self.check(fresh, there) }
        XCTAssertTrue(errorText(e).contains("requires it"), errorText(e))
        XCTAssertNil(fresh.account.contact("iv5a12"), "nothing kept")
    }

    func testAContactWithoutKnownPqKeysIsTakenOnEd25519() throws {
        try needLab()
        let (b, team) = try pcTeam("iv5a13", "iv5b13")
        stripPqSigs(team, "iv5b13")
        try forgetPqKeys(b.open, "iv5a13")
        let fresh = try reopen(b).open
        XCTAssertEqual(try check(fresh, try listed(fresh, team), heldFrom: "iv5a13"), "iv5a13")
    }

    func testAPresentPqSignatureMustStillVerify() throws {
        try needLab()
        let (b, team) = try pcTeam("iv5a14", "iv5b14")
        let members = membersFile(team)
        ((members["members"] as! Obj)["iv5b14"] as! Obj)["key_sig_pq"] = try ac.signPq(b.account.keyset, Data("something else".utf8))
        Lab.pc("members_put", ["vault": team, "members": members])
        assertThrows(KeyNotTrusted.self) { try self.check(b.open, try self.listed(b.open, team), heldFrom: "iv5a14") }
    }

    // ===================================================================== 4. Activity
    private func activityMarks(_ open: OpenAccount, _ vaultId: String) throws -> [String: String] {
        var out: [String: String] = [:]
        for row in try open.activity(vaultId) { out[row.what] = "\(row.state) \(row.pq)" }
        return out
    }

    func testActivityMarksSealedNotSealedYetAndClassic() throws {
        try needLab()
        let p = try phone("iv5a15")
        Lab.pc("new_account", ["who": "iv5b15"])
        let a = p.open
        let team = try team(a, "iv5b15")
        try Lab.sync(a)                                                   // the phone's lines sealed
        try a.add(team, "Fresh", "me", "fr3sh")                           // not synced yet: no seal
        var marks = try activityMarks(a, team)
        XCTAssertEqual(marks["added \u{201C}Router\u{201D}"], "ok sealed")
        XCTAssertEqual(marks["added \u{201C}Fresh\u{201D}"], "ok not sealed yet")
        // An author whose PQ keys this phone does not know: classic.
        try forgetPqKeys(a, "iv5b15")
        Lab.pc("sync", ["who": "iv5b15"])                                 // takes the vault
        Lab.pc("add", ["who": "iv5b15", "name": "Team", "site": "ByBob", "password": "b0b"])
        let fresh = try reopen(p).open
        try Lab.sync(fresh)
        marks = try activityMarks(fresh, team)
        XCTAssertEqual(marks["added \u{201C}ByBob\u{201D}"], "ok classic")
        XCTAssertEqual(marks["added \u{201C}Fresh\u{201D}"], "ok sealed")
        // "Not sealed yet" is never BAD: Ed25519 alone decides that.
        XCTAssertTrue(try fresh.activity(team).allSatisfy { $0.state == Changelog.OK })
    }

    // ===================================================================== 5. automatic upgrade (owner decision U)
    private func due(_ open: OpenAccount, _ vaultId: String) throws -> Bool {
        try session(open) { try AccountSync.pqUpgradeDue(open.account, $0, vaultId) }
    }

    /// "Check the members of this vault": every fingerprint matched.
    private func confirmAll(_ open: OpenAccount, _ vaultId: String) throws {
        for check in try open.membersToCheck(vaultId) { try open.confirmMember(vaultId, check.keys!) }
    }

    private func upgrade(_ open: OpenAccount) throws -> [String] {
        try session(open) { s in
            try AccountSync.upgradeVaults(open.account, s, open.data.filter { $0.key != open.account.personalId }).map { $0.0 }
        }
    }

    /// The phone's vault Team shared with a PC, an entry by each, both synced -- then everything taken back to 4.14.
    private func oldTeam(_ owner: String, _ member: String) throws -> (Phone, String) {
        let p = try phone(owner)
        Lab.pc("new_account", ["who": member])
        let team = try team(p.open, member)
        Lab.pc("sync", ["who": member])                                   // takes the vault
        Lab.pc("add", ["who": member, "name": "Team", "site": "Printer", "password": "pr1nt"])
        try Lab.sync(p.open)
        let again = try to414([team], [member], p)[0]
        XCTAssertEqual(try me(again.open).text("mlkem_public") ?? "", "")
        XCTAssertEqual(Set(serverWraps(team).values), ["classic"])
        XCTAssertEqual(ac.wrapKind(again.account.vaultRecord(team).text("wrapped_key")!), "classic")
        XCTAssertFalse(again.account.pqKeysSeen)
        XCTAssertNil(again.account.contact(member)!.mldsaPublic)
        return (again, team)
    }

    func testAClassicVaultIsUpgradedOnceEveryMemberHasPqKeys() throws {
        try needLab()
        let (p, team) = try oldTeam("iv5a16", "iv5b16")
        let a = p.open
        XCTAssertEqual(try sitesOf(a.account, team), ["Router", "Printer"])       // classic wraps still open
        XCTAssertEqual(try Lab.sync(a).upgraded, [])                      // publishes the phone's keys; bob has none yet
        XCTAssertFalse(try due(a, team))
        XCTAssertEqual(try upgrade(a), [])
        XCTAssertEqual(Set(serverWraps(team).values), ["classic"])
        Lab.pc("sync", ["who": "iv5b16"])                                 // bob's first 5.0 sync
        // Shared before 5.4: who was let in, with which keys, is not on this phone. Asked once; no new key until then.
        XCTAssertFalse(try due(a, team))
        XCTAssertEqual(try upgrade(a), [])
        XCTAssertTrue(a.account.vaultRecord(team).flag("check_members"))
        XCTAssertEqual(Set(serverWraps(team).values), ["classic"])
        try confirmAll(a, team)
        XCTAssertTrue(try due(a, team))
        XCTAssertEqual(try upgrade(a), [team])
        XCTAssertFalse(try due(a, team))
        XCTAssertEqual(serverWraps(team), ["iv5a16": "pq", "iv5b16": "pq"])
        XCTAssertEqual(generation(team), 1)
        XCTAssertEqual(try upgrade(a), [])                                // once: nothing left to do
        XCTAssertEqual(pcSites("iv5b16", "Team"), ["Router", "Printer"])
        XCTAssertEqual(Lab.pc("wrap_kind_held", ["who": "iv5b16", "name": "Team"])["kind"] as? String, "pq")
        XCTAssertTrue(pqSigned(team, "iv5b16", "iv5a16"))
    }

    func testOnlyAnOwnerUpgrades() throws {
        try needLab()
        // the PC owns Team; the phone is an editor
        let owner = "iv5o17"
        Lab.pc("new_account", ["who": owner])
        let p = try phone("iv5e17")
        Lab.pc("make_vault", ["who": owner, "name": "Team", "site": "Router", "password": "r0uter"])
        Lab.pc("share", ["who": owner, "name": "Team", "to": "iv5e17", "role": AccountStore.ROLE_EDITOR])
        try Lab.sync(p.open)
        let team = idOf(p.open, "Team")
        let b = try to414([team], [owner], p)[0]
        Lab.pc("sync", ["who": owner])
        XCTAssertEqual(try Lab.sync(b.open).upgraded, [])
        XCTAssertFalse(try due(b.open, team))                             // an editor
        XCTAssertEqual(try upgrade(b.open), [])
        XCTAssertEqual(Set(serverWraps(team).values), ["classic"])
    }

    func testTheMembersUpgradeCardIsGone() throws {
        for file in ["Sources/SecretSpaceCore/AccountSync.swift", "Sources/SecretSpaceCore/OpenAccount.swift",
                     "Sources/SecretSpaceModel/MembersScreen.swift", "App/SecretSpace/VaultsScreens.swift"] {
            let text = try source(file)
            XCTAssertFalse(text.contains("func pqUpgradeOffered"), file)
            XCTAssertFalse(text.contains("membersAndUpgrade"), file)
            XCTAssertFalse(text.contains("MainButton(\"Upgrade to post-quantum\""), file)
            XCTAssertFalse(text.contains("ConfirmDialog(\"Upgrade to post-quantum\""), file)
        }
    }

    // ===================================================================== 6. fingerprint v2
    /// Fingerprint v2 as DESIGN-PQC.md §14 item 6 has it, written out here on its own.
    private func v2(_ x: Data, _ ed: Data, _ kem: Data, _ dsa: Data) -> String {
        var number = [UInt8](ac.sha256(Data("SecretSpace4 fingerprint v2".utf8) + x + ed + kem + dsa).prefix(12))
        var digits = ""
        for _ in 0..<24 {                                                 // the lowest 24 decimal digits
            var rest = 0
            for i in number.indices {
                let cur = rest * 256 + Int(number[i])
                number[i] = UInt8(cur / 10)
                rest = cur % 10
            }
            digits = String(rest) + digits
        }
        return stride(from: 0, to: 24, by: 4).map { String(digits.dropFirst($0).prefix(4)) }.joined(separator: " ")
    }

    private func v2(_ ks: Keyset) throws -> String {
        v2(try ac.publicKeyOf(ks), try ac.signingKeyOf(ks), try ac.mlkemPublicOf(ks), try ac.mldsaPublicOf(ks))
    }

    func testTheOwnFingerprintIsV2AsDesigned() throws {
        try needPq()
        let store = newStore("v5-fp")
        let new = try NewAccount.prepare(store, "fp", "pw", passes: 1, memoryKib: 64, lanes: 1)
        let account = try new.createHere(store)
        XCTAssertEqual(try account.fingerprint, try v2(account.keyset))
        XCTAssertEqual(try account.fingerprint, new.fingerprint)
        let v1 = ac.fingerprint(try ac.publicKeyOf(account.keyset) + ac.signingKeyOf(account.keyset))
        XCTAssertNotEqual(v1, try account.fingerprint)
    }

    func testAContactsFingerprintIsV2WithPqKeysAndV1Without() throws {
        try needLab()
        let a = try phone("iv5a18").open
        let bob = Lab.pc("new_account", ["who": "iv5b18"])
        let keys = try a.lookUp("iv5b18")
        XCTAssertTrue(keys.fingerprintV2)
        XCTAssertEqual(keys.fingerprint, v2(keys.publicKey, keys.signingKey, keys.mlkemPublic!, keys.mldsaPublic!))
        XCTAssertEqual(keys.fingerprint, bob["fingerprint"] as? String, "what bob's PC (5.0) reads out")
        try a.trust(keys)
        dropPqKeys("iv5b18")
        try forgetPqKeys(a, "iv5b18")
        let plain = try a.lookUp("iv5b18")
        XCTAssertFalse(plain.fingerprintV2)
        XCTAssertEqual(plain.fingerprint, ac.fingerprint(keys.publicKey + keys.signingKey))
    }

    func testAContactVerifiedBefore50StaysVerified() throws {
        try needLab()
        let (p, _) = try oldTeam("iv5a19", "iv5b19")
        let a = p.open
        try a.trust(try a.lookUp("iv5b19"))                               // compared in 4.x
        XCTAssertFalse(try a.lookUp("iv5b19").fingerprintV2)
        let bob = Lab.pc("pq_on", ["who": "iv5b19"])                      // publishes
        let keys = try a.lookUp("iv5b19")
        XCTAssertEqual(keys.status, "known")
        XCTAssertTrue(keys.verified && keys.fingerprintV2)
        try AccountSync.notePqKeys(a.account, keys)
        XCTAssertTrue(a.account.contact("iv5b19")!.verified)
        XCTAssertEqual(a.account.contact("iv5b19")!.mldsaPublic.map { ac.b64($0) }, bob["mldsa_public"] as? String)
    }

    func testTheFingerprintDialogSaysTheNumberChanged() throws {
        try needPq()
        let store = newStore("v5-note")
        let open = OpenAccount(try newHere(store, "note"))
        let ks = ac.newKeyset()
        let withPq = AccountSync.ContactKeys(username: "bob", publicKey: try ac.publicKeyOf(ks),
                                             signingKey: try ac.signingKeyOf(ks), fingerprint: "", status: "new",
                                             verified: false, mlkemPublic: try ac.mlkemPublicOf(ks),
                                             mldsaPublic: try ac.mldsaPublicOf(ks))
        let text = open.fingerprintNote(withPq)
        XCTAssertTrue(text.contains("changed in SecretSpace 5.0"), text)
        XCTAssertTrue(text.contains("compare once more"), text)
        let without = AccountSync.ContactKeys(username: "bob", publicKey: try ac.publicKeyOf(ks),
                                              signingKey: try ac.signingKeyOf(ks), fingerprint: "", status: "new",
                                              verified: false)
        XCTAssertTrue(open.fingerprintNote(without).contains("no post-quantum keys"))
    }

    func testTheFingerprintV2Vectors() throws {
        try needPq()
        let cases = (Vectors.crypto["fingerprint_v2"] as! PyList).items.map { $0 as! Obj }
        XCTAssertEqual(cases.count, 3)
        func s(_ c: Obj, _ key: String) -> String { c[key] as! String }
        func b(_ c: Obj, _ key: String) -> Data { Data(base64Encoded: s(c, key))! }
        for c in cases {
            var ks: Keyset = [:]
            for (k, v) in c["keyset"] as! Obj { ks[k] = v as? String }
            XCTAssertEqual(try v2(ks), s(c, "fingerprint_v2"))
            XCTAssertEqual(try ac.ownFingerprint(ks), s(c, "fingerprint_v2"))
            XCTAssertEqual(ac.fingerprintV2(publicKey: b(c, "public_key"), signingKey: b(c, "signing_key"),
                                            mlkemPublic: b(c, "mlkem_public"), mldsaPublic: b(c, "mldsa_public")),
                           s(c, "fingerprint_v2"))
            XCTAssertEqual(ac.accountFingerprint(publicKey: b(c, "public_key"), signingKey: b(c, "signing_key"),
                                                 mlkemPublic: b(c, "mlkem_public"), mldsaPublic: b(c, "mldsa_public")),
                           s(c, "fingerprint_v2"))
            XCTAssertEqual(s(c, "label"), "SecretSpace4 fingerprint v2")
            XCTAssertEqual(b(c, "hashed"), Data(s(c, "label").utf8) + b(c, "public_key") + b(c, "signing_key") +
                           b(c, "mlkem_public") + b(c, "mldsa_public"))
            XCTAssertEqual(ac.sha256(b(c, "hashed")).hex, s(c, "sha256"))
            XCTAssertEqual(ac.fingerprint(b(c, "public_key") + b(c, "signing_key")), s(c, "fingerprint_v1"))
            XCTAssertEqual(ac.accountFingerprint(publicKey: b(c, "public_key"), signingKey: b(c, "signing_key")),
                           s(c, "fingerprint_v1"))
            XCTAssertEqual(try ac.publicKeyOf(ks), b(c, "public_key"))
            XCTAssertEqual(try ac.mldsaPublicOf(ks), b(c, "mldsa_public"))
        }
    }

    // ===================================================================== 7. sharing needs PQ keys
    func testSharingWithAnAccountWithoutPqKeysIsRefused() throws {
        try needLab()
        let a = try phone("iv5a20").open
        Lab.pc("new_account", ["who": "iv5b20"])
        dropPqKeys("iv5b20")
        let box = try a.createVault("Box")
        try Lab.sync(a)
        let keys = try a.lookUp("iv5b20")
        let e = assertThrows(SyncError.self) { try a.share(box, keys, AccountStore.ROLE_EDITOR) }
        XCTAssertTrue(errorText(e).contains("has no post-quantum keys yet"), errorText(e))
        XCTAssertEqual((membersFile(box)["members"] as! Obj).keys, ["iv5a20"])
    }

    func testTheServerAlsoRefusesAMemberWithoutPqKeys() throws {
        try needLab()
        let a = try phone("iv5a21").open
        Lab.pc("new_account", ["who": "iv5b21"])
        let bob = try a.lookUp("iv5b21")                                  // his PQ keys, while the server has them
        dropPqKeys("iv5b21")
        let box = try a.createVault("Box")
        try Lab.sync(a)
        let file = try a.account.vaultFile(box)
        let wrapped = try ac.wrapKeyPq(recipientPublic: bob.publicKey, recipientMlkemPublic: bob.mlkemPublic!,
                                       vaultKey: file.vaultKey, vaultId: file.id, member: "iv5b21")
        let message = try AccountSync.keyMessage(box, 0, "iv5b21", wrapped, "iv5a21")
        let e = assertThrows(SyncError.self) {
            try self.session(a) {
                try $0.putMember(box, "iv5b21", AccountStore.ROLE_EDITOR, wrappedKey: wrapped,
                                 keySig: try ac.sign(a.account.keyset, message), keySigPq: try ac.signPq(a.account.keyset, message))
            }
        }
        XCTAssertTrue(errorText(e).contains("update SecretSpace to 5.0"), errorText(e))
    }

    // ===================================================================== 8. a direct jump from 4.14
    /// alice's vault Team (her PC), shared with bob's PC, an entry by each -- made with no seals, as 4.14 did.
    private func pcOldTeam(_ alice: String, _ bob: String) -> Obj {
        let made = Lab.pc("new_account", ["who": alice])
        Lab.pc("new_account", ["who": bob])
        Lab.pc("sealing", ["on": false])
        defer { Lab.pc("sealing", ["on": true]) }
        Lab.pc("make_vault", ["who": alice, "name": "Team", "site": "Router", "password": "r0uter"])
        Lab.pc("share", ["who": alice, "name": "Team", "to": bob, "role": AccountStore.ROLE_EDITOR])
        Lab.pc("sync", ["who": bob])
        Lab.pc("add", ["who": bob, "name": "Team", "site": "Printer", "password": "pr1nt"])
        Lab.pc("sync", ["who": alice])
        return made
    }

    /// The phone is alice's 4.14 device (the vault's owner); bob's PC is on 4.14 too. Both go straight to 5.0.
    func testADirectJumpFrom414WorksEndToEnd() throws {
        try needLab()
        let made = pcOldTeam("iv5a22", "iv5b22")
        let signed = try signIn("iv5a22", made)                           // (signing in fetches; it seals nothing)
        let team = idOf(signed.open, "Team")
        let p = try to414([team], ["iv5a22", "iv5b22"], signed)[0]
        let a = p.open
        // Classic wraps still open: the phone reads the vault before anything else.
        XCTAssertEqual(try sitesOf(a.account, team), ["Router", "Printer"])
        XCTAssertEqual(ac.wrapKind(a.account.vaultRecord(team).text("wrapped_key")!), "classic")
        XCTAssertEqual(Changelog.sealsOf(try a.account.vaultFile(team).load()).count, 0)

        // The phone's first 5.0 sync: publishes, back-fills what alice signed (her copy and bob's), seals her lines.
        XCTAssertEqual(try Lab.sync(a).upgraded, [])                      // bob has no PQ keys yet
        XCTAssertEqual(try me(a).text("mlkem_public"), ac.b64(try ac.mlkemPublicOf(a.account.keyset)))
        XCTAssertTrue(a.account.pqPublished)
        XCTAssertTrue(pqSigned(team, "iv5a22", "iv5a22"))
        XCTAssertTrue(pqSigned(team, "iv5b22", "iv5a22"))
        XCTAssertEqual(Changelog.sealsOf(try a.account.vaultFile(team).load()).map { $0["by"] as! String }, ["iv5a22"])

        // bob's first 5.0 sync (his PC): publishes and seals his own lines too.
        let bobsSeals = ((Lab.pc("seals", ["who": "iv5b22", "name": "Team"])["seals"] as? PyList)?.items ?? [])
            .map { ($0 as! Obj)["by"] as! String }
        XCTAssertEqual(bobsSeals.sorted(), ["iv5a22", "iv5b22"])

        // The phone's next sync upgrades the vault by itself (U), once alice said that bob belongs in it, and says so ...
        let asked = try Lab.sync(a)
        XCTAssertEqual(asked.upgraded, [])
        XCTAssertEqual(asked.toCheck, ["Team"])
        try confirmAll(a, team)
        XCTAssertEqual(try Lab.sync(a).upgraded, ["Team"])
        XCTAssertEqual(serverWraps(team), ["iv5a22": "pq", "iv5b22": "pq"])
        XCTAssertEqual(ac.wrapKind(a.account.vaultRecord(team).text("wrapped_key")!), "pq")
        XCTAssertEqual(try Lab.sync(a).upgraded, [])                      // once
        // ... and bob's PC takes the new key, which is dual-signed and required so.
        XCTAssertTrue(pqSigned(team, "iv5b22", "iv5a22"))
        XCTAssertEqual(pcSites("iv5b22", "Team"), ["Router", "Printer"])
        XCTAssertEqual(Lab.pc("wrap_kind_held", ["who": "iv5b22", "name": "Team"])["kind"] as? String, "pq")

        // Every line of both is post-quantum sealed and checked on both sides.
        try a.fetchKeys(["iv5b22"])                                       // Activity -> Check signatures (bob's lines)
        try Lab.sync(a)
        let rows = try a.activity(team)
        XCTAssertTrue(!rows.isEmpty && rows.allSatisfy { $0.state == Changelog.OK && $0.pq == OpenAccount.PQ_SEALED },
                      rows.map { "\($0.by) \($0.what) \($0.state) \($0.pq)" }.joined(separator: ", "))
        let onPc = ((Lab.pc("seals", ["who": "iv5b22", "name": "Team"])["rows"] as? PyList)?.items ?? [])
            .map { ($0 as! PyList).items }
        XCTAssertTrue(!onPc.isEmpty && onPc.allSatisfy { $0[1] as? String == Changelog.OK && $0[2] as? Bool == true },
                      "\(onPc)")
    }

    func testANewPhoneOfA414AccountSignsInStraightInto50() throws {
        try needLab()
        let made = pcOldTeam("iv5a23", "iv5b23")
        let team = Lab.pc("vault_id", ["who": "iv5a23", "name": "Team"])["id"] as! String
        Lab.pc("to_4_14", ["keysets": Obj([("iv5a23", nil), ("iv5b23", nil)]), "vaults": Obj([(team, nil)])])
        XCTAssertEqual(Set(serverWraps(team).values), ["classic"])
        XCTAssertFalse(pqSigned(team, "iv5a23", "iv5a23"))
        // Its own keys were never published: Ed25519 alone takes the old key, then this phone publishes and
        // back-fills it.
        let p = try signIn("iv5a23", made)
        XCTAssertTrue(p.account.vaultIds().contains(team))
        XCTAssertTrue(p.account.pqPublished)
        XCTAssertTrue(pqSigned(team, "iv5a23", "iv5a23"))
        XCTAssertTrue(try sitesOf(p.account, team).contains("Router"))
    }

    // ===================================================================== I. an iPhone before iOS 26 (owner decision I)
    /// Before iOS 26: post-quantum is "on" but not ready; nothing is wrapped, shared or upgraded from here.
    func testBeforeIos26NothingPostQuantumIsWrittenHere() throws {
        let store = newStore("v5-old-ios")
        let account = try newHere(store, "oldios")
        ac.pqHiddenForTests = true
        XCTAssertTrue(account.pqEnabled)
        XCTAssertFalse(account.pqReady)
        XCTAssertEqual(OpenAccount(account).pqHint(), ac.PQ_VAULTS_NEED_IOS)
        let e = assertThrows(SyncError.self) {
            try AccountSync.wrap(account, ac.newVaultKey(), ac.newVaultId(), ac.NOW, "oldios")
        }
        XCTAssertEqual(e?.message, ac.PQ_VAULTS_NEED_IOS)
        // its own fingerprint is the first one (it cannot make its post-quantum keys)
        XCTAssertEqual(try account.fingerprint,
                       ac.accountFingerprint(publicKey: try ac.publicKeyOf(account.keyset),
                                             signingKey: try ac.signingKeyOf(account.keyset)))
        // ... and a vault made here works on this phone, wrapped the classic way until it goes on a server
        let open = OpenAccount(account)
        open.load()
        let box = try open.createVault("Box")
        try open.add(box, "Bank", "me", "b4nk")
        XCTAssertEqual(ac.wrapKind(account.vaultRecord(box).text("wrapped_key")!), "classic")
        XCTAssertEqual(Set(sites(Entries.accountsOf(try account.vaultFile(box).load()))), ["Bank"])
        let reopened = try store.unlock("oldios", "pw")
        XCTAssertEqual(Set(sites(Entries.accountsOf(try reopened.vaultFile(box).load()))), ["Bank"])
    }

    /// Before iOS 26 a phone-only account works; a 5.0 server cannot take it yet (its sign-up needs the PQ
    /// keys), which is said before anything is made there.
    func testBeforeIos26APhoneOnlyAccountWorksButCannotSignUpYet() throws {
        try Lab.need()
        ac.pqHiddenForTests = true
        let store = newStore("v5-old-signup")
        let new = try NewAccount.prepare(store, "iv5i2", "pw", passes: 1, memoryKib: 64, lanes: 1)
        var e = assertThrows(SyncError.self) { try new.createOn(store, Lab.url, Lab.ca, Lab.s("sign_up_code")) }
        XCTAssertEqual(e?.message, ac.PQ_SIGN_UP_NEEDS_IOS)
        let server = try AccountServer(Lab.url, caFile: Lab.ca)
        assertThrows(LoginFailed.self) { try server.login("iv5i2", ac.randomBytes(32), ac.randomBytes(32)) }
        // made on the phone only instead: it works, and Settings -> Sync server says the same
        let solo = try new.createHere(store)
        let open = OpenAccount(solo)
        open.load()
        try open.add(solo.personalId, "Mail", "me", "m4il")
        e = assertThrows(SyncError.self) { try AccountSync.connect(solo, Lab.url, Lab.ca, Lab.s("sign_up_code")) }
        XCTAssertEqual(e?.message, ac.PQ_SIGN_UP_NEEDS_IOS)
        XCTAssertNil(solo.server)
        XCTAssertEqual(Set(sites(Entries.accountsOf(try solo.vaultFile().load()))), ["Mail"])
    }

    /// Before iOS 26 the personal vault syncs as always; every other vault -- one on the server, one made here,
    /// one shared with this account meanwhile -- is skipped and named, never an error. On iOS 26 the next sync
    /// takes them all.
    func testBeforeIos26OnlyThePersonalVaultSyncsAndTheOthersAreSkippedNotErrors() throws {
        try needLab()
        Lab.pc("new_account", ["who": "iv5o24"])
        let p = try phone("iv5i24")
        let a = p.open
        let team = try team(a)                                           // on the server, with Router
        Lab.pc("make_vault", ["who": "iv5o24", "name": "Theirs", "site": "Shed", "password": "sh3d"])

        ac.pqHiddenForTests = true                                       // the same phone, before iOS 26
        let old = try reopen(p).open
        XCTAssertFalse(old.account.pqReady)
        try old.add(old.account.personalId, "Mail", "me", "m4il")
        try old.add(team, "Printer", "me", "pr1nt")
        let local = try old.createVault("Local")
        try old.add(local, "Bike", "me", "b1ke")
        Lab.pc("share", ["who": "iv5o24", "name": "Theirs", "to": "iv5i24", "role": AccountStore.ROLE_EDITOR])
        let report = try Lab.sync(old)                                   // no error
        let v = try XCTUnwrap(report.vaultList)
        XCTAssertEqual(v.needIos26.sorted(), ["Local", "Team"])
        XCTAssertEqual(v.needIos26New, 1)
        XCTAssertTrue(v.skippedBeforeIos26)
        XCTAssertEqual(v.added, [])
        XCTAssertEqual(report.upgraded, [])
        // the personal vault went up; the others did not
        XCTAssertTrue(Lab.sitesIn(Lab.pcVaults("iv5i24")["Personal"]).contains("Mail"))
        XCTAssertEqual(pcSites("iv5i24", "Team"), ["Router"])
        XCTAssertEqual(Set(old.vaults().map { $0.name }), ["Personal", "Team", "Local"])
        XCTAssertFalse(old.account.vaultRecord(local).flag("on_server"))
        // ... and what this iPhone has stays readable here
        XCTAssertEqual(try sitesOf(old.account, team), ["Router", "Printer"])
        // a server on which this account has no PQ keys is not given any
        XCTAssertFalse(old.account.pqKeysSeen && old.account.pqReady)

        ac.pqHiddenForTests = false                                      // updated to iOS 26
        let now = try reopen(p).open
        let after = try Lab.sync(now)
        XCTAssertFalse(after.vaultList!.skippedBeforeIos26)
        XCTAssertEqual(after.vaultList!.added, ["Theirs"])
        XCTAssertEqual(after.vaultList!.uploaded, ["Local"])
        XCTAssertEqual(pcSites("iv5i24", "Team"), ["Router", "Printer"])
        XCTAssertEqual(pcSites("iv5i24", "Local"), ["Bike"])
        XCTAssertEqual(try sitesOf(now.account, idOf(now, "Theirs")), ["Shed"])
        XCTAssertEqual(ac.wrapKind(now.account.vaultRecord(local).text("wrapped_key")!), "pq")
    }
}

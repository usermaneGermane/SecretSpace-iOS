import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// The 5.4 security release, sync part (DESIGN-SEC-5.4.md S1-S7): what a
/// server that lies gets from this phone, which must be nothing.
final class SyncSecurityTests: XCTestCase {
    private func start() throws -> (OpenAccount, EvilServer) {
        let (_, open) = try localAccount()
        return (open, try EvilServer(open))
    }

    @discardableResult
    private func sync(_ open: OpenAccount, _ server: EvilServer) throws -> OpenAccount.SyncReport {
        try open.sync(server: server) { _, result in XCTFail("asked about \(result.conflicts.count)"); return nil }
    }

    /// A vault of dana's on the server, shared with bob after comparing his fingerprint.
    private func team(_ open: OpenAccount, _ server: EvilServer, _ name: String = "Team") throws -> String {
        let id = try open.createVault(name)
        try open.add(id, "Router", "me", "r0uter")
        try sync(open, server)
        if server.people["bob"] == nil { server.people["bob"] = .init("bob") }
        try share(open, server, id, "bob")
        return id
    }

    private func share(_ open: OpenAccount, _ server: EvilServer, _ id: String, _ who: String) throws {
        _ = try AccountSync.loggedIn(open.account, server)
        try AccountSync.shareVault(open.account, server, id, try AccountSync.lookupContact(open.account, server, who),
                                   AccountStore.ROLE_EDITOR)
    }

    private func changeKey(_ open: OpenAccount, _ server: EvilServer, _ id: String, remove: [String] = []) throws {
        _ = try AccountSync.loggedIn(open.account, server)
        _ = try AccountSync.changeKey(open.account, server, id, open.data[id]!, remove: remove)
        open.load()
    }

    // ================================================================= S1: who gets a vault key (#1)
    func testAMemberTheServerAddsGetsNoKeyByItself() throws {
        let (open, server) = try start()
        let id = try team(open, server)
        server.smuggle("eve", into: id)             // with a "classic" copy, which asks for the automatic new key
        try open.add(id, "Later", "me", "l4ter")
        let report = try sync(open, server)
        XCTAssertEqual(server.rotates().count, 0, "no new key while eve is in the list")
        XCTAssertEqual(report.toCheck, ["Team"])
        XCTAssertEqual(report.upgraded, [])
        XCTAssertEqual(report.failed.count, 0, "the rest of the sync goes on")
        XCTAssertTrue(open.account.vaultRecord(id).flag("check_members"))
        XCTAssertTrue(open.vaultStatus(id).0.hasPrefix("Check the members of this vault"))
        XCTAssertNil(open.account.contact("eve"), "nor is she remembered as anyone")
        XCTAssertEqual(try sync(open, server).toCheck, [], "said once")
    }

    func testAManualKeyChangeStopsForAMemberNobodyConfirmed() throws {
        let (open, server) = try start()
        let id = try team(open, server)
        for wrap in ["classic", "pq", "none"] {
            server.vaults[id]!.members.removeAll { $0.name == "eve" }
            server.smuggle("eve", into: id, wrap: wrap)
            let e = assertThrows(MembersNotConfirmed.self) { try self.changeKey(open, server, id) }
            XCTAssertEqual(e?.names, ["eve"])
        }
        XCTAssertEqual(server.rotates().count, 0)
        let checks = try AccountSync.membersToCheck(open.account, server, id)
        XCTAssertEqual(checks.map { $0.username }, ["bob", "eve"])
        XCTAssertEqual(checks.map { $0.confirmed }, [true, false])

        try changeKey(open, server, id, remove: ["eve"])
        XCTAssertEqual(Set(server.rotates()[0].obj("wrapped_keys")!.keys), ["dana", "bob"])
        XCTAssertFalse(open.account.vaultRecord(id).flag("check_members"))
    }

    func testAVaultWithConfirmedMembersOnlyUpgradesByItself() throws {
        let (open, server) = try start()
        let id = try team(open, server)
        server.vaults[id]!.members = [("dana", "owner", "classic"), ("bob", "editor", "classic")]
        XCTAssertEqual(try sync(open, server).upgraded, ["Team"])
        XCTAssertEqual(server.rotates().count, 1)
        // and one with nobody else, as before
        let alone = try open.createVault("Alone")
        try sync(open, server)
        server.vaults[alone]!.members = [("dana", "owner", "classic")]
        XCTAssertEqual(try sync(open, server).upgraded, ["Alone"])
    }

    /// An existing shared vault has no list yet: one check, then it upgrades.
    func testAVaultFromBefore54IsCheckedOnce() throws {
        let (open, server) = try start()
        let id = try team(open, server)
        try open.account.markVault(id, ("confirmed_members", .emptyObject))
        server.vaults[id]!.members = [("dana", "owner", "pq"), ("bob", "editor", "classic")]
        XCTAssertEqual(try sync(open, server).toCheck, ["Team"])
        for check in try AccountSync.membersToCheck(open.account, server, id) { try open.confirmMember(id, check.keys!) }
        let report = try sync(open, server)
        XCTAssertEqual(report.upgraded, ["Team"])
        XCTAssertFalse(open.account.vaultRecord(id).flag("check_members"))
    }

    func testKnownFromAnotherVaultIsNotEnough() throws {
        let (open, server) = try start()
        _ = try team(open, server)                  // bob is compared, and in this one
        let own = try open.createVault("Mine")
        try sync(open, server)
        server.smuggle("bob", into: own)
        XCTAssertEqual(open.account.contact("bob")?.verified, true)
        XCTAssertEqual(try sync(open, server).toCheck, ["Mine"])
        XCTAssertEqual(assertThrows(MembersNotConfirmed.self) { try self.changeKey(open, server, own) }?.names, ["bob"])
        XCTAssertEqual(server.rotates().count, 0)
    }

    func testAnAnswerAboutSomeoneElseIsRefused() throws {
        let (open, server) = try start()
        let id = try team(open, server)
        let eve = EvilServer.Person("eve")
        for name in ["eve", "bob2", "dana"] {
            server.answers["bob"] = try eve.publicKeys(as: name)
            XCTAssertTrue(assertThrows(SyncError.self) { try AccountSync.lookupContact(open.account, server, "bob") }?
                .message.contains("answered about") == true, name)
            assertThrows(SyncError.self) { try self.changeKey(open, server, id) }
        }
        // under his own name, in any case, they are still not the keys seen for him
        for name in ["bob", "BOB"] {
            server.answers["bob"] = try eve.publicKeys(as: name)
            XCTAssertEqual(try AccountSync.lookupContact(open.account, server, "bob").status, "changed")
            XCTAssertEqual(try AccountSync.lookupContact(open.account, server, "BOB").status, "changed")
            assertThrows(KeyChanged.self) { try self.changeKey(open, server, id) }
        }
        XCTAssertEqual(server.rotates().count, 0)
        XCTAssertNil(open.account.contact("eve"))
        // nor does a sign-in take another name than the one typed
        let signIn = assertThrows(SyncError.self) { try AccountSync.sameName("dana", .object([("username", .string("eve"))])) }
        XCTAssertNotNil(signIn)
    }

    func testWhoLeftIsAskedAboutAgain() throws {
        let (open, server) = try start()
        let id = try team(open, server)
        XCTAssertTrue(open.account.memberConfirmed(id, "bob"))
        let bob = server.vaults[id]!.members.removeLast()
        try sync(open, server)
        XCTAssertFalse(open.account.memberConfirmed(id, "bob"))
        server.vaults[id]!.members.append(bob)
        XCTAssertEqual(assertThrows(MembersNotConfirmed.self) { try self.changeKey(open, server, id) }?.names, ["bob"])
        // the list is kept sealed, not in the clear
        let stored = try open.account.store.path("dana", AccountStore.ACCOUNT_FILE).readString()
        XCTAssertFalse(stored.contains("confirmed_members"))
    }

    // ================================================================= S2: vault ids (#2)
    func testOnlyAnExactIdIsAVaultAndThePersonalOneIsNeverTouched() throws {
        let (open, server) = try start()
        let personal = open.account.personalId
        try open.add(personal, "Bank", "me", "b4nk")
        try sync(open, server)
        let owner = EvilServer.Person("mallory")
        let ids = [personal.uppercased(), String(personal.dropLast()), personal + "00", " " + personal, "", "../../dana", personal]
        for id in ids {
            // as good as it gets: a key signed for exactly that id
            let (wrapped, sig, sigPq) = try owner.wrap(ac.newVaultKey(), personal, 0, to: .init("dana"), recipient: open.account.keyset)
            server.extraListed.append(.object([
                ("id", .string(id)), ("kind", .string("shared")), ("name", .string("x")), ("role", .string("reader")),
                ("wrapped_key", .string(wrapped)), ("key_sig", .string(sig)), ("key_sig_pq", .string(sigPq)),
                ("key_signer", .string("mallory")),
            ]))
        }
        server.people["mallory"] = owner
        let report = try sync(open, server)
        XCTAssertEqual(report.failed.map { $0.reason },
                       Array(repeating: "the server gives it an id that is not a vault's", count: ids.count - 1))
        XCTAssertEqual(open.account.vaultIds(), [personal])
        server.extraListed = []
        try sync(open, server)
        XCTAssertEqual(try AccountSync.checkMembership(open.account, server), [])
        XCTAssertEqual(sites(Entries.accountsOf(try open.account.loadVault())), ["Bank"])
        assertThrows(ValueError.self) { try open.account.adoptVault(personal, "", "") }
        assertThrows(ValueError.self) { try open.account.deleteVault(personal) }

        // a record an earlier version took from such a server is no vault either
        try open.account.setInfo("vaults", .object([(personal.uppercased(), .object([("name", .string("x")), ("on_server", .bool(true)),
                                                                                       ("role", .string("reader"))]))]))
        XCTAssertEqual(open.account.vaultIds(), [personal])
        try sync(open, server)
        XCTAssertTrue(open.account.hasVaultFile)
    }

    // ================================================================= S3: nothing of the user's is deleted (#3, #6)
    func testAVaultTheServerRefusesIsKept() throws {
        let (open, server) = try start()
        let id = try open.createVault("Diary")
        try open.add(id, "Secret", "me", "s3cret")
        server.taken = [id]
        let report = try sync(open, server)
        XCTAssertEqual(report.vaultList?.gone, ["Diary"])
        XCTAssertEqual(report.vaultList?.removed, [])
        XCTAssertEqual(sites(Entries.accountsOf(try open.account.vaultFile(id).load())), ["Secret"])
        XCTAssertTrue(open.vaultStatus(id).0.hasPrefix("Not on the server: it has another vault"))
        XCTAssertEqual(try sync(open, server).vaultList?.gone, [], "said once, and it stops no sync")

        let before = Entries.accountsOf(try XCTUnwrap(open.data[id], "the vault is gone"))[0]["id"] as! String
        let new = try open.putVaultBack(id)
        XCTAssertNotEqual(new, id)
        XCTAssertEqual(try sync(open, server).vaultList?.uploaded, ["Diary"])
        XCTAssertEqual(sites(Entries.accountsOf(open.data[new]!)), ["Secret"])
        XCTAssertNotEqual(Entries.accountsOf(open.data[new]!)[0]["id"] as! String, before)
        XCTAssertNil(open.data[id])
        XCTAssertFalse(open.account.vaultIds().contains(id))
    }

    /// Another device of the account put it there a moment ago.
    func testAVaultAnotherDevicePutThereIsSyncedAsUsual() throws {
        let (open, server) = try start()
        let id = try open.createVault("Diary")
        try open.add(id, "Secret", "me", "s3cret")
        let file = try open.account.vaultFile(id)
        server.onCreate = { [unowned server] created in
            let v = EvilServer.Vault()
            v.name = try! file.sealedName()
            v.wrapped = try! open.account.wrapForSelf(file.vaultKey, file.id)
            v.sig = try! AccountSync.signKey(open.account, created, 0, "dana", v.wrapped)
            v.sigPq = try! AccountSync.signKeyPq(open.account, server, created, 0, "dana", v.wrapped)
            v.signer = "dana"
            v.members = [("dana", "owner", "pq")]
            server.vaults[created] = v
        }
        let report = try sync(open, server)
        XCTAssertEqual(report.failed.map { $0.reason }, [])
        XCTAssertEqual(report.vaultList?.gone, [])
        XCTAssertFalse(open.account.vaultRecord(id).flag("gone_from_server"))
        XCTAssertNotNil(server.vaults[id]?.blob, "its entries went up")
    }

    func testAnOwnersVaultStaysWhateverRoleTheServerNamesBeforeHidingIt() throws {
        for role in ["reader", "editor"] {
            let (open, server) = try start()
            let id = try open.createVault("Mine")
            try open.add(id, "Bank", "me", "b4nk")
            try sync(open, server)
            // a record from before 5.4 has no such mark yet
            var record = open.account.vaultRecord(id).without("was_owner")
            try open.account.setInfo("vaults", .object([(id, record)]))
            server.roles[id] = role
            try sync(open, server)
            record = open.account.vaultRecord(id)
            XCTAssertEqual(record.text("role"), role)
            XCTAssertTrue(record.flag("was_owner"))
            server.hidden = [id]
            XCTAssertEqual(try AccountSync.checkMembership(open.account, server), [], "nor right after an unlock")
            let report = try sync(open, server)
            XCTAssertEqual(report.vaultList?.removed, [])
            XCTAssertEqual(report.vaultList?.gone, ["Mine"])
            XCTAssertEqual(sites(Entries.accountsOf(try open.account.vaultFile(id).load())), ["Bank"])
            XCTAssertTrue(open.vaultStatus(id).0.hasPrefix("Not on the server any more"))
            // put back: the same vault, this account's own
            server.hidden = []
            server.vaults[id] = nil
            server.roles = [:]
            XCTAssertEqual(try open.putVaultBack(id), id)
            XCTAssertEqual(try sync(open, server).vaultList?.uploaded, ["Mine"])
        }
    }

    // ================================================================= S4: an old key never comes back (#7)
    func testAVaultTakenAwayDoesNotComeBackUnderAnOldKey() throws {
        let (open, server) = try start()
        let bob = EvilServer.Person("bob")
        let id = ac.newVaultId().hex
        let first = ac.newVaultKey(), second = ac.newVaultKey(), third = ac.newVaultKey()
        try server.shareWithDana(id, by: bob, key: first, generation: 0, name: "Bob's", role: "editor")
        XCTAssertEqual(try sync(open, server).vaultList?.added, ["Bob's"])
        try server.shareWithDana(id, by: bob, key: second, generation: 1, name: "Bob's", role: "editor")
        XCTAssertEqual(try sync(open, server).vaultList?.rekeyed, ["Bob's"])

        server.hidden = [id]
        XCTAssertEqual(try sync(open, server).vaultList?.removed, ["Bob's"], "only ever an editor: it goes, as before")
        server.hidden = []
        for generation in [0, 1, 5] {               // the generation is the server's word, the key is what counts
            try server.shareWithDana(id, by: bob, key: first, generation: generation, name: "Bob's", role: "editor")
            let report = try sync(open, server)
            XCTAssertEqual(report.vaultList?.added, [])
            XCTAssertTrue(report.failed.first?.reason.contains("older key") == true, "\(report.failed)")
        }
        let again = OpenAccount(try open.account.store.unlock("dana", "pw"))      // remembered on the disk
        again.load()
        XCTAssertEqual(try sync(again, server).vaultList?.added, [])
        try server.shareWithDana(id, by: bob, key: third, generation: 0, name: "Bob's", role: "editor")
        XCTAssertEqual(try sync(again, server).vaultList?.added, [], "a lower generation")
        try server.shareWithDana(id, by: bob, key: third, generation: 2, name: "Bob's", role: "editor")
        XCTAssertEqual(try sync(again, server).vaultList?.added, ["Bob's"], "really shared again")
    }

    /// Another device put the vault on the server again: the numbers start at 0 there, the key is the same.
    func testTheKeyHeldIsTakenUnderALowerNumberAnotherIsNot() throws {
        let (open, server) = try start()
        let id = try open.createVault("Mine")
        try sync(open, server)
        try open.account.markVault(id, ("key_generation", .int(7)))
        XCTAssertEqual(try sync(open, server).failed.count, 0)
        XCTAssertEqual(open.account.vaultRecord(id).int("key_generation"), 0)
        try open.account.holdNewerKey(id, 7)
        open.load()
        XCTAssertTrue(try sync(open, server).failed.first?.reason.contains("older key") == true)
    }

    func testAKeyIdIsThePcs() {
        XCTAssertEqual(ac.vaultKeyId(String(repeating: "ab", count: 16), Data(0..<32)), "4144a69146db5dc9ef37b654fe023ee7")
    }

    // ================================================================= S5: what a sync replaces stays in the history (#8)
    func testAnOldCopyFromTheServerDoesNotTakeTheNewestPasswordAway() throws {
        let (open, server) = try start()
        let personal = open.account.personalId
        let entry = try open.add(personal, "Bank", "me", "first")["id"] as! String
        try sync(open, server)
        let old = server.vaults[personal]!.blob
        try open.edit(personal, entry, ["password": "second", "totp": "JBSWY3DPEHPK3PXP"])
        try sync(open, server)
        server.vaults[personal]!.blob = old
        server.vaults[personal]!.revision += 1
        try sync(open, server)
        let now = open.find(personal, entry)!
        XCTAssertEqual(Py.text(now, "password"), "first")
        let kept = (now["history"] as? PyList)?.objs ?? []
        XCTAssertTrue(kept.contains { Py.text($0, "password") == "second" && Py.text($0, "totp") == "JBSWY3DPEHPK3PXP" }, "\(kept)")
    }

    func testKeepVersionKeepsOnceAndRespectsAClearedHistory() {
        let old: Obj = ["id": "1", "site": "a", "username": "u", "password": "p1", "notes": ""]
        let new: Obj = ["id": "1", "site": "a", "username": "u", "password": "p2", "notes": ""]
        XCTAssertTrue(Entries.keepVersion(new, old))
        XCTAssertFalse(Entries.keepVersion(new, old), "it is there")
        XCTAssertEqual((new["history"] as! PyList).items.count, 1)
        XCTAssertFalse(Entries.keepVersion(new, new.copy()), "the same")
        let cleared: Obj = ["id": "1", "site": "a", "username": "u", "password": "p3", "notes": "",
                            "history_cleared_at": "2026-01-01T00:00:00Z"]
        XCTAssertFalse(Entries.keepVersion(cleared, old), "somebody wanted it gone")
    }

    // ================================================================= S6: the recovery copy (#25)
    func testTheRecoverySignatureIsThePcs() throws {
        let owner = Dictionary(uniqueKeysWithValues: ((Vectors.crypto["keysets"] as! PyList).objs[0]["keyset"] as! Obj)
            .map { ($0.key, $0.value as! String) })
        XCTAssertEqual(String(decoding: ac.recoveryMessage("M\u{e1}ria", "copy"), as: UTF8.self),
                       #"["SecretSpace4 recovery copy","M\u00e1ria","6f5a6034e770acbfb3f797e6a7eb7948d470d45f9928f92b7d72dc7c45e6d0cd"]"#)
        let signature = "MBomp922ISAzedx1dY0DnB2gd7RdkQ6OB1h0oxiy4/20S8VCE0g9bih4h/xCPbtLef3L9eRnycktxDCQAWm0AA=="
        XCTAssertEqual(try ac.signRecovery(owner, "M\u{e1}ria", "copy"), signature)
        XCTAssertTrue(ac.recoverySigned(owner, "M\u{e1}ria", "copy", signature))
        XCTAssertEqual(String(decoding: ac.recoveryMessage("anna", "AAAA"), as: UTF8.self),     // DESIGN-SEC-5.4.md, S6
                       #"["SecretSpace4 recovery copy","anna","63c1dd951ffedf6f7fd968ad4efa39b8ed584f162f46e715114ee184f8de9201"]"#)
        XCTAssertFalse(ac.recoverySigned(owner, "maria", "copy", signature))
        XCTAssertFalse(ac.recoverySigned(owner, "M\u{e1}ria", "copy2", signature))
        XCTAssertFalse(ac.recoverySigned(owner, "M\u{e1}ria", "copy", ""))
    }

    func testAServerCannotTakeTheRecoveryPhraseAway() throws {
        let phrase = ac.newRecoveryPhrase(), other = ac.newRecoveryPhrase()
        let (store, open) = try localAccount(phrase: phrase)
        let server = try EvilServer(open)
        let keyset = open.account.keyset
        func opens(_ words: String) -> Bool { (try? store.recoverHere("dana", words))?["ed25519_seed"] == keyset["ed25519_seed"] }
        XCTAssertTrue(opens(phrase))

        for junk in ["junk", String(repeating: "A", count: 100_000), try open.account.sealedFiles()["keyset"]!] {
            server.recovery = junk
            try sync(open, server)
            XCTAssertTrue(opens(phrase))
            XCTAssertFalse(try store.path("dana", AccountStore.EARLIER_RECOVERY_FILE).exists)
        }
        // well-formed, and not this account's
        let foreign = try ac.sealRecovery(phrase: other, username: "dana", keyset: ac.newKeyset())
        server.recovery = foreign
        server.recoverySig = try ac.signRecovery(ac.newKeyset(), "dana", foreign)
        try sync(open, server)
        XCTAssertFalse(try store.path("dana", AccountStore.EARLIER_RECOVERY_FILE).exists, "a wrong signature: ignored")
        server.recoverySig = nil
        try sync(open, server)
        XCTAssertTrue(opens(phrase), "beside it")
        server.recovery = try ac.sealRecovery(phrase: other, username: "dana", keyset: ac.newKeyset())
        try sync(open, server)
        XCTAssertTrue(opens(phrase), "the good one stays, however many come")

        // a new phrase from another device, through a server that knows no signature: both open
        let fresh = ac.newRecoveryPhrase()
        let copy = try ac.sealRecovery(phrase: fresh, username: "dana", keyset: keyset)
        server.recovery = copy
        try sync(open, server)
        XCTAssertTrue(opens(fresh) && opens(phrase))
        // ... with the account's signature: the old phrase opens nothing any more, and does not come back
        let previous = server.recovery
        server.recoverySig = try ac.signRecovery(keyset, "dana", copy)
        try sync(open, server)
        XCTAssertTrue(opens(fresh))
        XCTAssertFalse(opens(phrase))
        XCTAssertEqual(try open.account.sealedFiles()["recovery_sig"], server.recoverySig)
        let newest = ac.newRecoveryPhrase()
        let last = try ac.sealRecovery(phrase: newest, username: "dana", keyset: keyset)
        try open.account.setRecovery(last)
        (server.recovery, server.recoverySig) = (previous, try ac.signRecovery(keyset, "dana", copy))
        try sync(open, server)
        XCTAssertTrue(opens(newest))
        XCTAssertFalse(opens(fresh), "a copy replaced here is not taken again")
    }

    func testANewPhraseGoesToTheServerSigned() throws {
        let (open, server) = try start()
        _ = try AccountSync.loggedIn(open.account, server)
        let sealed = try ac.sealRecovery(phrase: ac.newRecoveryPhrase(), username: "dana", keyset: open.account.keyset)
        try server.putRecovery(sealed, try ac.signRecovery(open.account.keyset, "dana", sealed))
        XCTAssertTrue(ac.recoverySigned(open.account.keyset, "dana", server.recovery!, server.recoverySig!))
    }

    // ================================================================= S7: replies (#26)
    func testHowLongAReplyMayBe() {
        let id = String(repeating: "a", count: 32)
        XCTAssertEqual(Http.replyLimit("GET", "/v2/vaults/\(id)"), Http.MAX_VAULT_REPLY)
        for (method, path) in [("PUT", "/v2/vaults/\(id)"), ("GET", "/v2/vaults/\(id)/members"), ("GET", "/v2/me"), ("GET", "/health"),
                               ("GET", "/v2/vaults/"), ("GET", "/v2/vaults")] {
            XCTAssertEqual(Http.replyLimit(method, path), 4 * 1024 * 1024, "\(method) \(path)")
        }
        XCTAssertGreaterThan(Http.MAX_VAULT_REPLY, 8 * 1024 * 1024 * 4 / 3)
    }

    /// Endless, with and without a length that says so: neither is read to its end.
    func testAnEndlessReplyIsNotRead() throws {
        let block = Data(repeating: UInt8(ascii: " "), count: 1 << 20)
        for head in ["HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
                     "HTTP/1.1 500 Oops\r\nConnection: close\r\n\r\n"] {
            let raw = try RawServer(head, body: block, repeats: 64)
            defer { raw.stop() }
            let e = assertThrows(SyncError.self) { try AccountServer(raw.url).health() }
            XCTAssertTrue(e?.message.contains("far larger than it can be") == true, e?.message ?? "")
            // the same through URLSession, which is what the phone uses
            let session = URLSession(configuration: .ephemeral, delegate: Collector(), delegateQueue: nil)
            let (data, _, error) = Http.send(URLRequest(url: URL(string: raw.url)!), session: session, limit: 1 << 21)
            XCTAssertTrue(error is Http.TooLarge, "\(String(describing: error))")
            XCTAssertLessThanOrEqual(data.count, 1 << 21)
        }
    }

    func testARedirectIsNotFollowed() throws {
        let target = try RawServer("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        defer { target.stop() }
        for code in [301, 302, 307, 308] {
            let raw = try RawServer("HTTP/1.1 \(code) Moved\r\nLocation: \(target.url)/v2/me\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            defer { raw.stop() }
            let server = try AccountServer(raw.url)
            server.token = "the-session"
            let e = assertThrows(SyncError.self) { try server.me() }
            XCTAssertTrue(e?.message.contains("does not follow") == true, e?.message ?? "")
            let session = URLSession(configuration: .ephemeral, delegate: Collector(), delegateQueue: nil)
            var request = URLRequest(url: URL(string: raw.url)!)
            request.setValue("Bearer the-session", forHTTPHeaderField: "Authorization")
            XCTAssertEqual(Http.send(request, session: session).1, code)
        }
        XCTAssertEqual(target.requests, [], "nothing arrived where the reply pointed")
    }

    func testAnOrdinaryReplyIsReadWhole() throws {
        let body = #"{"version": "5.4.0", "x": ""# + String(repeating: "y", count: 200_000) + #""}"#
        let raw = try RawServer("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n", body: Data(body.utf8))
        defer { raw.stop() }
        XCTAssertEqual(try AccountServer(raw.url).health().text("x")?.count, 200_000)
        let session = URLSession(configuration: .ephemeral, delegate: Collector(), delegateQueue: nil)
        let (data, status, error) = Http.send(URLRequest(url: URL(string: raw.url)!), session: session)
        XCTAssertNil(error)
        XCTAssertEqual(status, 200)
        XCTAssertEqual(data.count, body.utf8.count)
    }
}

import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Post-quantum protection, step 2b (DESIGN-PQC.md §13): seals on the change
/// log -- the PC's tests/test_pq2b.py and Android's PqSealsTest. Each
/// author's new lines get ONE ML-DSA-65 seal per sync -- a list of (line id,
/// SHA-256 of the line's signed message) with one signature -- in the
/// vault's top-level `change_seals`. Per-line Ed25519 stays and alone decides
/// OK / BAD; a seal only adds the "post-quantum" mark in Activity.
///
/// - made at sync (VaultSync), when this account's PQ is ready;
/// - merged as whole seals, kept while they cover a line still in the log, at most 200;
/// - a line is post-quantum checked only by a seal of its OWN author that
///   lists its current hash and verifies with the author's checked ML-DSA key;
/// - an app from before 0.4 keeps the key as one it does not know;
/// - before iOS 26 a seal is never made, never marks a line and is never
///   noted as bad (played here with AccountCrypto.pqHiddenForTests).
///
/// The lab part (tools/lab_server.py) has PCs and phones seal and sync the
/// same vaults, each checking the other's seals with its own code.
final class PqSealsTests: XCTestCase {
    private let vault = String(repeating: "ab", count: 16)
    private static let people: [String: Keyset] = ["alice": ac.newKeyset(), "bob": ac.newKeyset()]
    private let zeros64 = String(repeating: "0", count: 64)

    override func setUpWithError() throws {
        guard ac.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
    }

    private func ks(_ who: String) -> Keyset { Self.people[who]! }
    private func key(_ who: String) throws -> Data { try ac.mldsaPublicOf(ks(who)) }
    private func unb64(_ text: Any?) -> Data { Data(base64Encoded: text as! String)! }

    private func covers(_ seal: Obj) -> [[Any?]] { (seal["covers"] as! PyList).items.map { ($0 as! PyList).items } }
    private func coverIds(_ seal: Obj) -> [String] { covers(seal).map { $0[0] as! String } }
    private func ids(_ seals: [Obj]) -> [String] { seals.map { $0["id"] as! String } }

    private func with(_ seal: Obj, _ change: (String, Any?)...) -> Obj {
        let out = seal.copy()
        for (k, v) in change { out[k] = v }
        return out
    }

    private func pad(_ n: Int, _ width: Int, radix: Int = 10) -> String {
        let s = String(n, radix: radix)
        return String(repeating: "0", count: max(0, width - s.count)) + s
    }

    /// A signed log line by `who`, as Changelog.record writes one.
    private func lineBy(_ keyset: Keyset, _ who: String, _ n: Int, _ vaultHex: String? = nil,
                        _ more: (String, Any?)...) throws -> Obj {
        let line = Obj([("id", pad(n, 16, radix: 16)),
                        ("at", "2026-12-05T10:\(pad(n / 60 % 60, 2)):\(pad(n % 60, 2)).\(pad(n, 6))+00:00"),
                        ("by", who), ("action", "edited"), ("entry", "e\(n)"), ("title", "Site \(n)"),
                        ("fields", PyList(["password"])), ("count", 0), ("sig", ""), ("v", ac.NOW.number)])
        for (k, v) in more { line[k] = v }
        line["sig"] = try ac.sign(keyset, Changelog.message(vaultHex ?? vault, line))
        return line
    }

    private func pairs(_ lines: [Obj], _ hashes: [String: String] = [:]) -> PyList {
        PyList(lines.map { PyList([$0["id"], hashes[$0["id"] as! String] ?? Changelog.lineHash(vault, $0)]) as Any? })
    }

    /// A seal over `lines` saying `by`, signed with `keyset`.
    private func signedSeal(_ keyset: Keyset, _ by: String, _ lines: [Obj], at: String = "2026-12-05T11:00:00") throws -> Obj {
        let seal = Obj([("by", by), ("at", at), ("covers", pairs(lines))])
        let sig = try ac.signPq(keyset, Changelog.sealMessage(vault, seal))
        return Obj([("id", Changelog.sealIdOf(sig)), ("by", by), ("at", at), ("covers", seal["covers"]), ("sig_pq", sig)])
    }

    // ===================================================================== A. making and checking a seal
    func testASealRoundTripCoversTheAuthorsNewLinesOnce() throws {
        let ks = ks("alice")
        let k = try key("alice")
        let lines = try (0..<3).map { try lineBy(ks, "alice", $0) }
        let seal = try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", lines))
        XCTAssertEqual(coverIds(seal), lines.map { $0["id"] as! String })
        XCTAssertEqual(unb64(seal["sig_pq"]).count, 3309)
        XCTAssertTrue(Changelog.sealValid(seal, vault, k))
        XCTAssertFalse(Changelog.sealValid(seal, String(repeating: "cd", count: 16), k))
        XCTAssertTrue(lines.allSatisfy { Changelog.pqChecked($0, [seal], vault, k) })
        XCTAssertFalse(Changelog.pqChecked(lines[0], [seal], vault, nil))
        // nothing new: no seal; one new line: a seal of that line alone
        XCTAssertNil(try Changelog.makeSeal(ks, vault, "alice", lines, [seal]))
        XCTAssertEqual(seal["id"] as? String, Changelog.sealIdOf(seal["sig_pq"] as! String))
        XCTAssertEqual(seal["id"] as? String, String(ac.sha256(unb64(seal["sig_pq"])).hex.prefix(16)))
        let more = lines + [try lineBy(ks, "alice", 3)]
        let second = try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", more, [seal]))
        XCTAssertEqual(coverIds(second), [more[3]["id"] as! String])
        let listed = covers(seal).map { "[\"\($0[0] as! String)\",\"\($0[1] as! String)\"]" }.joined(separator: ",")
        XCTAssertEqual(String(decoding: Changelog.sealMessage(vault, seal), as: UTF8.self),
                       "[\"SecretSpace4 change seal\",\"\(vault)\",\"alice\",\"\(seal["at"] as! String)\",[\(listed)]]")
    }

    func testASealListsOnlyTheAuthorsOwnGenuineLines() throws {
        let ks = ks("alice")
        let mine = try lineBy(ks, "alice", 1)
        let theirs = try lineBy(self.ks("bob"), "bob", 2)
        let forged = try lineBy(self.ks("bob"), "alice", 3)          // bob, who holds the vault key too, under alice's name
        let seal = try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", [mine, theirs, forged]))
        XCTAssertEqual(coverIds(seal), [mine["id"] as! String])
        XCTAssertNil(try Changelog.makeSeal(ks, vault, "alice", [theirs, forged]))
    }

    func testASealForgedUnderThisNameDoesNotStopTheRealOne() throws {
        let ks = ks("alice")
        let lines = try (0..<2).map { try lineBy(ks, "alice", $0) }
        let bobs = try XCTUnwrap(try Changelog.makeSeal(self.ks("bob"), vault, "bob", [try lineBy(self.ks("bob"), "bob", 9)]))
        let fake = with(bobs, ("by", "alice"), ("covers", pairs(lines)))
        assertPy(PyList(try Changelog.unsealed(ks, vault, "alice", lines, [fake])), PyList(lines.map { Changelog.clean($0) }))
        XCTAssertNotNil(try Changelog.makeSeal(ks, vault, "alice", lines, [fake]))
    }

    func testALineChangedAfterSealingIsNotPqChecked() throws {
        let ks = ks("alice")
        let line = try lineBy(ks, "alice", 1)
        let seal = try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", [line]))
        let changed = try lineBy(ks, "alice", 1, nil, ("title", "Another title"))      // re-signed even
        XCTAssertEqual(line["id"] as? String, changed["id"] as? String)
        XCTAssertEqual(Changelog.check(changed, vault, try ac.signingKeyOf(ks)), Changelog.OK)
        XCTAssertFalse(Changelog.pqChecked(changed, [seal], vault, try key("alice")))
        XCTAssertEqual(Changelog.sealProblems([changed], [seal], vault) { try? self.key($0) },
                       [Changelog.SealProblem(seal["id"] as! String, "alice", "line changed")])
        XCTAssertEqual(Changelog.sealProblems([line], [seal], vault) { try? self.key($0) }, [])
    }

    func testASealByAnotherAuthorNeverChecksALine() throws {
        let line = try lineBy(ks("alice"), "alice", 1)
        // bob seals alice's line (a valid seal of his, over the right hash)
        var seal = try signedSeal(ks("bob"), "bob", [line])
        XCTAssertTrue(Changelog.sealValid(seal, vault, try key("bob")))
        for who in ["alice", "bob"] { XCTAssertFalse(Changelog.pqChecked(line, [seal], vault, try key(who)), who) }
        // ... nor does one that says "alice" but is signed by bob
        seal = try signedSeal(ks("bob"), "alice", [line])
        XCTAssertFalse(Changelog.pqChecked(line, [seal], vault, try key("alice")))
    }

    func testABadSealIsIgnoredAndNotedAndNeverMakesALineBad() throws {
        let ks = ks("alice")
        let line = try lineBy(ks, "alice", 1)
        let seal = try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", [line]))
        var raw = [UInt8](unb64(seal["sig_pq"]))
        raw[50] ^= 1
        let sig = ac.b64(Data(raw))
        let broken = with(seal, ("id", Changelog.sealIdOf(sig)), ("sig_pq", sig))
        XCTAssertFalse(Changelog.pqChecked(line, [broken], vault, try key("alice")))
        XCTAssertEqual(Changelog.check(line, vault, try ac.signingKeyOf(ks)), Changelog.OK)
        XCTAssertEqual(Changelog.sealProblems([line], [broken], vault) { try? self.key($0) },
                       [Changelog.SealProblem(broken["id"] as! String, "alice", "signature")])
        // no key for the author: not judged, not noted
        XCTAssertEqual(Changelog.sealProblems([line], [broken], vault) { _ in nil }, [])
        // a good seal beside the broken one still checks the line
        XCTAssertTrue(Changelog.pqChecked(line, [broken, seal], vault, try key("alice")))
    }

    /// Before iOS 26 (no ML-DSA): no seal checks a line, none is noted as bad, the line's own signature still decides.
    func testBeforeIos26NoSealMarksALineOrIsHeldAgainstIt() throws {
        let ks = ks("alice")
        let line = try lineBy(ks, "alice", 1)
        let seal = try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", [line]))
        let sig = ac.b64(Data([UInt8](repeating: 7, count: 3309)))
        let broken = with(seal, ("id", Changelog.sealIdOf(sig)), ("sig_pq", sig))
        let k = try key("alice")
        XCTAssertTrue(Changelog.pqChecked(line, [seal], vault, k))
        XCTAssertEqual(Changelog.sealProblems([line], [broken], vault) { _ in k }.count, 1)
        ac.pqHiddenForTests = true
        defer { ac.pqHiddenForTests = false }
        XCTAssertFalse(Changelog.sealValid(seal, vault, k))
        XCTAssertFalse(Changelog.pqChecked(line, [seal], vault, k))
        XCTAssertEqual(Changelog.sealProblems([line], [broken], vault) { _ in k }, [])
        XCTAssertEqual(Changelog.check(line, vault, try ac.signingKeyOf(ks)), Changelog.OK)
    }

    // ===================================================================== B. merging
    private func fakeSeal(_ n: Int, _ lines: [String], by: String = "alice", at: String? = nil) -> Obj {
        let sig = ac.b64(Data([UInt8((n >> 24) & 0xFF), UInt8((n >> 16) & 0xFF), UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)]))
        return Obj([("id", Changelog.sealIdOf(sig)), ("by", by), ("at", at ?? "2026-12-05T\(pad(n, 8))"),
                    ("covers", PyList(lines.map { PyList([$0, zeros64]) as Any? })), ("sig_pq", sig)])
    }

    private func logOf(_ ids: String...) -> [Obj] { ids.map { Obj([("id", $0), ("at", "t"), ("by", "alice"), ("action", "added")]) } }

    func testMergeUnitesByIdAndIsTheSameEitherWay() {
        let log = logOf("a", "b", "c")
        let (one, two, three) = (fakeSeal(1, ["a"]), fakeSeal(2, ["b"]), fakeSeal(3, ["c"]))
        let merged = Changelog.mergeSeals([one, two], [two, three], log: log)
        XCTAssertEqual(ids(merged), ids([one, two, three]))
        assertPy(PyList(merged), PyList(Changelog.mergeSeals([two, three], [one, two], log: log)))
        // junk is dropped; an exact duplicate is one seal
        let junk: [Any?] = [nil, "x", Obj([("id", "zz")]), with(one, ("covers", PyList([PyList(["a", "short"])]))),
                            with(one, ("sig_pq", "")), with(one, ("covers", PyList())),
                            with(one, ("id", String(repeating: "0", count: 16))), with(one, ("sig_pq", two["sig_pq"]))]
        assertPy(PyList(Changelog.mergeSeals([one as Any?] + junk, [one.copy()], log: log)), PyList([one]))
        assertPy(PyList(Changelog.sealsOf(Obj([("change_seals", PyList(junk + [one]))]))), PyList([one]))
    }

    func testASealWhoseIdIsNotTheHashOfItsSignatureIsDropped() {
        let log = logOf("a")
        let one = fakeSeal(1, ["a"])
        assertPy(PyList(Changelog.mergeSeals([one], log: log)), PyList([one]))
        for bad in [with(one, ("id", String((one["id"] as! String).reversed()))),
                    with(one, ("id", String(repeating: "0", count: 16))),
                    with(one, ("sig_pq", fakeSeal(2, ["a"])["sig_pq"]))] {
            XCTAssertEqual(Changelog.mergeSeals([bad], log: log).count, 0)
            XCTAssertEqual(Changelog.sealsOf(Obj([("change_seals", PyList([bad]))])).count, 0)
        }
    }

    func testSealIdsReadBase64AsPythonsStrictDecoderDoes() {
        for text in ["QQ", "QQ=", "QQ===", "QUJD=", "QUJD==", "QUI", "Q", "Q===", "QUJD\n", "QU JD", "=", "QQ==QQ==",
                     "not base64 !", "====", "AB=C", "QQ\u{E9}="] {
            XCTAssertNil(Changelog.sealIdOf(text), text)
        }
        // as Python 3.13 decodes them (checked there), the non-zero leftover bits of "QR==" included
        for (text, raw) in [("QQ==", "A"), ("QUJD", "ABC"), ("QUI=", "AB"), ("QR==", "A"), ("", "")] {
            XCTAssertEqual(Changelog.sealIdOf(text), String(ac.sha256(Data(raw.utf8)).hex.prefix(16)), text)
        }
    }

    func testAJunkSealWithAGenuineSealsIdNeverDisplacesIt() throws {
        let ks = ks("alice")
        let lines = try (0..<2).map { try lineBy(ks, "alice", $0) }
        let genuine = try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", lines))
        let mldsa = try key("alice")
        // another signature under the genuine id: not its hash, dropped
        let forgedId = with(try signedSeal(self.ks("bob"), "alice", lines), ("id", genuine["id"]))
        // the genuine signature (so the genuine id) copied onto changed content
        // -- sorting first in every order a tie-break could use -- kept beside
        // it, never instead of it, and checking nothing
        let copied = with(genuine, ("at", "0000"), ("covers", PyList([PyList([lines[0]["id"], zeros64])])))
        XCTAssertEqual(genuine["id"] as? String, copied["id"] as? String)
        for junk in [forgedId, copied] {
            for merged in [Changelog.mergeSeals([junk], [genuine], log: lines),
                           Changelog.mergeSeals([genuine], [junk], log: lines),
                           Changelog.mergeSeals([genuine, junk], log: lines),
                           Changelog.mergeSeals([junk, genuine], log: lines)] {
                XCTAssertTrue(merged.contains { Py.eq($0, genuine) })
                XCTAssertTrue(lines.allSatisfy { Changelog.pqChecked($0, merged, vault, mldsa) })
            }
        }
        assertPy(PyList(Changelog.mergeSeals([forgedId], [genuine], log: lines)), PyList([genuine]))
        assertPy(PyList(Changelog.mergeSeals([copied], [genuine], log: lines)), PyList([copied, genuine]))
        assertPy(PyList(Changelog.mergeSeals([genuine], [copied], log: lines)), PyList([copied, genuine]))
        XCTAssertFalse(Changelog.sealValid(copied, vault, mldsa))
    }

    func testMergeKeepsASealWhileOneOfItsLinesIsInTheLog() {
        let log = logOf("b", "c")
        let gone = fakeSeal(1, ["a"])
        let half = fakeSeal(2, ["a", "b"])
        let live = fakeSeal(3, ["c"])
        XCTAssertEqual(ids(Changelog.mergeSeals([gone, half, live], log: log)), ids([half, live]))
        XCTAssertEqual(Changelog.mergeSeals([gone, half, live], log: []).count, 0)
    }

    func testMergeKeepsAtMost200Newest() {
        let log = (0..<250).map { Obj([("id", "l\($0)"), ("at", "t"), ("by", "alice"), ("action", "added")]) }
        let seals = (0..<250).map { fakeSeal($0, ["l\($0)"]) }
        let merged = Changelog.mergeSeals(Array(seals.reversed()), log: log)
        XCTAssertEqual(Changelog.SEALS_LIMIT, 200)
        XCTAssertEqual(merged.count, 200)
        XCTAssertEqual(ids(merged), ids(Array(seals.dropFirst(50))))
    }

    func testAThousandLineLogWithSealsStaysBounded() throws {
        let ks = ks("alice")
        var lines: [Obj] = []
        var seals: [Obj] = []
        for batch in 0..<150 {                                            // 1500 lines, 10 per sync
            let new = try (0..<10).map { try lineBy(ks, "alice", batch * 10 + $0) }
            seals.append(try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", new)))
            lines = Changelog.merge(lines, new)
            seals = Changelog.mergeSeals(seals, log: lines)
        }
        XCTAssertEqual(lines.count, Changelog.CHANGES_LIMIT)
        XCTAssertEqual(seals.count, 100)                                  // only those of live lines
        let size = Py.dumps(Obj([("changes", PyList(lines)), ("change_seals", PyList(seals))])).utf8.count
        XCTAssertTrue(Py.dumps(PyList(seals)).utf8.count < 600_000 && size < 1_000_000)
        XCTAssertTrue(Changelog.pqChecked(lines[0], seals, vault, try key("alice")))
        // the worst case, a seal per line: the cap holds it under 1 MB
        let oneEach = try lines.suffix(300).map { try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", [$0])) }
        let capped = Changelog.mergeSeals(seals, oneEach, log: lines)
        XCTAssertTrue(capped.count == 200 && Py.dumps(PyList(capped)).utf8.count < 1_000_000)
    }

    // ===================================================================== C. an older app keeps the seals
    func testAnAppFromBefore04PassesTheSealsOn() throws {
        let ks = ks("alice")
        let lines = try (0..<2).map { try lineBy(ks, "alice", $0) }
        let seal = try XCTUnwrap(try Changelog.makeSeal(ks, vault, "alice", lines))
        let entry = Obj([("id", "e1"), ("site", "Router"), ("username", ""), ("password", "p"),
                         ("updated_at", "2026-12-01T00:00:00+00:00")])
        let sealed = Obj([("accounts", PyList([entry])), ("changes", PyList(lines)), ("change_seals", PyList([seal]))])
        let plain = Obj([("accounts", PyList([entry])), ("changes", PyList(lines))])
        let known = Merge.KNOWN_VAULT_KEYS
        var out: Obj? = nil
        do {
            Merge.KNOWN_VAULT_KEYS = known.subtracting([Changelog.SEALS_KEY])   // the old app's view: a key it does not know
            defer { Merge.KNOWN_VAULT_KEYS = known }
            for (base, local, remote) in [(plain as Obj?, plain, sealed), (sealed, sealed, plain), (nil, plain, sealed)] {
                let result = Merge.mergeVaults(base.map { Py.deepCopyObj($0) }, Py.deepCopyObj(local), Py.deepCopyObj(remote))
                out = try Entries.validateVault(Merge.mergedVault(Py.deepCopyObj(local), Merge.resolve(result), result.extra))
                assertPy(out?[Changelog.SEALS_KEY], PyList([seal]))
            }
        }
        XCTAssertTrue(Merge.KNOWN_VAULT_KEYS.contains(Changelog.SEALS_KEY))
        // ... and this version still checks the lines by it
        let k = try key("alice")
        XCTAssertTrue(lines.allSatisfy { Changelog.pqChecked($0, Changelog.sealsOf(out), vault, k) })
    }

    // ===================================================================== F. the vectors every port is held to
    func testTheChangeSealVectors() throws {
        let group = Vectors.crypto["pq_change_seals"] as! Obj
        let vaultHex = group["vault_hex"] as! String
        var authors: [String: [String: Data]] = [:]
        for (name, keys) in group["authors"] as! Obj {
            var found: [String: Data] = [:]
            for (k, v) in keys as! Obj { found[k] = unb64(v) }
            authors[name] = found
        }
        let lines = (group["lines"] as! PyList).items.map { $0 as! Obj }
        for line in lines {
            let by = line["by"] as! String
            XCTAssertEqual(Changelog.check(line, vaultHex, authors[by]!["signing_key"]), Changelog.OK)
            XCTAssertEqual(line["hash"] as? String, Changelog.lineHash(vaultHex, line))
        }
        let cases = (group["seals"] as! PyList).items.map { $0 as! Obj }
        XCTAssertGreaterThanOrEqual(cases.filter { $0["sig_valid"] as? Bool == true }.count, 3)
        XCTAssertGreaterThanOrEqual(cases.filter { $0["sig_valid"] as? Bool == false }.count, 3)
        XCTAssertGreaterThanOrEqual(cases.filter { $0["id_valid"] as? Bool == false }.count, 2)
        for c in cases {
            let why = c["why"] as! String
            let seal = c["seal"] as! Obj
            let by = seal["by"] as! String
            let idValid = c["id_valid"] as! Bool
            XCTAssertEqual(idValid, seal["id"] as? String == String(ac.sha256(unb64(seal["sig_pq"])).hex.prefix(16)), why)
            XCTAssertEqual(idValid, !Changelog.sealsOf(Obj([("change_seals", PyList([seal]))])).isEmpty, why)
            XCTAssertEqual(c["message"] as? String, ac.b64(Changelog.sealMessage(vaultHex, seal)), why)
            XCTAssertEqual(c["sig_valid"] as? Bool, Changelog.sealValid(seal, vaultHex, authors[by]!["mldsa_public"]), why)
            let checked = lines.filter {
                Changelog.pqChecked($0, [seal], vaultHex, authors[$0["by"] as! String]!["mldsa_public"])
            }.map { $0["id"] as! String }
            assertPy(PyList(checked), c["checks"], why)
        }
    }

    // ===================================================================== D. sync, against the real server, with PCs
    /// An account made on a PC (that PC stays in the lab), signed in on a fresh phone.
    private func phone(_ who: String) throws -> OpenAccount { try signIn(who, Lab.pc("new_account", ["who": who])) }

    /// The account a PC made (`made`: new_account's reply), signed in on a fresh phone.
    private func signIn(_ who: String, _ made: Obj) throws -> OpenAccount {
        let store = AccountStore(tempDir("pq2b-\(who)"), secrets: cheap)
        let signed = try AccountSync.signIn(store, Lab.url, Lab.ca, who, made["password"] as! String,
                                            made["secret_key_text"] as? String)
        let open = OpenAccount(signed.account)
        open.load()
        return open
    }

    /// 5.0 has no switch: post-quantum is always ready.
    private func pqOn(_ open: OpenAccount, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertTrue(open.account.pqReady, "post-quantum protection is ready", file: file, line: line)
    }

    /// `work` with the PCs making no seals (as an app before 4.17 left its lines); sealing again afterwards.
    @discardableResult
    private func withoutPcSeals<T>(_ work: () throws -> T) rethrows -> T {
        Lab.pc("sealing", ["on": false])
        defer { Lab.pc("sealing", ["on": true]) }
        return try work()
    }

    /// This phone forgets `who`'s PQ keys (as one that met them before they had any), keeping the rest.
    private func forgetPqKeys(_ open: OpenAccount, _ who: String) throws {
        let seen = open.account.contact(who)!
        try open.account.rememberContact(who, seen.publicKey, seen.signingKey, seen.verified)
    }

    /// A vault of `open`'s with one entry, on the server, shared with `with` as editors.
    private func team(_ open: OpenAccount, _ with: String...) throws -> String {
        let team = try open.createVault("Team")
        try open.add(team, "Router", "me", "r0uter")
        try Lab.sync(open)
        for who in with { try open.share(team, try open.lookUp(who), AccountStore.ROLE_EDITOR) }
        return team
    }

    private func sealsIn(_ open: OpenAccount, _ vaultId: String) throws -> [Obj] {
        Changelog.sealsOf(try open.account.vaultFile(vaultId).load())
    }

    private func serverSeals(_ open: OpenAccount, _ vaultId: String) throws -> [Obj] {
        let session = try AccountSync.loggedIn(open.account)
        defer { session.logout() }
        return Changelog.sealsOf(try open.account.vaultFile(vaultId).decrypt(try session.getVault(vaultId).blob!))
    }

    /// The PC's own sync of one vault, without the vault list (account_sync.AccountSync as the PC's sync_vault).
    private func syncVault(_ open: OpenAccount, _ vaultId: String) throws {
        let session = try VaultSync(open.account, nil, vaultId)
        defer { session.close() }
        let local = try session.file.load()
        let result = try session.prepare(local)
        if !session.hasWork() { return }
        XCTAssertTrue(result.conflicts.isEmpty)
        try session.commit(local)
        open.load()
    }

    /// Activity's rows as "author pq".
    private func marks(_ open: OpenAccount, _ vaultId: String) throws -> [String] {
        try open.activity(vaultId).map { "\($0.by) \($0.pq)" }
    }

    /// What a PC sees in its vault after a sync, with the PC's changelog code.
    private struct PcView {
        let seals: [Obj]
        let valid: [Bool]
        let rows: [String]          // "author state pq"
        let problems: [String]      // "author why"

        init(_ reply: Obj) {
            seals = ((reply["seals"] as? PyList)?.items ?? []).map { $0 as! Obj }
            valid = ((reply["valid"] as? PyList)?.items ?? []).map { $0 as! Bool }
            rows = ((reply["rows"] as? PyList)?.items ?? []).map { r in
                let r = (r as! PyList).items
                return "\(r[0] as! String) \(r[1] as! String) \(r[2] as! Bool)"
            }
            problems = ((reply["problems"] as? PyList)?.items ?? []).map { p in
                let p = (p as! PyList).items
                return "\(p[1] as! String) \(p[2] as! String)"
            }
        }
    }

    private func pcSees(_ who: String, _ name: String = "Team") -> PcView { PcView(Lab.pc("seals", ["who": who, "name": name])) }

    func testOneSealPerSyncHoweverManySavesAndThePcChecksIt() throws {
        try Lab.need()
        let a = try phone("s2b1")
        try pqOn(a)
        let team = try a.createVault("Team")
        for site in ["Router", "Mail", "Bank"] { try a.add(team, site, "me", "pw-\(site)") }
        try Lab.sync(a)
        let seals = try sealsIn(a, team)
        XCTAssertEqual(seals.count, 1)
        let seal = seals[0]
        XCTAssertEqual(seal["by"] as? String, "s2b1")
        XCTAssertEqual(covers(seal).count, 3)
        assertPy(PyList(try serverSeals(a, team)), PyList([seal]))
        XCTAssertTrue(try a.activity(team).allSatisfy { $0.pq == OpenAccount.PQ_SEALED && $0.state == Changelog.OK })
        try Lab.sync(a)                                                   // nothing new: none
        assertPy(PyList(try sealsIn(a, team)), PyList([seal]))
        try a.add(team, "VPN", "me", "vpn")
        try Lab.sync(a)
        let both = try sealsIn(a, team)
        XCTAssertEqual(both.count, 2)
        assertPy(both[0], seal)
        XCTAssertEqual(covers(both[1]).count, 1)
        assertPy(PyList(try serverSeals(a, team)), PyList(both))
        // the account's PC takes them, and its own changelog code checks every line by them
        let onPc = pcSees("s2b1")
        assertPy(PyList(onPc.seals), PyList(both))
        XCTAssertEqual(onPc.valid, [true, true])
        XCTAssertEqual(onPc.rows, Array(repeating: "s2b1 ok true", count: 4))
        XCTAssertEqual(onPc.problems, [])
    }

    /// Lines from before 5.0 (made by an app before 4.17: no seals) get their seal at this phone's next sync.
    func testLinesFromBefore50AreSealedAtTheNextSync() throws {
        try Lab.need()
        let made = Lab.pc("new_account", ["who": "s2b2"])
        withoutPcSeals { Lab.pc("make_vault", ["who": "s2b2", "name": "Team", "site": "Router", "password": "r0uter"]) }
        let a = try signIn("s2b2", made)                                  // signing in fetches, and seals nothing
        let team = a.vaults().first { $0.name == "Team" }!.id
        XCTAssertFalse(try a.account.vaultFile(team).load().contains(Changelog.SEALS_KEY))
        XCTAssertEqual(try a.activity(team).map { $0.pq }, [OpenAccount.PQ_NOT_SEALED])
        // the lines written before get their seal at the next sync, even with nothing else to sync
        try Lab.sync(a)
        let seals = try sealsIn(a, team)
        XCTAssertEqual(seals.count, 1)
        XCTAssertEqual(covers(seals[0]).count, 1)
        assertPy(PyList(try serverSeals(a, team)), PyList(seals))
        XCTAssertEqual(try a.activity(team).map { $0.pq }, [OpenAccount.PQ_SEALED])
    }

    /// Before iOS 26 this iPhone never seals and never marks; on iOS 26 the next sync seals what was left.
    func testBeforeIos26ThisIphoneNeverSealsNorMarks() throws {
        try Lab.need()
        let a = try phone("s2b8")
        try pqOn(a)
        let team = try a.createVault("Team")
        try a.add(team, "Router", "me", "r0uter")
        try Lab.sync(a)
        XCTAssertEqual(try sealsIn(a, team).count, 1)
        do {
            ac.pqHiddenForTests = true
            defer { ac.pqHiddenForTests = false }
            XCTAssertFalse(a.account.pqReady)
            try a.add(team, "Mail", "me", "m4il")
            try syncVault(a, team)
            XCTAssertEqual(try sealsIn(a, team).count, 1)
            XCTAssertEqual(try serverSeals(a, team).count, 1)
            XCTAssertEqual(try marks(a, team), ["s2b8 classic", "s2b8 classic"])      // no ML-DSA key checked
            XCTAssertEqual(try a.ignoredSeals(team), [])
            XCTAssertEqual(a.sealedWithoutKeys(team), [])
        }
        try syncVault(a, team)
        let seals = try sealsIn(a, team)
        XCTAssertEqual(seals.count, 2)
        XCTAssertEqual(covers(seals[1]).count, 1)
        XCTAssertEqual(try marks(a, team), ["s2b8 sealed", "s2b8 sealed"])
    }

    func testAReaderNeverSeals() throws {
        try Lab.need()
        let made = Lab.pc("new_account", ["who": "s2b3"])
        let a = try withoutPcSeals { () throws -> OpenAccount in          // lines from before the seals
            Lab.pc("make_vault", ["who": "s2b3", "name": "Team", "site": "Router", "password": "r0uter"])
            let phone = try signIn("s2b3", made)
            // something to take from the server (the account's PC adds an entry), so the reader's sync does commit
            Lab.pc("add", ["who": "s2b3", "name": "Team", "site": "Mail", "password": "m4il"])
            return phone
        }
        let team = a.vaults().first { $0.name == "Team" }!.id
        try pqOn(a)
        try a.account.markVault(team, ("role", .string(AccountStore.ROLE_READER)))
        XCTAssertFalse(try a.account.vaultFile(team).canWrite)
        try syncVault(a, team)
        XCTAssertEqual(Changelog.linesOf(try a.account.vaultFile(team).load()).count, 2)
        XCTAssertEqual(try sealsIn(a, team).count, 0)
        try a.account.markVault(team, ("role", .string(AccountStore.ROLE_OWNER)))
        try syncVault(a, team)
        XCTAssertEqual(try sealsIn(a, team).count, 1)
    }

    /// The phone and the account's PC each seal their own lines in one vault; each checks the other's seal.
    func testAPhoneAndAPcOfOneAccountCheckEachOthersSeals() throws {
        try Lab.need()
        let a = try phone("s2b7")
        try pqOn(a)
        let team = try a.createVault("Team")
        try a.add(team, "Router", "me", "r0uter")
        try Lab.sync(a)
        let mine = try sealsIn(a, team)
        XCTAssertEqual(mine.count, 1)
        Lab.pc("pq_on", ["who": "s2b7"])
        Lab.pc("sync", ["who": "s2b7"])
        Lab.pc("add", ["who": "s2b7", "name": "Team", "site": "Mail", "password": "m4il"])
        let onPc = pcSees("s2b7")
        XCTAssertEqual(onPc.seals.count, 2)
        assertPy(onPc.seals.first, mine[0])
        XCTAssertEqual(onPc.valid, [true, true])
        XCTAssertEqual(onPc.rows, Array(repeating: "s2b7 ok true", count: 2))
        try Lab.sync(a)
        let seals = try sealsIn(a, team)
        XCTAssertEqual(seals.count, 2)
        assertPy(seals[0], mine[0])
        assertPy(seals[1], onPc.seals[1])
        let log = Changelog.linesOf(try a.account.vaultFile(team).load())
        XCTAssertEqual(coverIds(seals[1]), [log[1]["id"] as! String])     // the PC sealed only its new line
        XCTAssertTrue(Changelog.sealValid(seals[1], team, try ac.mldsaPublicOf(a.account.keyset)))
        XCTAssertEqual(try marks(a, team), ["s2b7 sealed", "s2b7 sealed"])
        XCTAssertEqual(try a.ignoredSeals(team), [])
    }

    /// The phone seals at every sync; a member's PC, which took the vault with the phone account's PQ keys, checks it.
    func testAMembersPcSeesThePhonesSealsAndThePhoneSeesItsLines() throws {
        try Lab.need()
        let a = try phone("s2a4")
        Lab.pc("new_account", ["who": "s2b4"])
        let team = try team(a, "s2b4")
        Lab.pc("sync", ["who": "s2b4"])                                   // bob's PC takes the vault and alice's PQ keys
        try pqOn(a)
        try a.add(team, "Mail", "me", "m4il")
        try Lab.sync(a)
        XCTAssertEqual(try sealsIn(a, team).count, 2)                     // one per sync
        XCTAssertEqual(try marks(a, team), ["s2a4 sealed", "s2a4 sealed"])
        // alice's PC: her own key, nothing to look up
        XCTAssertEqual(pcSees("s2a4").rows, Array(repeating: "s2a4 ok true", count: 2))
        // bob's PC holds her checked PQ keys (taken with the vault): marked
        let bobs = pcSees("s2b4")
        XCTAssertEqual(bobs.rows, Array(repeating: "s2a4 ok true", count: 2))
        XCTAssertEqual(bobs.valid, [true, true])
        // bob writes a line on his PC: 5.0 seals his batch too
        Lab.pc("add", ["who": "s2b4", "name": "Team", "site": "Bank", "password": "b4nk"])
        try Lab.sync(a)
        XCTAssertEqual(try sealsIn(a, team).map { $0["by"] as! String }, ["s2a4", "s2a4", "s2b4"])
        XCTAssertEqual(try marks(a, team), ["s2b4 sealed", "s2a4 sealed", "s2a4 sealed"])
    }

    /// The other way: a PC seals; a phone without the PC account's PQ keys shows "classic" until Check signatures.
    func testAPhoneMemberSeesAPcsSealsAfterCheckSignatures() throws {
        try Lab.need()
        Lab.pc("new_account", ["who": "s2a5"])
        let b = try phone("s2b5")
        Lab.pc("make_vault", ["who": "s2a5", "name": "Team", "site": "Router", "password": "r0uter"])
        Lab.pc("share", ["who": "s2a5", "name": "Team", "to": "s2b5", "role": AccountStore.ROLE_EDITOR])
        try Lab.sync(b)                                                   // the phone meets alice with her PQ keys
        let team = b.vaults().first { $0.name == "Team" }!.id
        XCTAssertNotNil(b.account.contact("s2a5")!.mldsaPublic)
        try forgetPqKeys(b, "s2a5")                                       // a phone without them
        Lab.pc("add", ["who": "s2a5", "name": "Team", "site": "Mail", "password": "m4il"])
        try Lab.sync(b)
        XCTAssertEqual(try sealsIn(b, team).map { $0["by"] as! String }, ["s2a5", "s2a5"])   // one per sync of alice's PC
        XCTAssertEqual(try b.activity(team).map { "\($0.state) \($0.pq)" }, ["ok classic", "ok classic"])
        XCTAssertEqual(b.sealedWithoutKeys(team), ["s2a5"])
        try b.fetchKeys(b.sealedWithoutKeys(team))                        // Activity -> Check signatures
        XCTAssertNotNil(b.account.contact("s2a5")!.mldsaPublic)
        XCTAssertEqual(try b.activity(team).map { "\($0.state) \($0.pq)" }, ["ok sealed", "ok sealed"])
        XCTAssertEqual(b.sealedWithoutKeys(team), [])
        XCTAssertEqual(try b.ignoredSeals(team), [])
        // the phone seals its own line in the same vault; alice's PC checks it with the phone account's PQ keys
        try pqOn(b)
        try b.add(team, "Bank", "me", "b4nk")
        try Lab.sync(b)
        XCTAssertEqual(try sealsIn(b, team).map { $0["by"] as! String }, ["s2a5", "s2a5", "s2b5"])
        XCTAssertEqual(try marks(b, team), ["s2b5 sealed", "s2a5 sealed", "s2a5 sealed"])
        XCTAssertEqual(Lab.pc("note_pq_keys", ["who": "s2a5", "contact": "s2b5"])["mldsa"] as? Bool, true)
        let onPc = pcSees("s2a5")
        XCTAssertEqual(onPc.valid, [true, true, true])
        XCTAssertEqual(onPc.rows, ["s2a5 ok true", "s2a5 ok true", "s2b5 ok true"])
    }

    /// A member forges a seal under the owner's name: ignored and noted, on the owner's phone and PC alike.
    func testATamperedSealFromTheServerIsIgnoredAndNoted() throws {
        try Lab.need()
        let a = try phone("s2a6")
        let b = try phone("s2b6")
        let team = try team(a, "s2b6")
        try pqOn(a)
        try Lab.sync(a)
        try Lab.sync(b)
        let file = try b.account.vaultFile(team)
        let data = try file.load()
        let found = Changelog.sealsOf(data)
        XCTAssertEqual(found.count, 1)
        let seal = found[0]
        // under alice's name, but signed by bob, over her line
        let forged = Obj([("by", "s2a6"), ("at", seal["at"]), ("covers", seal["covers"])])
        let sig = try ac.signPq(b.account.keyset, Changelog.sealMessage(team, forged))
        data[Changelog.SEALS_KEY] = PyList([seal, Obj([("id", Changelog.sealIdOf(sig)), ("by", "s2a6"), ("at", seal["at"]),
                                                       ("covers", seal["covers"]), ("sig_pq", sig)])])
        try file.save(data)
        let session = try AccountSync.loggedIn(b.account)
        do {
            defer { session.logout() }
            _ = try session.putVault(team, try file.encryptForServer(data), try session.getVault(team).revision)
        }
        try Lab.sync(a)
        XCTAssertEqual(try a.activity(team).map { "\($0.state) \($0.pq)" }, ["ok sealed"])        // her own seal too
        XCTAssertEqual(try a.ignoredSeals(team).map { "\($0.by) \($0.why)" }, ["s2a6 signature"])
        XCTAssertEqual(try sealsIn(a, team).count, 2)
        let onPc = pcSees("s2a6")
        XCTAssertEqual(onPc.rows, ["s2a6 ok true"])
        XCTAssertEqual(onPc.problems, ["s2a6 signature"])
        XCTAssertEqual(onPc.valid.count, 2)
        XCTAssertNotEqual(onPc.valid.first, onPc.valid.last)
    }
}

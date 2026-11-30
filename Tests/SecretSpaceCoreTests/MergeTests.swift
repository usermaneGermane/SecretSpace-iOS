import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// The merge, entry history, change log and moves against the PC's own
/// output (tools/make_merge_vectors.py), with the same counters in place of
/// the clock and fresh ids, so every value must match exactly.
final class MergeTests: XCTestCase {
    private var v: Obj { Vectors.merge }
    private var ids = 0
    private var stamps = 0
    private var lines: UInt64 = 0
    private var saved: (() -> String, () -> String, () -> String, () -> String)!

    private func reset() { ids = 0; stamps = 0; lines = 0 }

    override func setUp() {
        saved = (Entries.newId, Entries.utcNow, Entries.historyNow, Changelog.lineId)
        reset()
        let utc = v["utc_now"] as! String
        Entries.newId = { [unowned self] in ids += 1; return String(format: "%032x", ids) }
        Entries.utcNow = { utc }
        Entries.historyNow = { [unowned self] in stamps += 1; return String(format: "2026-01-02T03:04:05.%06dZ", stamps) }
        Changelog.lineId = { [unowned self] in lines += 1; return String(format: "%016llx", lines) }
    }

    override func tearDown() {
        (Entries.newId, Entries.utcNow, Entries.historyNow, Changelog.lineId) = saved
    }

    private func obj(_ x: Any?) -> Obj { x as! Obj }
    private func list(_ key: String) -> [Obj] { (v[key] as! PyList).objs }
    private func copy(_ x: Any?) -> Obj? { Py.deepCopy(x) as? Obj }
    private var keyset: Keyset {
        Dictionary(uniqueKeysWithValues: obj(v["keyset"]).map { ($0.key, $0.value as! String) })
    }

    /// Ed25519 signatures are the PC's byte for byte off Apple platforms;
    /// CryptoKit adds randomness, so there only the rest is compared.
    private func comparable(_ x: Any?) -> Any? {
        #if canImport(CryptoKit)
        let c = Py.deepCopy(x)
        func strip(_ y: Any?) {
            if let o = y as? Obj { if o.contains("sig") { o["sig"] = "" }; for (_, w) in o { strip(w) } }
            if let l = y as? PyList { for w in l { strip(w) } }
        }
        strip(c)
        return c
        #else
        return x
        #endif
    }

    func testVaultsAreTidiedAsOnThePc() throws {
        for c in list("validate") {
            reset()
            assertPy(try Entries.validateVault(copy(c["in"])), c["out"])
        }
        for c in list("validate_errors") {
            let e = assertThrows(ValueError.self) { try Entries.validateVault(Py.deepCopy(c["in"])) }
            XCTAssertEqual(e?.message, c["error"] as? String)
        }
    }

    func testEveryMergeComesOutAsOnThePc() throws {
        let merges = list("merges")
        XCTAssertGreaterThan(merges.count, 160)
        for c in merges {
            let name = c["name"] as! String
            reset()
            let result = Merge.mergeVaults(copy(c["base"]), copy(c["local"]), copy(c["remote"]))
            assertPy(PyList(result.accounts.map { $0 as Any? }), c["accounts"], name)
            assertPy(PyList(result.conflicts.map { PyList([$0.id, $0.kind]) as Any? }), c["conflicts"], name)
            assertPy(result.statsObj, c["stats"], name)
            assertPy(result.extra, c["extra"], name)
            XCTAssertEqual(result.summary(), c["summary"] as? String, name)
            XCTAssertEqual(result.needsPush, c["needs_push"] as? Bool, name)
            XCTAssertEqual(result.changed, c["changed"] as? Bool, name)
            for (choice, expected) in obj(c["resolved"]) {
                reset()
                let again = Merge.mergeVaults(copy(c["base"]), copy(c["local"]), copy(c["remote"]))
                let resolved = Merge.resolve(again, Dictionary(uniqueKeysWithValues: again.conflicts.map { ($0.id, choice) }))
                assertPy(Merge.mergedVault(copy(c["local"]), resolved, again.extra), expected, "\(name) / \(choice)")
            }
        }
    }

    func testAnEntrysHistoryIsKeptAsOnThePc() throws {
        let h = obj(v["history"])
        let e = copy(h["in"])!
        let steps = h["steps"] as! PyList
        try Entries.updateEntry(e, ["password": "one", "notes": "n1"])
        assertPy(e, steps[0])
        XCTAssertFalse(try Entries.updateEntry(e, ["password": "one", "notes": "n1"]))
        try Entries.updateEntry(e, ["url": "https://bank.example", "totp": "JBSWY3DPEHPK3PXP"])
        assertPy(e, steps[1])
        let rid = ((e["history"] as! PyList).objs.last!)["rid"] as! String
        XCTAssertEqual(rid, h["rid"] as? String)
        Entries.revertEntry(e, rid)
        assertPy(e, steps[2])
        Entries.clearHistory(e)
        assertPy(e, steps[3])
        let other = copy(h["in"])!
        try Entries.updateEntry(other, ["username": "someone"])
        Entries.mergeHistory(e, other, nil, Obj())
        assertPy(e, steps[4])
        XCTAssertEqual((assertThrows(ValueError.self) { try Entries.updateEntry(e, ["zeta": "x", "id": "y"]) })?.message,
                       "Not editable fields: ['id', 'zeta']")
    }

    func testTheChangeLogIsWrittenAsOnThePcAndSignedTheSame() throws {
        let hex = v["vault_hex"] as! String
        for c in list("changelog") {
            assertPy(PyList(Changelog.diff(copy(c["before"]), copy(c["after"])).map { $0 as Any? }), c["diff"])
            reset()
            let data = copy(c["after"])!
            XCTAssertEqual(try Changelog.record(data, copy(c["before"]), "alex", keyset, hex), c["count"] as? Int)
            assertPy(comparable(data), comparable(c["recorded"]))
            for line in Changelog.linesOf(data) {
                XCTAssertEqual(Changelog.check(line, hex, try ac.signingKeyOf(keyset)), Changelog.OK)
            }
            reset()
            let old = copy(c["after"])!
            try Changelog.record(old, copy(c["before"]), "alex", keyset, hex, ac.OLD)
            assertPy(comparable(old), comparable(c["recorded_old"]))
        }
        let m = obj(v["log_merge"])
        let all = (m["in"] as! PyList).items
        assertPy(PyList(Changelog.merge(lists: [all, Array(all.prefix(2))]).map { $0 as Any? }), m["out"])
        let check = obj(v["log_check"])
        let key = try ac.unb64(check["signing_key"] as? String, "key")
        XCTAssertEqual(Changelog.check(check["line"], hex, key), check["ok"] as? String)
        XCTAssertEqual(Changelog.check(check["line"], String(repeating: "00", count: 16), key), check["other_vault"] as? String)
        XCTAssertEqual(Changelog.check(check["line"], hex, nil), Changelog.UNKNOWN)
    }

    func testAnEntryMovesAsOnThePc() throws {
        let m = obj(v["moves"])
        let pair = (Py.deepCopy(m["in"]) as! PyList).objs
        let (src, dst) = (pair[0], pair[1])
        let copied = Entries.move(src, dst, "e", String(repeating: "ef", count: 16))!
        Entries.move(src, dst, "s", String(repeating: "ef", count: 16))
        assertPy(src, m["source"])
        assertPy(dst, m["target"])
        XCTAssertEqual(Entries.moveSum(copied), m["sum"] as? String)
        let settled = copy(src)!
        XCTAssertEqual(Entries.settle(settled) { _, id in id == copied["id"] as? String }, m["settled_count"] as? Int)
        assertPy(settled, m["settled"])
    }

    func testTheSameServerAndATrustedBaseAsOnThePc() {
        for c in list("same_server") {
            XCTAssertEqual(Servers.same(c["a"] as? String, c["b"] as? String), c["same"] as? Bool, "\(c)")
        }
        for c in list("base_matches") {
            XCTAssertEqual(Servers.baseMatches(c["base"] as? Obj, c["url"] as! String, c["revision"] as! Int),
                           c["matches"] as? Bool, "\(c)")
        }
    }

    func testJsonIsWrittenAsPythonWritesIt() {
        XCTAssertEqual(Py.dumps(PyList(["a", PyList(["b", 1]), Obj([("z", nil), ("ü", true)])])),
                       #"["a", ["b", 1], {"z": null, ""# + "\u{5C}u00fc" + #"": true}]"#)
        XCTAssertEqual(Py.dumps(Obj([("b", PyList()), ("a", 1)]), sortKeys: true, compact: true), #"{"a":1,"b":[]}"#)
        XCTAssertEqual(Py.dumps("\u{1F600} \" \\ \n \u{7f}"), "\"" + "\u{5C}ud83d\u{5C}ude00 " + #"\" \\ \n "# + "\u{5C}u007f\"")
        XCTAssertEqual(Py.str(1.0), "1.0")
        XCTAssertEqual(Py.str(1e16), "1e+16")
        XCTAssertEqual(Py.str(nil), "None")
        XCTAssertEqual(Py.str(true), "True")
    }

    func testPythonValuesBehaveAsPythons() {
        let o: Obj = ["a": 1, "b": nil]
        XCTAssertTrue(o.contains("b"))
        XCTAssertNil(o["b"])
        XCTAssertEqual(o.keys, ["a", "b"])
        o["a"] = nil                                     // None, still there
        XCTAssertEqual(o.keys, ["a", "b"])
        o.remove("a")
        XCTAssertEqual(o.keys, ["b"])
        XCTAssertFalse(Py.truthy(Obj()))
        XCTAssertFalse(Py.truthy(PyList()))
        XCTAssertFalse(Py.truthy(0))
        XCTAssertFalse(Py.truthy(""))
        XCTAssertTrue(Py.truthy(" "))
        XCTAssertTrue(Py.eq(Obj([("x", 1), ("y", 2)]), Obj([("y", 2.0), ("x", 1)])))
        XCTAssertFalse(Py.eq(true, 1))
        // keys and text by code point: "é" precomposed is not "e" + accent
        let k = Obj([("\u{e9}", 1), ("e\u{301}", 2)])
        XCTAssertEqual(k.count, 2)
        XCTAssertFalse(Py.same("\u{e9}", "e\u{301}"))
        XCTAssertEqual(Py.take("a\u{1F600}b", 2), "a\u{1F600}")
        XCTAssertEqual(Py.strip("\u{1c} x \u{3000}"), "x")
    }
}

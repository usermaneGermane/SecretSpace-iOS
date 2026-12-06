import Foundation

/// The change log inside a vault: who changed what and when, each line
/// signed by its author (the PC's changelog.py, line for line). Never a
/// value: no password, no username, no note.
public enum Changelog {
    public static let CHANGES_KEY = "changes"
    public static let CHANGES_LIMIT = 1000
    public static let BULK = 20
    public static let ADDED = "added"
    public static let EDITED = "edited"
    public static let ARCHIVED = "archived"
    public static let RESTORED = "restored"
    public static let DELETED = "deleted"
    public static let REVERTED = "reverted"
    public static let IMPORTED = "imported"
    public static let DELETED_MANY = "deleted_many"
    public static let HISTORY_CLEARED = "history_cleared"
    public static let MOVED = "moved"
    public static let OK = "ok"
    public static let BAD = "bad"
    public static let UNKNOWN = "unknown"
    static let TITLE_CHARS = 120
    static let MAX_FIELDS = 64

    /// Python's int() of what a stored line may hold, or nil when it would raise.
    static func pyInt(_ value: Any?) -> Int? {
        switch value {
        case nil: return nil
        case let b as Bool: return b ? 1 : 0
        case let i as Int: return i
        case let d as Double: return d.isFinite && abs(d) < 9.2e18 ? Int(d) : nil
        case let s as String:
            let t = Py.strip(s)
            // underscores only between digits, as Python allows them
            if t.hasPrefix("_") || t.hasSuffix("_") || t.contains("__") { return nil }
            return Int(t.replacingOccurrences(of: "_", with: ""))
        default: return nil
        }
    }

    /// The account_crypto.format_of of a stored number.
    public static func formatOf(_ number: Any?) -> Format {
        let n = pyInt(Py.truthy(number) ? number : AccountCrypto.OLD.number)
        return n == AccountCrypto.NOW.number ? AccountCrypto.NOW : AccountCrypto.OLD
    }

    /// A stored line in its one form, or nil for junk.
    public static func clean(_ raw: Any?) -> Obj? {
        guard let line = raw as? Obj, let action = line["action"] as? String, Entries.isName(action) else { return nil }
        let fields = line["fields"] as? PyList
        let count = max(0, pyInt(Py.truthy(line["count"]) ? line["count"] : 0) ?? 0)
        let kept = (fields?.items ?? []).compactMap { $0 as? String }.filter { Entries.isName($0) }.prefix(MAX_FIELDS)
        let out: Obj = [
            "id": Py.take(Py.text(line, "id"), 32),
            "at": Py.take(Py.text(line, "at"), 40),
            "by": Py.take(Py.text(line, "by"), 64),
            "action": action,
            "entry": Py.take(Py.text(line, "entry"), 64),
            "title": Py.take(Py.text(line, "title"), TITLE_CHARS),
            "fields": PyList(Array(kept)),
            "count": count,
            "sig": Py.take(Py.text(line, "sig"), 200),
        ]
        if formatOf(line["v"]) == AccountCrypto.NOW { out["v"] = AccountCrypto.NOW.number }
        if (out["id"] as! String).isEmpty || (out["at"] as! String).isEmpty || (out["by"] as! String).isEmpty {
            return nil
        }
        return out
    }

    /// A vault's log, cleaned, oldest first.
    public static func linesOf(_ data: Obj?) -> [Obj] { merge(lists: [(data?[CHANGES_KEY] as? PyList)?.items ?? []]) }

    /// The union of several copies of a log: each line once, oldest first, the newest kept.
    public static func merge(lists logs: [[Any?]]) -> [Obj] {
        var found: [Obj] = []
        var seen = Set<PyKey>()
        for log in logs {
            for raw in log {
                guard let line = clean(raw) else { continue }
                if seen.insert(PyKey(line["id"] as! String)).inserted { found.append(line) }
            }
        }
        let ordered = Py.sorted(found) {
            Py.cmp([$0["at"] as! String, $0["id"] as! String], [$1["at"] as! String, $1["id"] as! String]) < 0
        }
        return Array(ordered.suffix(CHANGES_LIMIT))
    }

    public static func merge(_ a: [Obj], _ b: [Obj]) -> [Obj] { merge(lists: [a.map { $0 as Any? }, b.map { $0 as Any? }]) }

    /// Do both copies' logs end with this entry's move to another vault?
    public static func movedAway(_ entryId: String, _ here: Obj?, _ there: Obj?) -> Bool {
        func last(_ lines: [Obj]) -> Any? { lines.last { Py.eq($0["entry"], entryId) }?["action"] }
        let remote = linesOf(there)
        return Py.eq(last(remote), MOVED) && Py.eq(last(merge(linesOf(here), remote)), MOVED)
    }

    /// The entries by id, in their order (ids are compared as Python compares them).
    struct ById {
        var order: [(id: Any?, entry: Obj)] = []
        var index: [String: Obj] = [:]
        static func key(_ id: Any?) -> String { Py.dumps(id) }
        subscript(_ id: Any?) -> Obj? { index[Self.key(id)] }
        func contains(_ id: Any?) -> Bool { index[Self.key(id)] != nil }
    }

    static func byId(_ data: Obj?) -> ById {
        var out = ById()
        for a in (data?["accounts"] as? PyList)?.items ?? [] {
            guard let entry = a as? Obj, Py.truthy(entry["id"]) else { continue }
            let k = ById.key(entry["id"])
            if out.index[k] == nil {
                out.order.append((entry["id"], entry))
            } else if let i = out.order.firstIndex(where: { ById.key($0.id) == k }) {
                out.order[i].entry = entry
            }
            out.index[k] = entry
        }
        return out
    }

    static func wasAVersion(_ before: Obj, _ after: Obj) -> Bool {
        let now = Entries.contentKey(Entries.snapshot(after))
        return ((before["history"] as? PyList)?.items ?? []).contains { rev in
            guard let r = rev as? Obj else { return false }
            return Py.same(Entries.contentKey(r), now)
        }
    }

    static func item(_ action: String, _ entry: Any?, _ title: String, _ fields: [String], _ count: Int = 0) -> Obj {
        Obj([("action", action), ("entry", entry), ("title", title), ("fields", PyList(fields)), ("count", count)])
    }

    /// The changes from `before` to `after` as unsigned records.
    public static func diff(_ before: Obj?, _ after: Obj?) -> [Obj] {
        let old = byId(before)
        let new = byId(after)
        var added: [Obj] = []
        var deleted: [Obj] = []
        var rest: [Obj] = []
        for (id, entry) in new.order {
            let title = Py.take(Py.text(entry, "site"), TITLE_CHARS)
            guard let was = old[id] else {
                added.append(item(ADDED, id, title, []))
                continue
            }
            let fields = Entries.changedFields(was, entry)
            let action: String
            if Entries.isArchived(was) != Entries.isArchived(entry) {
                action = !Entries.isArchived(entry) ? RESTORED : (Entries.moveMarker(entry) != nil ? MOVED : ARCHIVED)
            } else if !fields.isEmpty || !Py.same(Entries.extraKey(was), Entries.extraKey(entry)) {
                action = wasAVersion(was, entry) ? REVERTED : EDITED
            } else if !Py.same(Py.text(was, "history_cleared_at"), Py.text(entry, "history_cleared_at")) {
                action = HISTORY_CLEARED
            } else {
                continue
            }
            rest.append(item(action, id, title, fields))
        }
        for (id, was) in old.order where !new.contains(id) && Entries.moveMarker(was) == nil {
            deleted.append(item(DELETED, id, Py.take(Py.text(was, "site"), TITLE_CHARS), []))
        }
        if added.count > BULK { added = [item(IMPORTED, "", "", [], added.count)] }
        if deleted.count > BULK { deleted = [item(DELETED_MANY, "", "", [], deleted.count)] }
        return added + rest + deleted
    }

    /// What a line's signature covers: everything in it, and the vault it is in.
    public static func message(_ vaultHex: String, _ line: Obj) -> Data {
        let label = String(decoding: formatOf(line["v"]).label("change"), as: UTF8.self)
        let fields = (line["fields"] as? PyList)?.items ?? []
        return Data(Py.dumps(PyList([label, vaultHex, line["id"], line["at"], line["by"], line["action"], line["entry"],
                                     line["title"], PyList(fields), pyInt(line["count"])]), compact: true).utf8)
    }

    /// OK when `signingKey` signed this line, BAD when it did not, UNKNOWN without a key.
    public static func check(_ line: Any?, _ vaultHex: String, _ signingKey: Data?) -> String {
        guard let signingKey, !signingKey.isEmpty else { return UNKNOWN }
        guard let clean = clean(line) else { return BAD }
        return AccountCrypto.verify(signingKey: signingKey, message: message(vaultHex, clean),
                                    signature: clean["sig"] as! String) ? OK : BAD
    }

    nonisolated(unsafe) public static var lineId: () -> String = { AccountCrypto.randomBytes(8).hex }

    // ------------------------------------------------------------------ post-quantum seals (DESIGN-PQC.md §13, step 2b)
    // One ML-DSA-65 signature per line would add up to 4.4 MB to a vault of
    // 1000 lines. Instead an author SEALS a batch of their own lines: a seal
    // lists each line's id with the hash of what its Ed25519 signature covers,
    // and carries one ML-DSA-65 signature over that list. Per-line Ed25519
    // stays exactly as it is, and still alone decides OK / BAD in step 2b.
    // Before iOS 26 (no ML-DSA) a seal is never made, never checks a line,
    // and is never noted as bad: it is simply not judged.

    /// The vault's top-level key holding the seals. An app from before 0.4 keeps it as a key it does not know.
    public static let SEALS_KEY = "change_seals"

    /// Seals kept per vault, oldest dropped first.
    public static let SEALS_LIMIT = 200

    /// base64 of a 3309-byte ML-DSA-65 signature is 4412 characters.
    static let SIG_PQ_CHARS = 4500

    /// Results of ML-DSA checks already made, by what was checked. A check
    /// always gives the same answer, and there may be 200 seals to look at
    /// every time Activity or a sync looks.
    private final class Checked: @unchecked Sendable {
        let lock = NSLock()
        var found: [Data: Bool] = [:]
    }
    private static let CHECKED = Checked()
    static let CHECKED_LIMIT = 4096

    /// `re.fullmatch("[0-9a-f]{n}", text)`.
    static func isHex(_ text: String, _ n: Int) -> Bool {
        let u = Array(text.unicodeScalars)
        return u.count == n && u.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
    }

    /// Seals oldest first: by time, then id, as Python orders (at, id).
    static func sealLess(_ a: Obj, _ b: Obj) -> Bool {
        Py.cmp([a["at"] as! String, a["id"] as! String], [b["at"] as! String, b["id"] as! String]) < 0
    }

    /// A stored seal in its one form, or nil for junk. A seal is signed as a whole, so one bad part makes all of it junk.
    public static func cleanSeal(_ raw: Any?) -> Obj? {
        guard let seal = raw as? Obj,
              let sealId = seal["id"] as? String, isHex(sealId, 16),
              let by = seal["by"] as? String, (1...64).contains(Py.len(by)),
              let at = seal["at"] as? String, (1...40).contains(Py.len(at)),
              let sig = seal["sig_pq"] as? String, (1...SIG_PQ_CHARS).contains(Py.len(sig)),
              let covers = seal["covers"] as? PyList, (1...CHANGES_LIMIT).contains(covers.count) else { return nil }
        var pairs: [Any?] = []
        for pair in covers.items {
            guard let p = pair as? PyList, p.count == 2,
                  let lineId = p[0] as? String, (1...32).contains(Py.len(lineId)),
                  let digest = p[1] as? String, isHex(digest, 64) else { return nil }
            pairs.append(PyList([lineId, digest]))
        }
        // Content-addressed: the id is the hash of the seal's own signature, so
        // a seal cannot take another's id with a signature of its own.
        guard let made = sealIdOf(sig), Py.same(made, sealId) else { return nil }
        return Obj([("id", sealId), ("by", by), ("at", at), ("covers", PyList(pairs)), ("sig_pq", sig)])
    }

    /// A seal's id: the first 16 hex of SHA-256 over the raw bytes of its
    /// `sig_pq`, or nil when that is not base64 as Python's
    /// `b64decode(validate=True)` reads it (alphabet, padding, length).
    public static func sealIdOf(_ sigPq: String) -> String? {
        guard let raw = strictB64(sigPq) else { return nil }
        return String(AccountCrypto.sha256(raw).hex.prefix(16))
    }

    /// `base64.b64decode(text, validate=True)`: `[A-Za-z0-9+/]*={0,2}`, a
    /// length that is a multiple of 4; leftover bits are ignored, as Python
    /// ignores them. Written out, so it is the same on every platform.
    static func strictB64(_ text: String) -> Data? {
        let u = Array(text.utf8)
        var end = u.count
        while end > 0 && u[end - 1] == UInt8(ascii: "=") { end -= 1 }
        guard u.count - end <= 2, u.count % 4 == 0 else { return nil }
        var out = Data()
        var acc: UInt32 = 0
        var bits = 0
        for c in u[..<end] {
            let v: UInt8
            switch c {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"): v = c - UInt8(ascii: "A")
            case UInt8(ascii: "a")...UInt8(ascii: "z"): v = c - UInt8(ascii: "a") + 26
            case UInt8(ascii: "0")...UInt8(ascii: "9"): v = c - UInt8(ascii: "0") + 52
            case UInt8(ascii: "+"): v = 62
            case UInt8(ascii: "/"): v = 63
            default: return nil
            }
            acc = ((acc << 6) | UInt32(v)) & 0xFFFFFF
            bits += 6
            if bits >= 8 {
                bits -= 8
                out.append(UInt8((acc >> UInt32(bits)) & 0xFF))
            }
        }
        return out
    }

    /// A cleaned seal as one string: two copies are the same seal when these are equal.
    public static func sealKey(_ seal: Obj) -> String { Py.dumps(seal, sortKeys: true, compact: true) }

    /// A vault's seals as stored, cleaned (junk dropped), oldest first. Not trimmed against the log: `mergeSeals` does that.
    public static func sealsOf(_ data: Obj?) -> [Obj] {
        Py.sorted(((data?[SEALS_KEY] as? PyList)?.items ?? []).compactMap { cleanSeal($0) }, by: sealLess)
    }

    /// What a seal lists for a line: SHA-256 of the line's signed message.
    public static func lineHash(_ vaultHex: String, _ line: Obj) -> String {
        AccountCrypto.sha256(message(vaultHex, line)).hex
    }

    /// What a seal's ML-DSA-65 signature covers: the vault, the seal's author
    /// and time, and every (line id, line hash) it lists. Not its id, which is
    /// made from the signature (`sealIdOf`).
    public static func sealMessage(_ vaultHex: String, _ seal: Obj) -> Data {
        let label = String(decoding: AccountCrypto.NOW.label("change seal"), as: UTF8.self)
        let covers = ((seal["covers"] as? PyList)?.items ?? []).map { PyList(($0 as? PyList)?.items ?? []) as Any? }
        return Data(Py.dumps(PyList([label, vaultHex, seal["by"], seal["at"], PyList(covers)]), compact: true).utf8)
    }

    /// Does `seal` carry a good ML-DSA-65 signature by `mldsaKey` (the
    /// author's checked key) for this vault? Never throws; always false
    /// before iOS 26.
    public static func sealValid(_ seal: Any?, _ vaultHex: String, _ mldsaKey: Data?) -> Bool {
        // Before iOS 26 nothing is checked: no line gets the mark, and no seal counts as covering one.
        guard AccountCrypto.pqAvailable else { return false }
        guard let clean = cleanSeal(seal), let mldsaKey, !mldsaKey.isEmpty else { return false }
        let text = sealMessage(vaultHex, clean)
        let sig = clean["sig_pq"] as! String
        let what = AccountCrypto.sha256(mldsaKey, Data("|".utf8), text, Data("|".utf8), Data(sig.utf8))
        CHECKED.lock.lock()
        let known = CHECKED.found[what]
        CHECKED.lock.unlock()
        if let known { return known }
        let found = AccountCrypto.verifyPq(mldsaKey, text, sig)
        CHECKED.lock.lock()
        if CHECKED.found.count >= CHECKED_LIMIT { CHECKED.found.removeAll() }
        CHECKED.found[what] = found
        CHECKED.lock.unlock()
        return found
    }

    /// The seals of several copies of a vault, each once, oldest first. Ids are
    /// content-addressed (a seal whose id is not the hash of its own signature
    /// is junk, dropped by `cleanSeal`); copies are united on the WHOLE seal, so
    /// a doctored copy that reuses a genuine seal's signature, and so its id,
    /// is kept beside it and can never displace it. A seal is kept while it
    /// lists at least one line still in `log` (the merged log); of those the
    /// newest SEALS_LIMIT stay. Deterministic, like `merge`.
    public static func mergeSeals(_ lists: [Any?]?..., log: [Any?]?) -> [Obj] {
        let live = Set((log ?? []).compactMap { clean($0).map { PyKey($0["id"] as! String) } })
        var order: [(key: String, seal: Obj)] = []
        var seen = Set<String>()
        for seals in lists {
            for raw in seals ?? [] {
                guard let seal = cleanSeal(raw) else { continue }
                let key = sealKey(seal)
                if seen.insert(key).inserted { order.append((key, seal)) }       // exact duplicates: once
            }
        }
        let kept = order.filter { item in
            ((item.seal["covers"] as! PyList).items).contains { live.contains(PyKey(($0 as! PyList)[0] as! String)) }
        }
        let sorted = Py.sorted(kept) { a, b in
            Py.cmp([a.seal["at"] as! String, a.seal["id"] as! String, a.key],
                   [b.seal["at"] as! String, b.seal["id"] as! String, b.key]) < 0
        }
        return sorted.suffix(SEALS_LIMIT).map { $0.seal }
    }

    /// `username`'s lines (cleaned) that no seal of theirs covers yet: what
    /// their next seal lists. Only lines whose Ed25519 signature is this
    /// keyset's own count -- a line someone else wrote under this name is
    /// never vouched for -- and only seals whose ML-DSA signature is this
    /// keyset's own count as covering (one forged under this name would
    /// otherwise keep lines from ever being sealed). Throws before iOS 26.
    public static func unsealed(_ keyset: Keyset, _ vaultHex: String, _ username: String, _ lines: [Any?]?,
                                _ seals: [Any?]? = nil) throws -> [Obj] {
        let signing = try AccountCrypto.signingKeyOf(keyset)
        let mldsa = try AccountCrypto.mldsaPublicOf(keyset)
        var covered = Set<PyKey>()
        for raw in seals ?? [] {
            guard let seal = cleanSeal(raw), Py.same(seal["by"] as! String, username),
                  sealValid(seal, vaultHex, mldsa) else { continue }
            for pair in (seal["covers"] as! PyList).items { covered.insert(PyKey((pair as! PyList)[0] as! String)) }
        }
        var pending: [Obj] = []
        for raw in lines ?? [] {
            guard let line = clean(raw) else { continue }
            if !Py.same(line["by"] as! String, username) || covered.contains(PyKey(line["id"] as! String)) { continue }
            if check(line, vaultHex, signing) == OK { pending.append(line) }
        }
        return Array(pending.suffix(CHANGES_LIMIT))
    }

    /// One new seal by `username` over their lines in `lines` that none of
    /// their `seals` covers yet (`unsealed`), or nil when there are none.
    /// The caller decides whether the account seals at all (its post-quantum
    /// protection is ready). Throws before iOS 26.
    public static func makeSeal(_ keyset: Keyset, _ vaultHex: String, _ username: String, _ lines: [Any?]?,
                                _ seals: [Any?]? = nil) throws -> Obj? {
        let pending = try unsealed(keyset, vaultHex, username, lines, seals)
        if pending.isEmpty { return nil }
        let seal = Obj([("by", username), ("at", Entries.historyNow()),
                        ("covers", PyList(pending.map { PyList([$0["id"], lineHash(vaultHex, $0)]) as Any? }))])
        let sig = try AccountCrypto.signPq(keyset, sealMessage(vaultHex, seal))
        return Obj([("id", sealIdOf(sig)), ("by", seal["by"]), ("at", seal["at"]), ("covers", seal["covers"]),
                    ("sig_pq", sig)])
    }

    /// Is `line` post-quantum checked: does a seal by the SAME author list its
    /// id with the hash of its current message, and does that seal's signature
    /// verify with `mldsaKey` (the author's checked ML-DSA-65 key)? A seal
    /// that does not verify, or lists another hash, is simply not counted (see
    /// `sealProblems`); it never makes a line bad.
    public static func pqChecked(_ line: Any?, _ seals: [Any?]?, _ vaultHex: String, _ mldsaKey: Data?) -> Bool {
        guard let mldsaKey, !mldsaKey.isEmpty, let clean = clean(line) else { return false }
        let want = PyList([clean["id"], lineHash(vaultHex, clean)])
        for raw in seals ?? [] {
            guard let seal = cleanSeal(raw), Py.same(seal["by"] as! String, clean["by"] as! String) else { continue }
            if (seal["covers"] as! PyList).items.contains(where: { Py.eq($0, want) }) &&
                sealValid(seal, vaultHex, mldsaKey) { return true }
        }
        return false
    }

    /// A seal that was ignored: its id, its author, and why ("signature" or "line changed").
    public struct SealProblem: Equatable {
        public let id: String, by: String, why: String
        public init(_ id: String, _ by: String, _ why: String) {
            self.id = id
            self.by = by
            self.why = why
        }
    }

    /// The seals that were ignored, for a note on the screen: each seal whose
    /// author's ML-DSA key is known here (`keyFor` gives it, or nil) but
    /// whose signature does not verify, or which lists a line of this log
    /// with a hash that is not the line's. None before iOS 26, where no
    /// seal can be checked: a seal is then not judged at all.
    public static func sealProblems(_ lines: [Any?]?, _ seals: [Any?]?, _ vaultHex: String,
                                    _ keyFor: (String) -> Data?) -> [SealProblem] {
        guard AccountCrypto.pqAvailable else { return [] }
        var byId: [PyKey: Obj] = [:]
        for raw in lines ?? [] { if let line = clean(raw) { byId[PyKey(line["id"] as! String)] = line } }
        var problems: [SealProblem] = []
        for raw in seals ?? [] {
            guard let seal = cleanSeal(raw) else { continue }
            let by = seal["by"] as! String
            guard let key = keyFor(by), !key.isEmpty else { continue }
            if !sealValid(seal, vaultHex, key) {
                problems.append(SealProblem(seal["id"] as! String, by, "signature"))
                continue
            }
            for pair in (seal["covers"] as! PyList).items {
                let p = pair as! PyList
                guard let line = byId[PyKey(p[0] as! String)] else { continue }
                if !Py.same(line["by"] as! String, by) || !Py.same(lineHash(vaultHex, line), p[1] as! String) {
                    problems.append(SealProblem(seal["id"] as! String, by, "line changed"))
                    break
                }
            }
        }
        return problems
    }

    // ------------------------------------------------------------------ for the screen
    static let FIELD_LABELS = ["site": "name", "username": "username", "password": "password",
                               "notes": "notes", "totp": "2FA", "url": "web address"]

    /// A line as a sentence without its author: “changed the password of “Mail”” (changelog.describe).
    public static func describe(_ line: Obj) -> String {
        let t = Py.text(line, "title")
        let title = "\u{201C}" + (t.isEmpty ? "an entry" : t) + "\u{201D}"
        let fields = ((line["fields"] as? PyList)?.items ?? []).compactMap { ($0 as? String).flatMap { FIELD_LABELS[$0] } }
        let what = fields.count > 1 ? fields.dropLast().joined(separator: ", ") + " and " + fields.last! : fields.joined()
        let count = pyInt(line["count"] ?? 0) ?? 0
        switch line["action"] as? String {
        case ADDED?: return "added \(title)"
        case EDITED?: return "changed the \(what.isEmpty ? "details" : what) of \(title)"
        case REVERTED?: return "put back an earlier version of \(title)" + (what.isEmpty ? "" : " (\(what))")
        case ARCHIVED?: return "archived \(title)"
        case MOVED?: return "moved \(title) to another vault"
        case RESTORED?: return "restored \(title) from the archive"
        case DELETED?: return "deleted \(title) for good"
        case IMPORTED?: return "added \(count) entries at once (an import)"
        case DELETED_MANY?: return "deleted \(count) entries for good"
        case HISTORY_CLEARED?: return "cleared the earlier versions of \(title)"
        default: return "changed something"
        }
    }

    static func role(_ line: Obj) -> String {
        let r = Py.text(line, "role")
        return (r.isEmpty ? "member" : r).lowercased()
    }

    static func member(_ line: Obj) -> String { line.contains("member") ? Py.str(line["member"]) : "?" }

    static func a(_ word: String) -> String { (["a", "e", "i", "o", "u"].contains(String(word.prefix(1))) ? "an " : "a ") + word }

    /// One line of the server's own log as a sentence without its author (sharing_ui.describe_server_line).
    public static func describeServerLine(_ line: Obj) -> String {
        let event = Py.text(line, "event")
        switch event {
        case "upload": return "uploaded changes (revision \(line.contains("revision") ? Py.str(line["revision"]) : "?"))"
        case "member_added": return "added \(member(line)) as \(role(line))"
        case "member_role": return "made \(member(line)) \(a(role(line)))"
        case "key_changed":
            let gone = ((line["removed"] as? PyList)?.items ?? []).map { Py.str($0) }
            return "changed the vault's key" + (gone.isEmpty ? "" : " and removed " + gone.joined(separator: ", "))
        case "vault_created": return "made the vault"
        case "vault_renamed": return "renamed the vault"
        case "vault_deleted": return "deleted the vault"
        case "member_left": return "left the vault"
        default: return event.isEmpty ? "did something" : event
        }
    }

    /// Note in `data` what `username` changed since `before`: signed lines,
    /// `updated_by` on each entry, `by` on each new revision.
    @discardableResult
    public static func record(_ data: Obj, _ before: Obj?, _ username: String, _ keyset: Keyset, _ vaultHex: String,
                              _ fmt: Format = AccountCrypto.NOW) throws -> Int {
        let found = diff(before, data)
        if found.isEmpty { return 0 }
        let old = byId(before)
        let new = byId(data)
        var lines: [Obj] = []
        for item in found {
            let line = item.copy()
            line["id"] = lineId()
            line["at"] = Entries.historyNow()
            line["by"] = username
            line["sig"] = ""
            if fmt == AccountCrypto.NOW { line["v"] = fmt.number }
            line["sig"] = try AccountCrypto.sign(keyset, message(vaultHex, line))
            lines.append(line)
            guard let entry = new[item["entry"]] else { continue }
            entry["updated_by"] = username
            let seen = ((old[item["entry"]]?["history"] as? PyList)?.items ?? []).map { ($0 as? Obj)?["rid"] }
            for rev in (entry["history"] as? PyList)?.items ?? [] {
                guard let r = rev as? Obj else { continue }
                if !Py.isIn(r["rid"], seen) && !Py.truthy(r["by"]) { r["by"] = username }
            }
        }
        if found.contains(where: { Py.eq($0["action"], IMPORTED) }) {
            for (id, entry) in new.order where !old.contains(id) { entry["updated_by"] = username }
        }
        data[CHANGES_KEY] = PyList(merge(linesOf(data), lines))
        return lines.count
    }
}

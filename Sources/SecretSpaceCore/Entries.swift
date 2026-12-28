import Crypto
import Foundation

/// A vault's entries and their history: the PC's vault.py (the parts that
/// are not files) and moves.py, line for line. Two devices that hold the
/// same entries must compute the same bytes, or every sync would find a
/// difference to chase.
public enum Entries {
    public static let OPTIONAL_FIELDS = ["notes", "totp", "url", "updated_at", "archived_at", "history_cleared_at",
                                         "updated_by"]
    public static let REVISION_FIELDS = ["site", "username", "password", "notes", "totp", "url"]
    static let KEY_FIELDS_BEFORE_URL = ["site", "username", "password", "notes", "totp"]
    public static let KNOWN_ENTRY_FIELDS: Set<String> = Set(["id", "site", "username", "password", "history", "moved"]
                                                            + OPTIONAL_FIELDS)
    public static let MOVED_KEY = "moved"
    public static let REVISION_META: Set<String> = ["replaced_at", "changed", "by", "rid"]
    public static let HISTORY_LIMIT = 10
    static let ID_NAMESPACE: [UInt8] = [0x1b, 0x9d, 0x6b, 0xcd, 0xbb, 0xfd, 0x4b, 0x2d,
                                        0x9b, 0x5d, 0xab, 0x8d, 0xfb, 0xbd, 0x4b, 0xed]
    static let BASIC = ["site", "username", "password"]

    // -- the clock and fresh ids; tests replace them to compare with the PC byte for byte
    nonisolated(unsafe) public static var newId: () -> String = {
        UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: "")
    }
    nonisolated(unsafe) public static var utcNow: () -> String = { Disk.utcNow() }
    nonisolated(unsafe) public static var historyNow: () -> String = { realHistoryNow() }

    private static let clockLock = NSLock()
    nonisolated(unsafe) private static var lastMicros: Int64 = 0

    /// To the microsecond, and always later than the one before.
    static func realHistoryNow() -> String {
        clockLock.lock()
        defer { clockLock.unlock() }
        var now = Int64((Date().timeIntervalSince1970 * 1_000_000).rounded(.down))
        if now <= lastMicros { now = lastMicros + 1 }
        lastMicros = now
        let seconds = now >= 0 ? now / 1_000_000 : (now - 999_999) / 1_000_000
        return UTC.stamp(seconds: seconds, micros: Int(now - seconds * 1_000_000))
    }

    public static func sha256Hex(_ text: String) -> String { AccountCrypto.sha256(Data(text.utf8)).hex }

    /// uuid.uuid5(namespace, site + "\0" + username).hex
    public static func legacyId(_ site: String, _ username: String) -> String {
        var h = Insecure.SHA1()
        h.update(data: Data(ID_NAMESPACE))
        h.update(data: Data("\(site)\u{0}\(username)".utf8))
        var d = [UInt8](h.finalize().prefix(16))
        d[6] = (d[6] & 0x0f) | 0x50
        d[8] = (d[8] & 0x3f) | 0x80
        return Data(d).hex
    }

    // ------------------------------------------------------------------ the schema
    /// Check that decrypted data really is a vault and normalise it, in
    /// place (vault.validate_vault): every entry gets an id and its history
    /// in its one canonical form; what a newer version added is kept.
    @discardableResult
    public static func validateVault(_ data: Any?) throws -> Obj {
        guard let vault = data as? Obj else { throw ValueError("This file is not a SecretSpace vault.") }
        if !vault.contains("accounts") || vault["accounts"] == nil {
            throw ValueError("This vault has no 'accounts' section; it may have been written by another program.")
        }
        guard let accounts = vault["accounts"] as? PyList else {
            throw ValueError("This vault's 'accounts' section is malformed.")
        }
        let clean = PyList()
        var seen = Set<PyKey>()
        for raw in accounts {
            guard let entry = raw as? Obj else { continue }
            let row: Obj = ["site": Py.textNoOr(entry, "site"), "username": Py.textNoOr(entry, "username"),
                            "password": Py.textNoOr(entry, "password")]
            for key in OPTIONAL_FIELDS {
                let value = Py.text(entry, key)
                if !value.isEmpty { row[key] = value }
            }
            if Py.truthy(row["archived_at"]) && entry[MOVED_KEY] is Obj { row[MOVED_KEY] = entry[MOVED_KEY] }
            for (key, value) in entry where !KNOWN_ENTRY_FIELDS.contains(key) { row[key] = value }
            var id = Py.text(entry, "id")
            if id.isEmpty || seen.contains(PyKey(id)) { id = legacyId(row["site"] as! String, row["username"] as! String) }
            if seen.contains(PyKey(id)) { id = newId() }
            seen.insert(PyKey(id))
            row["id"] = id
            if let h = entry["history"] as? PyList { row["history"] = h }
            normalizeHistory(row)
            clean.append(row)
        }
        vault["accounts"] = clean
        return vault
    }

    public static func emptyVault() -> Obj { ["accounts": PyList()] }

    /// The vault's entries (the dicts themselves: a change to one is a change to the vault).
    public static func accountsOf(_ vault: Obj) -> [Obj] { (vault["accounts"] as? PyList)?.objs ?? [] }

    /// The vault's list of entries, to add to or take from.
    public static func accountList(_ vault: Obj) -> PyList {
        if let l = vault["accounts"] as? PyList { return l }
        let l = PyList()
        vault["accounts"] = l
        return l
    }

    // ------------------------------------------------------------------ versions
    public static func extraFields(_ entry: Obj) -> Obj {
        Obj(entry.filter { !KNOWN_ENTRY_FIELDS.contains($0.key) && !REVISION_META.contains($0.key) }
            .map { ($0.key, $0.value) })
    }

    public static func extraKey(_ entry: Obj) -> String {
        let extra = extraFields(entry)
        return extra.isEmpty ? "" : Py.dumps(extra, sortKeys: true)
    }

    public static func snapshot(_ entry: Obj) -> Obj {
        let snap = Obj()
        for field in REVISION_FIELDS {
            let value = Py.text(entry, field)
            if !value.isEmpty || BASIC.contains(field) { snap[field] = value }
        }
        snap.putAll(Py.deepCopyObj(extraFields(entry)))
        return snap
    }

    public static func contentKey(_ fields: Obj) -> [String] {
        let key = KEY_FIELDS_BEFORE_URL.map { Py.text(fields, $0) }
        let url = Py.text(fields, "url")
        let extra = extraKey(fields)
        if !extra.isEmpty { return key + [url, extra] }
        return url.isEmpty ? key : key + [url]
    }

    public static func changedFields(_ old: Obj, _ new: Obj) -> [String] {
        REVISION_FIELDS.filter { !Py.same(Py.text(old, $0), Py.text(new, $0)) }
    }

    static func revisionId(_ rev: Obj) -> String {
        String(sha256Hex(Py.dumps(PyList([Py.textNoOr(rev, "replaced_at"), PyList(contentKey(rev))]))).prefix(16))
    }

    /// `[a-z][a-z0-9_]{0,31}`, the whole string.
    static func isName(_ s: String) -> Bool {
        let u = Array(s.unicodeScalars)
        guard (1...32).contains(u.count), ("a"..."z").contains(u[0]) else { return false }
        return u.dropFirst().allSatisfy { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "_" }
    }

    static func cleanRevision(_ raw: Any?) -> Obj? {
        guard let r = raw as? Obj else { return nil }
        let rev = snapshot(r)
        rev["replaced_at"] = Py.text(r, "replaced_at")
        let changed = (r["changed"] as? PyList)?.items ?? []
        var others: [String] = []
        for c in changed {
            if let s = c as? String, !s.isEmpty, !REVISION_FIELDS.contains(s), !others.contains(where: { Py.same($0, s) }) {
                others.append(s)
            }
        }
        rev["changed"] = PyList(REVISION_FIELDS.filter { Py.isIn($0, changed) } + others.sorted { Py.less($0, $1) })
        let by = Py.take(Py.text(r, "by"), 64)
        if !by.isEmpty { rev["by"] = by }
        rev["rid"] = revisionId(rev)
        return rev
    }

    /// (replaced_at, rid), as the PC orders revisions.
    static func revisionCmp(_ a: Obj, _ b: Obj) -> Int {
        Py.cmp([a["replaced_at"] as? String ?? "", a["rid"] as? String ?? ""],
               [b["replaced_at"] as? String ?? "", b["rid"] as? String ?? ""])
    }

    /// An entry's history in its one canonical form, in place (vault.normalize_history).
    @discardableResult
    public static func normalizeHistory(_ entry: Obj) -> Obj {
        let cutoff = Py.text(entry, "history_cleared_at")
        let current = contentKey(snapshot(entry))
        var order: [String] = []
        var best: [String: Obj] = [:]                  // by Py.dumps(content key): ASCII, compared exactly
        let history = Py.truthy(entry["history"]) ? ((entry["history"] as? PyList)?.items ?? []) : []
        for raw in history {
            guard let rev = cleanRevision(raw) else { continue }
            if !cutoff.isEmpty && !Py.less(cutoff, rev["replaced_at"] as! String) { continue }
            let key = contentKey(rev)
            if Py.same(key, current) { continue }
            let k = Py.dumps(PyList(key))
            if let kept = best[k] {
                if revisionCmp(rev, kept) > 0 { best[k] = rev }
            } else {
                order.append(k)
                best[k] = rev
            }
        }
        let kept = Py.sorted(order.map { best[$0]! }) { revisionCmp($0, $1) > 0 }.prefix(HISTORY_LIMIT)
        if kept.isEmpty { entry.remove("history") } else { entry["history"] = PyList(Array(kept)) }
        return entry
    }

    public static func historySignature(_ entry: Obj) -> String {
        Py.dumps(PyList([Py.truthy(entry["history"]) ? entry["history"] : PyList(),
                         entry.contains("history_cleared_at") ? entry["history_cleared_at"] : ""]), sortKeys: true)
    }

    @discardableResult
    public static func addRevision(_ entry: Obj, _ old: Obj, _ changed: [String], at: String? = nil) -> Obj {
        let rev = snapshot(old)
        rev["replaced_at"] = at ?? historyNow()
        rev["changed"] = PyList(changed)
        entry["history"] = PyList(((entry["history"] as? PyList)?.items ?? []) + [rev])
        return normalizeHistory(entry)
    }

    /// `entry` replaces `old` in a sync: keep `old` as an earlier version,
    /// unless the history has it (an edit made on another device recorded it).
    /// Not when the history was cleared since: that is somebody's wish.
    @discardableResult
    static func keepVersion(_ entry: Obj, _ old: Obj) -> Bool {
        if Py.less(Py.text(old, "history_cleared_at"), Py.text(entry, "history_cleared_at")) { return false }
        let was = contentKey(snapshot(old))
        if Py.same(was, contentKey(snapshot(entry))) ||
            ((entry["history"] as? PyList)?.objs ?? []).contains(where: { Py.same(contentKey(snapshot($0)), was) }) {
            return false
        }
        addRevision(entry, old, changedFields(old, entry))
        return true
    }

    /// The union of `target`'s history and the others', in place; the latest clear wins.
    @discardableResult
    public static func mergeHistory(_ target: Obj, _ others: Obj?...) -> Obj {
        var pool = (target["history"] as? PyList)?.items ?? []
        var cutoff = Py.text(target, "history_cleared_at")
        for other in others {
            guard let other, !other.isEmpty else { continue }
            pool += (other["history"] as? PyList)?.items ?? []
            let theirs = Py.text(other, "history_cleared_at")
            if Py.less(cutoff, theirs) { cutoff = theirs }
        }
        target["history"] = PyList(pool)
        if !cutoff.isEmpty { target["history_cleared_at"] = cutoff }
        return normalizeHistory(target)
    }

    // ------------------------------------------------------------------ edits
    static func setField(_ entry: Obj, _ field: String, _ value: Any?) {
        let v = Py.truthy(value) ? Py.str(value) : ""
        if !v.isEmpty || BASIC.contains(field) { entry[field] = v } else { entry.remove(field) }
    }

    static func noteEdit(_ entry: Obj, _ old: Obj) -> Bool {
        let changed = changedFields(old, entry)
        if changed.isEmpty && Py.same(extraKey(old), extraKey(entry)) { return false }
        addRevision(entry, old, changed)
        touch(entry)
        return true
    }

    /// The single path for user edits: what the fields were becomes a revision.
    @discardableResult
    public static func updateEntry(_ entry: Obj, _ fields: [(String, String?)]) throws -> Bool {
        let unknown = Set(fields.map { $0.0 }).subtracting(REVISION_FIELDS)
        if !unknown.isEmpty {
            let listed = unknown.sorted { Py.less($0, $1) }.map { "'\($0)'" }.joined(separator: ", ")
            throw ValueError("Not editable fields: [\(listed)]")
        }
        let old = snapshot(entry)
        for (field, value) in fields { setField(entry, field, value) }
        return noteEdit(entry, old)
    }

    @discardableResult
    public static func updateEntry(_ entry: Obj, _ fields: KeyValuePairs<String, String?>) throws -> Bool {
        try updateEntry(entry, fields.map { ($0.key, $0.value) })
    }

    public static func findRevision(_ entry: Obj, _ rid: String) -> Obj? {
        ((entry["history"] as? PyList)?.objs ?? []).first { Py.eq($0["rid"], rid) }
    }

    @discardableResult
    public static func revertEntry(_ entry: Obj, _ rid: String) -> Bool {
        guard let rev = findRevision(entry, rid) else { return false }
        let old = snapshot(entry)
        for field in REVISION_FIELDS { setField(entry, field, rev[field] ?? "") }
        entry.putAll(Py.deepCopyObj(extraFields(rev)))
        return noteEdit(entry, old)
    }

    public static func clearHistory(_ entry: Obj) {
        entry["history_cleared_at"] = historyNow()
        normalizeHistory(entry)
    }

    @discardableResult
    public static func touch(_ entry: Obj) -> Obj {
        entry["updated_at"] = utcNow()
        return entry
    }

    @discardableResult
    public static func addAccount(_ vault: Obj, _ site: String, _ username: String, _ password: String,
                                  notes: String = "", totp: String = "", url: String = "") -> Obj {
        let entry: Obj = ["id": newId(), "site": site, "username": username, "password": password,
                          "updated_at": utcNow()]
        if !notes.isEmpty { entry["notes"] = notes }
        if !totp.isEmpty { entry["totp"] = totp }
        if !url.isEmpty { entry["url"] = url }
        accountList(vault).append(entry)
        return entry
    }

    public static func isArchived(_ entry: Obj) -> Bool { Py.truthy(entry["archived_at"]) }

    public static func findEntry(_ vault: Obj, _ id: String) -> Obj? { accountsOf(vault).first { Py.eq($0["id"], id) } }

    @discardableResult
    public static func archiveAccount(_ vault: Obj, _ id: String) -> Bool {
        guard let entry = findEntry(vault, id), !isArchived(entry) else { return false }
        entry["archived_at"] = utcNow()
        touch(entry)
        return true
    }

    @discardableResult
    public static func restoreAccount(_ vault: Obj, _ id: String) -> Bool {
        guard let entry = findEntry(vault, id), isArchived(entry) else { return false }
        entry.remove("archived_at")
        entry.remove(MOVED_KEY)
        touch(entry)
        return true
    }

    @discardableResult
    public static func purgeAccount(_ vault: Obj, _ id: String) -> Bool {
        let accounts = accountList(vault)
        guard let i = accounts.items.firstIndex(where: { Py.eq(($0 as? Obj)?["id"], id) }) else { return false }
        accounts.remove(at: i)
        return true
    }

    // ------------------------------------------------------------------ "needs a newer app"
    public static let NEEDS_KEY = "needs_app"
    public static let DATA_LEVEL = 1

    public static func neededLevel(_ data: Obj?) -> Int {
        if let level = (data?[NEEDS_KEY] as? Obj)?["level"] as? Int, level > 0 { return level }
        return 0
    }

    public static func tooNew(_ data: Obj) -> Bool { neededLevel(data) > DATA_LEVEL }

    public static func neededVersion(_ data: Obj, platform: String = AppVersion.PLATFORM) -> String {
        if !tooNew(data) { return "" }
        let text = Py.textNoOr(data[NEEDS_KEY] as! Obj, platform)
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        let ok = (1...3).contains(parts.count) && parts.allSatisfy {
            (1...4).contains($0.count) && $0.unicodeScalars.allSatisfy { ("0"..."9").contains($0) }
        }
        return ok ? text : ""
    }

    // ------------------------------------------------------------------ moves (moves.py)
    public static func moveSum(_ entry: Obj) -> String {
        sha256Hex(Py.dumps(PyList([
            PyList(contentKey(snapshot(entry))),
            PyList(((entry["history"] as? PyList)?.items ?? []).map { ($0 as? Obj)?["rid"] }),
            Py.text(entry, "history_cleared_at"),
        ])))
    }

    /// The mark of an entry moved away and not touched since, else nil.
    public static func moveMarker(_ entry: Obj) -> Obj? {
        guard let mark = entry[MOVED_KEY] as? Obj, isArchived(entry) else { return nil }
        return Py.eq(mark["at"], entry["archived_at"]) ? mark : nil
    }

    /// Move a live entry from `source` into `target` (vault `targetId`); returns the copy.
    @discardableResult
    public static func move(_ source: Obj, _ target: Obj, _ id: String, _ targetId: String) -> Obj? {
        guard let entry = findEntry(source, id), !isArchived(entry), source !== target else { return nil }
        let moved = Py.deepCopyObj(entry)
        moved.remove(MOVED_KEY)
        moved["id"] = String(sha256Hex("move|\(id)|\(targetId)").prefix(32))
        if findEntry(target, moved["id"] as! String) != nil { moved["id"] = newId() }
        accountList(target).append(moved)
        archiveAccount(source, id)
        entry[MOVED_KEY] = Obj(["vault": targetId, "id": moved["id"], "at": entry["archived_at"],
                                "sum": moveSum(moved)] as KeyValuePairs<String, Any?>)
        return moved
    }

    /// Delete the originals whose copy has arrived (`arrived(vault, entry)`).
    @discardableResult
    public static func settle(_ data: Obj, _ arrived: (String?, String?) -> Bool) -> Int {
        let done = accountsOf(data).filter { entry in
            guard let mark = moveMarker(entry) else { return false }
            return Py.eq(mark["sum"], moveSum(entry)) && arrived(mark["vault"] as? String, mark["id"] as? String)
        }.map { $0["id"] as! String }
        for id in done { purgeAccount(data, id) }
        return done.count
    }
}

extension Obj {
    /// An Obj from ordered pairs written as a literal.
    public convenience init(_ pairs: KeyValuePairs<String, Any?>) {
        self.init(pairs.map { ($0.key, $0.value) })
    }
}

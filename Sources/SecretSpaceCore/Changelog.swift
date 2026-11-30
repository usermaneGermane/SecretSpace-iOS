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

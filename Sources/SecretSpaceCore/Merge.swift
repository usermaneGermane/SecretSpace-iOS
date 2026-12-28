import Foundation

/// Three-way merge of two copies of a vault, with the last agreed copy as
/// the common ancestor: the PC's sync.py, line for line. Nothing is ever
/// dropped -- the losing side of a conflict becomes a revision, an archived
/// copy or a second entry -- and `updated_at` never decides anything.
public enum Merge {
    public static let CONTENT_FIELDS = ["site", "username", "password", "notes", "totp", "url", "archived_at"]
    /// The top-level keys of a vault this version looks after itself; any
    /// other was written by a newer SecretSpace (see extraKeys). The change
    /// log ("changes") and its post-quantum seals ("change_seals", 0.4) are
    /// merged by VaultSync on their own rules; an app from before 0.4 keeps
    /// "change_seals" as a key it does not know. (Settable here only so a
    /// test can play an older app, as the PC's tests monkeypatch it.)
    nonisolated(unsafe) public internal(set) static var KNOWN_VAULT_KEYS: Set<String> = [
        "accounts", "sync", "changes", "change_seals", "base_origin", "archive_purge_days", Entries.NEEDS_KEY,
    ]
    public static let KEEP_LOCAL = "local"
    public static let KEEP_REMOTE = "remote"
    public static let KEEP_BOTH = "both"
    public static let DEFAULT_RESOLUTION = KEEP_BOTH
    public static let STAT_KEYS = ["new", "updated", "archived", "removed", "unchanged", "push", "history_in",
                                   "history_out", "extra_in", "extra_out"]

    public static func content(_ entry: Obj) -> [String] {
        CONTENT_FIELDS.filter { $0 != "archived_at" }.map { Py.text(entry, $0) } +
            [Entries.isArchived(entry) ? "archived" : "", Entries.extraKey(entry)]
    }

    public static func same(_ a: Obj, _ b: Obj) -> Bool { Py.same(content(a), content(b)) }

    static func newer(_ a: Obj, _ b: Obj) -> Obj {
        Py.less(Py.textNoOr(a, "updated_at"), Py.textNoOr(b, "updated_at")) ? b : a
    }

    /// One entry both sides changed. `kind`: edit, archive, purge or missing.
    public final class Conflict: CustomStringConvertible {
        public let id: String
        public let base: Obj?, local: Obj?, remote: Obj?
        public let kind: String
        init(_ id: String, _ base: Obj?, _ local: Obj?, _ remote: Obj?, _ kind: String = "edit") {
            self.id = id; self.base = base; self.local = local; self.remote = remote; self.kind = kind
        }
        public var site: String { [local, remote, base].compactMap { $0 }.first.map { Py.textNoOr($0, "site") } ?? "" }
        public var description: String { "<Conflict \(kind) '\(site)' id=\(id.prefix(8))>" }
    }

    public final class Result {
        public let accounts: [Obj]
        public let conflicts: [Conflict]
        public let stats: [String: Int]
        public let extra: Obj
        init(_ accounts: [Obj], _ conflicts: [Conflict], _ stats: [String: Int], _ extra: Obj = Obj()) {
            self.accounts = accounts; self.conflicts = conflicts; self.stats = stats; self.extra = extra
        }
        func stat(_ k: String) -> Int { stats[k] ?? 0 }
        public var clean: Bool { conflicts.isEmpty }
        public var pulled: Int { ["new", "updated", "archived", "removed"].reduce(0) { $0 + stat($1) } }
        public var needsPush: Bool {
            !conflicts.isEmpty || stat("push") > 0 || stat("history_out") > 0 || stat("extra_out") > 0
        }
        public var changed: Bool { needsPush || pulled > 0 || stat("history_in") > 0 || stat("extra_in") > 0 }
        /// The stats as the PC's dict (its keys in their order).
        public var statsObj: Obj { Obj(STAT_KEYS.map { ($0, stat($0)) }) }

        public func summary() -> String {
            var parts = [("new", "added"), ("updated", "updated"), ("archived", "archived"), ("removed", "removed")]
                .filter { stat($0.0) > 0 }.map { "\(stat($0.0)) \($0.1)" }
            if stat("push") > 0 { parts.append("\(stat("push")) uploaded") }
            if !conflicts.isEmpty { parts.append("\(conflicts.count) to review") }
            if parts.isEmpty && (stat("history_in") > 0 || stat("history_out") > 0) { return "revision history updated" }
            if parts.isEmpty && (stat("extra_in") > 0 || stat("extra_out") > 0) { return "vault details updated" }
            return parts.isEmpty ? "already up to date" : parts.joined(separator: ", ")
        }
    }

    /// The entries by id, in their order.
    static func byId(_ vault: Obj?) -> (order: [String], map: [PyKey: Obj]) {
        var order: [String] = []
        var map: [PyKey: Obj] = [:]
        guard let vault, !vault.isEmpty else { return (order, map) }
        for a in (vault["accounts"] as? PyList)?.items ?? [] {
            guard let e = a as? Obj, Py.truthy(e["id"]), let id = e["id"] as? String else { continue }
            if map[PyKey(id)] == nil { order.append(id) }
            map[PyKey(id)] = e
        }
        return (order, map)
    }

    static func extraKeys(_ data: Obj?) -> Obj {
        Obj((data ?? Obj()).filter { !KNOWN_VAULT_KEYS.contains($0.key) }.map { ($0.key, $0.value) })
    }

    static func plain(_ value: Any?) -> String { Py.dumps(value, sortKeys: true) }

    static func needs(_ data: Obj) -> Obj {
        Entries.neededLevel(data) > 0 ? Obj([(Entries.NEEDS_KEY, data[Entries.NEEDS_KEY])]) : Obj()
    }

    /// The top-level keys this version does not know, from both sides.
    public static func mergeExtra(_ base: Obj?, _ local: Obj?, _ remote: Obj?) -> Obj {
        let b = extraKeys(base)
        let l = extraKeys(local)
        let r = extraKeys(remote)
        let merged = r.copy()
        merged.putAll(l)
        let lo = local ?? Obj()
        let ro = remote ?? Obj()
        // max() keeps the first of equals: this device's
        let needs = needs(Entries.neededLevel(ro) > Entries.neededLevel(lo) ? ro : lo)
        for key in l.keys where r.contains(key) {
            if b.contains(key) && plain(l[key]) == plain(b[key]) { merged[key] = r[key] }
        }
        merged.putAll(needs)
        return merged
    }

    /// Merge `remote` into `local` with `base` (or nil) as the common ancestor.
    public static func mergeVaults(_ base: Obj?, _ local: Obj?, _ remote: Obj?) -> Result {
        let baseById = byId(base)
        let localById = byId(local)
        let remoteById = byId(remote)
        var merged: [Obj] = []
        var conflicts: [Conflict] = []
        var stats = Dictionary(uniqueKeysWithValues: STAT_KEYS.map { ($0, 0) })
        func bump(_ key: String) { stats[key]! += 1 }
        let extra = mergeExtra(base, local, remote)
        let localExtra = extraKeys(local)
        localExtra.putAll(needs(local ?? Obj()))
        if plain(extra) != plain(localExtra) { stats["extra_in"] = 1 }
        let remoteExtra = extraKeys(remote)
        remoteExtra.putAll(needs(remote ?? Obj()))
        if plain(extra) != plain(remoteExtra) { stats["extra_out"] = 1 }

        func takeRemote(_ entry: Obj, _ was: Obj?) {
            if was == nil {
                bump("new")
            } else if Entries.isArchived(entry) && !Entries.isArchived(was!) {
                bump("archived")
            } else {
                bump("updated")
            }
            merged.append(entry)
        }

        func keepLocal(_ entry: Obj) {
            bump("push")
            merged.append(entry)
        }

        // `replaced`: the version of this phone that gives way. It goes into the history: a server that hands out
        // an old copy of the vault must not take the newest password away.
        func joined(_ chosen: Obj, _ l: Obj, _ r: Obj, replaced: Obj? = nil) -> Obj {
            let out = chosen.copy()
            Entries.mergeHistory(out, l, r)
            if let replaced { Entries.keepVersion(out, replaced) }
            let signature = Entries.historySignature(out)
            if signature != Entries.historySignature(l) { bump("history_in") }
            if signature != Entries.historySignature(r) { bump("history_out") }
            return out
        }

        var ordered = localById.order
        ordered += remoteById.order.filter { localById.map[PyKey($0)] == nil }
        ordered += baseById.order.filter { localById.map[PyKey($0)] == nil && remoteById.map[PyKey($0)] == nil }

        for id in ordered {
            let b = baseById.map[PyKey(id)]
            let l = localById.map[PyKey(id)]
            let r = remoteById.map[PyKey(id)]
            if l == nil && r == nil { continue }
            guard let l else {
                if b == nil {
                    takeRemote(r!, nil)
                } else if same(r!, b!) {
                    bump("push")
                } else {
                    conflicts.append(Conflict(id, b, nil, r, "purge"))
                }
                continue
            }
            guard let r else {
                if b == nil {
                    keepLocal(l)
                } else if !same(l, b!) {
                    conflicts.append(Conflict(id, b, l, nil, "purge"))
                } else if Entries.isArchived(l) {
                    bump("removed")
                } else if Changelog.movedAway(id, local, remote) {
                    bump("removed")
                } else {
                    conflicts.append(Conflict(id, b, l, nil, "missing"))
                }
                continue
            }
            if same(l, r) {
                merged.append(joined(newer(l, r), l, r))
                bump("unchanged")
            } else if b == nil {
                conflicts.append(Conflict(id, nil, l, r, "edit"))
            } else if same(l, b!) {
                takeRemote(joined(r, l, r, replaced: l), l)
            } else if same(r, b!) {
                keepLocal(joined(l, l, r))
            } else {
                conflicts.append(Conflict(id, b, l, r, Entries.isArchived(l) != Entries.isArchived(r) ? "archive" : "edit"))
            }
        }
        return Result(merged, conflicts, stats, extra)
    }

    static func archivedCopy(_ entry: Obj) -> Obj {
        let copy = entry.copy()
        copy["id"] = Entries.newId()
        copy["archived_at"] = Py.truthy(entry["archived_at"]) ? entry["archived_at"] : Entries.utcNow()
        copy.remove(Entries.MOVED_KEY)
        copy["updated_at"] = Entries.utcNow()
        return copy
    }

    static func activeCopy(_ entry: Obj) -> Obj {
        let copy = entry.copy()
        copy["id"] = Entries.newId()
        copy["updated_at"] = Entries.utcNow()
        copy.remove(Entries.MOVED_KEY)
        return copy
    }

    static func winner(_ kept: Obj, _ lost: Obj) -> Obj {
        let out = kept.copy()
        Entries.mergeHistory(out, kept, lost)
        Entries.addRevision(out, Entries.snapshot(lost), Entries.changedFields(lost, kept))
        return out
    }

    /// The user's decisions folded back in: the final list of entries.
    public static func resolve(_ result: Result, _ choices: [String: String]? = nil) -> [Obj] {
        var accounts = result.accounts
        for conflict in result.conflicts {
            let choice = choices?[conflict.id] ?? DEFAULT_RESOLUTION
            guard let local = conflict.local, let remote = conflict.remote else {
                let survivor = conflict.local ?? conflict.remote!
                if choice == (conflict.local == nil ? KEEP_REMOTE : KEEP_LOCAL) || choice == KEEP_BOTH {
                    accounts.append(survivor)
                } else {
                    accounts.append(archivedCopy(survivor))
                }
                continue
            }
            switch choice {
            case KEEP_LOCAL: accounts.append(winner(local, remote))
            case KEEP_REMOTE: accounts.append(winner(remote, local))
            default:
                accounts.append(local)
                accounts.append(activeCopy(remote))
            }
        }
        return accounts
    }

    /// A whole vault around a merged list, keeping the vault's other keys.
    public static func mergedVault(_ local: Obj?, _ accounts: [Obj], _ extra: Obj? = nil) -> Obj {
        let out = local?.copy() ?? Obj()
        out.putAll(extra)
        out["accounts"] = PyList(accounts.map { $0 as Any? })
        return out
    }
}

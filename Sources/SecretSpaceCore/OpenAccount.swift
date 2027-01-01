import Foundation

/// A change refused because the vault is someone else's to change, or a newer app's.
public final class ReadOnlyVault: SecretSpaceError, @unchecked Sendable {}

/// An unlocked account as the app shows it: every vault's data in memory,
/// and the operations of the PC app's main window -- each change noted in
/// the vault's signed change log and written at once, a reader's vault and a
/// newer app's left alone, and Sync with its questions.
///
/// A sync may run on one thread while the user goes on reading and changing
/// on another (6.0.1): every change is made and written in one step
/// (Account.locked), and a sync puts a merged vault in place only of the very
/// one it merged (`replace`), so no change is ever written over. Two syncs
/// never run at once: the caller sees to that.
public final class OpenAccount {
    /// As many lines of a vault's change log as the PC's Activity shows.
    public static let ACTIVITY_SHOWN = 200

    /// The post-quantum state of an Activity line (SecretSpace 5.0,
    /// DESIGN-PQC.md §14 item 4): sealed by a valid seal of its author; its
    /// author has known PQ keys but no valid seal covers it yet (a muted
    /// note, never BAD); its author has no PQ keys known here.
    public static let PQ_SEALED = "sealed"
    public static let PQ_NOT_SEALED = "not sealed yet"
    public static let PQ_CLASSIC = "classic"

    public let account: Account
    /// Each vault's data by id. A vault that is here is never changed in place: a change puts another object there.
    public private(set) var data: [String: Obj] {
        get { account.locked { held } }
        set { account.locked { held = newValue } }
    }
    private var held: [String: Obj] = [:]

    public init(_ account: Account) { self.account = account }

    public struct VaultInfo {
        public let id: String, name: String, role: String
        public let canWrite: Bool, shared: Bool, personal: Bool, goneFromServer: Bool
        /// "Check the members of this vault" (AccountSync.upgradeState).
        public let checkMembers: Bool
        /// "" or "SecretSpace 2.0 or newer": what this vault needs to be changed here.
        public let newerAppText: String
    }

    /// Read every vault from disk; returns the names of those that could not be read.
    @discardableResult
    public func load() -> [String] {
        account.locked {
            data.removeAll()
            return takeNew()
        }
    }

    /// The vaults that are on this phone and not in memory yet; those that are gone go from memory. What is in memory
    /// is what is on disk (`change`). Returns the names of those that could not be read.
    @discardableResult
    private func takeNew() -> [String] {
        account.locked {
            var unreadable: [String] = []
            let ids = account.vaultIds()
            data = data.filter { ids.contains($0.key) }
            for id in ids where data[id] == nil {
                guard let file = try? account.vaultFile(id) else { continue }
                do {
                    data[id] = file.hasFile ? try file.load() : Entries.emptyVault()
                } catch {
                    unreadable.append(file.name)
                }
            }
            return unreadable
        }
    }

    /// A sync's result for a vault, in place of the one it was made from (`merged`, the object `data` held). False,
    /// and nothing written, when the user has changed the vault since: the sync takes it as it is now.
    private func replace(_ id: String, _ file: VaultFile, _ merged: Obj, with new: Obj) throws -> Bool {
        try account.locked {
            guard data[id] === merged else { return false }
            try file.save(new)
            data[id] = new
            return true
        }
    }

    /// How often a vault that is being changed all the time is taken up again before it is left for the next sync.
    private static let TRIES = 10

    public func vaults() -> [VaultInfo] {
        let data = data
        return account.vaultIds().filter { data[$0] != nil }.compactMap { id in
            guard let file = try? account.vaultFile(id) else { return nil }
            let needs = Entries.neededVersion(data[id]!)
            return VaultInfo(id: id, name: file.name, role: account.vaultRole(id), canWrite: account.canWrite(id),
                             shared: id != account.personalId && account.isShared(id), personal: file.personal,
                             goneFromServer: account.vaultRecord(id).flag("gone_from_server"),
                             checkMembers: account.vaultRecord(id).flag("check_members"),
                             newerAppText: account.needsNewerApp(id)
                                 ? (needs.isEmpty ? "a newer SecretSpace" : "SecretSpace \(needs) or newer") : "")
        }
    }

    // ------------------------------------------------------------------ reading
    /// vault.sort_accounts: by date (undated last) or by name, A-Z on ties.
    public func sorted(_ entries: [Obj], _ order: String = "modified_desc") -> [Obj] {
        func nameKey(_ e: Obj) -> [String] {
            [Py.textNoOr(e, "site").lowercased(), Py.textNoOr(e, "username").lowercased()]
        }
        let byName = Py.sorted(entries) {
            order == "name_desc" ? Py.cmp(nameKey($0), nameKey($1)) > 0 : Py.cmp(nameKey($0), nameKey($1)) < 0
        }
        if order != "modified_desc" && order != "modified_asc" { return byName }
        let dated = Py.sorted(byName.filter { Py.truthy($0["updated_at"]) }) {
            let c = Py.cmp(Py.str($0["updated_at"]), Py.str($1["updated_at"]))
            return order == "modified_desc" ? c > 0 : c < 0     // a stable sort either way, as Python's reverse=True
        }
        return dated + byName.filter { !Py.truthy($0["updated_at"]) }
    }

    /// The entries of a vault the list shows: live (or archived), matching `query`.
    public func entries(_ vaultId: String, query: String = "", archived: Bool = false,
                        order: String = "modified_desc") -> [Obj] {
        let all = Entries.accountsOf(data[vaultId] ?? Obj()).filter { Entries.isArchived($0) == archived }
        let q = Py.strip(query).lowercased()
        let found = q.isEmpty ? all : all.filter { e in
            ["site", "username", "url"].contains { Py.text(e, $0).lowercased().contains(q) }
        }
        if archived {
            return Py.sorted(found) { Py.cmp(Py.text($0, "archived_at"), Py.text($1, "archived_at")) > 0 }
        }
        return sorted(found, order)
    }

    /// "All vaults" (the PC's list with every vault at once): the entries of
    /// every vault, searched and ordered together, each with its vault.
    public func allEntries(_ query: String = "", order: String = "modified_desc") -> [(String, Obj)] {
        var home: [ObjectIdentifier: String] = [:]
        var all: [Obj] = []
        for id in account.vaultIds() where data[id] != nil {
            for e in entries(id, query: query, order: order) {
                home[ObjectIdentifier(e)] = id
                all.append(e)
            }
        }
        return sorted(all, order).map { (home[ObjectIdentifier($0)]!, $0) }
    }

    public func find(_ vaultId: String, _ entryId: String) -> Obj? { data[vaultId].flatMap { Entries.findEntry($0, entryId) } }

    // ------------------------------------------------------------------ changing
    /// Change a vault: `change` edits its data, then what changed goes into
    /// the signed change log and the vault is written. Nothing is written,
    /// and ReadOnlyVault raised, for a vault this account may only read.
    @discardableResult
    public func change<T>(_ vaultId: String, _ change: (Obj) throws -> T) throws -> T {
        try account.locked { try changeNow(vaultId, change) }
    }

    private func changeNow<T>(_ vaultId: String, _ change: (Obj) throws -> T) throws -> T {
        let file = try account.vaultFile(vaultId)
        if !account.canWrite(vaultId) {
            throw ReadOnlyVault(account.needsNewerApp(vaultId)
                ? "\u{201C}\(file.name)\u{201D} was changed by a newer SecretSpace: update this one to change it."
                : "\u{201C}\(file.name)\u{201D} is shared with you for reading only.")
        }
        guard let current = data[vaultId] else { throw NotFoundError("The vault \u{201C}\(file.name)\u{201D} is not open.") }
        let before = Py.deepCopyObj(current)
        let working = Py.deepCopyObj(current)
        let result = try change(working)
        try Changelog.record(working, before, account.username, account.keyset, file.hex, file.fmt)
        try file.save(working)
        data[vaultId] = working
        return result
    }

    @discardableResult
    public func add(_ vaultId: String, _ site: String, _ username: String, _ password: String, notes: String = "",
                    totp: String = "", url: String = "") throws -> Obj {
        try change(vaultId) { Entries.addAccount($0, site, username, password, notes: notes, totp: totp, url: url) }
    }

    @discardableResult
    public func edit(_ vaultId: String, _ entryId: String, _ fields: [(String, String?)]) throws -> Bool {
        try change(vaultId) {
            guard let e = Entries.findEntry($0, entryId) else { throw NotFoundError("That entry is gone.") }
            return try Entries.updateEntry(e, fields)
        }
    }

    @discardableResult
    public func edit(_ vaultId: String, _ entryId: String, _ fields: KeyValuePairs<String, String?>) throws -> Bool {
        try edit(vaultId, entryId, fields.map { ($0.key, $0.value) })
    }

    @discardableResult
    public func archive(_ vaultId: String, _ entryId: String) throws -> Bool { try change(vaultId) { Entries.archiveAccount($0, entryId) } }
    @discardableResult
    public func restore(_ vaultId: String, _ entryId: String) throws -> Bool { try change(vaultId) { Entries.restoreAccount($0, entryId) } }
    @discardableResult
    public func purge(_ vaultId: String, _ entryId: String) throws -> Bool { try change(vaultId) { Entries.purgeAccount($0, entryId) } }
    @discardableResult
    public func revert(_ vaultId: String, _ entryId: String, _ rid: String) throws -> Bool {
        try change(vaultId) { d in Entries.findEntry(d, entryId).map { Entries.revertEntry($0, rid) } ?? false }
    }
    public func clearHistory(_ vaultId: String, _ entryId: String) throws {
        try change(vaultId) { d in if let e = Entries.findEntry(d, entryId) { Entries.clearHistory(e) } }
    }

    /// Move a live entry to another vault; the original goes once the copy has arrived.
    @discardableResult
    public func move(_ fromId: String, _ entryId: String, _ toId: String) throws -> Obj? {
        if !account.canWrite(toId) {
            throw ReadOnlyVault("\u{201C}\(try account.vaultFile(toId).name)\u{201D} is shared with you for reading only.")
        }
        return try account.locked {
            var moved: Obj? = nil
            try change(fromId) { source in
                guard let current = self.data[toId] else { return }
                let target = Py.deepCopyObj(current)
                moved = Entries.move(source, target, entryId, toId)
                if moved == nil { return }
                try self.change(toId) { t in t.clear(); t.putAll(target) }
            }
            try finishMoves()
            return moved
        }
    }

    // ------------------------------------------------------------------ the vaults (the PC's Vaults window)
    /// A new, empty vault on this phone; the next Sync puts it on the server.
    @discardableResult
    public func createVault(_ name: String) throws -> String {
        try account.locked {
            let made = try account.createVault(name)
            data[made.hex] = try made.load()
            return made.hex
        }
    }

    /// The owner's new name for a vault; told to the server at the next Sync.
    public func renameVault(_ vaultId: String, _ name: String) throws {
        if account.vaultRole(vaultId) != AccountStore.ROLE_OWNER {
            throw ReadOnlyVault("Only an owner of \u{201C}\(try account.vaultFile(vaultId).name)\u{201D} can rename it.")
        }
        try account.renameVault(vaultId, name)
    }

    /// Delete it (or leave someone else's), on the server first.
    public func deleteVault(_ vaultId: String) throws {
        try AccountSync.deleteVault(account, vaultId)
        data[vaultId] = nil
    }

    /// Right after the unlock (AccountSync.checkMembership): the vaults this
    /// account was removed from go now, not at the next Sync. Their names.
    @discardableResult
    public func checkMembership() throws -> [String] {
        let server = try talkTo(try AccountSync.serverFor(account))
        defer { account.locked { talkingTo = nil } }
        let removed = try AccountSync.checkMembership(account, server)
        if !removed.isEmpty {
            account.locked {
                let kept = Set(account.vaultIds())
                data = data.filter { kept.contains($0.key) }
            }
        }
        return removed
    }

    /// A vault not on the server and kept here goes (back) on it at the next Sync. Returns its id, which is a new one
    /// when the server has another vault with the old one.
    @discardableResult
    public func putVaultBack(_ vaultId: String) throws -> String {
        try account.locked {
            let id = try AccountSync.putVaultBack(account, vaultId)
            if id != vaultId {
                data[vaultId] = nil
                data[id] = try account.vaultFile(id).load()
            }
            return id
        }
    }

    // ------------------------------------------------------------------ sharing (the PC's Members window)
    /// Why the vault cannot be shared now, or "".
    public func whyNotShare(_ vaultId: String) -> String { AccountSync.whyNotShare(account, vaultId) }

    public func members(_ vaultId: String) throws -> [AccountSync.Member] {
        try AccountSync.sharing(account) { try AccountSync.listMembers(account, $0, vaultId) }
    }

    // ------------------------------------------------------------------ post-quantum (DESIGN-PQC.md §14: always on)
    /// The status line under Settings -> Post-quantum protection (the PC's
    /// dialogs.pq_hint). Always on from SecretSpace 5.0 (§14 item 1): no switch
    /// any more. Before iOS 26 it says what owner decision I says
    /// (AccountCrypto.PQ_VAULTS_NEED_IOS), permanently.
    public func pqHint() -> String {
        if !AccountCrypto.pqAvailable { return AccountCrypto.PQ_VAULTS_NEED_IOS }
        if account.server == nil {
            return "Always on. Your post-quantum keys are published when this account goes on a server."
        }
        if account.pqPublished {
            return "Always on. Your post-quantum keys are on the server; vault keys are wrapped with X25519 + " +
                "ML-KEM-768 and signed with Ed25519 + ML-DSA-65."
        }
        return "Always on. Your post-quantum keys are published at the next sync."
    }

    /// The fingerprint dialog's word on SecretSpace 5.0's fingerprint v2 (sharing_ui.fingerprint_note).
    public func fingerprintNote(_ keys: AccountSync.ContactKeys) -> String {
        let who = keys.username
        if keys.fingerprintV2 {
            return "The fingerprint changed in SecretSpace 5.0: it now covers \(who)'s post-quantum keys too. If you " +
                "compared an earlier one, compare once more."
        }
        return "\(who) has no post-quantum keys yet, so this is the fingerprint of SecretSpace 4. It changes once they " +
            "update to 5.0."
    }

    /// Someone's keys from the server, to compare their fingerprint before sharing or trusting them.
    public func lookUp(_ username: String) throws -> AccountSync.ContactKeys {
        try AccountSync.sharing(account) { try AccountSync.lookupContact(account, $0, Py.strip(username)) }
    }

    /// After the fingerprint was compared and matched.
    public func share(_ vaultId: String, _ keys: AccountSync.ContactKeys, _ role: String) throws {
        try AccountSync.sharing(account) { try AccountSync.shareVault(account, $0, vaultId, keys, role) }
    }

    /// "Check the members of this vault": every other member with their fingerprint.
    public func membersToCheck(_ vaultId: String) throws -> [AccountSync.MemberCheck] {
        try AccountSync.sharing(account) { try AccountSync.membersToCheck(account, $0, vaultId) }
    }

    /// The fingerprint matched, and they belong in this vault: they may get its next key.
    public func confirmMember(_ vaultId: String, _ keys: AccountSync.ContactKeys) throws {
        try AccountSync.confirmMember(account, vaultId, keys)
    }

    /// Members -> Check: the fingerprint matched, so this phone trusts these keys from now on.
    public func trust(_ keys: AccountSync.ContactKeys) throws { try AccountSync.trustContact(account, keys, true) }

    public func setRole(_ vaultId: String, _ username: String, _ role: String) throws {
        try AccountSync.sharing(account) { _ = try $0.putMember(vaultId, username, role) }
    }

    /// A new key for the vault, taking `remove` out in the same step; the vault is synced first.
    public func changeKey(_ vaultId: String, remove: [String] = []) throws {
        try AccountSync.sharing(account) { _ = try newKey($0, vaultId, remove: remove) }
    }

    /// AccountSync.changeKey on the vault as it is here, which stays in step with whatever the user does meanwhile.
    private func newKey(_ server: AccountServer, _ vaultId: String, remove: [String] = []) throws -> Obj {
        for _ in 1..<Self.TRIES {
            do { return try newKeyOnce(server, vaultId, remove: remove) } catch is ChangedMeanwhile {}
        }
        return try newKeyOnce(server, vaultId, remove: remove)
    }

    private func newKeyOnce(_ server: AccountServer, _ vaultId: String, remove: [String]) throws -> Obj {
        guard let shown = data[vaultId] else { throw NotFoundError("That vault is not open.") }
        return try AccountSync.changeKey(account, server, vaultId, Py.deepCopyObj(shown), remove: remove) {
            try replace(vaultId, $0, shown, with: $1)
        }
    }

    // ------------------------------------------------------------------ import and export (the PC's dialogs)
    public struct ImportPlan {
        public let rows: [Importers.Row]
        public let duplicates: Int
        public let dropped: [String]
        public var carried: [String] { Importers.importedFields(rows) }
    }

    /// What an import would add to the vault (dialogs._finish_import): rows
    /// that carry something, a nameless one called "(unknown)", and none that
    /// is already there or twice in the file (same name, username, password).
    public func planImport(_ vaultId: String, _ parsed: Importers.Result) -> ImportPlan {
        var seen = Set(Entries.accountsOf(data[vaultId] ?? Obj()).map {
            Py.dumps(PyList([Py.text($0, "site"), Py.text($0, "username"), Py.text($0, "password")]))
        })
        var fresh: [Importers.Row] = []
        var duplicates = 0
        for row in parsed.rows {
            if row.site.isEmpty && row.username.isEmpty && row.password.isEmpty { continue }
            let named = row.site.isEmpty ? Importers.Row("(unknown)", row.username, row.password, row.notes, row.totp, row.url) : row
            if !seen.insert(Py.dumps(PyList([named.site, named.username, named.password]))).inserted {
                duplicates += 1
            } else {
                fresh.append(named)
            }
        }
        return ImportPlan(rows: fresh, duplicates: duplicates, dropped: parsed.dropped)
    }

    /// Add the planned rows in one change (one line in the log for many); an address the field would refuse is
    /// not kept (ssh://, sftp:// and rdp:// are).
    @discardableResult
    public func importRows(_ vaultId: String, _ rows: [Importers.Row]) throws -> Int {
        try change(vaultId) { d in
            for r in rows {
                Entries.addAccount(d, r.site, r.username, r.password, notes: r.notes, totp: r.totp,
                                   url: Weblink.storable(r.url))
            }
            return rows.count
        }
    }

    // ------------------------------------------------------------------ activity (the PC's Activity window)
    /// One line of Activity. `state`: Changelog.OK / BAD / UNKNOWN (Ed25519,
    /// which alone decides OK / BAD); `pq`: PQ_SEALED (a post-quantum seal by
    /// the line's author checks it, Changelog.pqChecked), PQ_NOT_SEALED (the
    /// author has known PQ keys, and no valid seal of theirs covers the line
    /// yet: their next sync seals it) or PQ_CLASSIC (no PQ keys known for the
    /// author -- and every line before iOS 26, where no ML-DSA key is checked).
    public struct ActivityRow {
        public let at: String, by: String, what: String
        /// Changelog.OK, BAD or UNKNOWN.
        public let state: String
        public let pq: String

        public init(at: String, by: String, what: String, state: String, pq: String = OpenAccount.PQ_CLASSIC) {
            self.at = at
            self.by = by
            self.what = what
            self.state = state
            self.pq = pq
        }
    }

    /// The vault's change log, newest first (the last 200), each line's signature checked (sharing_ui.activity_rows).
    public func activity(_ vaultId: String) throws -> [ActivityRow] {
        let hex = try account.vaultFile(vaultId).hex
        let seals = Changelog.sealsOf(data[vaultId])
        var keys: [String: Data?] = [:]
        return Changelog.linesOf(data[vaultId]).suffix(Self.ACTIVITY_SHOWN).reversed().map { line in
            let by = Py.text(line, "by")
            if keys[by] == nil { keys[by] = .some(AccountCrypto.pqAvailable ? account.mldsaKeyFor(by) : nil) }
            let pq: String
            if keys[by]! == nil {
                pq = Self.PQ_CLASSIC
            } else if !seals.isEmpty && Changelog.pqChecked(line, seals, hex, keys[by]!) {
                pq = Self.PQ_SEALED
            } else {
                pq = Self.PQ_NOT_SEALED
            }
            return ActivityRow(at: Py.text(line, "at"), by: by, what: Changelog.describe(line),
                               state: Changelog.check(line, hex, account.signingKeyFor(by)), pq: pq)
        }
    }

    /// The post-quantum seals that did not check out, for a note (sharing_ui.ignored_seals). They are
    /// ignored; a line is never bad for it. None before iOS 26, where no seal is judged.
    public func ignoredSeals(_ vaultId: String) throws -> [Changelog.SealProblem] {
        let vault = data[vaultId]
        return Changelog.sealProblems(Changelog.linesOf(vault), Changelog.sealsOf(vault),
                                      try account.vaultFile(vaultId).hex) { self.account.mldsaKeyFor($0) }
    }

    /// Authors with seals in this vault whose post-quantum keys this phone does not hold yet: Check
    /// signatures fetches them. None before iOS 26, which cannot check those keys.
    public func sealedWithoutKeys(_ vaultId: String) -> [String] {
        guard AccountCrypto.pqAvailable else { return [] }
        var seen = Set<String>()
        return Changelog.sealsOf(data[vaultId]).map { $0["by"] as! String }.filter {
            $0 != account.username && account.contact($0) != nil && account.mldsaKeyFor($0) == nil && seen.insert($0).inserted
        }
    }

    /// Fetch the keys of people this phone has not met, so their lines can be
    /// checked (not marked as compared), and the post-quantum keys of known
    /// people who published them since, so their seals can be.
    public func fetchKeys(_ names: [String]) throws {
        try AccountSync.sharing(account) { server in
            for who in names {
                guard let keys = try? AccountSync.lookupContact(account, server, who) else { continue }  // no such account any more
                if keys.status == "new" {
                    try AccountSync.trustContact(account, keys, false)
                } else {
                    try AccountSync.notePqKeys(account, keys)         // a known contact's PQ keys, for their seals
                }
            }
        }
    }

    /// What the server noted about the vault, newest first: (when, "who did what · from where"). Owners only.
    public func serverLog(_ vaultId: String) throws -> [(String, String)] {
        try AccountSync.sharing(account) { try $0.vaultLog(vaultId) }.reversed().map { line in
            let plain = Py.native(line) as! Obj
            let address = Py.text(plain, "address")
            return (Py.text(plain, "at"), (plain.contains("by") ? Py.str(plain["by"]) : "?") + " " +
                    Changelog.describeServerLine(plain) + (address.isEmpty ? "" : "   \u{00B7}   from \(address)"))
        }
    }

    /// Where a vault lives, in words (the PC's vaults_ui._status); `true` when it is a warning.
    public func vaultStatus(_ vaultId: String) -> (String, Bool) {
        if vaultId == account.personalId { return ("Your own vault. It comes with the account.", false) }
        let record = account.vaultRecord(vaultId)
        let role = account.vaultRole(vaultId)
        if record.flag("gone_from_server") {
            if record.flag("id_taken") {
                return ("Not on the server: it has another vault with this one's ID. Kept on this phone only, and not synced.", true)
            }
            return (role != AccountStore.ROLE_OWNER
                    ? "No longer shared with you, or deleted. Kept on this phone only, and no longer synced."
                    : "Not on the server any more. Kept on this phone only, and no longer synced.", true)
        }
        if account.server == nil { return ("On this phone.", false) }
        if record.flag("check_members") {
            return ("Check the members of this vault. It gets its new post-quantum key once you have confirmed everyone.", true)
        }
        if record.flag("on_server") {
            let others = (record.int("members") ?? 1) - 1
            if role != AccountStore.ROLE_OWNER {
                return ("Shared with you \u{2014} you are \(role == AccountStore.ROLE_EDITOR ? "an editor" : "a reader").", false)
            }
            if others > 0 { return ("Shared with \(others) other \(others == 1 ? "person" : "people").", false) }
            return ("On the server \u{2014} your other devices get it when they sync.", false)
        }
        return ("On this phone until the next sync puts it on the server.", false)
    }

    // ------------------------------------------------------------------ housekeeping
    /// vault.archive_purge_days: 0 = keep archived entries until deleted by hand.
    public func purgeDays(_ vaultId: String) -> Int {
        let days: Int
        switch data[vaultId]?["archive_purge_days"] {
        case let r as Bool: days = r ? 1 : 0
        case let r as Int: days = r
        case let r as String: days = Int(Py.strip(r)) ?? 0
        case let r as Double: days = r.isFinite && abs(r) < 1e9 ? Int(r) : 0
        default: days = 0
        }
        return (1...3650).contains(days) ? days : 0
    }

    public func setPurgeDays(_ vaultId: String, _ days: Int) throws {
        try change(vaultId) { d in if days > 0 { d["archive_purge_days"] = days } else { d.remove("archive_purge_days") } }
    }

    static func isStamp(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard u.count == 20 else { return false }
        for (i, c) in u.enumerated() {
            switch i {
            case 4, 7: if c != UInt8(ascii: "-") { return false }
            case 10: if c != UInt8(ascii: "T") { return false }
            case 13, 16: if c != UInt8(ascii: ":") { return false }
            case 19: if c != UInt8(ascii: "Z") { return false }
            default: if !(0x30...0x39).contains(c) { return false }
            }
        }
        return true
    }

    /// Archived entries past each vault's keep-for limit go; returns how many.
    @discardableResult
    public func autoPurge(now: Date = Date()) throws -> Int {
        try account.locked { try purgeOld(now) }
    }

    private func purgeOld(_ now: Date) throws -> Int {
        var total = 0
        for id in account.vaultIds() where data[id] != nil {
            let days = purgeDays(id)
            if days == 0 || !account.canWrite(id) { continue }
            let cutoff = UTC.stamp(now.timeIntervalSince1970 - Double(days) * 86400)
            let doomed = Entries.accountsOf(data[id]!).filter {
                guard Entries.isArchived($0), let at = $0["archived_at"] as? String, Self.isStamp(at) else { return false }
                return Py.less(at, cutoff)
            }.map { $0["id"] as! String }
            if doomed.isEmpty { continue }
            try change(id) { d in for e in doomed { Entries.purgeAccount(d, e) } }
            total += doomed.count
        }
        return total
    }

    /// moves.arrived_in + settle: originals whose copy is on the server (or on disk) go.
    @discardableResult
    public func finishMoves() throws -> [String] { try account.locked { try settleMoves() } }

    private func settleMoves() throws -> [String] {
        var synced: [String: [Any?]] = [:]
        func arrived(_ vaultId: String?, _ entryId: String?) -> Bool {
            guard let vaultId, data[vaultId] != nil else { return false }
            if synced[vaultId] == nil {
                var there: Obj? = nil
                if let file = try? account.vaultFile(vaultId) {
                    there = account.server != nil ? file.loadBase() : (file.hasFile ? try? file.load() : nil)
                }
                synced[vaultId] = Entries.accountsOf(there ?? Entries.emptyVault()).map { $0["id"] }
            }
            return Py.isIn(entryId, synced[vaultId]!)
        }
        var changed: [String] = []
        for id in account.vaultIds() where data[id] != nil {
            if !account.canWrite(id) { continue }
            let probe = Py.deepCopyObj(data[id]!)
            if Entries.settle(probe, arrived) > 0 {
                try change(id) { d in Entries.settle(d, arrived) }
                changed.append(id)
            }
        }
        return changed
    }

    // ------------------------------------------------------------------ Sync
    public final class SyncReport {
        public internal(set) var changes: [String] = []
        public internal(set) var readOnly: [String] = []
        public internal(set) var tooNew: [String] = []
        public internal(set) var leftForLater: [String] = []
        /// The vaults an error of their own kept from syncing; the others were synced.
        public internal(set) var failed: [AccountSync.VaultFailure] = []
        public internal(set) var vaultList: AccountSync.VaultChanges? = nil
        /// The vaults that got a new, post-quantum key by themselves (owner decision U).
        public internal(set) var upgraded: [String] = []
        /// The vaults newly marked "Check the members of this vault": no new key by itself before the user did.
        public internal(set) var toCheck: [String] = []
    }

    /// One press of Sync (the PC's account_sync_ui.run_sync): log in once,
    /// make the list of vaults the same here and there, then sync each vault.
    /// When one has conflicts, `decide(vault name, result)` is asked for a
    /// choice per conflict id (Merge.KEEP_*), or nil to leave that vault for
    /// the next Sync. Runs off the main thread; `decide` may wait for the user.
    /// The user may change any vault meanwhile: such a change is merged in, or
    /// is there for the next sync, and never lost.
    /// A vault with an error of its own is left alone and named in `failed`,
    /// and the others go on; no server or no login ends the sync.
    /// One login and one server object (one URLSession: its connection is
    /// kept for the next request) carry the whole sync; `server`, when given,
    /// is that object (a test's). `registerAgain`: as for AccountSync.loggedIn.
    @discardableResult
    public func sync(server given: AccountServer? = nil, registerAgain: Bool = false,
                     _ decide: (String, Merge.Result) throws -> [String: String]?) throws -> SyncReport {
        let report = SyncReport()
        let server = try talkTo(try given ?? AccountSync.serverFor(account))
        defer { account.locked { talkingTo = nil } }
        _ = try AccountSync.loggedIn(account, server, registerAgain: registerAgain)
        defer { server.logout() }
        let list = try AccountSync.reconcileVaults(account, server, keepGoing: true)
        report.vaultList = list
        report.failed = list.failed
        func syncable() throws -> [String] {
            // Not one that failed already: the key the server offers for it may be the reason.
            try AccountSync.syncableVaults(account, server).filter { id in !report.failed.contains { $0.id == id } }
        }
        var queue = try syncable()
        takeNew()
        var movesDone = false
        while true {
            if queue.isEmpty && !movesDone {
                movesDone = true
                let still = try syncable()
                queue += try finishMoves().filter { still.contains($0) }
            }
            if queue.isEmpty { break }
            let id = queue.removeFirst()
            do { try syncOne(server, id, decide, report) } catch let e as SyncError where !e.endsSync {
                report.failed.append(.init(id: id, name: try account.vaultFile(id).name, reason: messageOf(e)))
            }
        }
        func marked() -> [String] { account.vaultIds().filter { account.vaultRecord($0).flag("check_members") } }
        let before = marked()
        try upgrade(server, report)
        report.toCheck = try marked().filter { !before.contains($0) }.map { try account.vaultFile($0).name }
        return report
    }

    /// Owner decision U (SecretSpace 5.0): the vaults this account owns whose
    /// key is not post-quantum for every member yet get a new one by
    /// themselves, once every member has post-quantum keys
    /// (AccountSync.upgradeVaults). Once per sync, after everything else; the
    /// sync summary says which (the PC's account_sync_ui._upgrade_step).
    /// Never before iOS 26 (pqUpgradeDue).
    private func upgrade(_ server: AccountServer, _ report: SyncReport) throws {
        let failed = Set(report.failed.map { $0.id })
        let waiting = account.vaultIds().filter {
            let record = account.vaultRecord($0)
            return $0 != account.personalId && data[$0] != nil && account.vaultRole($0) == AccountStore.ROLE_OWNER &&
                record.flag("on_server") && !record.flag("gone_from_server") && !failed.contains($0)
        }
        if waiting.isEmpty || !account.pqReady { return }
        let done: [(String, Obj)]
        do {
            done = try AccountSync.upgradeVaults(account, server, waiting) { try newKey(server, $0) }
        } catch is SyncError {
            return                                      // never stops a sync; the next one tries again
        }
        for (id, _) in done { report.upgraded.append(try account.vaultFile(id).name) }
    }

    /// The choices the user made for a vault, and which versions they saw.
    private struct Decided {
        let about: String
        let choices: [String: String]

        /// The same conflicts, between the same versions?
        static func about(_ result: Merge.Result) -> String {
            Py.dumps(PyList(result.conflicts.map { PyList([$0.id, $0.kind, $0.local, $0.remote]) }), sortKeys: true)
        }
    }

    private func syncOne(_ server: AccountServer, _ id: String, _ decide: (String, Merge.Result) throws -> [String: String]?,
                         _ report: SyncReport) throws {
        var decided: Decided? = nil
        var refused = false
        for _ in 0..<Self.TRIES {
            do { return try syncOnce(server, id, decide, report, &decided) } catch let e as Conflict409 {
                if refused { throw e }
                refused = true                          // the server moved on: merge again
            } catch is ChangedMeanwhile {
                // The user did: merge again, with what they just saved.
            }
        }
        report.leftForLater.append(try account.vaultFile(id).name)
    }

    private func syncOnce(_ server: AccountServer, _ id: String, _ decide: (String, Merge.Result) throws -> [String: String]?,
                          _ report: SyncReport, _ decided: inout Decided?) throws {
        let session = try VaultSync(account, server, id)
        let name = session.file.name
        do {
            guard let shown = data[id] else {
                throw SyncError("The vault on this phone cannot be read. Nothing was changed.")
            }
            let local = Py.deepCopyObj(shown)
            let result = try session.prepare(local)
            if !session.hasWork() {
                try session.settleBase(local)
                return
            }
            var choices: [String: String]? = nil
            if !result.conflicts.isEmpty {
                // Asked once, not again because the vault was changed elsewhere meanwhile.
                let about = Decided.about(result)
                if decided?.about != about {
                    guard let chosen = try decide(name, result) else {
                        report.leftForLater.append(name)
                        return
                    }
                    decided = Decided(about: about, choices: chosen)
                }
                choices = decided?.choices
            }
            try session.commit(local, choices) { try replace(id, session.file, shown, with: $0) }
            if result.pulled > 0 || !result.conflicts.isEmpty { report.changes.append("\(name): \(result.summary())") }
            if !account.canWrite(id) && result.needsPush { report.readOnly.append(name) }
        } catch is NeedsNewerApp {
            report.tooNew.append(name)
        }
    }

    /// The server a sync is talking to now (`stopSync`).
    private var talkingTo: AccountServer? = nil
    private var stopped = false

    private func talkTo(_ server: AccountServer) throws -> AccountServer {
        try account.locked {
            if stopped { throw SyncStopped() }
            talkingTo = server
            return server
        }
    }

    /// The account was locked: a sync that is still at it ends now, with SyncStopped, instead of waiting for a server
    /// that may not answer. Cut off anywhere it leaves everything whole; the next one goes on.
    public func stopSync() {
        account.locked {
            stopped = true
            return talkingTo
        }?.stop()
    }

    // ------------------------------------------------------------------ what is not on the server yet
    /// One vault that differs from what this phone and the server last agreed on.
    public struct Unsynced: Equatable {
        public enum Why: Equatable {
            /// Changes the next sync sends.
            case changes
            /// Not on the server at all, until the next sync puts it there.
            case newVault
            /// Not on the server, and no sync puts it there: gone from it, never taken, or this phone does not sync
            /// such a vault (before iOS 26).
            case hereOnly
            /// Changes no sync can send: the vault may only be read.
            case readOnly
            /// It cannot be read here, so nobody can tell.
            case unknown
        }
        public let id: String
        public let name: String
        public let why: Why
        /// How many entries are different here (all of them for a vault that is not on the server); nil: not known. 0
        /// when only something else is: the vault's name, its settings, its change log.
        public let entries: Int?

        /// Would a sync see to it?
        public var goesWithSync: Bool { why == .changes || why == .newVault }
    }

    /// The vaults with something the account's server does not have, judged by the last agreed state on disk and not by
    /// any note of a change (6.0.1). Whatever cannot be judged is in the list. Empty for an account without a server.
    public func unsynced() -> [Unsynced] {
        guard let url = account.server?.text("url") else { return [] }
        var found: [Unsynced] = account.vaultIds().compactMap { id in
            // Memory and base as they belong together: not half before and half after a step of a sync.
            account.locked {
                guard let file = try? account.vaultFile(id) else { return Unsynced(id: id, name: "?", why: .unknown, entries: nil) }
                guard let mine = data[id] else { return Unsynced(id: id, name: file.name, why: .unknown, entries: nil) }
                let record = account.vaultRecord(id)
                let all = Entries.accountsOf(mine), syncs = file.personal || AccountCrypto.pqAvailable
                if !file.personal && (record.flag("gone_from_server") || !record.flag("on_server")) {
                    let gone = record.flag("gone_from_server")
                    return Unsynced(id: id, name: file.name, why: gone || !syncs ? .hereOnly : .newVault, entries: all.count)
                }
                if file.isBase(mine, on: url) {
                    return record.flag("rename_pending") ? Unsynced(id: id, name: file.name, why: syncs ? .changes : .hereOnly, entries: 0) : nil
                }
                let base = file.loadBase().flatMap { Servers.baseMatches($0, url, Int.max) ? $0 : nil }
                func byId(_ vault: Obj?) -> [String: String] {
                    Dictionary(Entries.accountsOf(vault ?? Entries.emptyVault()).map { (Py.text($0, "id"), Py.dumps($0, sortKeys: true)) },
                               uniquingKeysWith: { a, _ in a })
                }
                let here = byId(mine), there = byId(base)
                let different = Set(here.keys).union(there.keys).filter { here[$0] != there[$0] }.count
                return Unsynced(id: id, name: file.name, why: !file.canWrite ? .readOnly : syncs ? .changes : .hereOnly,
                                entries: different)
            }
        }
        if account.namesDamaged { found.append(Unsynced(id: "", name: "", why: .unknown, entries: nil)) }
        return found
    }

    /// Is there anything a sync would send?
    public var hasUnsynced: Bool { unsynced().contains { $0.goesWithSync } }
}

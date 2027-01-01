import Foundation
import SecretSpaceCore

// The logic of the vault list, an entry, its history, the archive and the
// Vaults screen (Android's ui/Vault.kt, Entry.kt, Vaults.kt and the archive
// in More.kt), so the SwiftUI views only draw.

/// What the main list shows: the vault picked (or all of them) and its entries.
public struct VaultListing {
    public let vaults: [OpenAccount.VaultInfo]
    /// "All vaults" is shown (there is more than one vault).
    public let all: Bool
    public let current: OpenAccount.VaultInfo
    public let writable: [OpenAccount.VaultInfo]
    /// (vault id, entry), in the list's order.
    public let entries: [(String, Obj)]
    public let names: [String: String]

    /// Where the "+" button adds an entry: the vault shown, or the first writable one for "All vaults".
    public var addTarget: OpenAccount.VaultInfo? { all ? writable.first : (current.canWrite ? current : nil) }
    public var title: String { all ? "All vaults" : current.name + AppModel.roleText(current.role, current.shared) }
    public var countText: String { entries.count == 1 ? "1 entry" : "\(entries.count) entries" }

    /// The line under the vault row, if any.
    public var notes: [String] {
        var lines: [String] = []
        if !all && !current.canWrite {
            lines.append(!current.newerAppText.isEmpty ? "Read only: update to \(current.newerAppText) to change it."
                         : "Shared with you for reading only.")
        }
        if !all && current.goneFromServer { lines.append("Not on the server; kept here and not synced. Decide in Vaults.") }
        if !all && current.checkMembers { lines.append("Check the members of this vault (Vaults → Check members).") }
        return lines
    }

    /// The menu of the list's "More" button, in Android's order: (label, what it does).
    public enum MenuItem: Equatable { case archive, activity, members, importFile, export, vaults, settings }

    public func menu() -> [(MenuItem, String)] {
        var items: [(MenuItem, String)] = []
        if !all {
            items.append((.archive, "Archive of “\(current.name)”"))
            items.append((.activity, "Activity in “\(current.name)”"))
            // Sharing from here too, not only from Vaults (the owner could not find it, 2026-11-28).
            if !current.personal {
                items.append((.members, current.role == AccountStore.ROLE_OWNER ? "Share “\(current.name)”…"
                              : "Members of “\(current.name)”"))
            }
            if current.canWrite { items.append((.importFile, "Import into “\(current.name)”…")) }
            items.append((.export, "Export “\(current.name)”…"))
        }
        items.append((.vaults, "Vaults"))
        items.append((.settings, "Settings"))
        return items
    }
}

extension AppModel {
    // ------------------------------------------------------------------ the list
    /// The main list for `query`, in the chosen order; nil when no account is open.
    public func listing(query: String = "") -> VaultListing? {
        guard let open else { return nil }
        let vaults = open.vaults()
        guard let first = vaults.first else { return nil }
        let all = vaultId == Self.ALL && vaults.count > 1
        let current = vaults.first { $0.id == vaultId } ?? first
        let order = settings.sortOrder
        let entries: [(String, Obj)] = all ? open.allEntries(query, order: order)
            : open.entries(current.id, query: query, order: order).map { (current.id, $0) }
        return VaultListing(vaults: vaults, all: all, current: current, writable: vaults.filter { $0.canWrite },
                            entries: entries, names: Dictionary(vaults.map { ($0.id, $0.name) }, uniquingKeysWith: { a, _ in a }))
    }

    /// A row's quiet line (gui.py): the username, then "shared", "2FA" and "note" when they apply.
    public static func rowLine(_ e: Obj, shared: Bool = false) -> String {
        var parts = [Py.text(e, "username")].filter { !$0.isEmpty }
        if shared { parts.append("shared") }
        parts += [("2FA", "totp"), ("note", "notes")].filter { !Py.text(e, $0.1).isEmpty }.map { $0.0 }
        return parts.joined(separator: " · ")
    }

    /// The row's line on the list: "All vaults" names each row's vault, as on the PC.
    public func listLine(_ listing: VaultListing, _ vaultId: String, _ e: Obj) -> String {
        let line = Self.rowLine(e, shared: open?.account.isShared(vaultId) ?? false)
        if !listing.all { return line }
        return [listing.names[vaultId] ?? "", line].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    public static func roleText(_ role: String, _ shared: Bool) -> String {
        if role == "reader" { return " (read only)" }
        if role == "editor" { return " (shared, editor)" }
        return shared ? " (shared)" : ""
    }

    public static func emptyListText(_ query: String) -> String {
        trim(query).isEmpty ? "No entries yet." : "Nothing matches “\(query)”."
    }

    /// Members or Share, from the list's menu or the Vaults screen: when it cannot be shared yet, it says why.
    public func showMembers(_ vaultId: String) {
        guard let open else { return }
        let why = open.whyNotShare(vaultId)
        if why.isEmpty { screen = .members(vaultId: vaultId) } else { say(why) }
    }

    // ------------------------------------------------------------------ an entry
    /// Copy to the clipboard; a password, a 2FA code or notes clear again after 30 seconds.
    public func copy(_ label: String, _ text: String, sensitive: Bool) {
        if text.isEmpty { return say("Nothing to copy") }
        clipboard.copy(text, sensitive: sensitive)
        say(sensitive ? "\(label) copied · clears in \(Clipboard.CLEAR_MS / 1000)s" : "\(label) copied")
    }

    /// The line under an entry's name: archived, when and by whom it was last changed.
    public static func changedLine(_ entry: Obj) -> String {
        let archived = !Py.text(entry, "archived_at").isEmpty
        let by = Py.text(entry, "updated_by")
        let stamp = Py.text(entry, "updated_at")
        return (archived ? "Archived · " : "") + (stamp.isEmpty ? "Changed before dates were kept"
            : "Last changed \(Times.long(stamp))") + (by.isEmpty ? "" : " by \(by)")
    }

    /// A shown password, or dots for it (at most 12), or a dash.
    public static func hidden(_ password: String) -> String {
        password.isEmpty ? "—" : String(repeating: "•", count: min(password.count, 12))
    }

    /// Back from an entry: to the archive for an archived one.
    public func back(fromEntry vaultId: String, _ entry: Obj?) {
        let archived = entry.map { !Py.text($0, "archived_at").isEmpty } ?? false
        screen = archived ? .archive(vaultId: vaultId) : .vault
    }

    public func archiveEntry(_ vaultId: String, _ entryId: String) {
        change { try $0.archive(vaultId, entryId) }
        screen = .vault
    }

    /// The vaults an entry can move to.
    public func moveTargets(_ vaultId: String) -> [OpenAccount.VaultInfo] {
        open?.vaults().filter { $0.id != vaultId && $0.canWrite } ?? []
    }

    public func moveEntry(_ vaultId: String, _ entryId: String, to target: String) {
        change("Moving…") { try $0.move(vaultId, entryId, target) }
        screen = .vault
    }

    /// The 2FA code is hidden until asked for, and every Show asks for the
    /// master password (the PC, owner 2026-11-06). `shown()` when it was right.
    public func checkToShowCode(password: String, shown: @escaping () -> Void) {
        run("Checking…", alone: false) {
            let ok = self.open?.account.checkPassword(password) == true
            self.ui { if ok { shown() } else { self.say("That is not the master password.") } }
        }
    }

    /// The 2FA card's caption and value at `now`; `shown` false: dots.
    public static func totpCard(_ stored: String, shown: Bool, now: Double) -> (label: String, value: String, code: String?) {
        let params: Totp.Params
        do { params = try Totp.parse(stored) } catch {
            let why = errorText(error)
            return ("2FA", "No codes from this secret: " + (why.isEmpty ? "it cannot be read." : why), nil)
        }
        let code = Totp.code(params, at: now)
        if !shown {
            return ("2FA code · Show asks for your master password",
                    Totp.spaced(String(repeating: "•", count: params.digits)), nil)
        }
        return ("2FA code · changes in \(Totp.secondsLeft(params, at: now)) s", Totp.spaced(code), code)
    }

    // ------------------------------------------------------------------ earlier versions
    public static func revisions(_ entry: Obj) -> [Obj] { Py.asList(entry["history"])?.objs ?? [] }

    public static func revisionTitle(_ rev: Obj) -> String {
        let by = Py.text(rev, "by")
        return "Until \(Times.long(Py.text(rev, "replaced_at")))" + (by.isEmpty ? "" : " · changed by \(by)")
    }

    public static func revisionChanged(_ rev: Obj) -> String {
        let changed = (Py.asList(rev["changed"])?.items ?? []).map { Py.str($0) }.joined(separator: ", ")
        return changed.isEmpty ? "" : "Then changed: \(changed)"
    }

    /// The entry's lines of the change log, newest first: (when, text, signature bad).
    public func entryLog(_ vaultId: String, _ entryId: String) -> [(at: String, text: String, bad: Bool)] {
        guard let open, let hex = try? open.account.vaultFile(vaultId).hex else { return [] }
        return Changelog.linesOf(open.data[vaultId]).filter { Py.text($0, "entry") == entryId }.reversed().map { line in
            let by = Py.text(line, "by")
            let bad = Changelog.check(line, hex, open.account.signingKeyFor(by)) == Changelog.BAD
            return (Times.long(Py.text(line, "at")), "\(by) \(Changelog.describe(line))" +
                    (bad ? "  ⚠ signature does not match" : ""), bad)
        }
    }

    public func revert(_ vaultId: String, _ entryId: String, _ rid: String) {
        change { try $0.revert(vaultId, entryId, rid) }
        screen = .entry(vaultId: vaultId, entryId: entryId)
    }

    public func clearHistory(_ vaultId: String, _ entryId: String) {
        change { try $0.clearHistory(vaultId, entryId) }
    }

    // ------------------------------------------------------------------ the archive
    public static func archivedLine(_ e: Obj) -> String {
        "Archived " + Times.long(Py.text(e, "archived_at")) + (Py.asObj(e["moved"]) != nil ? " · moved to another vault" : "")
    }

    public func restore(_ vaultId: String, _ entryId: String) { change { try $0.restore(vaultId, entryId) } }
    public func purge(_ vaultId: String, _ entryId: String) { change { try $0.purge(vaultId, entryId) } }

    // ------------------------------------------------------------------ the Vaults screen
    /// "1 entry", "3 entries": the live ones.
    public func countText(_ vaultId: String) -> String {
        guard let data = open?.data[vaultId] else { return "" }
        let live = Entries.accountsOf(data).filter { !Py.truthy($0["archived"]) }.count
        return live == 1 ? "1 entry" : "\(live) entries"
    }

    /// The quiet line under a vault on a server: "Vault ID  4c7f7ed9", the
    /// short id the server's admin page lists it by (5.1.1, the PC's
    /// vaults_ui.vault_id_line). "" for a vault on this phone only or not
    /// synced yet.
    public func vaultIdLine(_ vaultId: String) -> String {
        Self.vaultIdLine(serverId: open?.account.serverVaultId(vaultId) ?? "")
    }

    public static func vaultIdLine(serverId: String) -> String {
        let short = AccountStore.shortVaultId(serverId)
        return short.isEmpty ? "" : "Vault ID  \(short)"
    }

    /// The whole id, through the app's own copy (not sensitive: no expiry).
    public func copyVaultId(_ vaultId: String) {
        copy("Vault ID", open?.account.serverVaultId(vaultId) ?? "", sensitive: false)
    }

    private func onServer(_ vaultId: String) -> Bool {
        guard let account = open?.account else { return false }
        let record = account.vaultRecord(vaultId)
        return account.server != nil && record.flag("on_server") && !record.flag("gone_from_server")
    }

    /// Someone else's vault on the server: "deleting" it is leaving it (the PC's _delete_vault).
    public func leaves(_ vaultId: String) -> Bool {
        guard let account = open?.account else { return false }
        return onServer(vaultId) && account.vaultRole(vaultId) != AccountStore.ROLE_OWNER
    }

    /// The Vaults screen's buttons for a vault, in Android's order.
    public enum VaultAction: Equatable { case open, activity, checkMembers, members(String), rename, putBack, delete(String) }

    public func vaultActions(_ v: OpenAccount.VaultInfo) -> [VaultAction] {
        guard let open else { return [] }
        let gone = v.goneFromServer
        let owner = open.account.vaultRole(v.id) == AccountStore.ROLE_OWNER
        var actions: [VaultAction] = [.open, .activity]
        if v.checkMembers && !gone { actions.append(.checkMembers) }
        if !v.personal { actions.append(.members(owner ? "Share" : "Members")) }
        if !v.personal && owner && !gone { actions.append(.rename) }
        // Only an owner's copy is put back: someone else's vault still on the server would be refused there,
        // and a removed member keeps nothing (owner, 2026-11-29).
        if gone && owner { actions.append(.putBack) }
        if !v.personal { actions.append(.delete(leaves(v.id) ? "Leave" : "Delete")) }
        return actions
    }

    public func openVault(_ vaultId: String) {
        self.vaultId = vaultId
        screen = .vault
    }

    /// The dialog "Not on the server any more" (goneVaults): its text for one of them.
    public static let goneTitle = "Not on the server any more"
    public func goneText(_ vaultId: String) -> String {
        guard let open else { return "" }
        let taken = open.account.vaultRecord(vaultId).flag("id_taken")
        return (taken ? "The server did not take it: it has another vault with the same ID, which is not shared with you."
                : "It was deleted on another device, or the server lost it.") +
            " This phone kept its copy (\(countText(vaultId))), and does not sync it.\n\n" +
            (taken ? "Put on the server, it becomes a vault of its own with a new ID and a new key."
             : "Put it on the server again, and it is your own vault there; share it again with whom you like.")
    }

    /// "Decide later", or done with this one: the next, if any. The Vaults screen keeps offering both.
    public func goneRead(_ vaultId: String) { goneVaults.removeAll { $0 == vaultId } }

    public func putVaultBack(_ vaultId: String, _ name: String) {
        goneRead(vaultId)
        change(alone: true) { o in
            let id = try o.putVaultBack(vaultId)
            let onServer = o.account.server != nil
            self.ui {
                if self.vaultId == vaultId { self.vaultId = id }
                self.say(onServer ? "“\(name)” goes on the server again at the next Sync" : "“\(name)” is this phone's again")
            }
        }
    }

    public func newVault(_ name: String) {
        change("Saving…") { o in
            let id = try o.createVault(name)
            self.ui { self.vaultId = id }
        }
    }

    public func renameVaultNote() -> String {
        open?.account.server != nil ? "The new name reaches the server and the other members at the next Sync." : ""
    }

    public func renameVault(_ vaultId: String, _ name: String) { change("Saving…") { try $0.renameVault(vaultId, name) } }

    /// The delete (or leave) dialog: its title, its text and its button.
    public func deleteVaultDialog(_ vaultId: String, _ name: String) -> (title: String, text: String, action: String) {
        guard let open else { return ("", "", "") }
        let leaving = leaves(vaultId)
        let onServer = onServer(vaultId)
        let stored = Entries.accountsOf(open.data[vaultId] ?? Entries.emptyVault()).count
        let where_ = onServer ? "on this phone and on the server, so it disappears from your other devices too" : "on this phone"
        let text = leaving ? "You stop being a member of this vault, and its copy on this phone is removed. The vault " +
            "stays for the others; an owner can add you again."
            : "This deletes the vault and everything in it (\(stored == 1 ? "1 entry" : "\(stored) entries"), archive " +
            "included) \(where_)" + (onServer && open.account.isShared(vaultId) ? ", for every member" : "") +
            ". It cannot be undone here."
        return (leaving ? "Leave “\(name)”?" : "Delete “\(name)”?", text, leaving ? "Leave vault" : "Delete vault")
    }

    /// As on the PC: the master password confirms it.
    public func deleteVault(_ vaultId: String, _ name: String, password: String) {
        let leaving = leaves(vaultId)
        change(leaving ? "Leaving…" : "Deleting…", alone: true) { o in
            if !o.account.checkPassword(password) {
                return self.ui { self.say("That is not the master password. Nothing was deleted.") }
            }
            try o.deleteVault(vaultId)
            self.ui {
                self.goneRead(vaultId)
                if self.vaultId == vaultId { self.vaultId = o.account.personalId }
                self.say(leaving ? "You left “\(name)”" : "Vault “\(name)” deleted")
            }
        }
    }
}

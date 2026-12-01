import Foundation
import Observation
import SecretSpaceCore

/// The PC's Members window (Android's MembersScreen): who can open the
/// vault and as what, your own fingerprint to read out, and -- for owners --
/// adding a person after comparing fingerprints, changing roles, removing
/// someone (with a new key in the same step) and changing the key.
@Observable
public final class MembersModel {
    /// The PC's sharing_ui.ROLE_LABELS and ROLE_NOTES.
    public static let ROLES = [(AccountStore.ROLE_EDITOR, "Editor", "change entries"),
                               (AccountStore.ROLE_READER, "Reader", "only read"),
                               (AccountStore.ROLE_OWNER, "Owner", "also manage the members")]

    public static func roleLabel(_ role: String) -> String {
        ROLES.first { $0.0 == role }?.1 ?? (role.isEmpty ? "Member" : role)
    }

    static func a(_ word: String) -> String { (["a", "e", "i", "o", "u"].contains(String(word.prefix(1))) ? "an " : "a ") + word }

    /// What a dialog on the screen is about.
    public enum Ask {
        case add
        /// role: sharing; nil: Check.
        case fingerprint(AccountSync.ContactKeys, role: String?)
        case remove(String)
        case changeKey
        case role(String, String)
    }

    @ObservationIgnored let model: AppModel
    public let vaultId: String
    public private(set) var members: [AccountSync.Member]? = nil
    public var ask: Ask? = nil

    public init(_ model: AppModel, vaultId: String) {
        self.model = model
        self.vaultId = vaultId
    }

    var open: OpenAccount? { model.open }
    public var name: String { (try? open?.account.vaultFile(vaultId).name) ?? "" }
    public var isOwner: Bool { open?.account.vaultRole(vaultId) == AccountStore.ROLE_OWNER }
    public var title: String { "Members of “\(name)”" }

    public var intro: String {
        isOwner ? "Everyone here can open this vault. Owners manage the members; editors change entries; readers only read."
            : "You are \(Self.a(Self.roleLabel(open?.account.vaultRole(vaultId) ?? "").lowercased())) of this vault. " +
            "Its owners manage the members."
    }

    public var countText: String { (members?.count ?? 0) == 1 ? "1 member" : "\(members?.count ?? 0) members" }

    /// A member's second line, and whether it is a warning.
    public static func detail(_ m: AccountSync.Member) -> (String, Bool) {
        if m.me { return (roleLabel(m.role), false) }
        if m.verified { return (roleLabel(m.role) + "  ·  fingerprint checked on this phone", false) }
        return (roleLabel(m.role) + "  ·  fingerprint not checked on this phone", true)
    }

    public func reload() {
        guard let open else { return }
        let id = vaultId
        model.run("Asking the server…") {
            let listed = try open.members(id)
            self.model.ui { self.members = listed }
        }
    }

    /// A step on the server, then the list again.
    func step(_ what: String, _ work: @escaping (OpenAccount) throws -> Void) {
        guard let open else { return }
        let id = vaultId
        model.run(what) {
            try work(open)
            let listed = try open.members(id)
            self.model.ui { self.members = listed }
        }
    }

    /// Check (a member's fingerprint not compared yet), or Add a person: their keys, then the fingerprint dialog.
    public func lookUp(_ who: String, role: String?) {
        guard let open else { return }
        ask = nil
        model.run(role == nil ? "Asking the server for \(who)'s keys…" : "Asking the server…") {
            let keys = try open.lookUp(who)
            self.model.ui { self.ask = .fingerprint(keys, role: role) }
        }
    }

    /// "It matches": share (with the role asked for), or trust the keys from now on.
    public func confirmFingerprint(_ keys: AccountSync.ContactKeys, role: String?) {
        ask = nil
        let id = vaultId, name = self.name
        if let role {
            step("Sharing…") { o in
                try o.share(id, keys, role)
                self.model.ui { self.model.say("“\(name)” is now shared with \(keys.username)") }
            }
        } else {
            step("Saving…") { try $0.trust(keys) }
        }
    }

    public func setRole(_ who: String, _ role: String) {
        ask = nil
        let id = vaultId
        step("Changing what \(who) may do…") { try $0.setRole(id, who, role) }
    }

    public func remove(_ who: String) {
        ask = nil
        let id = vaultId
        step("Removing \(who) and changing the key…") { try $0.changeKey(id, remove: [who]) }
    }

    public func changeKey() {
        ask = nil
        let id = vaultId
        step("Changing the key…") { try $0.changeKey(id) }
    }

    /// The members who stay and whose keys were never compared here (the PC's `unchecked`).
    public func unchecked(leaving: String? = nil) -> String {
        let names = (members ?? []).filter { !$0.me && !$0.verified && $0.username != leaving }.map { $0.username }
        return names.isEmpty ? "" : "\n\nNot checked on this phone: \(names.joined(separator: ", ")). The new key goes " +
            "to the keys the server gives for them. Compare fingerprints first (Check) if you can."
    }

    public func removeText(_ who: String) -> String {
        "Remove \(who) from “\(name)”?\n\nThe vault gets a new key in the same step, so they can open nothing that " +
            "is written from now on, and their devices delete their copy of the vault when they next sync. What they " +
            "have already seen they may have noted down: change those passwords if it matters.\n\nThe vault is synced " +
            "first." + unchecked(leaving: who)
    }

    public var changeKeyText: String {
        "Give “\(name)” a new key?\n\nEvery member gets it with their next sync. Worth doing after someone left the " +
            "vault, or if a device that had it was lost. The vault is synced first." + unchecked()
    }

    /// The fingerprint dialog's texts.
    public static func fingerprintTexts(_ keys: AccountSync.ContactKeys, sharing: Bool)
        -> (title: String, ask: String, warning: String?, label: String, note: String, yes: String) {
        let who = keys.username
        return ("Is this \(who)?",
                "Ask \(who) to open Vaults → Members in their SecretSpace and read you the fingerprint shown at the top " +
                    "— in person or on the phone, not by a message through this server.",
                keys.status == "changed" ? "Warning: the server now gives DIFFERENT keys for \(who) than this phone has " +
                    "seen before. That happens when an account was deleted and made again — or when someone is " +
                    "pretending to be \(who). Go on only if \(who) confirms the fingerprint below." : nil,
                "\(who)'s fingerprint must be",
                sharing ? "If it is different, stop: the vault's key would go to someone else."
                    : "If it is different, do not trust changes shown under this name.",
                sharing ? "It matches — share" : "It matches")
    }
}

/// The PC's Activity window (Android's ActivityScreen): who changed what in
/// a vault, newest first, each line's signature checked against its author's key.
extension AppModel {
    public func activity(_ vaultId: String) -> [OpenAccount.ActivityRow] { (try? open?.activity(vaultId)) ?? [] }

    /// The people whose keys this phone has not seen: their lines cannot be checked yet.
    public func unknownSigners(_ rows: [OpenAccount.ActivityRow]) -> [String] {
        var seen = Set<String>()
        return rows.filter { $0.state == Changelog.UNKNOWN }.map { $0.by }.filter { seen.insert($0).inserted }
    }

    /// The note under a line: a bad signature, or one not checked.
    public static func activityNote(_ row: OpenAccount.ActivityRow) -> String? {
        if row.state == Changelog.BAD { return "⚠ The signature does not match \(row.by)'s key: this line may not be theirs." }
        if row.state == Changelog.UNKNOWN { return "Not checked: this phone has not seen \(row.by)'s key." }
        return nil
    }

    public func canCheckSignatures(_ rows: [OpenAccount.ActivityRow]) -> Bool {
        !unknownSigners(rows).isEmpty && open?.account.server != nil
    }

    public func checkSignatures(_ rows: [OpenAccount.ActivityRow]) {
        let names = unknownSigners(rows)
        change("Asking the server for their keys…") { try $0.fetchKeys(names) }
    }

    /// Owners of a vault on the server see its Server log.
    public func canSeeServerLog(_ vaultId: String) -> Bool {
        guard let open else { return false }
        return open.account.vaultRole(vaultId) == AccountStore.ROLE_OWNER && open.whyNotShare(vaultId).isEmpty
    }

    /// The PC's Server log window: what the server noted about the vault. `done` gets (when, text) lines.
    public func loadServerLog(_ vaultId: String, _ done: @escaping ([(String, String)]) -> Void) {
        guard let open else { return }
        run("Asking the server…") {
            let lines = try open.serverLog(vaultId)
            self.ui { done(lines) }
        }
    }
}

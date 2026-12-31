import Foundation
import Observation
import SecretSpaceCore

/// The PC's Members window (Android's MembersScreen): who can open the
/// vault and as what, your own fingerprint to read out, and -- for owners --
/// adding a person after comparing fingerprints, changing roles, removing
/// someone (with a new key in the same step), changing the key. (5.0: no
/// "Upgrade to post-quantum" card any more; an owner's sync upgrades the
/// vault by itself, owner decision U.)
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
    /// "Check the members of this vault": every other member with their fingerprint; nil: not shown.
    public private(set) var checks: [AccountSync.MemberCheck]? = nil
    /// Marked there to be taken out.
    public private(set) var leaving: Set<String> = []
    /// A key change waits for that check; without one, "Done" only closes it.
    public private(set) var keyWaits = false
    @ObservationIgnored private var asked = false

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

    /// How a member's copy of the vault key is wrapped, in words (the PC's sharing_ui.WRAP_LABELS).
    public static let WRAP_LABELS = ["pq": "post-quantum", "classic": "classic"]

    /// A member's second line (the PC's sharing_ui.member_detail): role, how
    /// their copy of the key is wrapped (when known), and whether the
    /// fingerprint was checked -- and whether it is a warning.
    /// `owner`: this account is one, so it matters whether they may get the vault's next key.
    public static func detail(_ m: AccountSync.Member, owner: Bool = false) -> (String, Bool) {
        var parts = [roleLabel(m.role)]
        if let wrap = WRAP_LABELS[m.wrap] { parts.append(wrap) }
        if !m.me { parts.append(m.verified ? "fingerprint checked on this phone" : "fingerprint not checked on this phone") }
        let unconfirmed = owner && !m.me && !m.confirmed
        if unconfirmed && m.verified { parts.append("not confirmed for this vault") }
        return (parts.joined(separator: "  ·  "), !m.me && !m.verified || unconfirmed)
    }

    /// The screen is shown, or what ran has ended: ask for the list, once, when nothing else runs.
    public func loadWhenFree() {
        if asked || model.busy != nil { return }
        asked = true
        reload()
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

    // ------------------------------------------------------------------ "Check the members of this vault"
    public static let checkTitle = "Check the members of this vault"
    public static let checkText = "The server says who is in this vault, and it could name someone you never let in. A new " +
        "key goes only to the people you confirm here. Ask each of them to open Vaults → Members in their SecretSpace and " +
        "read you the fingerprint at the top — in person or on the phone, not by a message through this server."

    /// An owner, and somebody here is not confirmed for this vault on this phone.
    public var mustCheck: Bool { isOwner && (members ?? []).contains { !$0.me && !$0.confirmed } }

    /// Everyone's keys from the server, then the list to go through.
    public func startCheck() {
        guard let open else { return }
        ask = nil
        let id = vaultId
        model.run("Asking the server…") {
            let found = try open.membersToCheck(id)
            self.model.ui { self.show(found, leaving: [], keyWaits: false) }
        }
    }

    private func show(_ found: [AccountSync.MemberCheck], leaving: Set<String>, keyWaits: Bool) {
        checks = found
        self.leaving = leaving.intersection(found.map { $0.username })
        self.keyWaits = keyWaits
    }

    /// "It matches": they belong in this vault, with these keys.
    public func confirmMember(_ who: String) {
        guard let open, let keys = checks?.first(where: { $0.username == who })?.keys else { return }
        let id = vaultId
        model.run("Saving…") {
            try open.confirmMember(id, keys)
            self.model.ui {
                self.leaving.remove(who)
                self.checks = self.checks?.map {
                    $0.username != who ? $0 : .init(username: who, role: $0.role, keys: keys, problem: "", confirmed: true)
                }
            }
        }
    }

    /// "Remove", or taken back.
    public func toggleLeaving(_ who: String) { if leaving.remove(who) == nil { leaving.insert(who) } }

    /// Is everyone confirmed or marked to go?
    public var checkDone: Bool { (checks ?? []).allSatisfy { $0.confirmed || leaving.contains($0.username) } }

    public var checkAction: String {
        leaving.isEmpty ? (keyWaits ? "Change key" : "Done")
            : "Remove \(leaving.sorted { Py.less($0, $1) }.joined(separator: ", ")) and change the key"
    }

    public func finishCheck() {
        if !checkDone { return }
        let out = leaving.sorted { Py.less($0, $1) }
        let change = keyWaits || !out.isEmpty
        closeCheck()
        if change { return newKey(out) }
        do { try model.open?.account.markVault(vaultId, ("check_members", .bool(false))) } catch { model.say(messageOf(error)) }
        reload()
    }

    public func closeCheck() { show([], leaving: [], keyWaits: false); checks = nil }

    /// A new key, taking `out` out. Not everyone confirmed: nothing changes, and the check comes up; then it goes on.
    private func newKey(_ out: [String]) {
        guard let open else { return }
        let id = vaultId
        model.run(out.isEmpty ? "Changing the key…" : "Removing \(out.joined(separator: ", ")) and changing the key…") {
            do {
                try open.changeKey(id, remove: out)
            } catch let e where e is MembersNotConfirmed || e is KeyChanged {
                let found = try open.membersToCheck(id)
                return self.model.ui { self.show(found, leaving: Set(out), keyWaits: true) }
            }
            let listed = try open.members(id)
            self.model.ui { self.members = listed }
        }
    }

    /// Check (a member's fingerprint not compared yet), or Add a person: their keys, then the fingerprint dialog.
    public func lookUp(_ who: String, role: String?) {
        guard let open else { return }
        ask = nil
        model.run(role == nil ? "Asking the server for \(who)'s keys…" : "Asking the server…") {
            // Before iOS 26 nothing is shared from this iPhone (owner decision I).
            if role != nil && !AccountCrypto.pqAvailable { throw SyncError(AccountCrypto.PQ_VAULTS_NEED_IOS) }
            let keys = try open.lookUp(who)
            // 5.0 shares only post-quantum (DESIGN-PQC.md §14 item 7): said before the fingerprint is compared.
            if role != nil && !keys.fingerprintV2 { throw SyncError(AccountSync.noPqKeys(keys.username)) }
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
            // An owner's word counts for this vault too: they may get its next key.
            let confirms = isOwner && keys.fingerprintV2
            step("Saving…") { if confirms { try $0.confirmMember(id, keys) } else { try $0.trust(keys) } }
        }
    }

    public func setRole(_ who: String, _ role: String) {
        ask = nil
        let id = vaultId
        step("Changing what \(who) may do…") { try $0.setRole(id, who, role) }
    }

    public func remove(_ who: String) {
        ask = nil
        newKey([who])
    }

    public func changeKey() {
        ask = nil
        newKey([])
    }

    /// The members who stay and were never confirmed for this vault here (the PC's `unchecked`).
    public func unchecked(leaving: String? = nil) -> String {
        let names = (members ?? []).filter { !$0.me && !$0.confirmed && $0.username != leaving }.map { $0.username }
        return names.isEmpty ? "" : "\n\nNot confirmed for this vault on this phone: \(names.joined(separator: ", ")). " +
            "You compare their fingerprint first; the new key goes to nobody you did not confirm."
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

    /// The label over this account's own fingerprint: version 2 from 5.0 (before iOS 26 the first one, decision I).
    public var ownFingerprintLabel: String {
        AccountCrypto.pqAvailable ? "Your fingerprint (v2, with your post-quantum keys)" : "Your fingerprint"
    }

    /// The fingerprint dialog's word on SecretSpace 5.0's fingerprint v2 (OpenAccount.fingerprintNote).
    public func fingerprintNote(_ keys: AccountSync.ContactKeys) -> String { open?.fingerprintNote(keys) ?? "" }

    /// The fingerprint dialog's texts.
    public static func fingerprintTexts(_ keys: AccountSync.ContactKeys, sharing: Bool)
        -> (title: String, ask: String, warning: String?, pqWarning: String?, label: String, note: String, yes: String) {
        let who = keys.username
        return ("Is this \(who)?",
                "Ask \(who) to open Vaults → Members in their SecretSpace and read you the fingerprint shown at the top " +
                    "— in person or on the phone, not by a message through this server.",
                keys.status == "changed" ? "Warning: the server now gives DIFFERENT keys for \(who) than this phone has " +
                    "seen before. That happens when an account was deleted and made again — or when someone is " +
                    "pretending to be \(who). Go on only if \(who) confirms the fingerprint below." : nil,
                // Never trusted: as for an account without post-quantum keys, which SecretSpace 5.0 does not share with.
                keys.pqWarning.isEmpty ? nil : keys.pqWarning,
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

    /// The people whose keys this phone has not seen: their lines cannot be
    /// checked yet. With `vaultId`, also the known people with post-quantum
    /// seals in it whose PQ keys this phone does not hold yet (step 2b).
    public func unknownSigners(_ rows: [OpenAccount.ActivityRow], _ vaultId: String? = nil) -> [String] {
        var seen = Set<String>()
        let sealed = vaultId.map { open?.sealedWithoutKeys($0) ?? [] } ?? []
        return (sealed + rows.filter { $0.state == Changelog.UNKNOWN }.map { $0.by }).filter { seen.insert($0).inserted }
    }

    /// The note under a line: a bad signature, or one not checked.
    public static func activityNote(_ row: OpenAccount.ActivityRow) -> String? {
        if row.state == Changelog.BAD { return "⚠ The signature does not match \(row.by)'s key: this line may not be theirs." }
        if row.state == Changelog.UNKNOWN { return "Not checked: this phone has not seen \(row.by)'s key." }
        return nil
    }

    /// A line as it is shown: "who did what", and its post-quantum mark (activityMark).
    public static func activityLine(_ row: OpenAccount.ActivityRow) -> String { "\(row.by) \(row.what)" + activityMark(row) }

    /// The post-quantum mark after an Activity line whose signature checks
    /// (the PC's activity_dialog, 5.0): its author's ML-DSA-65 seal checks it,
    /// it is still to come with their next sync, or they have no post-quantum
    /// keys known here. Only beside a good signature: the line's own signature
    /// decides. None before iOS 26, where no seal is checked (decision I).
    public static func activityMark(_ row: OpenAccount.ActivityRow) -> String {
        if row.state != Changelog.OK || !AccountCrypto.pqAvailable { return "" }
        switch row.pq {
        case OpenAccount.PQ_SEALED: return "  · post-quantum"
        case OpenAccount.PQ_NOT_SEALED: return "  · not sealed yet"
        default: return "  · classic"
        }
    }

    /// "Not sealed yet" is shown muted, never as a warning: the author's next sync seals it.
    public static func activityMuted(_ row: OpenAccount.ActivityRow) -> Bool {
        row.state == Changelog.OK && row.pq == OpenAccount.PQ_NOT_SEALED
    }

    /// The muted note under the list when post-quantum seals did not check
    /// out (sharing_ui.ignored_seals), or nil. They are ignored, never held
    /// against a line.
    public func ignoredSealsNote(_ vaultId: String, _ rows: [OpenAccount.ActivityRow]) -> String? {
        guard !rows.isEmpty, let open, let ignored = try? open.ignoredSeals(vaultId), !ignored.isEmpty else { return nil }
        let names = Set(ignored.map { $0.by }).sorted { Py.less($0, $1) }.joined(separator: ", ")
        return "\(ignored.count) post-quantum seal(s) by \(names) did not check out and were ignored. " +
            "The lines above are judged by their own signatures."
    }

    public func canCheckSignatures(_ rows: [OpenAccount.ActivityRow], _ vaultId: String? = nil) -> Bool {
        !unknownSigners(rows, vaultId).isEmpty && open?.account.server != nil
    }

    public func checkSignatures(_ rows: [OpenAccount.ActivityRow], _ vaultId: String? = nil) {
        let names = unknownSigners(rows, vaultId)
        change("Asking the server for their keys…", alone: true) { try $0.fetchKeys(names) }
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

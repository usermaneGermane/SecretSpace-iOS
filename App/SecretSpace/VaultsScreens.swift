#if os(iOS)
import SwiftUI
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// The PC's Vaults window (Android's VaultsScreen): every vault with where it
/// lives, and making, renaming, deleting (or leaving) and putting back vaults.
struct VaultsScreen: View {
    let model: AppModel
    private enum Ask: Equatable { case new, rename(String, String), delete(String, String) }
    @State private var ask: Ask? = nil
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        if let open = model.open {
            Page("Vaults", back: { model.screen = .vault }) {
                PageBody {
                    Muted("Each vault has its own key. Entries are added to the vault picked above the list.")
                    Gap()
                    ForEach(open.vaults(), id: \.id) { v in
                        let (status, warning) = open.vaultStatus(v.id)
                        Card {
                            HStack(spacing: Sp.m) {
                                Tile(v.name, size: 42)
                                VStack(alignment: .leading, spacing: 0) {
                                    Text(v.name).font(Typo.bodyBold).foregroundStyle(look.text).lineLimit(2)
                                    Text(model.countText(v.id)).font(Typo.caption).foregroundStyle(look.muted)
                                }
                            }
                            Gap(Sp.xs)
                            Text(status).font(Typo.small).foregroundStyle(warning ? look.warn : look.muted)
                            vaultId(v.id)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 0) {
                                    ForEach(Array(model.vaultActions(v).enumerated()), id: \.offset) { _, action in
                                        button(action, v)
                                    }
                                }
                            }
                        }
                        .padding(.bottom, Sp.s)
                    }
                    Gap()
                    MainButton("New vault", wide: true) { ask = .new }.disabled(model.busy != nil)
                }
            }
            .dialog(ask != nil) { dialog }
        }
    }

    /// "Vault ID  4c7f7ed9" under a vault on the account's server: the short id the server's admin
    /// page lists it by (the PC's 5.1.1). A tap, or "Copy Vault ID" in its menu, copies the whole id.
    /// A vault on this phone only, or not synced yet, shows nothing.
    @ViewBuilder private func vaultId(_ id: String) -> some View {
        let line = model.vaultIdLine(id)
        if !line.isEmpty {
            Text(line).font(Typo.caption).foregroundStyle(look.muted)
                .padding(.top, Sp.xs)
                .contentShape(Rectangle())
                .onTapGesture { model.copyVaultId(id) }
                .contextMenu {
                    Button("Copy Vault ID") { model.copyVaultId(id) }
                }
                .accessibilityAddTraits(.isButton)
                .accessibilityHint("Copies the whole vault ID")
        }
    }

    @ViewBuilder private func button(_ action: AppModel.VaultAction, _ v: OpenAccount.VaultInfo) -> some View {
        switch action {
        case .open: LinkButton("Open") { model.openVault(v.id) }
        case .checkMembers: LinkButton("Check members") { model.showMembers(v.id) }
        case .activity: LinkButton("Activity") { model.screen = .activity(vaultId: v.id) }
        // Always there, as the PC's Members button: when it cannot be shared yet it says why.
        case .members(let label): LinkButton(label) { model.showMembers(v.id) }
        case .rename: LinkButton("Rename") { ask = .rename(v.id, v.name) }
        case .putBack: LinkButton("Put back") { model.putVaultBack(v.id, v.name) }
        case .delete(let label): LinkButton(label, muted: true) { ask = .delete(v.id, v.name) }
        }
    }

    @ViewBuilder private var dialog: some View {
        switch ask {
        case .new?:
            NameDialog(title: "New vault", detail: "A name for it: Home, Work, a project.", initial: "", action: "Make vault",
                       dismiss: { ask = nil }) { name in
                ask = nil
                model.newVault(name)
            }
        case .rename(let id, let name)?:
            NameDialog(title: "Rename “\(name)”", detail: model.renameVaultNote(), initial: name, action: "Rename",
                       dismiss: { ask = nil }) { new in
                ask = nil
                model.renameVault(id, new)
            }
        case .delete(let id, let name)?:
            DeleteVaultDialog(model: model, vaultId: id, name: name) { ask = nil }
        case nil:
            EmptyView()
        }
    }
}

private struct NameDialog: View {
    let title: String, detail: String, initial: String, action: String
    let dismiss: () -> Void
    let apply: (String) -> Void
    @State private var name = ""

    var body: some View {
        DialogBox(title, dismiss: dismiss) {
            if !detail.isEmpty { Muted(detail) }
            Field("Name", text: $name)
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            MainButton(action) { apply(name) }
                .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty || name.trimmingCharacters(in: .whitespaces) == initial)
        }
        .onAppear { name = initial }
    }
}

/// As on the PC: what goes, where, for whom; the master password confirms it.
struct DeleteVaultDialog: View {
    let model: AppModel
    let vaultId: String, name: String
    let dismiss: () -> Void
    @State private var password = ""
    @Environment(\.look) private var look

    var body: some View {
        let texts = model.deleteVaultDialog(vaultId, name)
        DialogBox(texts.title, dismiss: dismiss) {
            Text(texts.text).font(Typo.body).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
            Gap(Sp.s)
            Field("Master password", text: $password, secret: true)
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            DangerButton(texts.action) {
                let typed = password
                dismiss()
                model.deleteVault(vaultId, name, password: typed)
            }
        }
    }
}

/// The PC's Members window (Android's MembersScreen).
struct MembersScreen: View {
    let model: AppModel
    @State private var members: MembersModel
    @Environment(\.look) private var look

    init(model: AppModel, vaultId: String) {
        self.model = model
        _members = State(initialValue: MembersModel(model, vaultId: vaultId))
    }

    var body: some View {
        if let checks = members.checks {
            CheckMembersView(model: model, members: members, checks: checks)
        } else if let open = model.open {
            Page(members.title, back: { model.screen = .vaults }) {
                PageBody {
                    Muted(members.intro)
                    Gap()
                    Card {
                        HStack {
                            VStack(alignment: .leading, spacing: 0) {
                                SectionLabel(members.ownFingerprintLabel)
                                Text((try? open.account.fingerprint) ?? "").font(Typo.mono).foregroundStyle(look.text)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            QuietButton("Copy") {
                                model.copy("Fingerprint", (try? open.account.fingerprint) ?? "", sensitive: false)
                                model.say("Fingerprint copied")
                            }
                        }
                        Gap(Sp.xs)
                        Muted("Read it to someone who is about to share a vault with you, so they know the key is yours.",
                              Typo.caption)
                    }
                    Gap()
                    if members.mustCheck {
                        Card {
                            Text(MembersModel.checkTitle).font(Typo.bodyBold).foregroundStyle(look.warn)
                            Gap(Sp.xs)
                            Muted("Someone here was not confirmed for this vault on this phone. It gets no new key before.")
                            Gap(Sp.s)
                            MainButton("Check members", wide: true) { members.startCheck() }.disabled(model.busy != nil)
                        }
                        Gap()
                    }
                    if let list = members.members {
                        SectionLabel(members.countText)
                        ForEach(list, id: \.username) { m in
                            MemberCard(member: m, owner: members.isOwner,
                                       check: { members.lookUp(m.username, role: nil) },
                                       role: { members.ask = .role(m.username, m.role) },
                                       remove: { members.ask = .remove(m.username) })
                                .padding(.bottom, Sp.s)
                        }
                    } else {
                        Muted("Asking the server…")
                    }
                    // (5.0: no "Upgrade to post-quantum" card any more; an owner's sync upgrades the vault by itself,
                    // owner decision U.)
                    if members.isOwner {
                        Gap()
                        MainButton("Add a person", wide: true) { members.ask = .add }.disabled(model.busy != nil)
                        Gap(Sp.s)
                        QuietButton("Change key", wide: true) { members.ask = .changeKey }.disabled(model.busy != nil)
                        Gap(Sp.xs)
                        Muted("Change key gives the vault a new key without removing anyone.", Typo.caption)
                    }
                }
            }
            .dialog(members.ask != nil) { dialog }
            .task(id: model.busy == nil) { members.loadWhenFree() }      // after a sync that still runs
        }
    }

    @ViewBuilder private var dialog: some View {
        switch members.ask {
        case nil:
            EmptyView()
        case .add?:
            AddPersonDialog(vaultName: members.name, dismiss: { members.ask = nil }) { who, role in
                members.lookUp(who.trimmingCharacters(in: .whitespaces), role: role)
            }
        case .fingerprint(let keys, let role)?:
            FingerprintDialog(keys: keys, note: members.fingerprintNote(keys), sharing: role != nil,
                              dismiss: { members.ask = nil }) {
                members.confirmFingerprint(keys, role: role)
            }
        case .role(let who, let current)?:
            RoleDialog(who: who, current: current, dismiss: { members.ask = nil }) { members.setRole(who, $0) }
        case .remove(let who)?:
            ConfirmDialog("Remove \(who)", text: members.removeText(who), action: "Remove", danger: true,
                          dismiss: { members.ask = nil }) { members.remove(who) }
        case .changeKey?:
            ConfirmDialog("Change the vault's key", text: members.changeKeyText, action: "Change key", danger: false,
                          dismiss: { members.ask = nil }) { members.changeKey() }
        }
    }
}

/// "Check the members of this vault": each other member with the fingerprint of the keys the server gives for them,
/// to confirm or to take out. No new key goes to anyone who is not confirmed here.
private struct CheckMembersView: View {
    let model: AppModel
    let members: MembersModel
    let checks: [AccountSync.MemberCheck]
    @Environment(\.look) private var look

    var body: some View {
        Page(MembersModel.checkTitle, back: { members.closeCheck() }) {
            PageBody {
                Text("“\(members.name)”").font(Typo.bodyBold).foregroundStyle(look.text)
                Gap(Sp.xs)
                Muted(MembersModel.checkText)
                Gap()
                if checks.isEmpty { Muted("Nobody else is in this vault.", Typo.body) }
                ForEach(checks, id: \.username) { m in
                    card(m).padding(.bottom, Sp.s)
                }
                Gap()
                if members.leaving.isEmpty {
                    MainButton(members.checkAction, wide: true) { members.finishCheck() }
                        .disabled(!members.checkDone || model.busy != nil)
                } else {
                    DangerButton(members.checkAction, wide: true) { members.finishCheck() }
                        .disabled(!members.checkDone || model.busy != nil)
                }
                if !members.checkDone {
                    Gap(Sp.xs)
                    Muted("Confirm or remove everyone first.", Typo.caption)
                }
            }
        }
    }

    @ViewBuilder private func card(_ m: AccountSync.MemberCheck) -> some View {
        let leaving = members.leaving.contains(m.username)
        Card {
            HStack(spacing: Sp.m) {
                Avatar(m.username, size: 40)
                VStack(alignment: .leading, spacing: 0) {
                    Text(m.username).font(Typo.bodyBold).foregroundStyle(look.text)
                    Text(MembersModel.roleLabel(m.role) + "  ·  " +
                         (leaving ? "will be removed" : m.confirmed ? "confirmed" : "not confirmed"))
                        .font(Typo.small)
                        .foregroundStyle(leaving ? look.danger : m.confirmed ? look.green : look.warn)
                }
            }
            Gap(Sp.s)
            if let keys = m.keys {
                if keys.status == "changed" {
                    Text("The server now gives DIFFERENT keys for \(m.username) than this phone has seen before. Confirm " +
                         "only if \(m.username) reads you exactly this fingerprint.")
                        .font(Typo.small).foregroundStyle(look.danger).fixedSize(horizontal: false, vertical: true)
                    Gap(Sp.s)
                }
                SectionLabel("Fingerprint")
                Text(keys.fingerprint).font(Typo.mono).foregroundStyle(look.text)
            } else {
                Text(m.problem).font(Typo.small).foregroundStyle(look.warn).fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 0) {
                if !m.confirmed && !leaving && m.keys != nil { LinkButton("It matches") { members.confirmMember(m.username) } }
                LinkButton(leaving ? "Keep" : "Remove", muted: true) { members.toggleLeaving(m.username) }
            }
            .disabled(model.busy != nil)
        }
    }
}

private struct MemberCard: View {
    let member: AccountSync.Member
    let owner: Bool
    let check: () -> Void, role: () -> Void, remove: () -> Void
    @Environment(\.look) private var look

    var body: some View {
        let (detail, warning) = MembersModel.detail(member, owner: owner)
        Card {
            HStack(spacing: Sp.m) {
                Avatar(member.username, size: 40)
                VStack(alignment: .leading, spacing: 0) {
                    Text(member.username + (member.me ? "  (you)" : "")).font(Typo.bodyBold).foregroundStyle(look.text)
                    Text(detail).font(Typo.small).foregroundStyle(warning ? look.warn : look.muted)
                }
            }
            if !member.me && (!member.verified || owner) {
                HStack(spacing: 0) {
                    if !member.verified || (owner && !member.confirmed) { LinkButton("Check", action: check) }
                    if owner {
                        LinkButton("Change role", action: role)
                        LinkButton("Remove", muted: true, action: remove)
                    }
                }
            }
        }
    }
}

private struct AddPersonDialog: View {
    let vaultName: String
    let dismiss: () -> Void
    let go: (String, String) -> Void
    @State private var who = ""
    @State private var role = AccountStore.ROLE_EDITOR

    var body: some View {
        DialogBox("Share “\(vaultName)”", dismiss: dismiss) {
            Muted("With someone who has an account on the same server. They get the vault with their next sync.")
            Field("Their username", text: $who, placeholder: "e.g. user1")
            SectionLabel("They can")
            ForEach(MembersModel.ROLES, id: \.0) { value, label, note in
                RadioRow("\(label) — \(note)", selected: role == value) { role = value }
            }
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            MainButton("Continue") { go(who, role) }.disabled(who.trimmingCharacters(in: .whitespaces).isEmpty)
        }
    }
}

/// The one check that keeps a dishonest server out: they read their fingerprint, and it must be this one.
private struct FingerprintDialog: View {
    let keys: AccountSync.ContactKeys
    /// What changed in 5.0 (fingerprint v2), or that they have no post-quantum keys yet.
    let note: String
    let sharing: Bool
    let dismiss: () -> Void
    let yes: () -> Void
    @Environment(\.look) private var look

    var body: some View {
        let t = MembersModel.fingerprintTexts(keys, sharing: sharing)
        DialogBox(t.title, dismiss: dismiss) {
            Text(t.ask).font(Typo.body).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
            if let warning = t.warning {
                Gap(Sp.s)
                Text(warning).font(Typo.small).foregroundStyle(look.danger).fixedSize(horizontal: false, vertical: true)
            }
            if let pqWarning = t.pqWarning {
                Gap(Sp.s)
                Text(pqWarning).font(Typo.small).foregroundStyle(look.warn).fixedSize(horizontal: false, vertical: true)
            }
            Gap(Sp.m)
            SectionLabel(t.label)
            Text(keys.fingerprint).font(Typo.mono).foregroundStyle(look.green)
            Gap(Sp.s)
            Muted(t.note, Typo.caption)
            Gap(Sp.xs)
            Muted(note, Typo.caption)
        } buttons: {
            QuietButton("It is different", action: dismiss)
            MainButton(t.yes, action: yes)
        }
    }
}

private struct RoleDialog: View {
    let who: String, current: String
    let dismiss: () -> Void
    let apply: (String) -> Void
    @State private var role = ""

    var body: some View {
        DialogBox("What \(who) may do", dismiss: dismiss) {
            ForEach(MembersModel.ROLES, id: \.0) { value, label, note in
                RadioRow("\(label) — \(note)", selected: role == value) { role = value }
            }
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            MainButton("Save") { apply(role) }.disabled(role == current)
        }
        .onAppear { role = current }
    }
}

/// The PC's Activity window (Android's ActivityScreen): who changed what, newest first, signatures checked.
struct ActivityScreen: View {
    let model: AppModel
    let vaultId: String
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        if let open = model.open {
            let rows = model.activity(vaultId)
            let name = (try? open.account.vaultFile(vaultId).name) ?? ""
            Page("Activity in “\(name)”", back: { model.screen = .vault }) {
                PageBody {
                    Muted("Who changed what, newest first. Values are never recorded, and neither is who looked at an " +
                          "entry or copied a password.")
                    Gap()
                    if rows.isEmpty { Muted("Nothing yet. Changes made from this version on are listed here.", Typo.body) }
                    ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                        Card(padding: Sp.m) {
                            Text(Times.long(row.at)).font(Typo.caption).foregroundStyle(look.muted)
                            // The author's ML-DSA-65 seal (5.0): checked, still to come with their next sync (muted,
                            // never bad), or no PQ keys.
                            Text(AppModel.activityLine(row)).font(Typo.body)
                                .foregroundStyle(row.state == Changelog.BAD ? look.danger : row.state == Changelog.UNKNOWN
                                                 ? look.warn : AppModel.activityMuted(row) ? look.muted : look.text)
                            if let note = AppModel.activityNote(row) {
                                Text(note).font(Typo.small).foregroundStyle(row.state == Changelog.BAD ? look.danger : look.warn)
                            }
                        }
                        .padding(.bottom, Sp.xs)
                    }
                    if let ignored = model.ignoredSealsNote(vaultId, rows) {
                        Gap(Sp.s)
                        Muted(ignored)
                    }
                    if model.canCheckSignatures(rows, vaultId) {
                        Gap()
                        QuietButton("Check signatures", wide: true) { model.checkSignatures(rows, vaultId) }
                            .disabled(model.busy != nil)
                    }
                    if model.canSeeServerLog(vaultId) {
                        Gap(Sp.s)
                        QuietButton("Server log", wide: true) { model.screen = .serverLog(vaultId: vaultId) }
                        Muted("What the server noted: uploads, members, key changes (owners only).", Typo.caption)
                    }
                }
            }
        }
    }
}

/// The PC's Server log window: what the server noted about the vault, with the address of each request.
struct ServerLogScreen: View {
    let model: AppModel
    let vaultId: String
    @State private var lines: [(String, String)]? = nil
    @State private var asked = false
    @Environment(\.look) private var look

    var body: some View {
        let name = (try? model.open?.account.vaultFile(vaultId).name) ?? ""
        Page("Server log of “\(name)”", back: { model.screen = .activity(vaultId: vaultId) }) {
            PageBody {
                Muted("What the server noted about this vault, newest first, with the address each request came from. " +
                      "The server cannot see inside the vault: which entry changed is in Activity.")
                Gap()
                if let lines {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        Card(padding: Sp.m) {
                            Text(Times.long(line.0)).font(Typo.caption).foregroundStyle(look.muted)
                            Text(line.1).font(Typo.body).foregroundStyle(look.text)
                        }
                        .padding(.bottom, Sp.xs)
                    }
                } else {
                    Muted("Asking the server…", Typo.body)
                }
            }
        }
        .task(id: model.busy == nil) {      // after a sync that still runs
            if asked || model.busy != nil { return }
            asked = true
            model.loadServerLog(vaultId) { lines = $0 }
        }
    }
}
#endif

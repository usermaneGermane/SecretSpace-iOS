#if os(iOS)
import SwiftUI
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// An open entry (Android's EntryScreen): the header band in the tile's
/// colour, each value on its own card with Copy, the 2FA code behind the
/// master password, notes, Earlier versions, Move and Archive.
struct EntryScreen: View {
    let model: AppModel
    let vaultId: String, entryId: String
    @State private var shown = false
    @State private var confirmArchive = false
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        if let open = model.open, let entry = open.find(vaultId, entryId) {
            let canWrite = open.account.canWrite(vaultId)
            let archived = !Py.text(entry, "archived_at").isEmpty
            let site = Py.text(entry, "site")
            Page("", back: { model.back(fromEntry: vaultId, entry) }) {
                if canWrite && !archived { QuietButton("Edit") { model.screen = .edit(vaultId: vaultId, entryId: entryId) } }
            } content: {
                PageBody {
                    HStack(spacing: Sp.l) {
                        Tile(site, size: 64)
                        VStack(alignment: .leading, spacing: Sp.xs) {
                            Text(site.isEmpty ? "(no name)" : site).font(Typo.title).foregroundStyle(look.text).lineLimit(2)
                            Text(AppModel.changedLine(entry)).font(Typo.caption).foregroundStyle(look.muted)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(Sp.xl)
                    .background(look.band(site), in: RoundedRectangle(cornerRadius: Radius.panel, style: .continuous))
                    Gap(Sp.m)
                    let username = Py.text(entry, "username")
                    ValueCard("Username", username.isEmpty ? "—" : username) {
                        QuietButton("Copy") { model.copy("Username", username, sensitive: false) }.disabled(username.isEmpty)
                    }
                    let password = Py.text(entry, "password")
                    ValueCard("Password", shown ? password : AppModel.hidden(password), font: shown ? Typo.mono : Typo.leadBold) {
                        QuietButton(shown ? "Hide" : "Show") { shown.toggle() }.disabled(password.isEmpty)
                        MainButton("Copy") { model.copy("Password", password, sensitive: true) }.disabled(password.isEmpty)
                    }
                    Meter(Passwords.strength(password)).padding(.horizontal, Sp.xs)
                    let url = Py.text(entry, "url")
                    if !url.isEmpty {
                        // Shown in full; only an http(s) address gets Open: ssh://, sftp:// and rdp:// are copy only.
                        ValueCard("Address", url) {
                            if Weblink.openable(url) != nil { QuietButton("Open") { model.openLink(url) } }
                            QuietButton("Copy") { model.copy("Address", url, sensitive: false) }
                        }
                    }
                    let totp = Py.text(entry, "totp")
                    if !totp.isEmpty { TotpCard(model: model, site: site, stored: totp) }
                    let notes = Py.text(entry, "notes")
                    if !notes.isEmpty {
                        Gap(Sp.m)
                        HStack {
                            SectionLabel("Notes")
                            Spacer()
                            LinkButton("Copy", muted: true) { model.copy("Notes", notes, sensitive: true) }
                        }
                        Text(notes).font(Typo.body).foregroundStyle(look.text).textSelection(.enabled)
                    }
                    Gap(Sp.l)
                    HStack(spacing: Sp.s) {
                        QuietButton("Earlier versions") { model.screen = .history(vaultId: vaultId, entryId: entryId) }
                        if canWrite && !archived {
                            Menu {
                                let targets = model.moveTargets(vaultId)
                                if targets.isEmpty { Text("No other vault to move it to") }
                                ForEach(targets, id: \.id) { v in
                                    Button(v.name) { model.moveEntry(vaultId, entryId, to: v.id) }
                                }
                            } label: {
                                Text("Move…").font(Typo.label).foregroundStyle(look.text).padding(.horizontal, Sp.l)
                                    .frame(minHeight: 40)
                                    .overlay(RoundedRectangle(cornerRadius: Radius.button, style: .continuous)
                                        .stroke(look.border, lineWidth: 1))
                            }
                            QuietButton("Archive") { confirmArchive = true }
                        }
                    }
                }
            }
            .dialog(confirmArchive) {
                if confirmArchive {
                    ConfirmDialog("Archive “\(site)”?", text: "It leaves the list and can be restored from the Archive.",
                                  action: "Archive", danger: false, dismiss: { confirmArchive = false }) {
                        confirmArchive = false
                        model.archiveEntry(vaultId, entryId)
                    }
                }
            }
        } else {
            Color.clear.onAppear { model.screen = .vault }
        }
    }
}

/// One value of an entry on its own card: the caption, the value, its buttons on the right.
struct ValueCard<Buttons: View>: View {
    let label: String, value: String, font: Font
    let buttons: Buttons
    @Environment(\.look) private var look

    init(_ label: String, _ value: String, font: Font = Typo.leadBold, @ViewBuilder buttons: () -> Buttons) {
        self.label = label; self.value = value; self.font = font; self.buttons = buttons()
    }

    var body: some View {
        HStack(spacing: Sp.s) {
            VStack(alignment: .leading, spacing: Sp.xs) {
                Text(label).font(Typo.smallBold).foregroundStyle(look.muted)
                Text(value).font(font).foregroundStyle(look.text).fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            buttons
        }
        .padding(Sp.l)
        .background(look.card, in: RoundedRectangle(cornerRadius: Radius.card, style: .continuous))
        .padding(.top, Sp.s)
    }
}

/// The 2FA code of the moment, and how long it stays. Hidden until asked for,
/// and every Show asks for the master password (the PC, owner 2026-11-06).
/// Leaving the entry or locking hides it again: the state goes with the screen.
private struct TotpCard: View {
    let model: AppModel
    let site: String, stored: String
    @State private var shown = false
    @State private var asking = false
    @State private var password = ""
    @Environment(\.look) private var look

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let card = AppModel.totpCard(stored, shown: shown, now: context.date.timeIntervalSince1970)
            ValueCard(card.label, card.value, font: card.code == nil && card.label == "2FA" ? Typo.body : Typo.code) {
                if card.label != "2FA" {
                    QuietButton(shown ? "Hide" : "Show") {
                        if shown { shown = false } else { password = ""; asking = true }
                    }
                    if shown, card.code != nil {
                        MainButton("Copy") {
                            if let code = AppModel.totpCard(stored, shown: true, now: Date().timeIntervalSince1970).code {
                                model.copy("2FA code", code, sensitive: true)
                            }
                        }
                    }
                }
            }
        }
        .dialog(asking) {
            if asking {
                DialogBox("Show 2FA code", dismiss: { asking = false }) {
                    Text("Enter your master password to see the code for “\(String(site.prefix(40)))”. SecretSpace asks " +
                         "every time.").font(Typo.body).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
                    Gap(Sp.s)
                    Field("Master password", text: $password, secret: true)
                } buttons: {
                    QuietButton("Cancel") { asking = false }
                    MainButton("Show code") {
                        let typed = password
                        asking = false
                        model.checkToShowCode(password: typed) { shown = true }
                    }
                    .disabled(password.isEmpty)
                }
            }
        }
    }
}

/// Earlier versions of an entry, and its lines of the change log (Android's HistoryScreen).
struct HistoryScreen: View {
    let model: AppModel
    let vaultId: String, entryId: String
    @State private var shownRid: String? = nil
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        if let open = model.open, let entry = open.find(vaultId, entryId) {
            let canWrite = open.account.canWrite(vaultId)
            let revisions = AppModel.revisions(entry)
            let log = model.entryLog(vaultId, entryId)
            Page("Earlier versions", back: { model.screen = .entry(vaultId: vaultId, entryId: entryId) }) {
                if canWrite && !revisions.isEmpty {
                    QuietButton("Clear history", danger: true) { model.clearHistory(vaultId, entryId) }
                }
            } content: {
                PageBody {
                    Muted(revisions.isEmpty ? "No earlier versions." : "Newest first · the last 10 are kept").padding(.vertical, Sp.xs)
                    ForEach(revisions, id: \.rid) { rev in
                        let rid = rev.rid
                        Card {
                            Text(AppModel.revisionTitle(rev)).font(Typo.smallBold).foregroundStyle(look.text)
                            let changed = AppModel.revisionChanged(rev)
                            if !changed.isEmpty { Muted(changed, Typo.caption) }
                            Gap(Sp.s)
                            Text([Py.text(rev, "site"), Py.text(rev, "username")].filter { !$0.isEmpty }.joined(separator: " · "))
                                .font(Typo.body).foregroundStyle(look.text)
                            Text(shownRid == rid ? Py.text(rev, "password") : "••••••••").font(Typo.mono).foregroundStyle(look.text)
                            Gap(Sp.s)
                            HStack(spacing: Sp.s) {
                                QuietButton(shownRid == rid ? "Hide" : "Show") { shownRid = shownRid == rid ? nil : rid }
                                if canWrite { MainButton("Put back") { model.revert(vaultId, entryId, rid) } }
                            }
                        }
                        .padding(.bottom, Sp.s)
                    }
                    if !log.isEmpty {
                        SectionLabel("Changes").padding(.top, Sp.l)
                        ForEach(Array(log.enumerated()), id: \.offset) { _, line in
                            HStack(alignment: .top) {
                                Text(line.at).font(Typo.caption).foregroundStyle(look.muted).frame(width: 140, alignment: .leading)
                                Text(line.text).font(Typo.caption).foregroundStyle(line.bad ? look.danger : look.text)
                            }
                        }
                    }
                }
            }
        } else {
            Color.clear.onAppear { model.screen = .vault }
        }
    }
}

private extension Obj {
    /// A revision's id.
    var rid: String { Py.text(self, "rid") }
}

/// The archived entries of a vault: restore, or delete for good (Android's ArchiveScreen).
struct ArchiveScreen: View {
    let model: AppModel
    let vaultId: String
    @State private var doomed: Obj? = nil
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        if let open = model.open {
            let canWrite = open.account.canWrite(vaultId)
            let entries = open.entries(vaultId, archived: true)
            let name = (try? open.account.vaultFile(vaultId).name) ?? ""
            Page("Archive", back: { model.screen = .vault }) {
                PageBody {
                    Muted(entries.isEmpty ? "Nothing archived." : "Archived entries of “\(name)”").padding(.vertical, Sp.xs)
                    ForEach(entries, id: \.entryId) { e in
                        VStack(alignment: .leading, spacing: Sp.xs) {
                            RowCard(Py.text(e, "site"), line: AppModel.archivedLine(e)) {
                                model.screen = .entry(vaultId: vaultId, entryId: e.entryId)
                            }
                            if canWrite {
                                HStack(spacing: Sp.s) {
                                    QuietButton("Restore") { model.restore(vaultId, e.entryId) }
                                    QuietButton("Delete for good", danger: true) { doomed = e }
                                }
                                .padding(.leading, Sp.s)
                            }
                        }
                        .padding(.bottom, Sp.s)
                    }
                }
            }
            .dialog(doomed != nil) {
                if let e = doomed {
                    ConfirmDialog("Delete “\(Py.text(e, "site"))” for good?",
                                  text: "This cannot be undone, here or on your other devices after they sync.",
                                  action: "Delete for good", danger: true, dismiss: { doomed = nil }) {
                        doomed = nil
                        model.purge(vaultId, e.entryId)
                    }
                }
            }
        }
    }
}

private extension Obj {
    var entryId: String { Py.text(self, "id") }
}
#endif

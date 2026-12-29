#if os(iOS)
import SwiftUI
import UniformTypeIdentifiers
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// SecretSpace 5.0 before iOS 26 (owner decision I, DESIGN-PQC.md §14): said
/// once on this phone, remembered when dismissed; Settings -> Post-quantum
/// says it for good.
struct Ios26Notice: View {
    let model: AppModel
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.ios26NoticeTitle, dismiss: nil) {
            Text(AppModel.ios26NoticeText).font(Typo.body).foregroundStyle(look.muted)
                .fixedSize(horizontal: false, vertical: true)
        } buttons: {
            MainButton("OK") { model.dismissIos26Notice() }
        }
    }
}

/// 5.1.7: the stored Secret Key was put under this iPhone's device key too. Said once on this phone.
struct DeviceKeyNotice: View {
    let model: AppModel
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.deviceKeyNoticeTitle, dismiss: nil) {
            Text(AppModel.deviceKeyNoticeText).font(Typo.body).foregroundStyle(look.muted)
                .fixedSize(horizontal: false, vertical: true)
        } buttons: {
            MainButton("OK") { model.dismissDeviceKeyNotice() }
        }
    }
}

/// 5.1.8: the vaults and contacts this phone kept do not open. Said at every unlock until the user decides.
struct NamesNotice: View {
    let model: AppModel
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.namesNoticeTitle, dismiss: nil) {
            Text(model.namesNoticeText).font(Typo.body).foregroundStyle(look.muted)
                .fixedSize(horizontal: false, vertical: true)
        } buttons: {
            QuietButton("Not now") { model.namesNoticeLater() }
            MainButton("Start again") { model.forgetNames() }
        }
    }
}

/// The main list (Android's VaultScreen): the account and what is done to
/// all of it, the vault picked (or all of them), search, "+", the order, the entries.
struct VaultScreen: View {
    let model: AppModel
    @State private var query = ""
    @State private var importing = false
    @State private var exporting = false
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        if let open = model.open, let listing = model.listing(query: query) {
            VStack(spacing: 0) {
                accountBar(open, listing)
                vaultPicker(listing)
                ForEach(listing.notes, id: \.self) { note in
                    Muted(note).frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, Sp.l).padding(.vertical, Sp.xs)
                }
                // Search, and the one green button: add an entry (the PC's "+" beside its search).
                HStack(spacing: Sp.s) {
                    Field("Search", text: $query, showLabel: false)
                    if let target = listing.addTarget {
                        Button { model.screen = .edit(vaultId: target.id, entryId: nil) } label: {
                            Image(systemName: "plus").font(.system(size: 22, weight: .bold)).foregroundStyle(look.onAccent)
                                .frame(width: 52, height: 52)
                                .background(look.green, in: RoundedRectangle(cornerRadius: Radius.inner, style: .continuous))
                        }
                        .accessibilityLabel("New entry")
                    }
                }
                .padding(.horizontal, Sp.l).padding(.vertical, Sp.s)
                HStack {
                    Text(listing.countText).font(Typo.smallBold).foregroundStyle(look.muted)
                    Spacer()
                    Menu {
                        ForEach(PhoneSettings.SORT_ORDERS, id: \.0) { value, label in
                            Button(label) { model.settings.setSortOrder(value) }
                        }
                    } label: {
                        Text("Sort: \(model.settings.sortLabel) ▾").font(Typo.smallBold).foregroundStyle(look.muted)
                    }
                }
                .padding(.leading, Sp.l + Sp.xs).padding(.trailing, Sp.l)
                if listing.entries.isEmpty {
                    Text(AppModel.emptyListText(query)).font(Typo.heading).foregroundStyle(look.muted)
                        .multilineTextAlignment(.center).padding(.top, 64).frame(maxWidth: .infinity)
                    Spacer()
                } else {
                    ScrollView {
                        LazyVStack(spacing: Sp.s) {
                            ForEach(listing.entries.map(ListRow.init)) { row in
                                let vid = row.vaultId, e = row.entry
                                // All vaults: each row names its vault, as on the PC.
                                RowCard(Py.text(e, "site"), line: model.listLine(listing, vid, e),
                                        side: Times.short(Py.text(e, "updated_at"))) {
                                    model.screen = .entry(vaultId: vid, entryId: Py.text(e, "id"))
                                }
                            }
                        }
                        .padding(.horizontal, Sp.l).padding(.top, Sp.s).padding(.bottom, Sp.xxl)
                    }
                    .scrollDismissesKeyboard(.interactively)
                }
            }
            .background(look.bg)
            .modifier(ImportFlow(model: model, vaultId: listing.current.id, vaultName: listing.current.name, active: $importing))
            .modifier(ExportFlow(model: model, vaultId: listing.current.id, vaultName: listing.current.name, active: $exporting))
            // Before iOS 26, once on this phone (owner decision I): vaults other than the personal one need iOS 26.
            .dialog(model.showsIos26Notice) { Ios26Notice(model: model) }
            // Once on this phone, after the first unlock that locked a stored Secret Key to it.
            .dialog(model.showsDeviceKeyNotice) { DeviceKeyNotice(model: model) }
            .dialog(model.namesNotice) { NamesNotice(model: model) }
        }
    }

    /// The account, and what is done to all of it: as the PC's account card at the foot of its side bar.
    private func accountBar(_ open: OpenAccount, _ listing: VaultListing) -> some View {
        HStack(spacing: Sp.m) {
            Avatar(open.account.username, size: 40)
            VStack(alignment: .leading, spacing: 0) {
                Text(open.account.username).font(Typo.bodyBold).foregroundStyle(look.text).lineLimit(1)
                HStack(spacing: Sp.xs) {
                    if model.busy != nil { ProgressView().controlSize(.mini).tint(look.green) }
                    Text(model.accountLine).font(Typo.caption).foregroundStyle(look.muted).lineLimit(1)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if open.account.server != nil {
                IconButton("arrow.triangle.2.circlepath", label: "Sync") { model.sync() }.disabled(model.busy != nil)
            }
            IconButton("lock", label: "Lock") { model.lock() }
            Menu {
                ForEach(listing.menu(), id: \.1) { item, label in
                    Button(label) { pick(item, listing) }
                        .disabled(model.busy != nil && (item == .importFile || item == .export))
                }
            } label: {
                Image(systemName: "ellipsis.circle").font(.system(size: 20, weight: .semibold)).foregroundStyle(look.text)
                    .frame(width: 44, height: 44)
            }
            .accessibilityLabel("More")
        }
        .padding(.leading, Sp.l).padding(.trailing, Sp.xs).padding(.vertical, Sp.s)
    }

    private func pick(_ item: VaultListing.MenuItem, _ listing: VaultListing) {
        let current = listing.current
        switch item {
        case .archive: model.screen = .archive(vaultId: current.id)
        case .activity: model.screen = .activity(vaultId: current.id)
        case .members: model.showMembers(current.id)
        case .importFile: importing = true
        case .export: exporting = true
        case .vaults: model.screen = .vaults
        case .settings: model.screen = .settings
        }
    }

    /// The vault: as a row of the PC's vault list, with a menu of the others.
    private func vaultPicker(_ listing: VaultListing) -> some View {
        Menu {
            Button("All vaults") { model.vaultId = AppModel.ALL }
            ForEach(listing.vaults, id: \.id) { v in
                Button(v.name + AppModel.roleText(v.role, v.shared)) { model.vaultId = v.id }
            }
        } label: {
            HStack(spacing: Sp.m) {
                Tile(listing.all ? "All vaults" : listing.current.name, size: 32)
                Text("Vault").font(Typo.smallBold).foregroundStyle(look.muted)
                Text(listing.title).font(Typo.bodyBold).foregroundStyle(look.text).lineLimit(1)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if listing.vaults.count > 1 { Text("▾").font(Typo.bodyBold).foregroundStyle(look.muted) }
            }
            .padding(Sp.m)
            .background(look.card, in: RoundedRectangle(cornerRadius: Radius.row, style: .continuous))
        }
        .disabled(listing.vaults.count < 2)
        .padding(.horizontal, Sp.l)
    }
}

/// An entry on the list with its vault, as SwiftUI's lists want it.
struct ListRow: Identifiable {
    let vaultId: String
    let entry: Obj
    init(_ pair: (String, Obj)) { vaultId = pair.0; entry = pair.1 }
    var id: String { vaultId + "/" + Py.text(entry, "id") }
}

/// Import into a vault (the PC's Import → CSV or JSON): pick the file, see
/// what is new, what else comes with it and what cannot be stored, then add.
struct ImportFlow: ViewModifier {
    let model: AppModel
    let vaultId: String, vaultName: String
    @Binding var active: Bool
    @State private var ask: AppModel.ImportAsk? = nil

    func body(content: Content) -> some View {
        content
            .fileImporter(isPresented: $active, allowedContentTypes: [.commaSeparatedText, .json, .plainText, .item]) { result in
                model.away = false
                if case .success(let url) = result {
                    model.readImport(url, vaultId: vaultId, vaultName: vaultName) { ask = $0 }
                }
            }
            .onChange(of: active) { _, now in if now { model.away = true } }
            .dialog(ask != nil) {
                if let a = ask {
                    ConfirmDialog("Import accounts", text: a.message, action: "Import", danger: false,
                                  dismiss: { ask = nil }) {
                        ask = nil
                        model.importPlanned(a)
                    }
                }
            }
    }
}

/// Export a vault in plain text (the PC's Export unencrypted): warned first, and
/// the master password asked for; CSV leaves the archive out (for another password manager), JSON keeps it.
struct ExportFlow: ViewModifier {
    let model: AppModel
    let vaultId: String, vaultName: String
    @Binding var active: Bool
    @State private var file: AppModel.ExportFile? = nil
    @State private var saving = false
    @State private var password = ""
    @Environment(\.look) private var look

    private func prepare(json: Bool) {
        let typed = password
        password = ""
        model.exportFile(vaultId, json: json, password: typed) { made in
            file = made
            active = false
            model.away = true
            saving = true
        }
    }

    func body(content: Content) -> some View {
        content
            .dialog(active) {
                if active {
                    DialogBox("Export “\(vaultName)” unencrypted", dismiss: { active = false }) {
                        Text(AppModel.exportWarning(vaultName)).font(Typo.body).foregroundStyle(look.muted)
                            .fixedSize(horizontal: false, vertical: true)
                        Gap(Sp.s)
                        Muted(AppModel.EXPORT_NOTE, Typo.caption)
                        Gap(Sp.s)
                        Field("Master password", text: $password, secret: true, supporting: AppModel.EXPORT_ASKS)
                    } buttons: {
                        VStack(alignment: .trailing, spacing: Sp.xs) {
                            DangerButton("Export CSV") { prepare(json: false) }
                                .disabled(password.isEmpty || model.busy != nil)
                            QuietButton("Export JSON", danger: true) { prepare(json: true) }
                                .disabled(password.isEmpty || model.busy != nil)
                            QuietButton("Cancel") { active = false }
                        }
                    }
                }
            }
            .onChange(of: active) { _, _ in password = "" }
            .fileExporter(isPresented: $saving, document: TextFile(file?.text ?? ""),
                          contentType: file?.json == true ? .json : .commaSeparatedText,
                          defaultFilename: file?.name ?? "export") { result in
                model.away = false
                if case .success = result, let count = file?.count { model.exported(count) }
                file = nil
            }
    }
}
#endif

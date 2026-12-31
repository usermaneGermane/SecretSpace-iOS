#if os(iOS)
import SwiftUI
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// Settings (Android's SettingsScreen): the account and its fingerprint, the
/// master password, the sync server, security, appearance, updates, the
/// archive, and logging out (or removing an account that is on this phone only).
struct SettingsScreen: View {
    let model: AppModel
    @State private var removing = false
    @State private var loggingOut = false
    @State private var password = ""
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        if let open = model.open {
            let account = open.account
            Page("Settings", back: { model.screen = .vault }) {
                PageBody {
                    Card {
                        HStack(spacing: Sp.m) {
                            Avatar(account.username, size: 48)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(account.username).font(Typo.leadBold).foregroundStyle(look.text)
                                Muted(model.whereText, Typo.caption)
                            }
                        }
                        Rule()
                        SectionLabel("Fingerprint")
                        Text((try? account.fingerprint) ?? "").font(Typo.mono).foregroundStyle(look.text)
                        Gap(Sp.xs)
                        Muted("Read it out to someone who shares a vault with you, so they can check it is you.", Typo.caption)
                    }
                    Gap(Sp.m)
                    PasswordSettings(model: model)
                    Gap(Sp.m)
                    ServerSettings(model: model)
                    Gap(Sp.m)
                    PqSettings(model: model)
                    Gap(Sp.m)
                    SecuritySettings(model: model)
                    Gap(Sp.m)
                    AppearanceSettings(settings: model.settings)
                    Gap(Sp.m)
                    UpdateSettings(model: model)
                    if let vaultId = model.settingsVaultId, account.canWrite(vaultId) {
                        Gap(Sp.m)
                        Card {
                            SectionLabel("Archive of “\((try? account.vaultFile(vaultId).name) ?? "")”")
                            let days = open.purgeDays(vaultId)
                            ForEach(AppModel.PURGE_CHOICES, id: \.self) { choice in
                                RadioRow(AppModel.purgeLabel(choice), selected: days == choice) { model.setPurgeDays(vaultId, choice) }
                            }
                        }
                    }
                    if account.server != nil {
                        Gap(Sp.m)
                        Card {
                            SectionLabel("This device")
                            Text(AppModel.logOutTitle).font(Typo.bodyBold).foregroundStyle(look.text)
                            Muted(model.logOutText())
                            Gap(Sp.s)
                            QuietButton(AppModel.logOutButton, danger: true) { loggingOut = true }.disabled(model.busy != nil)
                        }
                    } else {
                        Gap(Sp.l)
                        QuietButton("Remove this account from this phone", danger: true) { password = ""; removing = true }
                    }
                    Gap(Sp.l)
                    Muted("SecretSpace for iPhone \(AppVersion.VERSION)", Typo.caption)
                }
            }
            .dialog(removing) {
                if removing {
                    DialogBox("Remove “\(account.username)” from this phone?", dismiss: { removing = false }) {
                        Text(AppModel.removeAccountText).font(Typo.body).foregroundStyle(look.muted)
                            .fixedSize(horizontal: false, vertical: true)
                        Gap(Sp.s)
                        Field("Master password", text: $password, secret: true)
                    } buttons: {
                        QuietButton("Cancel") { removing = false }
                        DangerButton("Remove") { if model.removeAccount(password: password) { removing = false } }
                    }
                }
            }
            .dialog(loggingOut) { if loggingOut { LogOutDialog(model: model) { loggingOut = false } } }
        }
    }
}

/// "Log out of this device": what it does, the master password, and the way back in confirmed (or saved here first).
private struct LogOutDialog: View {
    let model: AppModel
    let dismiss: () -> Void
    @State private var password = ""
    @State private var hasKit = false
    @State private var kit: (name: String, text: String)? = nil
    @State private var saving = false
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.logOutTitle, dismiss: dismiss) {
            Text(AppModel.logOutDialogText).font(Typo.body).foregroundStyle(look.muted)
                .fixedSize(horizontal: false, vertical: true)
            Gap(Sp.s)
            Field("Master password", text: $password, secret: true)
            CheckRow(AppModel.logOutKitBox, checked: $hasKit)
            LinkButton("Save my Emergency Kit…") {
                model.accountKit(password: password) { made in
                    kit = made
                    model.away = true
                    saving = true
                }
            }
            .disabled(password.isEmpty || model.busy != nil)
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            DangerButton("Log out") { model.logOut(password: password, right: dismiss) }
                .disabled(password.isEmpty || !hasKit || model.busy != nil)
        }
        .fileExporter(isPresented: $saving, document: TextFile(kit?.text ?? ""), contentType: .plainText,
                      defaultFilename: kit?.name ?? "SecretSpace Emergency Kit.txt") { result in
            model.away = false
            kit = nil
            if case .success = result { model.say("Emergency Kit saved — print it or keep it offline") }
        }
    }
}

/// Settings → Sync server: the server this account syncs with, or -- for one on this phone only -- putting it on one.
private struct ServerSettings: View {
    let model: AppModel
    @State private var leaving = false
    @Environment(\.look) private var look

    var body: some View {
        Card {
            SectionLabel("Sync server")
            if let server = model.open?.account.server {
                Text(server.text("url") ?? "").font(Typo.bodyBold).foregroundStyle(look.text)
                Muted(model.serverNote)
                Gap(Sp.s)
                SwitchRow("Sync when I unlock", detail: "On this phone. Questions wait until you press Sync.",
                          on: Binding(get: { model.syncOnUnlock }, set: { model.setSyncOnUnlock($0) }))
                SwitchRow(AppModel.syncAfterChangeTitle, detail: AppModel.syncAfterChangeNote,
                          on: Binding(get: { model.syncAfterChange }, set: { model.setSyncAfterChange($0) }))
                Gap(Sp.s)
                QuietButton("Change address or certificate…") { model.screen = .connect }
                Gap(Sp.s)
                QuietButton("Stop syncing on this phone") { leaving = true }
                // The server's admin web page (the PC's Settings → Sync → Server admin, 5.1):
                // shown only when the server's /health lists "admin-web".
                switch model.adminPage {
                case .link:
                    Rule()
                    Text("Server admin").font(Typo.bodyBold).foregroundStyle(look.text)
                    Muted("Accounts, vaults, sign-up and the log are managed on the server's own web page, " +
                          "with its admin password.", Typo.caption)
                    LinkButton("Open server admin page") { model.openAdminPage() }
                case .off:
                    Rule()
                    Text("Server admin").font(Typo.bodyBold).foregroundStyle(look.text)
                    Muted(AdminPage.OFF_TEXT, Typo.caption)
                case .hidden:
                    EmptyView()
                }
            } else {
                Text("On this phone only").font(Typo.bodyBold).foregroundStyle(look.text)
                Muted("If the phone is lost, broken or reset, its passwords are gone. Put the account on your " +
                      "SecretSpace server to keep a copy there and use it on your PCs.")
                Gap(Sp.m)
                QuietButton("Connect to a server…") { model.screen = .connect }
            }
        }
        .onAppear { model.checkAdminPage() }
        .dialog(leaving) {
            if leaving {
                ConfirmDialog("Stop syncing on this phone?", text: "The entries stay on this phone and the server keeps its " +
                              "copy, but changes no longer go between them. You can connect again later.",
                              action: "Stop syncing", danger: false, dismiss: { leaving = false }) {
                    leaving = false
                    model.disconnect()
                }
            }
        }
    }
}

/// Settings → Post-quantum: a status line (SecretSpace 5.0, DESIGN-PQC.md §14
/// item 1; the 0.2 - 0.4 switch is gone: post-quantum is always on). Before
/// iOS 26 it says for good that vaults other than the personal one need iOS 26
/// (owner decision I).
private struct PqSettings: View {
    let model: AppModel
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        Card {
            SectionLabel("Post-quantum")
            HStack(alignment: .center, spacing: Sp.m) {
                VStack(alignment: .leading, spacing: Sp.xs) {
                    Text("Post-quantum protection").font(Typo.bodyBold).foregroundStyle(look.text)
                    Muted(model.pqHint, Typo.small)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Text(model.pqStatus).font(Typo.bodyBold)
                    .foregroundStyle(AccountCrypto.pqAvailable ? look.green : look.warn)
            }
            Gap(Sp.xs)
            Muted(AppModel.pqAbout, Typo.caption)
        }
    }
}

/// Put an account that is on this phone only on a server, or change its address or certificate.
struct ConnectScreen: View {
    let model: AppModel
    @State private var url = "https://"
    @State private var certificate: URL? = nil
    @State private var code = ""

    var body: some View {
        if let open = model.open {
            let editing = open.account.server
            Page(editing != nil ? "Server address or certificate" : "Connect to a server", back: { model.screen = .settings }) {
                PageBody {
                    Muted(editing != nil ? "Change one or both — no sign-up code needed; your vaults stay in step. Leave " +
                          "the certificate unchosen to keep the one this phone has." :
                          "“\(open.account.username)” is made on your SecretSpace server with this Secret Key and master " +
                          "password, then synced. Your PCs can then sign in to it.", Typo.body)
                    Gap(Sp.m)
                    Card {
                        Field("Server address", text: $url, keyboard: .URL, supporting: "As on the PC, e.g. https://10.10.10.3:59872")
                        CertificatePicker(model: model, certificate: $certificate)
                        Field("Sign-up code", text: $code, secret: true,
                              supporting: "The server's token: on the server, sudo secretspace-setup show-token. Leave it " +
                              "empty if the account is on that server already.")
                    }
                    Gap(Sp.l)
                    MainButton(editing != nil ? "Save & sync" : "Connect & sync", wide: true) {
                        model.saveConnection(url: url, certificate: certificate, code: code)
                    }
                    .disabled(model.busy != nil || url.count <= 8)
                }
            }
            .onAppear { if let address = editing?.text("url") { url = address } }
        }
    }
}

/// Settings → Security: unlock with Face ID (as Windows Hello on the PC), the lock, and AutoFill.
private struct SecuritySettings: View {
    let model: AppModel
    @State private var asking = false
    @State private var password = ""
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.biometrics.version
        let kind = model.biometrics.kind
        Card {
            SectionLabel("Security")
            SwitchRow("Unlock with \(kind)", detail: model.biometricsNote,
                      on: Binding(get: { model.biometricsOn }, set: { want in
                          if want { password = ""; asking = true } else { model.turnOffBiometrics() }
                      }),
                      enabled: model.biometricsOn || model.biometrics.whyNot() == nil)
            Rule()
            Text("Lock").font(Typo.bodyBold).foregroundStyle(look.text)
            Muted("When SecretSpace is away from the screen. Locking does not clear a password you copied: that clears " +
                  "after 30 seconds.", Typo.caption)
            ForEach(PhoneSettings.LOCK_CHOICES, id: \.self) { m in
                RadioRow(PhoneSettings.lockLabel(m), selected: model.settings.lockMinutes == m) { model.settings.setLockMinutes(m) }
            }
            Rule()
            // iOS does not tell an app whether it is the AutoFill provider; the way there is in Settings.
            Text("AutoFill").font(Typo.bodyBold).foregroundStyle(look.text)
            if AppGroup.autofillBuiltIn {
                Muted("Let SecretSpace fill in logins in other apps and in Safari: in the iPhone's Settings → General → " +
                      "AutoFill & Passwords, turn on SecretSpace.")
            } else {
                // The build for a free Apple ID (xtool-free.yml): Apple gives AutoFill to paid accounts only.
                Muted("Not in this build: AutoFill needs an app signed with a paid Apple Developer account. " +
                      "Copy a password here and paste it instead.")
            }
        }
        .dialog(asking) {
            if asking {
                DialogBox("Unlock with \(kind)", dismiss: { asking = false }) {
                    Text("Enter the master password of “\(model.open?.account.username ?? "")” to turn it on.")
                        .font(Typo.body).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
                    Gap(Sp.s)
                    Field("Master password", text: $password, secret: true)
                } buttons: {
                    QuietButton("Cancel") { asking = false }
                    MainButton("Turn on") {
                        let typed = password
                        asking = false
                        model.turnOnBiometrics(password: typed)
                    }
                }
            }
        }
    }
}

/// Settings → Appearance (the PC's "Light or dark").
private struct AppearanceSettings: View {
    let settings: PhoneSettings

    var body: some View {
        Card {
            SectionLabel("Appearance")
            ForEach(PhoneSettings.APPEARANCES, id: \.0) { value, label in
                RadioRow(label, selected: settings.appearance == value) { settings.setAppearance(value) }
            }
        }
    }
}

/// Settings → Updates (the PC's update check): asked of GitHub only when you want.
private struct UpdateSettings: View {
    let model: AppModel
    @Environment(\.look) private var look

    var body: some View {
        Card {
            SectionLabel("Updates")
            if let r = model.newerRelease {
                Text("SecretSpace \(r.version) is available").font(Typo.bodyBold).foregroundStyle(look.text)
                Gap(Sp.xs)
                MainButton("Open its page") { model.openLink(r.page) }
                Gap(Sp.s)
            }
            Muted("One request to GitHub for this app's releases; it sends nothing about you or your vaults. Installing " +
                  "a newer version stays your choice.", Typo.caption)
            Gap(Sp.s)
            QuietButton("Check for a new version") { model.checkForUpdate() }.disabled(model.busy != nil)
            Gap(Sp.s)
            SwitchRow("Check when SecretSpace starts", detail: "Off until you turn it on.",
                      on: Binding(get: { model.settings.checkUpdates }, set: { model.settings.setCheckUpdates($0) }))
        }
    }
}

/// Settings: the master password, the Emergency Kit and the recovery phrase.
private struct PasswordSettings: View {
    let model: AppModel
    @State private var changing = false
    @State private var askingForKit = false
    @State private var askingForPhrase = false
    @State private var kit: (name: String, text: String)? = nil
    @State private var saving = false

    var body: some View {
        Card {
            SectionLabel("Master password")
            Muted(model.passwordNote, Typo.caption)
            Gap(Sp.s)
            QuietButton("Change master password…") { changing = true }.disabled(model.busy != nil)
            Rule()
            SectionLabel("Emergency Kit")
            Muted("Your Secret Key again — with the master password it opens this account on another device.", Typo.caption)
            Gap(Sp.s)
            QuietButton("Save kit…") { askingForKit = true }.disabled(model.busy != nil)
            Rule()
            SectionLabel("Recovery phrase")
            Muted("12 words that open the account if the master password is forgotten. Lost them, or someone saw them? " +
                  "Make new ones: the old words then open nothing.", Typo.caption)
            Gap(Sp.s)
            QuietButton("New phrase…") { askingForPhrase = true }.disabled(model.busy != nil)
        }
        .dialog(changing) { if changing { ChangePasswordDialog(model: model) { changing = false } } }
        .dialog(askingForKit) {
            if askingForKit {
                PasswordDialog("Save Emergency Kit", text: AppModel.KIT_ASKS, action: "Save kit", busy: model.busy != nil,
                               dismiss: { askingForKit = false }) { typed in
                    model.accountKit(password: typed) { made in
                        kit = made
                        askingForKit = false
                        model.away = true
                        saving = true
                    }
                }
            }
        }
        .dialog(askingForPhrase) {
            if askingForPhrase {
                PasswordDialog("New recovery phrase", text: AppModel.PHRASE_ASKS, action: "Make new words",
                               busy: model.busy != nil, dismiss: { askingForPhrase = false }) {
                    model.startNewPhrase(password: $0)            // right: its own screen comes
                }
            }
        }
        .fileExporter(isPresented: $saving, document: TextFile(kit?.text ?? ""), contentType: .plainText,
                      defaultFilename: kit?.name ?? "SecretSpace Emergency Kit.txt") { result in
            model.away = false
            kit = nil
            if case .success = result { model.say("Emergency Kit saved — print it or keep it offline") }
        }
    }
}

private struct ChangePasswordDialog: View {
    let model: AppModel
    let dismiss: () -> Void
    @State private var current = ""
    @State private var new = ""
    @State private var again = ""

    var body: some View {
        let problem = AppModel.passwordProblem(current: current, new: new, again: again)
        DialogBox("Change master password", dismiss: dismiss) {
            Field("Current master password", text: $current, secret: true)
            Field("New master password", text: $new, secret: true)
            if !new.isEmpty { Meter(Passwords.strength(new)) }
            Field("New master password again", text: $again, secret: true)
            if let problem { ErrorText(problem) }
            Muted("Nobody can reset it for you. If you forget it, only the recovery phrase opens the account.", Typo.caption)
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            MainButton("Change") { model.changePassword(current: current, new: new, done: dismiss) }
                .disabled(model.busy != nil || !AppModel.canChangePassword(current: current, new: new, again: again))
        }
    }
}

/// Settings → New phrase: the words first; saved (on the server first) only once they are written down.
struct NewPhraseScreen: View {
    let model: AppModel
    @State private var written = false

    var body: some View {
        if let fresh = model.newPhrase {
            Page("New recovery phrase", back: { model.dropNewPhrase() }) {
                PageBody {
                    Muted(model.newPhraseNote)
                    Gap()
                    WordGrid(fresh.recoveryPhrase)
                    Gap()
                    Muted("Anyone with these words can open everything in this account. Keep them like a passport: not in " +
                          "a file or a photo, and not with the Emergency Kit.")
                    Gap(Sp.s)
                    CheckRow("I wrote them down", checked: $written)
                    Gap()
                    MainButton("Save the new phrase", wide: true) { model.saveNewPhrase() }
                        .disabled(!written || model.busy != nil)
                    LinkButton("Cancel", muted: true) { model.dropNewPhrase() }
                }
            }
        }
    }
}

/// Forgot your master password? Step 1: the account and its 12 words (and its server, when not on this phone).
struct RecoverScreen: View {
    let model: AppModel
    @State private var name: String
    @State private var phrase = ""
    @State private var url = "https://"
    @State private var certificate: URL? = nil

    init(model: AppModel, username: String) {
        self.model = model
        _name = State(initialValue: username)
    }

    var body: some View {
        let here = model.recoverHere(name)
        Page("Recover your account", back: { model.cancelRecovery() }) {
            PageBody {
                Muted("The 12-word recovery phrase you wrote down when the account was made opens it without the master " +
                      "password. You then choose a new master password and get a new phrase and a new Emergency Kit.")
                Gap()
                Card {
                    Field("Username", text: $name)
                    WordsField("Recovery phrase", text: $phrase,
                               supporting: "The 12 words, in order, with spaces between them")
                    if !here {
                        Gap(Sp.s)
                        Muted("This phone does not have this account: it comes from its server.", Typo.caption)
                        Field("Server address", text: $url, keyboard: .URL)
                        CertificatePicker(model: model, certificate: $certificate)
                    }
                }
                Gap()
                MainButton("Next", wide: true) {
                    model.startRecovery(username: name, phrase: phrase, url: here ? "" : url, certificate: certificate)
                }
                .disabled(model.busy != nil || name.trimmingCharacters(in: .whitespaces).isEmpty ||
                          phrase.trimmingCharacters(in: .whitespaces).isEmpty || (!here && url.count <= 8))
                LinkButton("Cancel", muted: true) { model.cancelRecovery() }
            }
        }
    }
}

/// Step 2: the new master password.
struct RecoverPasswordScreen: View {
    let model: AppModel
    @State private var new = ""
    @State private var again = ""
    @Environment(\.look) private var look

    var body: some View {
        Page("Recover your account", back: { model.cancelRecovery() }) {
            PageBody {
                Text("The words are right.").font(Typo.leadBold).foregroundStyle(look.text)
                Muted(model.recoverPasswordNote())
                Gap()
                Card {
                    Field("New master password", text: $new, secret: true)
                    if !new.isEmpty { Meter(Passwords.strength(new)) }
                    Field("New master password again", text: $again, secret: true)
                    if !again.isEmpty && again != new { ErrorText("The two passwords are not the same.") }
                }
                Gap()
                MainButton("Next", wide: true) { model.prepareRecovery(password: new) }
                    .disabled(model.busy != nil || new.isEmpty || again != new)
                LinkButton("Cancel", muted: true) { model.cancelRecovery() }
            }
        }
    }
}

/// Step 3: the new Emergency Kit and phrase, then everything is written.
struct RecoverKitScreen: View {
    let model: AppModel
    @State private var saved = false
    @State private var saving = false
    @Environment(\.look) private var look

    var body: some View {
        if let pending = model.recovered, let kit = model.recoveryKit() {
            Page("Recover your account", back: { model.cancelRecovery() }) {
                PageBody {
                    Muted("Nothing is changed yet. Keep these, then press Recover: the old Emergency Kit and the old words " +
                          "stop working.")
                    Gap()
                    Card {
                        SectionLabel("New Secret Key")
                        Text(breakAtDashes(pending.secretKeyText)).font(Typo.code).foregroundStyle(look.text)
                        Gap(Sp.m)
                        HStack(spacing: Sp.s) {
                            QuietButton("Save Emergency Kit…") { model.away = true; saving = true }
                            QuietButton("Copy") {
                                model.copy("Secret Key", pending.secretKeyText, sensitive: true)
                                model.say("Secret Key copied")
                            }
                        }
                    }
                    Gap()
                    SectionLabel("New recovery phrase")
                    WordGrid(pending.recoveryPhrase)
                    Gap(Sp.s)
                    CheckRow("I saved the new kit and wrote down the new words", checked: $saved)
                    Gap()
                    MainButton("Recover", wide: true) { model.finishRecovery() }.disabled(!saved || model.busy != nil)
                    LinkButton("Cancel", muted: true) { model.cancelRecovery() }
                }
            }
            .fileExporter(isPresented: $saving, document: TextFile(kit.text), contentType: .plainText,
                          defaultFilename: kit.name) { result in
                model.away = false
                if case .success = result { model.say("Emergency Kit saved — print it or keep it offline") }
            }
        }
    }
}
#endif

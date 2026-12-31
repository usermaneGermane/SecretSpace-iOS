#if os(iOS)
import SwiftUI
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// The screen the model names, the line saying what runs, messages, and a
/// sync's question (Android's ui/Root.kt).
struct RootView: View {
    let model: AppModel
    @Environment(\.look) private var look

    var body: some View {
        ZStack(alignment: .top) {
            look.bg.ignoresSafeArea()
            screen
                // A fresh screen each time: what was typed on the last one is not kept.
                .id(model.screen)
                // In a place of its own, below: over the top it covered the buttons there. The vault
                // screen says it under the account's name.
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    if let busy = model.busy, model.screen != .vault { BusyLine(text: busy) }
                }
        }
        .dialogHost { model.dialogOpen = $0 }
        .overlay {
            // An http:// address of another machine, on any screen that takes one: nothing is sent before "Continue".
            if model.plainHttp != nil {
                ConfirmDialog(AppModel.plainHttpTitle, text: AppModel.plainHttpText, action: "Continue", danger: false,
                              dismiss: { model.plainHttpCancel() }) { model.plainHttpContinue() }
            }
        }
        .overlay {
            if let gone = model.goneVaults.first, model.question == nil, model.syncTrouble == nil {
                GoneVaultDialog(model: model, vaultId: gone).id(gone)
            }
        }
        .overlay(alignment: .bottom) { Toast(model: model) }
        .overlay { if let question = model.question { ConflictDialog(model: model, question: question) } }
        .overlay {
            // The server says that it does not know this account's login any more: only the user can find out why.
            if model.loginQuestion != nil {
                ConfirmDialog(LoginQuestion.title, text: LoginQuestion.text, action: LoginQuestion.yes, danger: true,
                              dismiss: { model.answerLogin(registerAgain: false) }) { model.answerLogin(registerAgain: true) }
            }
        }
        .overlay { if let detail = model.serverAway { ServerAwayDialog(model: model, detail: detail) } }
        .overlay { if let trouble = model.syncTrouble { SyncTroubleDialog(model: model, trouble: trouble) } }
        .overlay { if let ask = model.logOutAsk { LogOutAnywayDialog(model: model, ask: ask) } }
    }

    @ViewBuilder private var screen: some View {
        switch model.screen {
        case .welcome: WelcomeScreen(model: model)
        case .signIn: SignInScreen(model: model)
        case .create: CreateScreen(model: model)
        case .createKit: CreateKitScreen(model: model)
        case .createWords: CreateWordsScreen(model: model)
        case .createCheck: CreateCheckScreen(model: model)
        case .unlock(let username): UnlockScreen(model: model, username: username)
        case .vault: VaultScreen(model: model)
        case .entry(let vaultId, let entryId): EntryScreen(model: model, vaultId: vaultId, entryId: entryId)
        case .edit(let vaultId, let entryId): EditScreen(model: model, vaultId: vaultId, entryId: entryId)
        case .history(let vaultId, let entryId): HistoryScreen(model: model, vaultId: vaultId, entryId: entryId)
        case .archive(let vaultId): ArchiveScreen(model: model, vaultId: vaultId)
        case .settings: SettingsScreen(model: model)
        case .vaults: VaultsScreen(model: model)
        case .members(let vaultId): MembersScreen(model: model, vaultId: vaultId)
        case .activity(let vaultId): ActivityScreen(model: model, vaultId: vaultId)
        case .newPhrase: NewPhraseScreen(model: model)
        case .recover(let username): RecoverScreen(model: model, username: username)
        case .recoverPassword: RecoverPasswordScreen(model: model)
        case .recoverKit: RecoverKitScreen(model: model)
        case .serverLog(let vaultId): ServerLogScreen(model: model, vaultId: vaultId)
        case .connect: ConnectScreen(model: model)
        }
    }
}

/// What is running, at the bottom: a spinner in the green and the words.
struct BusyLine: View {
    let text: String
    @Environment(\.look) private var look

    var body: some View {
        HStack(spacing: Sp.m) {
            ProgressView().tint(look.green)
            Text(text).font(Typo.smallBold).foregroundStyle(look.muted)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Sp.l)
        .padding(.vertical, Sp.s)
        .background(look.header)
    }
}

/// A message as on the PC: the card colour, the text colour, a quiet Dismiss; gone after a while.
struct Toast: View {
    let model: AppModel
    @Environment(\.look) private var look

    var body: some View {
        if let message = model.message {
            HStack(alignment: .top, spacing: Sp.m) {
                Text(message).font(Typo.body).foregroundStyle(look.text).frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Dismiss") { model.message = nil }.font(Typo.label).foregroundStyle(look.muted)
            }
            .padding(Sp.l)
            .background(look.card, in: RoundedRectangle(cornerRadius: Radius.inner, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Radius.inner, style: .continuous).stroke(look.border, lineWidth: 1))
            .padding(Sp.l)
            .task(id: message) {
                // as long as a Snackbar shows: a short line 4 seconds, a long one 10
                try? await Task.sleep(for: .seconds(message.count > 80 ? 10 : 4))
                if model.message == message { model.message = nil }
            }
            .transition(.move(edge: .bottom).combined(with: .opacity))
        }
    }
}

/// Sync was pressed and the server does not answer: what that means, and Try again.
struct ServerAwayDialog: View {
    let model: AppModel
    let detail: String
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.serverAwayTitle, dismiss: nil) {
            VStack(alignment: .leading, spacing: Sp.m) {
                Text(AppModel.serverAwayText).font(Typo.body).foregroundStyle(look.muted)
                    .fixedSize(horizontal: false, vertical: true)
                Muted(detail, Typo.caption)
            }
        } buttons: {
            QuietButton("Close") { model.serverAwayRead() }
            MainButton("Try again") { model.serverAwayAgain() }
        }
    }
}

/// A sync left a vault out: which and why, in red, and what the sync did with the others.
struct SyncTroubleDialog: View {
    let model: AppModel
    let trouble: AppModel.SyncTrouble
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.syncTroubleTitle, dismiss: nil) {
            VStack(alignment: .leading, spacing: Sp.m) {
                ForEach(trouble.failed, id: \.self) { line in
                    Text(line).font(Typo.body).foregroundStyle(look.danger).fixedSize(horizontal: false, vertical: true)
                }
                if !trouble.others.isEmpty {
                    Muted("The rest of this sync:\n" + trouble.others.joined(separator: "\n"), Typo.body)
                }
            }
        } buttons: {
            QuietButton("Close") { model.syncTroubleRead() }
            MainButton("Try again") { model.syncTroubleAgain() }
        }
    }
}

/// Logging out would lose something, or nobody can tell: why, what, and the way back as the one that is offered first.
struct LogOutAnywayDialog: View {
    let model: AppModel
    let ask: LogOutAsk
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.logOutAnywayTitle, dismiss: { model.logOutCancel() }) {
            VStack(alignment: .leading, spacing: Sp.m) {
                ForEach(ask.why, id: \.self) { line in
                    Text(line).font(Typo.body).foregroundStyle(look.text).fixedSize(horizontal: false, vertical: true)
                }
                Text(AppModel.lostText(ask)).font(Typo.body).foregroundStyle(ask.lost.isEmpty ? look.muted : look.danger)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } buttons: {
            DangerButton(AppModel.logOutAnywayButton) { model.logOutAnyway() }
            MainButton("Cancel") { model.logOutCancel() }
        }
    }
}

/// A sync found a vault of this account not on the server: delete it here, or put it (back) there.
struct GoneVaultDialog: View {
    let model: AppModel
    let vaultId: String
    @State private var deleting = false
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        let name = (try? model.open?.account.vaultFile(vaultId).name) ?? ""
        if deleting {
            DeleteVaultDialog(model: model, vaultId: vaultId, name: name) { deleting = false }
        } else {
            DialogBox(AppModel.goneTitle, dismiss: nil) {
                Text("“\(name)”").font(Typo.bodyBold).foregroundStyle(look.text)
                Gap(Sp.xs)
                Text(model.goneText(vaultId)).font(Typo.body).foregroundStyle(look.muted)
                    .fixedSize(horizontal: false, vertical: true)
            } buttons: {
                VStack(alignment: .trailing, spacing: Sp.xs) {
                    MainButton("Put on the server") { model.putVaultBack(vaultId, name) }
                    QuietButton("Delete here…", danger: true) { deleting = true }
                    QuietButton("Decide later") { model.goneRead(vaultId) }
                }
                .disabled(model.busy != nil)
            }
        }
    }
}

/// A sync's question: for each entry changed on both sides, which version to keep.
struct ConflictDialog: View {
    let model: AppModel
    let question: Question
    @State private var choices: [String: String] = [:]
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.questionTitle(question), dismiss: nil) {
            VStack(alignment: .leading, spacing: Sp.s) {
                ForEach(question.result.conflicts, id: \.id) { c in
                    VStack(alignment: .leading, spacing: Sp.xs) {
                        HStack(spacing: Sp.s) {
                            Tile(c.site, size: 32)
                            Text(c.site.isEmpty ? "(no name)" : c.site).font(Typo.bodyBold).foregroundStyle(look.text)
                        }
                        Muted(AppModel.conflictKind(c), Typo.caption)
                        if let differs = AppModel.conflictDiffers(c) { Muted(differs, Typo.caption) }
                        Muted(AppModel.conflictSide("Here", c.local), Typo.caption)
                        Muted(AppModel.conflictSide("On the server", c.remote), Typo.caption)
                        ForEach(AppModel.CONFLICT_CHOICES, id: \.0) { value, label in
                            RadioRow(label, selected: (choices[c.id] ?? Merge.KEEP_BOTH) == value) { choices[c.id] = value }
                        }
                    }
                    .padding(Sp.m)
                    .background(look.input, in: RoundedRectangle(cornerRadius: Radius.row, style: .continuous))
                }
            }
        } buttons: {
            QuietButton("Later") { model.answer(nil) }
            MainButton("Done") { model.answerQuestion(choices) }
        }
    }
}
#endif

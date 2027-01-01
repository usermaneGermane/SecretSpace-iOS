#if os(iOS)
import SwiftUI
import UniformTypeIdentifiers
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// The login card of the PC (gui.py's login screen): centred on the window, the logo, a title and a line.
struct LoginCard<Content: View>: View {
    let title: String, subtitle: String
    let content: Content
    @Environment(\.look) private var look

    init(_ title: String, subtitle: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.subtitle = subtitle
        self.content = content()
    }

    var body: some View {
        GeometryReader { outer in
            ScrollView {
                VStack(spacing: 0) {
                    Logo(size: 48)
                    Gap(Sp.m)
                    Text(title).font(Typo.title).foregroundStyle(look.text).multilineTextAlignment(.center)
                    Gap(Sp.xs)
                    Text(subtitle).font(Typo.small).foregroundStyle(look.muted).multilineTextAlignment(.center)
                    Gap(Sp.xl)
                    VStack(alignment: .leading, spacing: 0) { content }.frame(maxWidth: .infinity)
                    Gap(Sp.l)
                    Text("v\(AppVersion.VERSION)").font(Typo.caption).foregroundStyle(look.muted)
                }
                .padding(Sp.xxl)
                .background(look.card, in: RoundedRectangle(cornerRadius: Radius.dialog, style: .continuous))
                .padding(Sp.l)
                .frame(minHeight: outer.size.height)
            }
            .scrollDismissesKeyboard(.interactively)
        }
    }
}

/// A phone with no account yet: make one, or bring one from your server.
struct WelcomeScreen: View {
    let model: AppModel

    var body: some View {
        LoginCard("Welcome to SecretSpace", subtitle: "Your passwords, encrypted on this phone. Make an account, or sign " +
                  "in to the one you use on your PC.") {
            MainButton("Create an account", wide: true) { model.screen = .create }
            Gap(Sp.s)
            QuietButton("Sign in from a server", wide: true) { model.screen = .signIn }
        }
    }
}

struct UnlockScreen: View {
    let model: AppModel
    @State private var chosen: String
    @State private var password = ""
    @State private var needsKit = false
    @State private var kit = ""
    @State private var otherDevice = false
    @Environment(\.look) private var look

    init(model: AppModel, username: String) {
        self.model = model
        _chosen = State(initialValue: username)
    }

    var body: some View {
        let accounts = model.store.listAccounts()
        let biometric = model.biometrics.canOpen(chosen)
        LoginCard("Welcome back", subtitle: model.unlockSubtitle(chosen)) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: Sp.m) {
                    ForEach(accounts, id: \.self) { name in
                        AccountChoice(name: name, chosen: name == chosen) {
                            chosen = name
                            password = ""
                            needsKit = false
                        }
                    }
                    AddAccount { model.screen = .welcome }
                }
                .frame(maxWidth: .infinity)
            }
            Gap(Sp.l)
            Field("Master password", text: $password, secret: true)
            if needsKit {
                Field("Secret Key (Emergency Kit)", text: $kit,
                      supporting: "This phone does not hold the Secret Key of this account any more.", mono: true,
                      uppercase: true)
            }
            Gap(Sp.m)
            MainButton("Unlock \(chosen)", wide: true) {
                model.unlock(username: chosen, password: password, kit: kit.isEmpty ? nil : kit) { needsKit = true }
            }
            .disabled(model.busy != nil || password.isEmpty)
            // After a wrong master password, for an account on a server: it may have been changed elsewhere.
            if model.otherDeviceServer(chosen) != nil {
                LinkButton(AppModel.otherDeviceButton, muted: true) { otherDevice = true }.disabled(model.busy != nil)
                    .frame(maxWidth: .infinity)
            }
            // Only when pressed: with several accounts the phone cannot know which one is meant.
            if biometric {
                Gap(Sp.s)
                QuietButton("Unlock with \(model.biometrics.kind)", wide: true) { model.unlockWithBiometrics(username: chosen) }
                    .disabled(model.busy != nil)
            }
            LinkButton("Forgot your master password?", muted: true) { model.screen = .recover(username: chosen) }
                .frame(maxWidth: .infinity)
            Gap(Sp.s)
            HStack {
                LinkButton("Create an account") { model.screen = .create }
                Spacer(minLength: 0)
                LinkButton("Sign in from a server") { model.screen = .signIn }
            }
        }
        .dialog(otherDevice) {
            if otherDevice, let server = model.otherDeviceServer(chosen) {
                OtherDeviceDialog(model: model, username: chosen, server: server) { otherDevice = false }
            }
        }
    }
}

/// "Changed it on another device?": the new master password, and what opens the Secret Key kept here -- the old one --
/// or the Secret Key itself.
private struct OtherDeviceDialog: View {
    let model: AppModel
    let username: String, server: String
    let dismiss: () -> Void
    @State private var new = ""
    @State private var old = ""
    @State private var kit = ""
    @State private var withKit = false
    @Environment(\.look) private var look

    var body: some View {
        DialogBox(AppModel.otherDeviceTitle, dismiss: dismiss) {
            Text(AppModel.otherDeviceText(server)).font(Typo.body).foregroundStyle(look.muted)
                .fixedSize(horizontal: false, vertical: true)
            Gap(Sp.s)
            Field("New master password", text: $new, secret: true)
            if model.askNewKey {
                // The key kept here may be the one from before a recovery: the old password alone would never do then.
                if !withKit { Field("Old master password", text: $old, secret: true) }
                Field("Secret Key (Emergency Kit)", text: $kit, supporting: AppModel.otherDeviceNewKeyNote, mono: true, uppercase: true)
            } else if withKit {
                Field("Secret Key (Emergency Kit)", text: $kit, supporting: AppModel.otherDeviceKeyNote, mono: true, uppercase: true)
                LinkButton("Enter the old master password instead", muted: true) { withKit = false; kit = "" }
            } else {
                Field("Old master password", text: $old, secret: true)
                LinkButton("Enter the Secret Key instead", muted: true) { withKit = true; old = "" }
            }
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            MainButton("Unlock") { model.takeNewPassword(username: username, new: new, old: old, kit: kit, done: dismiss) }
                .disabled(model.busy != nil || !AppModel.canTakeNewPassword(new: new, old: old, kit: kit))
        }
    }
}

/// An account on the login card: its initials and name, green-edged when it is the one chosen.
private struct AccountChoice: View {
    let name: String, chosen: Bool, action: () -> Void
    @Environment(\.look) private var look

    var body: some View {
        Button(action: action) {
            VStack(spacing: Sp.s) {
                Avatar(name, size: 48)
                Text(name).font(Typo.smallBold).foregroundStyle(look.text).lineLimit(1)
            }
            .padding(.vertical, Sp.m).padding(.horizontal, Sp.s)
            .frame(width: 96)
            .background(chosen ? look.selected : Color.clear, in: RoundedRectangle(cornerRadius: Radius.row, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Radius.row, style: .continuous)
                .stroke(chosen ? look.green : look.border, lineWidth: 1.5))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }
}

private struct AddAccount: View {
    let action: () -> Void
    @Environment(\.look) private var look

    var body: some View {
        Button(action: action) {
            VStack(spacing: Sp.s) {
                Text("+").font(Typo.heading).foregroundStyle(look.muted)
                    .frame(width: 48, height: 48).background(look.input, in: Circle())
                Text("Add account").font(Typo.smallBold).foregroundStyle(look.text).lineLimit(1)
            }
            .padding(.vertical, Sp.m).padding(.horizontal, Sp.s)
            .frame(width: 96)
            .overlay(RoundedRectangle(cornerRadius: Radius.row, style: .continuous).stroke(look.border, lineWidth: 1.5))
        }
        .buttonStyle(.plain)
    }
}

/// An account that already exists on your server comes onto this phone (the PC's "Sign in from a server").
struct SignInScreen: View {
    let model: AppModel
    @State private var url = "https://"
    @State private var certificate: URL? = nil
    @State private var username = ""
    @State private var password = ""
    @State private var kit = ""

    var body: some View {
        Page("Sign in from a server", back: { model.home() }) {
            PageBody {
                Muted("For an account you already use on another device. You need the server address, your username " +
                      "and master password, and the Secret Key from your Emergency Kit once; after that the master " +
                      "password alone opens it on this phone.")
                Gap(Sp.m)
                Card {
                    Field("Server address", text: $url, keyboard: .URL, supporting: "As on the PC, e.g. https://10.10.10.3:59872")
                    CertificatePicker(model: model, certificate: $certificate)
                    Field("Username", text: $username)
                    Field("Master password", text: $password, secret: true)
                    Field("Secret Key (Emergency Kit)", text: $kit,
                          supporting: "Like A4-ABCDEF-…; spaces and dashes do not matter", mono: true, uppercase: true)
                }
                Gap(Sp.l)
                MainButton("Sign in", wide: true) {
                    model.signIn(url: url, certificate: certificate, username: username, password: password, kit: kit)
                }
                .disabled(model.busy != nil || !AppModel.canSignIn(url: url, username: username, password: password))
                LinkButton("Forgot your master password?", muted: true) { model.screen = .recover(username: "") }
            }
        }
    }
}

/// The server's certificate file: a quiet button, and what it is for (the document picker).
struct CertificatePicker: View {
    let model: AppModel
    @Binding var certificate: URL?
    @State private var picking = false
    @Environment(\.look) private var look

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Certificate file").font(Typo.smallBold).foregroundStyle(look.muted)
            HStack(spacing: Sp.m) {
                QuietButton(certificate == nil ? "Choose a file…" : "Chosen ✓") {
                    model.away = true
                    picking = true
                }
                Muted("The server.crt file the PC uses.", Typo.caption)
            }
        }
        .padding(.vertical, Sp.s - 2)
        .fileImporter(isPresented: $picking, allowedContentTypes: [.x509Certificate, .item]) { result in
            model.away = false
            if case .success(let url) = result { certificate = url }
        }
    }
}
#endif

#if os(iOS)
import SwiftUI
import UniformTypeIdentifiers
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// A text file for the document picker's "Save to Files" (an Emergency Kit, an export).
struct TextFile: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText, .commaSeparatedText, .json] }
    var text: String

    init(_ text: String) { self.text = text }

    init(configuration: ReadConfiguration) throws {
        text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self)
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

/// "Step 2 of 4" above a step's heading and what it is for.
private struct StepHead: View {
    let step: Int, heading: String, text: String
    @Environment(\.look) private var look

    var body: some View {
        VStack(alignment: .leading, spacing: Sp.xs) {
            Text("Step \(step) of 4").font(Typo.smallBold).foregroundStyle(look.green)
            Text(heading).font(Typo.title).foregroundStyle(look.text)
            Muted(text, Typo.body)
        }
        .padding(.bottom, Sp.l)
    }
}

/// A new account, in the PC's steps: the details (on this phone only, or
/// with the server it goes on), the Emergency Kit, the 12 words, then three
/// of them typed back. Nothing is written until the last step.
struct CreateScreen: View {
    let model: AppModel
    @State private var onServer = false
    @State private var url = "https://"
    @State private var certificate: URL? = nil
    @State private var code = ""
    @State private var username = ""
    @State private var password = ""
    @State private var again = ""

    var body: some View {
        Page("Create an account", back: { model.cancelCreate() }) {
            PageBody {
                StepHead(step: 1, heading: "Where it is kept", text: "Choose where the account lives, then its name and master password.")
                ChoiceCard("On this phone only", detail: "No server needed. The phone holds the only copy: if it is lost or " +
                           "reset, the passwords are gone. You can put the account on a server later (Settings → Sync " +
                           "server).", selected: !onServer) { onServer = false }
                ChoiceCard("On my SecretSpace server", detail: "Kept on the server too and synced, so your PCs can sign in to it.",
                           selected: onServer) { onServer = true }
                Gap(Sp.m)
                if onServer {
                    Card {
                        SectionLabel("Your server")
                        Field("Server address", text: $url, keyboard: .URL, supporting: "As on the PC, e.g. https://10.10.10.3:59872")
                        CertificatePicker(model: model, certificate: $certificate)
                        Field("Sign-up code", text: $code, secret: true,
                              supporting: "The server's token: on the server, sudo secretspace-setup show-token")
                    }
                    Gap(Sp.m)
                }
                Card {
                    SectionLabel("Your account")
                    Field("Username", text: $username)
                    Field("Master password", text: $password, secret: true)
                    if !password.isEmpty { Meter(Passwords.strength(password)) }
                    let note = AppModel.againNote(password, again)
                    Field("Master password again", text: $again, secret: true, supporting: note.0, error: note.1)
                }
                Gap(Sp.l)
                MainButton("Next", wide: true) {
                    model.startCreate(url: onServer ? url : nil, certificate: certificate, code: code, username: username,
                                      password: password)
                }
                .disabled(model.busy != nil || !AppModel.canStartCreate(onServer: onServer, url: url, username: username,
                                                                         password: password, again: again))
            }
        }
    }
}

struct CreateKitScreen: View {
    let model: AppModel
    @State private var saved = false
    @State private var error: String? = nil
    @State private var saving = false
    @Environment(\.look) private var look

    var body: some View {
        if let creating = model.creating, let kit = model.newKit() {
            Page("Create an account", back: { model.screen = .create }) {
                PageBody {
                    StepHead(step: 2, heading: "Your Emergency Kit", text: "With your master password, this Secret Key opens " +
                             "your account on another device. SecretSpace keeps a copy on this phone only.")
                    Card {
                        SectionLabel("Account")
                        Text(creating.made.username).font(Typo.leadBold).foregroundStyle(look.text)
                        Gap(Sp.m)
                        SectionLabel("Secret Key")
                        // Breaks only between its groups, never inside one.
                        Text(breakAtDashes(creating.made.secretKeyText)).font(Typo.code).foregroundStyle(look.text)
                        Gap(Sp.m)
                        HStack(spacing: Sp.s) {
                            QuietButton("Save Emergency Kit…") { model.away = true; saving = true }
                            QuietButton("Copy") {
                                model.copy("Secret Key", creating.made.secretKeyText, sensitive: true)
                                model.say("Secret Key copied")
                            }
                        }
                        Gap(Sp.s)
                        ShareLink("Share or print…", item: kit.text, subject: Text(kit.name))
                            .font(Typo.label).foregroundStyle(look.green)
                    }
                    Gap(Sp.m)
                    Muted("Print the kit, or keep the file somewhere offline — not next to your master password. Without " +
                          "the Secret Key, a stolen copy of your account cannot be opened by guessing the password.")
                    Gap(Sp.s)
                    CheckRow("I have saved my Emergency Kit", checked: $saved)
                        .onChange(of: saved) { _, _ in error = nil }
                    if let error { ErrorText(error) }
                    Gap(Sp.m)
                    MainButton("Next", wide: true) { error = model.kitSaved(saved) }
                    Gap(Sp.xs)
                    LinkButton("Cancel", muted: true) { model.cancelCreate() }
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

struct CreateWordsScreen: View {
    let model: AppModel

    var body: some View {
        if let made = model.creating?.made {
            Page("Create an account", back: { model.screen = .createKit }) {
                PageBody {
                    StepHead(step: 3, heading: "Your recovery phrase", text: "These 12 words open your account if you forget " +
                             "your master password. Write them on paper, in order.")
                    WordGrid(made.recoveryPhrase)
                    Gap(Sp.m)
                    Muted("Anyone with these words can open everything in this account. Keep them like a passport: not in " +
                          "a file or a photo, and not with the Emergency Kit. SecretSpace does not show them again.")
                    Gap(Sp.l)
                    MainButton("I wrote them down", wide: true) { model.screen = .createCheck }
                    Gap(Sp.xs)
                    LinkButton("Cancel", muted: true) { model.cancelCreate() }
                }
            }
        }
    }
}

struct CreateCheckScreen: View {
    let model: AppModel
    @State private var typed: [Int: String] = Dictionary(uniqueKeysWithValues: AppModel.CHECK_WORDS.map { ($0, "") })
    @State private var code = ""
    @State private var error: String? = nil

    var body: some View {
        if let creating = model.creating {
            Page("Create an account", back: { model.screen = .createWords }) {
                PageBody {
                    StepHead(step: 4, heading: "Check your phrase", text: AppModel.checkWordsHeading())
                    Card {
                        ForEach(AppModel.CHECK_WORDS, id: \.self) { n in
                            WordsField("Word \(n)", text: Binding(get: { typed[n] ?? "" }, set: { typed[n] = $0; error = nil }),
                                       single: true)
                        }
                        if creating.url != nil {
                            Field("Sign-up code", text: $code, secret: true, supporting: "The server's token, as in step 1")
                        }
                    }
                    if let error { Gap(Sp.s); ErrorText(error) }
                    Gap(Sp.l)
                    MainButton("Create account", wide: true) { error = model.createChecked(typed, code: code) }
                        .disabled(model.busy != nil)
                    Gap(Sp.xs)
                    LinkButton("Cancel", muted: true) { model.cancelCreate() }
                }
            }
            .onAppear { code = creating.code }
        }
    }
}
#endif

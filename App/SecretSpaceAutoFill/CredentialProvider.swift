#if os(iOS)
import AuthenticationServices
import SwiftUI
import UIKit
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// Nothing opens a browser from the AutoFill sheet.
private final class NoLinks: LinkOpener {
    func open(_ url: String) {}
}

/// SecretSpace in "Passwords" of iOS settings (Android's FillService and
/// FillActivity). Nothing of the vault is read or handed to the other app
/// until the user picks "SecretSpace" on the keyboard's bar, unlocks with
/// the master password and picks an entry: no credential identities are
/// given to iOS beforehand, so the QuickType bar shows no names from here.
///
/// The extension is a process of its own: the master password Face ID
/// opens in the app is not here, so it always asks for the master password
/// (Android's fill screen shares the app's process and can use the fingerprint).
@objc(CredentialProviderViewController)
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private lazy var model: AppModel = {
        Manrope.register()
        return AppGroup.makeModel(links: NoLinks(), inExtension: true)
    }()
    private var domain: String? = nil

    private func show() {
        let root = FillRoot(model: model, domain: domain, pick: { [weak self] entry in self?.fill(entry) },
                            cancel: { [weak self] in self?.cancel() })
        let host = UIHostingController(rootView: root)
        for child in children {
            child.willMove(toParent: nil)
            child.view.removeFromSuperview()
            child.removeFromParent()
        }
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
    }

    /// The site the form is on: a domain, or the host of a URL.
    static func domainOf(_ identifiers: [ASCredentialServiceIdentifier]) -> String? {
        guard let first = identifiers.first else { return nil }
        switch first.type {
        case .URL: return URL(string: first.identifier)?.host?.lowercased()
        default: return first.identifier.lowercased()
        }
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        domain = Self.domainOf(serviceIdentifiers)
        show()
    }

    /// iOS asks for a credential without a sheet only for identities saved beforehand: there are none.
    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain,
                                                          code: ASExtensionError.userInteractionRequired.rawValue))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        domain = credentialIdentity.serviceIdentifier.identifier.lowercased()
        show()
    }

    /// Turned on in Settings → AutoFill & Passwords.
    override func prepareInterfaceForExtensionConfiguration() {
        extensionContext.completeExtensionConfigurationRequest()
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        model.cameBack()         // locked if it was left for too long, as when the app comes back
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        model.wentAway()
    }

    private func fill(_ entry: Obj) {
        let credential = ASPasswordCredential(user: Py.text(entry, "username"), password: Py.text(entry, "password"))
        extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
    }

    private func cancel() {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain,
                                                          code: ASExtensionError.userCanceled.rawValue))
    }
}

/// "Fill from SecretSpace": unlock if locked, then the entries of this site
/// first, a search for the rest; the one picked goes back to iOS.
private struct FillRoot: View {
    let model: AppModel
    let domain: String?
    let pick: (Obj) -> Void
    let cancel: () -> Void
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let look = Look(dark: model.settings.isDark(system: scheme == .dark))
        FillScreen(model: model, domain: domain, pick: pick, cancel: cancel)
            .environment(\.look, look)
            .preferredColorScheme(model.settings.appearance == "system" ? nil : (look.dark ? .dark : .light))
    }
}

private struct FillScreen: View {
    let model: AppModel
    let domain: String?
    let pick: (Obj) -> Void
    let cancel: () -> Void
    @State private var password = ""
    @State private var query = ""
    @Environment(\.look) private var look

    var body: some View {
        let _ = model.version
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: Sp.s) {
                Logo(size: 32)
                VStack(alignment: .leading, spacing: 0) {
                    Text("Fill from SecretSpace").font(Typo.heading).foregroundStyle(look.text)
                    Muted(domain ?? "", Typo.caption)
                }
            }
            Gap(Sp.l)
            if model.open == nil { unlock } else { list }
            if let message = model.message { Gap(Sp.s); ErrorText(message) }
            Spacer(minLength: 0)
        }
        .padding(Sp.l)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .background(look.bg)
    }

    @ViewBuilder private var unlock: some View {
        let accounts = model.store.listAccounts()
        if let name = accounts.first {
            Card {
                HStack(spacing: Sp.m) {
                    Avatar(name, size: 40)
                    Text(name).font(Typo.leadBold).foregroundStyle(look.text)
                }
                Gap(Sp.s)
                Field("Master password", text: $password, secret: true)
                Gap(Sp.s)
                MainButton("Unlock \(name)", wide: true) {
                    model.unlock(username: name, password: password, kit: nil) {
                        model.say("Open SecretSpace once to enter the Secret Key.")
                    }
                }
                .disabled(model.busy != nil || password.isEmpty)
            }
            if let busy = model.busy { Gap(Sp.s); Muted(busy) }
            Gap(Sp.s)
            QuietButton("Cancel", wide: true, action: cancel)
        } else {
            Text("There is no account on this phone yet. Open SecretSpace and sign in first.")
                .font(Typo.body).foregroundStyle(look.text)
            Gap(Sp.s)
            QuietButton("Cancel", wide: true, action: cancel)
        }
    }

    @ViewBuilder private var list: some View {
        let shown = model.autofillEntries(webDomain: domain, appId: "", query: query)
        let several = model.autofillNamesVaults
        Field("Search all entries", text: $query, showLabel: false)
        if shown.isEmpty {
            Muted(AppModel.autofillEmpty(query: query, webDomain: domain), Typo.body).padding(.vertical, Sp.s)
        }
        ScrollView {
            LazyVStack(spacing: Sp.s) {
                ForEach(Array(shown.enumerated()), id: \.offset) { _, pair in
                    RowCard(Py.text(pair.1, "site"), line: Py.text(pair.1, "username") + (several ? " · \(pair.0)" : "")) {
                        pick(pair.1)
                    }
                }
            }
        }
        Gap(Sp.s)
        QuietButton("Cancel", wide: true, action: cancel)
    }
}
#endif

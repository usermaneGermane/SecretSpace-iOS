#if os(iOS)
import SwiftUI
import UIKit
import SecretSpaceModel
import SecretSpaceUI

/// A web page in the browser (not in the shared target: app extensions may not use UIApplication.shared).
final class BrowserLinks: LinkOpener {
    func open(_ url: String) {
        guard let link = URL(string: url) else { return }
        UIApplication.shared.open(link)
    }
}

/// SecretSpace for iPhone (Android's SecretSpaceApp and MainActivity): one
/// model for the app's life, its screens in the desktop's look, light or
/// dark as chosen, and the lock when it stays in the background.
@main
struct SecretSpaceApp: App {
    @State private var model: AppModel
    @Environment(\.scenePhase) private var phase

    init() {
        Manrope.register()
        _model = State(initialValue: AppGroup.makeModel(links: BrowserLinks()))
    }

    var body: some Scene {
        WindowGroup {
            Themed(settings: model.settings) {
                RootView(model: model)
                    // Nothing of the vault in the app switcher's picture (Android's FLAG_SECURE): a plain cover while away.
                    .overlay { if phase != .active { Cover() } }
            }
        }
        .onChange(of: phase) { _, now in
            switch now {
            case .background: model.wentAway()
            case .active: model.cameBack()
            default: break
            }
        }
    }
}

/// The look of the chosen appearance for everything inside; the system bars follow it.
struct Themed<Content: View>: View {
    let settings: PhoneSettings
    let content: Content
    @Environment(\.colorScheme) private var scheme

    init(settings: PhoneSettings, @ViewBuilder content: () -> Content) {
        self.settings = settings
        self.content = content()
    }

    var body: some View {
        let dark = settings.isDark(system: scheme == .dark)
        content
            .environment(\.look, Look(dark: dark))
            // "As the phone is set" leaves the phone's choice alone, so a change there is seen at once.
            .preferredColorScheme(settings.appearance == "system" ? nil : (dark ? .dark : .light))
    }
}

/// What the app switcher shows: the window colour and the logo.
struct Cover: View {
    @Environment(\.look) private var look
    var body: some View {
        ZStack {
            look.bg.ignoresSafeArea()
            Logo(size: 72)
        }
    }
}
#endif

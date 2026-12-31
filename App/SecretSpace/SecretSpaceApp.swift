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

/// Work that goes on for a while when the app leaves the screen (SEC-65): iOS pauses an app seconds after that, which
/// cut a running sync off. Each job asks for the time iOS gives to finish (about 30 seconds). When it runs out the app
/// is paused as before and the job goes on, or fails and is said, when the app is back. Not in the shared target: app
/// extensions may not use UIApplication.shared.
final class BackgroundTimeWorker: Worker {
    private let inner = DispatchWorker()

    /// Ends its task once, whichever comes first: the job's end or iOS's.
    private final class Time: @unchecked Sendable {
        private let lock = NSLock()
        private var id = UIBackgroundTaskIdentifier.invalid
        private var over = false

        func begin() {
            let got = UIApplication.shared.beginBackgroundTask(withName: "SecretSpace") { self.end() }
            lock.lock()
            let late = over
            if !late { id = got }
            lock.unlock()
            if late && got != .invalid { UIApplication.shared.endBackgroundTask(got) }
        }

        func end() {
            lock.lock()
            let mine = id
            id = .invalid
            over = true
            lock.unlock()
            if mine != .invalid { UIApplication.shared.endBackgroundTask(mine) }
        }
    }

    func background(_ job: @escaping () -> Void) {
        let time = Time()
        time.begin()
        inner.background {
            job()
            time.end()
        }
    }

    func ui(_ job: () -> Void) { inner.ui(job) }
    func after(_ seconds: Double, _ job: @escaping () -> Void) { inner.after(seconds, job) }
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
        _model = State(initialValue: AppGroup.makeModel(links: BrowserLinks(), worker: BackgroundTimeWorker()))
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

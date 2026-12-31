import Foundation
import Observation
import SecretSpaceCore

/// Where the app is (Android's Screen).
public enum Screen: Equatable, Hashable {
    case welcome
    case signIn
    case create
    case createKit
    case createWords
    case createCheck
    case unlock(username: String)
    case vault
    case entry(vaultId: String, entryId: String)
    case edit(vaultId: String, entryId: String?)
    case history(vaultId: String, entryId: String)
    case archive(vaultId: String)
    case settings
    case vaults
    case members(vaultId: String)
    case activity(vaultId: String)
    case newPhrase
    case recover(username: String)
    case recoverPassword
    case recoverKit
    case serverLog(vaultId: String)
    case connect
}

/// A new account on its way: made in memory, not on the server or this phone yet. No `url`: phone only.
public final class Creating {
    public let url: String?
    public let caFile: String
    public var code: String
    public let made: NewAccount

    init(url: String?, caFile: String, code: String, made: NewAccount) {
        self.url = url; self.caFile = caFile; self.code = code; self.made = made
    }
}

/// A sync stopped on a vault with conflicts, waiting for the user's choices.
public final class Question {
    public let vaultName: String
    public let result: Merge.Result
    private let ready = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var answered = false
    private var choices: [String: String]? = nil

    init(_ vaultName: String, _ result: Merge.Result) {
        self.vaultName = vaultName
        self.result = result
    }

    /// The user's choice per conflict id (Merge.KEEP_*), or nil: leave the vault for the next Sync. Once only.
    public func answer(_ choices: [String: String]?) {
        lock.lock()
        defer { lock.unlock() }
        if answered { return }
        answered = true
        self.choices = choices
        ready.signal()
    }

    /// On the sync's thread: wait for the answer.
    func wait() -> [String: String]? {
        ready.wait()
        lock.lock()
        defer { lock.unlock() }
        return choices
    }
}

/// LoginForgotten, put to the user (6.0; the PC's account_sync_ui.ask_register_again):
/// only they can find out whether a backup from before 6.0 was put back.
/// `again` does what was asked for once more, and hands the login in again.
/// Asked only for what the user started (Sync, Sync server, signing in); a sync
/// that runs by itself says it in a message.
public struct LoginQuestion {
    public static let title = "The server has forgotten this login"
    public static let text = "This account has logged in to this server with SecretSpace 6.0 before. The server now says " +
        "that it does not know that login.\n\nThis is right only if the server's admin put back a backup from before the " +
        "update to 6.0. Ask them first. If they did, choose “Register again”.\n\nIf nobody put back a backup, choose " +
        "“Cancel”: this may not be the real server. Your vaults stay on this phone either way."
    public static let yes = "Register again"
    static let notSynced = "Not synced: the server does not know this account's login any more"
    let again: () -> Void
}

/// The app's one state (Android's AppState): what is open, which screen
/// shows, what is running. SwiftUI reads the observed properties; `version`
/// changes whenever the open account's data does, so lists that read it are
/// drawn again.
///
/// Called from the main thread. Work that takes time (Argon2, the server)
/// runs through `services.worker.background`; whatever it changes here goes
/// back through `services.worker.ui`.
@Observable
public final class AppModel {
    /// `vaultId` for "All vaults".
    public static let ALL = "*all*"
    /// A new account or a recovery half made is dropped after this long away (seconds).
    public static let DROP_NEW_ACCOUNT_SECONDS = 10 * 60.0
    /// A picker, the camera or a prompt in front holds off the lock for this long (seconds), or for the time chosen
    /// in Settings when that is longer.
    public static let PICKER_SECONDS = 2 * 60.0
    /// The largest file an import reads.
    public static let MAX_IMPORT_BYTES = 20 * 1024 * 1024

    @ObservationIgnored public let services: Services
    /// The app's own folder: `home` (accounts) and `servers` (certificates) are in it.
    @ObservationIgnored public let root: URL
    @ObservationIgnored public let homeDir: URL
    @ObservationIgnored public let store: AccountStore
    @ObservationIgnored let cost: Argon2Cost
    @ObservationIgnored public let settings: PhoneSettings
    @ObservationIgnored public let biometrics: Biometrics
    @ObservationIgnored public let clipboard: Clipboard
    /// The delay after wrong master passwords (the PC's lockout).
    @ObservationIgnored public let lockout: Lockout

    public private(set) var open: OpenAccount? = nil
    public var screen: Screen = .welcome
    public var vaultId: String? = nil
    public internal(set) var busy: String? = nil
    public var message: String? = nil
    public private(set) var question: Question? = nil
    public private(set) var creating: Creating? = nil
    /// A recovery on its way: the keyset opened with the words, then the new keys made (not written yet).
    public private(set) var recovering: Recovery.Opened? = nil
    public private(set) var recovered: Recovery.Pending? = nil
    /// A new phrase being shown, not saved yet.
    public private(set) var newPhrase: Recovery.NewPhrase? = nil
    /// The open account's vaults and contacts on this phone are damaged (Account.namesDamaged): the dialog about it is up.
    public internal(set) var namesNotice = false
    public private(set) var version = 0
    /// The server did not answer when it was last asked (the account's line says so).
    public internal(set) var offline = false
    /// The dialog after a press of Sync that found no server: its address and what the system said.
    public internal(set) var serverAway: String? = nil
    /// The dialog after a sync that left a vault out because of an error: which and why, and what else the sync did.
    public internal(set) var syncTrouble: SyncTrouble? = nil
    public struct SyncTrouble: Equatable {
        public let failed: [String]
        public let others: [String]
    }
    /// The server says it does not know the account's login any more: the question is up (LoginQuestion).
    public private(set) var loginQuestion: LoginQuestion? = nil
    /// Vaults of this account a sync found not on the server (any more): the dialog that lets the user decide.
    public internal(set) var goneVaults: [String] = []
    /// An unencrypted address of another machine was entered: the dialog about it is up, and nothing is sent yet.
    public private(set) var plainHttp: PlainHttpAsk? = nil
    public private(set) var newerRelease: UpdateCheck.Release? = nil
    /// Settings → Sync server: the server's admin web page, as its /health last said (checkAdminPage).
    public internal(set) var adminPage: AdminPage = .hidden

    /// When the app went to the background (Clock.uptime); it locks if it stays there too long.
    @ObservationIgnored private var leftAt: Double? = nil
    /// A picker, the camera or the Face ID prompt is in front: that is not leaving the app, for PICKER_SECONDS.
    @ObservationIgnored public var away = false
    /// True while the membership check after an unlock runs: no Sync press runs alongside.
    @ObservationIgnored public private(set) var checking = false
    /// Syncs that run by themselves (AutoSync.swift).
    public internal(set) var notSynced: NotSynced? = nil
    @ObservationIgnored let auto = AutoSync()
    /// One at a time for all that must not run beside a sync: the syncs, the membership check, whatever else asks the
    /// server for this account, and an unlock. Held by worker threads only.
    @ObservationIgnored let gate = NSRecursiveLock()
    /// Changes being saved while a sync the user started runs (`change`).
    @ObservationIgnored private var saves = 0
    /// A dialog of a screen's own is up (the views say so): no sync starts by itself.
    @ObservationIgnored public var dialogOpen = false
    /// Settings → Log out: what would be lost, for the user to decide (LogOut.swift).
    public internal(set) var logOutAsk: LogOutAsk? = nil
    /// The account whose master password was just refused on the lock screen (OtherDevice.swift).
    public internal(set) var refusedPassword: String? = nil
    /// The server refused the new master password with the Secret Key this phone has: the dialog offers to type the key.
    public internal(set) var askNewKey = false
    /// Told of each question as it is asked (the screen shows `question` anyway; the tests answer here).
    @ObservationIgnored public var questionAsked: ((Question) -> Void)? = nil

    /// `inExtension`: the AutoFill extension opens accounts to read them, and leaves every change to the app.
    public init(root: URL, services: Services, secrets: SecretStore = PasswordSecretStore(), cost: Argon2Cost = .standard,
                inExtension: Bool = false) {
        self.root = root
        self.services = services
        self.cost = cost
        homeDir = root.appendingPathComponent("home")
        try? FileManager.default.createDirectory(at: homeDir, withIntermediateDirectories: true)
        store = AccountStore(homeDir, secrets: secrets, readOnly: inExtension)
        let clock = services.clock
        lockout = Lockout(homeDir.appendingPathComponent("unlock_failures.json"), uptime: { clock.uptime })
        settings = PhoneSettings(services.settings)
        biometrics = Biometrics(services.keyVault, services.settings)
        clipboard = Clipboard(services.pasteboard, services.clock)
        home()
        if settings.checkUpdates { checkForUpdate(quiet: true) }
    }

    /// The first screen: an account's unlock, or the welcome when this phone has none.
    public func home() {
        let accounts = store.listAccounts()
        screen = accounts.isEmpty ? .welcome : .unlock(username: accounts[0])
    }

    public func changed() { version += 1 }

    public func say(_ text: String) { message = text }

    func ui(_ job: () -> Void) { services.worker.ui(job) }

    /// Run `work` off the main thread with a line saying what is happening; errors become the message.
    /// One thing at a time: with the account open, what is asked for meanwhile is refused in words.
    /// `again` does the same once more, now registering the login again; asked first when the server has forgotten
    /// it (LoginForgotten). Without it that is a message like any other.
    /// `alone`: it waits for a sync that runs by itself. False for what stays on this phone, which need not wait.
    public func run(_ what: String, again: (() -> Void)? = nil, alone: Bool = true, _ work: @escaping () throws -> Void) {
        if let busy = busy ?? (saves > 0 ? Self.SAVING : nil) {
            if open != nil { say(Self.stillRunning(busy)) }
            return
        }
        busy = what
        let account = open
        services.worker.background {
            if alone { self.gate.lock() }
            defer { if alone { self.gate.unlock() } }
            var failure: String? = nil
            var away = false, forgotten = false
            do { try work() } catch is SyncStopped {
                // locked meanwhile: nobody is told
            } catch is LoginForgotten where again != nil {
                forgotten = true
            } catch {
                failure = errorText(error)
                away = error is ServerUnreachable
            }
            self.ui {
                if let failure { self.message = failure }
                if away && self.open != nil { self.offline = true }
                self.busy = nil
                // not over the lock screen
                if forgotten, let again, self.open === account { self.loginQuestion = LoginQuestion(again: again) }
                self.changed()
            }
        }
    }

    static func stillRunning(_ busy: String) -> String { "“\(busy)” is still running. Try again when it is done." }

    static func trim(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }
    static func blank(_ s: String?) -> Bool { s.map { trim($0).isEmpty } ?? true }

    // ------------------------------------------------------------------ an unencrypted server address
    public struct PlainHttpAsk {
        public let url: String
        let go: () -> Void
    }

    /// `go` at once, or -- for an http:// address of another machine -- only after the user agreed (the PC's
    /// plain_http_ok). Everything that takes a server address goes through here before anything is sent.
    func agreed(to url: String?, _ go: @escaping () -> Void) {
        guard let url, Servers.isPlainRemote(url) else { return go() }
        if let busy { return say(Self.stillRunning(busy)) }
        plainHttp = PlainHttpAsk(url: Self.trim(url), go: go)
    }

    /// "Continue" in that dialog.
    public func plainHttpContinue() {
        guard let ask = plainHttp else { return }
        plainHttp = nil
        ask.go()
    }

    /// "Cancel": nothing was sent, the screen stays as it is.
    public func plainHttpCancel() { plainHttp = nil }

    // ------------------------------------------------------------------ getting in
    public func signIn(url: String, certificate: URL?, username: String, password: String, kit: String,
                       onNeedsKit: @escaping () -> Void = {}) {
        agreed(to: url) {
            self.signInNow(url: url, certificate: certificate, username: username, password: password, kit: kit,
                           onNeedsKit: onNeedsKit)
        }
    }

    private func signInNow(url: String, certificate: URL?, username: String, password: String, kit: String,
                           registerAgain: Bool = false, onNeedsKit: @escaping () -> Void) {
        run("Signing in…", again: { self.signInNow(url: url, certificate: certificate, username: username, password: password,
                                                   kit: kit, registerAgain: true, onNeedsKit: onNeedsKit) }) {
            let ca = try certificate.map { try self.keepCertificate($0, url) } ?? ""
            do {
                let signed = try AccountSync.signIn(self.store, Self.trim(url), ca, Self.trim(username), password,
                                                    Self.blank(kit) ? nil : kit, registerAgain: registerAgain)
                let account = try OpenAccount(signed.account)
                self.ui { self.synced(account) }             // signing in brought everything
                try self.opened(account, password)
            } catch let e as SecretKeyNeeded {
                self.ui { onNeedsKit() }
                throw e
            }
        }
    }

    // ------------------------------------------------------------------ a new account
    /// Step 1: the server answers (if there is one) and the keys are made;
    /// nothing is written yet. A nil `url` is an account on this phone only.
    public func startCreate(url: String?, certificate: URL?, code: String, username: String, password: String) {
        agreed(to: url) {
            self.startCreateNow(url: url, certificate: certificate, code: code, username: username, password: password)
        }
    }

    private func startCreateNow(url: String?, certificate: URL?, code: String, username: String, password: String) {
        run("Making the account's keys…") {
            let address = url.map(Self.trim)
            var ca = ""
            if let address { ca = try certificate.map { try self.keepCertificate($0, address) } ?? "" }
            if let address { try AccountServer(address, caFile: ca).checkApi() }   // a wrong address or certificate shows now
            let made = try NewAccount.prepare(self.store, Self.trim(username), password, passes: self.cost.passes,
                                              memoryKib: self.cost.memoryKib, lanes: self.cost.lanes)
            self.ui {
                self.creating = Creating(url: address, caFile: ca, code: code, made: made)
                self.screen = .createKit
            }
        }
    }

    /// The Emergency Kit of the account being made, as a file's name and text.
    public func newKit() -> (name: String, text: String)? {
        guard let c = creating else { return nil }
        return ("SecretSpace Emergency Kit - \(c.made.username).txt", c.made.emergencyKitText(c.url))
    }

    public func saveKit(_ url: URL) {
        guard let c = creating else { return }
        run("Saving the Emergency Kit…", alone: false) {
            try self.services.files.write(url, Data(c.made.emergencyKitText(c.url).utf8))
            self.ui { self.say("Emergency Kit saved — print it or keep it offline") }
        }
    }

    /// The last step: on the server, then on this phone, then open, with a first Sync. Or this phone only.
    public func finishCreate(code: String) {
        guard let c = creating else { return }
        c.code = code
        guard let url = c.url else {
            return run("Creating the account…") {
                let account = try c.made.createHere(self.store)
                self.ui { self.creating = nil }
                try self.opened(OpenAccount(account), nil)
                self.ui {
                    self.say("Account “\(account.username)” created on this phone. To keep a copy on your server, " +
                             "see Settings → Sync server.")
                }
            }
        }
        run("Creating the account…") {
            let account = try c.made.createOn(self.store, url, c.caFile, code)
            self.ui { self.creating = nil }
            let open = OpenAccount(account)
            try self.opened(open, nil)
            do {
                let report = try open.sync { _, _ in nil }
                self.ui { self.synced(open, report) }
                self.ui { self.say("Account “\(account.username)” created and on the server") }
            } catch {
                self.ui { self.say("Account “\(account.username)” created. Sync did not run yet: \(errorText(error))") }
            }
        }
    }

    public func cancelCreate() {
        creating = nil
        home()
    }

    /// The server's certificate, copied into the app's own files (the account keeps its path).
    func keepCertificate(_ picked: URL, _ url: String) throws -> String {
        let folder = root.appendingPathComponent("servers")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var host = Substring(url)
        if let r = host.range(of: "://") { host = host[r.upperBound...] }
        if let slash = host.firstIndex(of: "/") { host = host[..<slash] }
        let name = String(host.unicodeScalars.map { c -> Character in
            let ok = ("A"..."Z").contains(c) || ("a"..."z").contains(c) || ("0"..."9").contains(c) || c == "." || c == "-"
            return ok ? Character(c) : "_"
        })
        let target = folder.appendingPathComponent("\(name).crt")
        let read: (name: String, data: Data)
        do { read = try services.files.read(picked, limit: 1_000_000) } catch {
            throw AppError("That certificate file cannot be read.")
        }
        try read.data.write(to: target, options: .atomic)
        return target.path
    }

    public func unlock(username: String, password: String, kit: String?, onNeedsKit: @escaping () -> Void = {}) {
        run("Unlocking…") {
            let wait = self.lockout.remaining(username)
            if wait > 0 { throw AppError("Too many wrong tries. Wait \(wait) seconds, then try again.") }
            do {
                let account = try self.store.unlock(username, password, secretKeyText: kit)
                try self.lockout.reset(username)
                try self.opened(OpenAccount(account), password)
            } catch let e as SecretKeyNeeded {
                self.ui { onNeedsKit() }
                throw e
            } catch let e as CryptoError {
                self.ui {
                    self.refusedPassword = username
                    self.askNewKey = false
                }
                let now = try self.lockout.recordFailure(username)
                throw AppError((e.message.isEmpty ? "Wrong master password or Secret Key." : e.message) +
                               (now > 0 ? " Wait \(now) seconds before the next try." : ""))
            }
        }
    }

    // ------------------------------------------------------------------ the master password and the phrase
    /// Settings -> Change master password: the server first, then this phone; Face ID keeps working.
    public func changePassword(current: String, new: String, done: @escaping () -> Void = {}) {
        guard let account = open?.account else { return }
        run("Changing the master password…") {
            if !account.checkPassword(current) { throw AppError("That is not the current master password.") }
            try AccountSync.changePassword(account, new)
            self.biometrics.remember(account.username, new)
            self.ui {
                done()
                self.say(account.server != nil ? "Master password changed, here and on the server. Your other " +
                         "devices sign in again with the new one." : "Master password changed")
            }
        }
    }

    /// `work` on the open account, once `password` proved to be its master password; else it is said and nothing
    /// happens. For what shows or writes a secret of the whole account: an unlocked phone in someone else's hands
    /// must not be enough. Face ID does not count, as on the PC.
    func withMasterPassword(_ password: String, _ work: @escaping (OpenAccount) throws -> Void) {
        guard let open else { return }
        run("Checking…", alone: false) {
            if !open.account.checkPassword(password) { throw AppError("That is not the master password.") }
            try work(open)
        }
    }

    /// Settings → New phrase: the master password first (the new words open the account without it).
    public func startNewPhrase(password: String) {
        withMasterPassword(password) { open in
            let fresh = Recovery.NewPhrase(open.account)
            self.ui {
                if self.open !== open { return }           // locked meanwhile
                self.newPhrase = fresh
                self.screen = .newPhrase
            }
        }
    }

    public func saveNewPhrase() {
        guard let fresh = newPhrase else { return }
        run("Saving the new phrase…") {
            try fresh.save()
            self.ui {
                self.newPhrase = nil
                self.screen = .settings
                self.say("New recovery phrase saved. The old one opens nothing any more.")
            }
        }
    }

    public func dropNewPhrase() {
        newPhrase = nil
        screen = .settings
    }

    /// Forgot your master password? Step 1: the words open the account's keys (from the server if not here).
    public func startRecovery(username: String, phrase: String, url: String, certificate: URL?) {
        agreed(to: url) {
            self.startRecoveryNow(username: username, phrase: phrase, url: url, certificate: certificate)
        }
    }

    private func startRecoveryNow(username: String, phrase: String, url: String, certificate: URL?) {
        run("Checking the words…") {
            let typed = Self.trim(url)
            let address = typed.count > 8 ? typed : ""
            let ca = address.isEmpty ? "" : (try certificate.map { try self.keepCertificate($0, address) } ?? "")
            let opened = try Recovery.openWithPhrase(self.store, username, phrase, url: address, caFile: ca)
            self.ui {
                self.recovering = opened
                self.screen = .recoverPassword
            }
        }
    }

    /// Step 2: the new keys under the new password, a new phrase and kit; nothing written yet.
    public func prepareRecovery(password: String) {
        guard let opened = recovering else { return }
        run("Making the new keys…") {
            let pending = try Recovery.prepare(opened, password, passes: self.cost.passes, memoryKib: self.cost.memoryKib,
                                               lanes: self.cost.lanes)
            self.ui {
                self.recovered = pending
                self.screen = .recoverKit
            }
        }
    }

    /// Step 3: written (the server first), and the account opens.
    public func finishRecovery() {
        guard let pending = recovered else { return }
        run("Recovering the account…") {
            let account = try pending.save(self.store)
            try self.lockout.reset(account.username)
            self.ui {
                self.recovering = nil
                self.recovered = nil
            }
            try self.opened(OpenAccount(account), pending.password)
            self.ui {
                self.say("Account recovered. Use the new master password from now on" + (account.server != nil
                    ? "; your other devices sign in again with it and the new Emergency Kit." : "."))
            }
        }
    }

    public func cancelRecovery() {
        recovering = nil
        recovered = nil
        home()
    }

    /// The new Emergency Kit of a recovery, as a file's name and text.
    public func recoveryKit() -> (name: String, text: String)? {
        guard let p = recovered else { return nil }
        return ("SecretSpace Emergency Kit - \(p.username).txt",
                kitText(p.username, p.secretKeyText, p.opened.server?.text("url")))
    }

    /// The open account's Emergency Kit (Settings → Save kit), as a file's name and text: `ready` gets it once the
    /// master password was right.
    public func accountKit(password: String, _ ready: @escaping ((name: String, text: String)) -> Void) {
        withMasterPassword(password) { open in
            let account = open.account
            let kit = ("SecretSpace Emergency Kit - \(account.username).txt",
                       kitText(account.username, account.secretKeyText, account.server?.text("url")))
            self.ui { if self.open === open { ready(kit) } }
        }
    }

    /// Write `text` to a file the user picked (an Emergency Kit).
    public func saveText(_ url: URL, _ text: String, done: String) {
        run(Self.SAVING, alone: false) {
            try self.services.files.write(url, Data(text.utf8))
            self.ui { self.say(done) }
        }
    }

    // ------------------------------------------------------------------ Face ID
    /// Face ID gave the password back; a wrong one (changed on another device and synced) is
    /// dropped, on this phone too, and the master password is asked for: unlocking with it
    /// seals the new one, so Face ID works again (also after the next start).
    public func unlockWithSavedPassword(username: String, password: String) {
        run("Unlocking…") {
            let account: Account
            do {
                account = try self.store.unlock(username, password)
            } catch is CryptoError {
                self.biometrics.forget(username)
                throw AppError("The master password was changed. Enter the new one.")
            }
            try self.opened(OpenAccount(account), password)
        }
    }

    /// The unlock screen's "Unlock with Face ID": the prompt, then the unlock.
    public func unlockWithBiometrics(username: String) {
        away = true
        biometrics.unlock(username, done: { password in
            self.ui {
                self.away = false
                self.unlockWithSavedPassword(username: username, password: password)
            }
        }, failed: { why in
            self.ui {
                self.away = false
                if let why { self.say(why) }
            }
        })
    }

    /// Settings → Security: turn Face ID on, the master password just typed; `done(on)`.
    public func turnOnBiometrics(password: String, done: @escaping (Bool) -> Void = { _ in }) {
        guard let account = open?.account else { return }
        if !account.checkPassword(password) { return say("That is not the master password.") }
        away = true
        biometrics.turnOn(account.username, password, done: {
            self.ui {
                self.away = false
                self.say("Unlock with \(self.biometrics.kind) is on")
                done(true)
            }
        }, failed: { error in
            self.ui {
                self.away = false
                if let error { self.say(error) }
                done(false)
            }
        })
    }

    public func turnOffBiometrics() {
        guard let account = open?.account else { return }
        biometrics.turnOff(account.username)
    }

    /// After an unlock: open the account, show it, and sync or check membership. On the worker thread.
    func opened(_ account: OpenAccount, _ password: String?) throws {
        if let password { biometrics.remember(account.account.username, password) }
        if account.account.secretKeyUpgraded { ui { self.settings.setDeviceKeyNoticeDue() } }
        let bad = account.load()
        let damaged = account.account.namesDamaged, reading = store.readOnly
        if !damaged && !reading {                      // (damaged: only Personal is known, so nothing is tidied up)
            try account.autoPurge()
            try account.finishMoves()
        }
        ui {
            self.open = account
            self.refusedPassword = nil
            self.askNewKey = false
            self.namesNotice = damaged
            self.vaultId = account.account.personalId
            self.screen = .vault
            if !bad.isEmpty { self.say("Could not read: " + bad.joined(separator: ", ")) }
            let newer = account.vaults().filter { !$0.newerAppText.isEmpty }
            if let first = newer.first { self.say("Read only here: “\(first.name)” — update to \(first.newerAppText)") }
        }
        if damaged { return }                          // the dialog says it; nothing syncs until it is settled
        if !reading && AccountSync.syncOnUnlock(account.account) {
            // As on the PC: by itself after the unlock; questions wait until Sync is pressed.
            ui { self.busy = Self.SYNCING }
            do {
                let report = try account.sync { _, _ in nil }
                ui {
                    if self.open !== account { return }    // locked meanwhile: the lock screen names no vault
                    self.synced(account, report)
                    let waiting = report.leftForLater
                    let listed = self.vaultListLines(report)
                    if !report.failed.isEmpty {
                        self.syncTrouble = SyncTrouble(failed: Self.failedLines(report),
                                                       others: listed + Self.contentLines(report))
                    } else if !waiting.isEmpty {
                        self.say("Synced. Changes on both sides wait in " + waiting.joined(separator: ", ") +
                                 ": press Sync to decide.")
                    } else if !listed.isEmpty {
                        self.say(listed.joined(separator: "\n"))
                    }
                }
            } catch is ServerUnreachable {
                // Nobody pressed Sync: the account's line says it, no message at every unlock away from home.
                ui { if self.open === account { self.offline = true } }
                willTryAgain(account)
            } catch {
                ui {
                    if self.open === account { self.noteLogin(error) }
                    self.say("Sync did not run: \(errorText(error))")
                }
            }
        } else if account.account.server != nil {
            // Always, setting or not (owner, 2026-11-30): a vault this account was removed from goes now.
            checkMembership(account)
            // What an earlier sync could not send any more goes now, once.
            ui { self.syncSoon() }
        }
    }

    /// Right after every unlock (OpenAccount.checkMembership), quietly: a
    /// vault this account was removed from goes from this phone at once, not
    /// at the next Sync. Only a removal is said; a server that cannot be
    /// reached leaves everything as it was, and says nothing.
    func checkMembership(_ account: OpenAccount) {
        var start = false
        ui {
            if !self.checking {
                self.checking = true
                start = true
            }
        }
        if !start { return }
        services.worker.background {
            self.gate.lock()
            defer { self.gate.unlock() }
            do {
                let removed = try account.checkMembership()
                self.ui {
                    if self.open === account { self.offline = false }
                    if self.open !== account || removed.isEmpty { return }       // locked meanwhile: nothing to show
                    // the vault on screen may be one that was just removed
                    if self.vaultId != Self.ALL && !account.account.vaultIds().contains(self.vaultId ?? "") {
                        self.vaultId = account.account.personalId
                    }
                    self.say("No longer shared with you, so removed from this device: " + removed.joined(separator: ", "))
                    self.changed()
                }
            } catch is ServerUnreachable {
                self.ui { if self.open === account { self.offline = true } }     // the account's line says it
            } catch {
                // the login refused: the vaults stay until the server answers, and no sync by itself tries again
                let waits = account.hasUnsynced
                self.ui {
                    if self.open !== account { return }
                    self.noteLogin(error)
                    if waits { self.sayRefused() }
                }
            }
            self.ui { self.checking = false }
        }
    }

    public func lock() {
        // A sync by itself or the check after the unlock ends here, or the next unlock would wait for it. One the user
        // started goes on to its end as always.
        if auto.running || checking { open?.stopSync() }
        auto.reset()
        notSynced = nil
        logOutAsk = nil
        dialogOpen = false
        refusedPassword = nil
        askNewKey = false
        question?.answer(nil)
        question = nil
        newPhrase = nil
        namesNotice = false
        offline = false
        serverAway = nil
        syncTrouble = nil
        loginQuestion = nil
        goneVaults = []
        plainHttp = nil
        let name = open?.account.username
        open = nil
        vaultId = nil
        if let name { screen = .unlock(username: name) } else { home() }
        clipboard.clearNow()
    }

    /// The app left the screen (scenePhase: background).
    public func wentAway() {
        leftAt = services.clock.uptime
        syncBeforeLeaving()
    }

    /// The app is in front again (scenePhase: active).
    public func cameBack() {
        if let leftAt {
            // Uptime, not the time of day: that can be set back while the app is away.
            let gone = Uptime.since(leftAt, services.clock.uptime)
            let allowed = Double(settings.lockMinutes) * 60
            if open != nil && gone >= (away ? max(allowed, Self.PICKER_SECONDS) : allowed) { lock() }
            // A new account half made keeps longer (the words are being written down), but not for ever.
            if creating != nil && gone > Self.DROP_NEW_ACCOUNT_SECONDS { cancelCreate() }
            if (recovering != nil || recovered != nil) && gone > Self.DROP_NEW_ACCOUNT_SECONDS { cancelRecovery() }
        }
        if !away && newPhrase != nil && open == nil { newPhrase = nil }
        leftAt = nil
        // Back in front: whatever picker or prompt was open is closed now, so the next leaving counts.
        away = false
        clipboard.expireIfDue()
        if notSynced == .willTryAgain { syncSoon() }        // perhaps on the server's network again
        changed()               // what other apps changed meanwhile is shown again
    }

    // ------------------------------------------------------------------ changing
    /// A change to the open account, on a worker thread; the lists are drawn
    /// again after. `work` runs off the main thread: what it changes in the
    /// model goes through `ui`. It may run beside a sync, which takes it along
    /// or leaves it for the next one (OpenAccount), and never waits for one;
    /// `alone`: it asks the server itself, so it does. `done(saved)` on the
    /// main thread. A sync follows by itself (syncSoon).
    public func change(_ what: String = AppModel.SAVING, alone: Bool = false, done: @escaping (Bool) -> Void = { _ in },
                       _ work: @escaping (OpenAccount) throws -> Void) {
        guard let account = open else { return }
        let save = {
            do { try work(account) } catch {
                self.ui { done(false) }
                throw error
            }
            self.ui {
                done(true)
                if self.open === account {
                    self.syncSoon()
                    self.sayRefused()
                }
            }
        }
        let beside = busy == Self.SYNCING || (busy == nil && saves > 0)
        if alone || !beside {
            let refused = busy != nil || saves > 0
            run(what, alone: alone, save)               // which says so when it is
            if refused { done(false) }
            return
        }
        // The user pressed Sync, and goes on working.
        saves += 1
        services.worker.background {
            var failure: String? = nil
            do { try save() } catch { failure = errorText(error) }
            self.ui {
                if let failure { self.message = failure }
                self.saves -= 1
                self.changed()
            }
        }
    }

    /// May something be saved now? Also while a sync runs.
    public var canChange: Bool { busy == nil || busy == Self.SYNCING }

    public func sync() { syncAll() }

    private func syncAll(registerAgain: Bool = false) {
        guard let account = open else { return }
        if account.account.server == nil { return say("This account is not on a server.") }
        if checking { return say("A sync is already running") }
        run(Self.SYNCING, again: { self.syncAll(registerAgain: true) }) {
            do {
                let text = try self.syncNow(account, registerAgain: registerAgain)
                // not over the lock screen, nor beside the dialog that says it all
                self.ui { if self.open === account { self.message = self.syncTrouble == nil ? text : nil } }
            } catch let e as ServerUnreachable {
                self.ui {
                    if self.open !== account { return }
                    self.offline = true
                    self.serverAway = "\(e.url)\n\(e.detail)"
                }
                self.willTryAgain(account)
            }
        }
    }

    /// The answer to `loginQuestion`. A yes counts for one login; a no changes nothing.
    public func answerLogin(registerAgain: Bool) {
        guard let question = loginQuestion else { return }
        loginQuestion = nil
        if registerAgain { question.again() } else if open != nil { say(LoginQuestion.notSynced) }
    }

    /// One Sync of every vault. Conflicts are asked in `question`. On the worker thread.
    func syncAsking(_ account: OpenAccount, registerAgain: Bool = false) throws -> OpenAccount.SyncReport {
        func ask(_ name: String, _ result: Merge.Result) -> [String: String]? {
            let asked = Question(name, result)
            ui {
                // Locked while the sync ran: left for the next Sync, nothing is shown over the lock screen.
                if self.open !== account { return asked.answer(nil) }
                self.question = asked
                self.questionAsked?(asked)
            }
            let answer = asked.wait()
            ui { if self.question === asked { self.question = nil } }
            return answer
        }
        let report: OpenAccount.SyncReport
        do { report = try account.sync(registerAgain: registerAgain, ask) } catch {
            ui { if self.open === account { self.noteLogin(error) } }
            throw error
        }
        ui { if self.open === account { self.noteLogin(nil) } }
        return report
    }

    /// ... and what it did, in lines.
    func syncNow(_ account: OpenAccount, registerAgain: Bool = false) throws -> String {
        let report = try syncAsking(account, registerAgain: registerAgain)
        var lines: [String] = []
        ui {
            if self.open === account { self.synced(account, report) }
            lines = self.vaultListLines(report) + Self.contentLines(report)
            if self.open === account && !report.failed.isEmpty {
                self.syncTrouble = SyncTrouble(failed: Self.failedLines(report), others: lines)
            }
        }
        if !report.failed.isEmpty { return "Not everything was synced" }
        return lines.isEmpty ? "Up to date" : lines.joined(separator: "\n")
    }

    /// What happened to the list of vaults (the PC's sync summary). On the main thread.
    func vaultListLines(_ report: OpenAccount.SyncReport) -> [String] {
        guard let v = report.vaultList else { return [] }
        // the vault on screen may be one that was just removed
        if vaultId != Self.ALL && !(open?.account.vaultIds().contains(vaultId ?? "") ?? false) {
            vaultId = open?.account.personalId
        }
        if let open, !v.gone.isEmpty {
            goneVaults = open.vaults().filter { $0.goneFromServer && v.gone.contains($0.name) }.map { $0.id }
        }
        return v.added.map { "New from the server: \($0)" } +
            v.removed.map { "\($0): no longer shared with you, so removed from this phone" } +
            v.gone.map { "\($0): not on the server, kept on this phone only (see Vaults)" } +
            report.toCheck.map { "\($0): check its members (see Vaults)" } +
            // Owner decision U (5.0): an owner's sync gives a vault not yet post-quantum for everyone a new key.
            (report.upgraded.isEmpty ? [] : ["New post-quantum key for: " + report.upgraded.joined(separator: ", ")]) +
            // Owner decision I: before iOS 26 the vaults other than the personal one are skipped, which is no error.
            (v.skippedBeforeIos26 ? [Self.ios26Skipped(v)] : [])
    }

    /// What the sync did with each vault's entries.
    static func contentLines(_ report: OpenAccount.SyncReport) -> [String] {
        report.changes + report.leftForLater.map { "\($0): left for the next Sync" } +
            report.tooNew.map { "\($0): changed by a newer SecretSpace, nothing changed" } +
            report.readOnly.map { "\($0): read only, nothing sent" }
    }

    /// Which vaults were not synced, and why. The others were.
    static func failedLines(_ report: OpenAccount.SyncReport) -> [String] {
        report.failed.map {
            ($0.name.isEmpty ? "A new vault on the server" : "“\($0.name)”") + " was not synced: \($0.reason)"
        }
    }

    /// The sync summary's line for the vaults skipped before iOS 26 (owner decision I).
    static func ios26Skipped(_ v: AccountSync.VaultChanges) -> String {
        var names = v.needIos26
        if v.needIos26New > 0 { names.append(v.needIos26New == 1 ? "1 new vault" : "\(v.needIos26New) new vaults") }
        return "Not synced (needs iOS 26): " + names.joined(separator: ", ") + ". " + AccountCrypto.PQ_VAULTS_NEED_IOS
    }

    public func answer(_ choices: [String: String]?) { question?.answer(choices) }

    // ------------------------------------------------------------------ the sync server
    /// Put the open account (on this phone only so far) on a server: made
    /// there with the sign-up code, or joined if it is there already; then a
    /// first Sync puts the vaults there. With a server already: a new address
    /// or certificate.
    public func connect(url: String, certificate: URL?, code: String) {
        agreed(to: url) { self.connectNow(url: url, certificate: certificate, code: code) }
    }

    private func connectNow(url: String, certificate: URL?, code: String, registerAgain: Bool = false) {
        guard let account = open else { return }
        run("Connecting to the server…", again: {
            self.connectNow(url: url, certificate: certificate, code: code, registerAgain: true)
        }) {
            let address = Self.trim(url)
            let kept = account.account.server?.text("ca_file") ?? ""
            let ca = try certificate.map { try self.keepCertificate($0, address) } ?? kept
            let editing = account.account.server != nil
            let outcome = try AccountSync.connect(account.account, address, ca, code, registerAgain: registerAgain)
            self.ui {
                self.screen = .vault
                self.busy = Self.SYNCING
            }
            let first = outcome == "created" ? "Account created on the server"
                : editing ? "Sync settings changed" : "Connected to the server"
            do {
                let text = try self.syncNow(account)
                self.ui { self.say(first + ". " + text) }
            } catch {
                self.ui { self.say("\(first). Sync did not run yet: \(errorText(error))") }
            }
        }
    }

    /// The Connect screen's button: nothing to do when nothing changed.
    public func saveConnection(url: String, certificate: URL?, code: String) {
        if let editing = open?.account.server, Self.trimSlashes(Self.trim(url)) == (editing.text("url") ?? ""),
           certificate == nil, Self.blank(code) {
            screen = .settings
            say("Nothing changed")
        } else {
            connect(url: url, certificate: certificate, code: code)
        }
    }

    static func trimSlashes(_ s: String) -> String {
        var t = Substring(s)
        while t.hasSuffix("/") { t = t.dropLast() }
        return String(t)
    }

    /// This phone stops syncing the account; the server keeps its copy (the PC's forget_server).
    public func disconnect() {
        guard let account = open else { return }
        run("Saving…") {
            try account.account.setServer(nil)
            self.ui {
                self.auto.reset()
                self.notSynced = nil
                self.say("This phone no longer syncs the account. The server's copy is kept.")
            }
        }
    }

    // ------------------------------------------------------------------ updates (the PC's update_check)
    /// Ask GitHub now; `quiet` (the check at start) says nothing when there is nothing new or no answer.
    public func checkForUpdate(quiet: Bool = false) {
        services.worker.background {
            do {
                let found = try self.services.releases.latest()
                self.ui {
                    if let found, UpdateCheck.isNewer(found.version) {
                        self.newerRelease = found
                        self.say("SecretSpace \(found.version) is available (you have \(AppVersion.VERSION)): " +
                                 "Settings → Updates")
                    } else if !quiet {
                        self.say("SecretSpace \(AppVersion.VERSION) is the newest version")
                    }
                }
            } catch {
                if !quiet { self.ui { self.say("Could not check for a new version: \(errorText(error))") } }
            }
        }
    }

    // ------------------------------------------------------------------ the account
    /// Settings → Remove this account from this phone, the master password typed. True when it went. For an account on
    /// this phone only: one on a server is logged out of (LogOut.swift), which looks first at what is only here.
    @discardableResult
    public func removeAccount(password: String) -> Bool {
        guard let account = open?.account, account.server == nil else { return false }
        if !account.checkPassword(password) {
            say("That is not the master password.")
            return false
        }
        forgetHere(account.username)
        return true
    }

    /// Everything this phone has of the open account goes. On the main thread. False when its files could not be
    /// removed, which is said.
    @discardableResult
    func forgetHere(_ name: String) -> Bool {
        biometrics.turnOff(name)
        lock()
        settings.setLastSynced(name, nil)
        try? lockout.reset(name)
        var gone = true
        do { try store.deleteAccount(name) } catch {
            say(errorText(error))
            gone = false
        }
        home()
        return gone
    }

    // ------------------------------------------------------------------ the server's admin page
    /// Ask the account's server (GET /health, no login) whether it has an
    /// admin web page and on which port, for Settings → Sync server. Quiet:
    /// no answer means no link. An account with no server has none.
    public func checkAdminPage() {
        adminPage = .hidden
        guard let account = open?.account, let url = account.server?.text("url") else { return }
        let username = account.username
        services.worker.background {
            let found = (try? AccountSync.serverFor(account).health()).map { AdminPage.from(serverUrl: url, health: $0) }
            self.ui {
                // Only for the account still open, on the same server.
                guard self.open?.account.username == username, self.open?.account.server?.text("url") == url else { return }
                self.adminPage = found ?? .hidden
                self.changed()
            }
        }
    }

    /// "Open server admin page": the link in the browser, only when it is https.
    @discardableResult
    public func openAdminPage() -> Bool {
        if case .link(let link) = adminPage, open?.account.server != nil, let safe = AdminPage.openable(link) {
            services.links.open(safe)
            return true
        }
        say(adminPage == .off ? AdminPage.OFF_TEXT : "Could not open the server's admin page")
        return false
    }

    /// Only http and https reach the browser (weblink.open_in_browser): never ssh://, sftp:// or rdp://; a shared
    /// vault can be written by others.
    public func openLink(_ address: String) {
        guard let link = Weblink.openable(address) else { return }
        services.links.open(link)
    }
}

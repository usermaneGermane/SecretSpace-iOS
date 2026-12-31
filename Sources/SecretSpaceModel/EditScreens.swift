import Foundation
import Observation
import SecretSpaceCore

/// A new entry or a changed one (Android's EditScreen): the fields as typed,
/// what is wrong with them, and Save.
@Observable
public final class EntryForm {
    public let vaultId: String
    public let entryId: String?
    public var site: String
    public var username: String
    public var password: String
    public var url: String
    /// The 2FA secret as typed; once emptied, what is typed from then on is the user's own (`totpTyped`).
    public var totp: String { didSet { if totp.isEmpty { totpTyped = true } } }
    public var notes: String
    /// The 2FA secret as saved with the entry (trimmed); empty for a new entry or one without.
    public let savedTotp: String
    /// The 2FA secret in the field is the user's own: a new entry, none saved, or the field emptied (or a QR code
    /// scanned) since. It shows at once; a saved one only after the master password (the PC's 5.3.0).
    public private(set) var totpTyped: Bool
    /// The 2FA secret field shows its text (else dots, like the password); hidden whenever the form opens.
    public private(set) var totpShown = false
    /// The vault a new entry goes to.
    public var target: String
    /// Save was tapped and has not ended.
    private var saving = false
    /// The fields as the form opened with them.
    private let opened: [String: String]

    public init(_ model: AppModel, vaultId: String, entryId: String?) {
        let entry = entryId.flatMap { model.open?.find(vaultId, $0) }
        self.vaultId = vaultId
        self.entryId = entryId
        site = Py.text(entry, "site")
        username = Py.text(entry, "username")
        password = Py.text(entry, "password")
        url = Py.text(entry, "url")
        totp = Py.text(entry, "totp")
        notes = Py.text(entry, "notes")
        savedTotp = AppModel.trim(Py.text(entry, "totp"))
        totpTyped = savedTotp.isEmpty
        target = vaultId
        opened = Dictionary(uniqueKeysWithValues: ["site", "username", "password", "url", "totp", "notes"].map { ($0, Py.text(entry, $0)) })
    }

    public var isNew: Bool { entryId == nil }
    public var title: String { isNew ? "New entry" : "Edit entry" }

    /// The vaults a new entry can go to (shown when there is more than one).
    public func choices(_ model: AppModel) -> [OpenAccount.VaultInfo] {
        isNew ? (model.open?.vaults().filter { $0.canWrite } ?? []) : []
    }

    public var totpProblem: String { Totp.check(totp) }
    public var cleanUrl: String { Weblink.clean(url).0 }
    public var urlProblem: String { Weblink.clean(url).1 }
    /// The hint inside the empty Address field.
    public static let urlPlaceholder = "e.g. github.com/login or ssh://192.168.1.10"
    /// The note under the address: the problem, or what it takes; its first letter a capital.
    public var urlNote: String {
        let text = urlProblem.isEmpty ? "Optional: a web address, or an ssh://, sftp:// or rdp:// one" : urlProblem
        return text.prefix(1).uppercased() + text.dropFirst()
    }
    /// Under a saved 2FA secret (the PC's TOTP_HINT, 5.3.0): it is shown only after the master password.
    public static let totpHint = "Hidden like the password. Show asks for your master password."
    /// Under a 2FA secret being typed: a new entry, or none saved yet (the PC's TOTP_HINT_NEW).
    public static let totpHintNew = "Hidden like the password."
    /// The hint inside the empty 2FA secret field (the PC's placeholder, 5.3.0).
    public static let totpPlaceholder = "the secret or otpauth:// link the site shows"
    /// The note under the 2FA secret: the problem, or how it is hidden.
    public var totpNote: String {
        totpProblem.isEmpty ? (savedTotp.isEmpty ? Self.totpHintNew : Self.totpHint) : totpProblem
    }

    /// Show needs the master password: the field still holds (part of) the saved secret. Asked every time; Face ID
    /// does not count (on the PC, Windows Hello does not).
    public var totpShowAsks: Bool { !totpTyped && !AppModel.trim(totp).isEmpty }

    /// Show tapped by the 2FA secret: shown at once when it is the user's own. True when the master password must
    /// be asked first (then `showTotp(model, password:)`).
    public func tapShowTotp() -> Bool {
        if totpShowAsks { return true }
        totpShown = true
        return false
    }

    /// The master password typed for Show: the secret shows only when it is right (the 2FA code's check).
    public func showTotp(_ model: AppModel, password: String) {
        model.checkToShowCode(password: password) { [weak self] in self?.totpShown = true }
    }

    /// Hide never asks.
    public func hideTotp() { totpShown = false }
    public var strength: (String, Double) { Passwords.strength(password) }

    public func canSave(_ model: AppModel) -> Bool {
        !AppModel.trim(site).isEmpty && totpProblem.isEmpty && urlProblem.isEmpty && model.canChange && !saving
    }

    /// Where Back goes.
    public var back: Screen { entryId.map { .entry(vaultId: vaultId, entryId: $0) } ?? .vault }

    /// The form closes once it is saved; if that fails it stays, with what was typed. Of an entry that is there only
    /// the fields that were changed are written: a sync may have brought new ones for the others since.
    public func save(_ model: AppModel) {
        let s = AppModel.trim(site), u = AppModel.trim(username), t = AppModel.trim(totp)
        let address = cleanUrl, pw = password, n = notes
        let form = model.screen
        saving = true
        func closed(_ next: Screen) -> (Bool) -> Void {
            { saved in
                self.saving = false
                if saved && model.open != nil && model.screen == form { model.screen = next }
            }
        }
        if let entryId {
            let vaultId = self.vaultId
            let typed = ["site": site, "username": username, "password": password, "url": url, "totp": totp, "notes": notes]
            let fields: [(String, String?)] = [("site", s), ("username", u), ("password", pw), ("url", address), ("totp", t), ("notes", n)]
                .filter { typed[$0.0] != opened[$0.0] }
            model.change(done: closed(.entry(vaultId: vaultId, entryId: entryId))) { _ = try $0.edit(vaultId, entryId, fields) }
        } else {
            let target = self.target
            model.change(done: closed(.vault)) { try $0.add(target, s, u, pw, notes: n, totp: t, url: address) }
        }
    }

    /// The camera found a QR code: a 2FA secret goes in the field, anything else is said. True when it was taken.
    @discardableResult
    public func scanned(_ found: String, _ model: AppModel) -> Bool {
        let problem = Totp.check(found)
        if problem.isEmpty {
            totp = found
            totpTyped = true        // scanned just now: the user's own, as one typed
            return true
        }
        model.say("That QR code is not a 2FA code: \(problem)")
        return false
    }
}

/// The password generator (Android's GeneratorDialog).
@Observable
public final class Generator {
    public var length = 20 { didSet { again() } }
    public var upper = true { didSet { again() } }
    public var lower = true { didSet { again() } }
    public var digits = true { didSet { again() } }
    public var symbols = true { didSet { again() } }
    public private(set) var made: String

    public static let LENGTHS = 8...64

    public init() { made = (try? Passwords.generate(20)) ?? "" }

    public func again() {
        // no kind of character ticked: the last one stays
        if let next = try? Passwords.generate(length, upper: upper, lower: lower, digits: digits, symbols: symbols) { made = next }
    }

    public var strength: (String, Double) { Passwords.strength(made) }
    public var lengthLabel: String { "Length \(length)" }
    public static let OPTIONS = ["Capitals A-Z", "Small letters a-z", "Digits 0-9", "Symbols !@#"]
}

extension AppModel {
    /// Open the QR scanner: the camera is asked for first; `go()` when it may be used.
    public func startScan(_ go: @escaping () -> Void) {
        away = true
        services.camera.request { allowed in
            self.ui {
                self.away = false
                if allowed { go() } else { self.say("The camera is needed to scan; you can type the secret instead.") }
            }
        }
    }

    /// The scanner could not start: why, and the way round it.
    public func scanFailed(_ why: String?) {
        say(why.map { "The camera could not be started (\($0)); type the secret instead." }
            ?? "This device has no camera to scan with; type the secret instead.")
    }
}

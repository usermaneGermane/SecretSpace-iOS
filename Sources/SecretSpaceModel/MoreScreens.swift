import Foundation
import SecretSpaceCore

// The logic of the remaining screens (Android's More.kt, Password.kt,
// Transfer.kt, Create.kt, Start.kt and the AutoFill picker): settings, the
// conflict dialog, import and export, a new account's and a recovery's
// steps, so the SwiftUI views only draw.

extension AppModel {
    // ------------------------------------------------------------------ settings
    public static let PURGE_CHOICES = [0, 30, 90, 180, 365]

    public static func purgeLabel(_ days: Int) -> String {
        days == 0 ? "Keep archived entries until I delete them" : "Delete them after \(days) days"
    }

    /// The vault whose archive Settings sets: the one on the list.
    public var settingsVaultId: String? {
        guard let account = open?.account else { return nil }
        let id = vaultId ?? account.personalId
        return id == Self.ALL ? account.personalId : id
    }

    public func setPurgeDays(_ vaultId: String, _ days: Int) { change { try $0.setPurgeDays(vaultId, days) } }

    public var syncOnUnlock: Bool { open.map { AccountSync.syncOnUnlock($0.account) } ?? false }

    public func setSyncOnUnlock(_ on: Bool) {
        guard let account = open?.account else { return }
        do { try AccountSync.setSyncOnUnlock(account, on) } catch { say(errorText(error)) }
        changed()
    }

    // ------------------------------------------------------------------ post-quantum (DESIGN-PQC.md §14: always on)
    /// Settings -> Post-quantum protection: a status line, no switch (SecretSpace 5.0, §14 item 1). Before iOS 26
    /// it says, for good, what owner decision I says.
    public var pqHint: String { open?.pqHint() ?? "" }

    /// The word beside "Post-quantum protection": on, or waiting for iOS 26 (decision I).
    public var pqStatus: String { AccountCrypto.pqAvailable ? "On" : "Needs iOS 26" }

    public static let pqAbout = "Vault keys wrapped with X25519 + ML-KEM-768 together; your post-quantum keys are signed " +
        "with ML-DSA-65."

    /// Owner decision I (DESIGN-PQC.md §14): before iOS 26, once per phone, a
    /// dialog says that vaults other than the personal one need iOS 26 (Settings
    /// says it for good). Shown over an open account, until dismissed.
    public var showsIos26Notice: Bool { open != nil && !namesNotice && !AccountCrypto.pqAvailable && !settings.ios26NoticeSeen }

    public static let ios26NoticeTitle = "Some vaults need iOS 26"
    public static let ios26NoticeText = AccountCrypto.PQ_VAULTS_NEED_IOS + " Settings → Post-quantum says this " +
        "too."

    /// "OK": remembered on this phone; the dialog does not come again.
    public func dismissIos26Notice() {
        settings.setIos26NoticeSeen()
        changed()
    }

    // ------------------------------------------------------------------ the device key (5.1.7)
    /// After an unlock put an account's Secret Key under this iPhone's device key too: a dialog says so, once per
    /// phone, until dismissed. One dialog at a time: the iOS 26 one goes first.
    public var showsDeviceKeyNotice: Bool { open != nil && settings.deviceKeyNotice == "due" && !showsIos26Notice && !namesNotice }

    public static let deviceKeyNoticeTitle = "Secret Key locked to this iPhone"
    public static let deviceKeyNoticeText = "The Secret Key kept on this phone now also needs this iPhone, not only your " +
        "master password. Keep your Emergency Kit: you need it on another phone, or if this one is reset."

    /// "OK": remembered on this phone; the dialog does not come again.
    public func dismissDeviceKeyNotice() {
        settings.setDeviceKeyNoticeSeen()
        changed()
    }

    // ------------------------------------------------------------------ damaged names (5.1.8)
    public static let namesNoticeTitle = "Vault list damaged"

    public var namesNoticeText: String {
        "The list of your other vaults and of the people you know on this phone cannot be read. The file is damaged, or " +
            "someone changed it. Your Personal vault is fine; nothing is synced for now.\n\nStart again makes a new list. " +
            (open?.account.server != nil ? "The vaults on your server come back. " : "") +
            "A vault that is on this phone only is lost, and you must compare the fingerprints of your contacts again."
    }

    /// The same in the AutoFill sheet, which changes nothing.
    public static let namesNoticeInAutofill = "The list of your other vaults on this phone is damaged. Open SecretSpace " +
        "to see to it."

    /// "Not now": the account stays as it is, the Personal vault open; Sync and the next unlock say it again.
    public func namesNoticeLater() {
        namesNotice = false
        changed()
    }

    /// "Start again": the damaged list goes; the server's vaults come back, and every contact is new.
    public func forgetNames() {
        guard let account = open else { return }
        namesNotice = false
        run("Starting again…") {
            try account.account.forgetNames()
            if account.account.server == nil {
                self.ui { self.say("Done. This phone knows your Personal vault only.") }
                return
            }
            do {
                let text = try self.syncNow(account)
                self.ui { self.say("Done. Compare your contacts' fingerprints again.\n" + text) }
            } catch {
                self.ui { self.say("Done. Sync did not run yet: \(errorText(error))") }
            }
        }
    }

    /// "Not synced yet" (a sync by itself did not get through), "Synced 14:05", "Offline · synced 14:05" or "On this phone only".
    public var whereText: String {
        guard let account = open?.account, account.server != nil else { return "On this phone only" }
        switch notSynced {
        case .willTryAgain?: return "Not synced yet, will try again"
        case .waits?: return "Not synced yet"
        case nil: break
        }
        return Times.synced(settings.lastSynced(account.username), offline: offline,
                            now: Date(timeIntervalSince1970: services.clock.now))
    }

    /// A sync went through: the account's line says when. Not while something of it still waits.
    func synced(_ account: OpenAccount, _ report: OpenAccount.SyncReport? = nil) {
        offline = false
        if let report, !report.leftForLater.isEmpty || !report.tooNew.isEmpty || !report.failed.isEmpty { return }
        notSynced = nil
        auto.said = nil
        settings.setLastSynced(account.account.username, UTC.stamp(services.clock.now))
    }

    /// Sync was pressed and the server does not answer.
    public static let serverAwayTitle = "Your server can't be reached"
    public static let serverAwayText = "Your vaults are on this phone and work as usual. Your changes go to the server " +
        "the next time you sync.\n\nMost often the phone is not on the server's network or VPN, or the server is off. If " +
        "the phone is on that network, look in the iPhone's Settings \u{2192} Privacy & Security \u{2192} Local Network: " +
        "SecretSpace must be on."
    public func serverAwayRead() { serverAway = nil }

    /// A sync left a vault out because of an error.
    public static let syncTroubleTitle = "Not everything was synced"
    public func syncTroubleRead() { syncTrouble = nil }
    public func syncTroubleAgain() {
        syncTrouble = nil
        sync()
    }

    public func serverAwayAgain() {
        serverAway = nil
        sync()
    }

    /// The vault screen's line under the account's name: what runs, else `whereText`. In the line's own
    /// place, so that nothing covers the buttons beside it while a sync runs.
    public var accountLine: String { busy ?? whereText }

    public var serverNote: String {
        "Changes go both ways each time you sync." + (open?.account.serverVersion.map { "\nSecretSpace Server \($0)" } ?? "")
    }

    /// Before an account that is on this phone only is removed (one on a server: LogOut.swift).
    public static let removeAccountText = "This account is on this phone only: removing it deletes all its passwords for good."

    /// The Face ID switch's line: why it cannot be used, or what it does.
    public var biometricsNote: String {
        if let why = biometrics.whyNot() { return why }
        let kind = biometrics.kind
        return (biometrics.passcodeAllowed ? "Your \(kind) or the phone's passcode opens this account, also when SecretSpace " +
                "starts — so can anyone who knows the phone's passcode." : "Your \(kind) opens this account, also when " +
                "SecretSpace starts.") +
            " The master password stays sealed in this iPhone's Keychain, for this phone only."
    }

    public var biometricsOn: Bool { open.map { biometrics.isOn($0.account.username) } ?? false }

    /// The dialog about an unencrypted server address (the PC's plain_http_ok).
    public static let plainHttpTitle = "This connection is not encrypted"
    public static let plainHttpText = "The address starts with http://, so what this phone and the server say to each " +
        "other can be read on the network in between.\n\nYour vaults stay safe: they are encrypted on this phone before " +
        "they leave it. But someone listening could take over the account ON THE SERVER: lock you out there, or delete " +
        "what it holds.\n\nFine inside a network you trust (your home, your office). Anywhere else use an https:// " +
        "address.\n\nContinue?"

    public static let KIT_ASKS = "Enter your master password to save your Secret Key as a file."
    public static let PHRASE_ASKS = "Enter your master password to make a new recovery phrase. The new words open the " +
        "account without it."

    // ------------------------------------------------------------------ the master password
    /// What is wrong with a new master password, as the dialog says it; nil when nothing.
    public static func passwordProblem(current: String, new: String, again: String) -> String? {
        if new.isEmpty { return nil }
        if !again.isEmpty && again != new { return "The two new passwords are not the same." }
        if new == current { return "That is the current one." }
        return nil
    }

    public static func canChangePassword(current: String, new: String, again: String) -> Bool {
        !current.isEmpty && !new.isEmpty && again == new && passwordProblem(current: current, new: new, again: again) == nil
    }

    public var passwordNote: String {
        open?.account.server != nil ? "A new one is changed on the server first; your other devices then sign in again with it."
            : "The vaults stay as they are: only the lock on the account's keys changes."
    }

    // ------------------------------------------------------------------ a sync's question
    /// What a conflict is, in words.
    public static func conflictKind(_ c: Merge.Conflict) -> String {
        switch c.kind {
        case "archive": return "Archived on one side, changed on the other."
        case "purge": return "Deleted on one side, changed on the other."
        case "missing": return "Here, but not on the server (an older or other copy there)."
        default: return "Changed here and on another device."
        }
    }

    /// "Differs in: name, password", or nil.
    public static func conflictDiffers(_ c: Merge.Conflict) -> String? {
        guard let local = c.local, let remote = c.remote else { return nil }
        let differ = Entries.changedFields(local, remote)
        if differ.isEmpty { return nil }
        return "Differs in: " + differ.map { $0 == "site" ? "name" : $0 == "totp" ? "2FA" : $0 == "url" ? "address" : $0 }
            .joined(separator: ", ")
    }

    /// One side of a conflict: "Here: dana · changed … · by …".
    public static func conflictSide(_ label: String, _ entry: Obj?) -> String {
        guard let entry else { return "\(label): deleted" }
        var parts: [String] = []
        let user = Py.text(entry, "username"), at = Py.text(entry, "updated_at"), by = Py.text(entry, "updated_by")
        if !user.isEmpty { parts.append(user) }
        if !at.isEmpty { parts.append("changed \(Times.long(at))") }
        if !by.isEmpty { parts.append("by \(by)") }
        if !Py.text(entry, "archived_at").isEmpty { parts.append("archived") }
        return "\(label): " + parts.joined(separator: " · ")
    }

    public static let CONFLICT_CHOICES = [(Merge.KEEP_LOCAL, "Keep this phone's"), (Merge.KEEP_REMOTE, "Keep the server's"),
                                          (Merge.KEEP_BOTH, "Keep both")]

    public static func questionTitle(_ q: Question) -> String { "“\(q.vaultName)”: \(q.result.conflicts.count) to decide" }

    /// Done: every conflict not chosen keeps both.
    public func answerQuestion(_ chosen: [String: String]) {
        guard let q = question else { return }
        answer(Dictionary(q.result.conflicts.map { ($0.id, chosen[$0.id] ?? Merge.KEEP_BOTH) }, uniquingKeysWith: { a, _ in a }))
    }

    // ------------------------------------------------------------------ import and export
    /// An import read and planned, waiting for the user's yes.
    public struct ImportAsk {
        public let fileName: String
        public let vaultId: String
        public let vaultName: String
        public let plan: OpenAccount.ImportPlan

        /// The question, as on the PC.
        public var message: String {
            var s = "Found \(plan.rows.count) new account(s) in “\(fileName)”."
            if plan.duplicates > 0 { s += "\n\(plan.duplicates) duplicate(s) will be skipped." }
            if !plan.carried.isEmpty { s += "\n\nAlso importing: " + plan.carried.joined(separator: ", ") + "." }
            if !plan.dropped.isEmpty {
                s += "\n\nThis file also contains " + plan.dropped.joined(separator: ", ") + ", which SecretSpace cannot " +
                    "store. Keep the original file until you have checked you still have them."
            }
            return s + "\n\nAdd them to “\(vaultName)”?"
        }
    }

    /// Import into a vault (the PC's Import → CSV or JSON): read the file
    /// picked, see what is new; `ask` gets the plan when there is something to add.
    public func readImport(_ url: URL, vaultId: String, vaultName: String, _ ask: @escaping (ImportAsk) -> Void) {
        run("Reading the file…", alone: false) {
            guard let open = self.open else { return }
            let name: String, parsed: Importers.Result
            do {
                let read = try self.services.files.read(url, limit: Self.MAX_IMPORT_BYTES)
                if read.data.count > Self.MAX_IMPORT_BYTES { throw AppError("That file is too large for an export of passwords.") }
                name = read.name.isEmpty ? "import.csv" : read.name
                parsed = try Importers.parse(name, String(decoding: read.data, as: UTF8.self))
            } catch {
                throw AppError("Could not read the file: \(errorText(error))")
            }
            let plan = open.planImport(vaultId, parsed)
            self.ui {
                if !parsed.rows.contains(where: { !$0.site.isEmpty || !$0.username.isEmpty || !$0.password.isEmpty }) {
                    self.say("No accounts found in that file")
                } else if plan.rows.isEmpty {
                    self.say("Those entries are already in “\(vaultName)”")
                } else {
                    ask(ImportAsk(fileName: name, vaultId: vaultId, vaultName: vaultName, plan: plan))
                }
            }
        }
    }

    public func importPlanned(_ ask: ImportAsk) {
        change("Importing…") { o in
            let added = try o.importRows(ask.vaultId, ask.plan.rows)
            self.ui { self.say("Imported \(added) account(s)") }
        }
    }

    public static func exportWarning(_ vaultName: String) -> String {
        "This writes every password of “\(vaultName)” to a file in plain text, with no protection at all. Anyone who " +
            "opens that file — or recovers it from the phone later — can read all of them.\n\nOnly do this to move into " +
            "another password manager, and delete the file as soon as you are done."
    }

    public static let EXPORT_NOTE = "CSV: for another password manager or a browser; archived entries are left out. " +
        "JSON: everything, the archive included."

    public static let EXPORT_ASKS = "Enter your master password to export."

    /// A vault in plain text, as a file.
    public struct ExportFile {
        public let name: String, text: String, count: Int, json: Bool
    }

    /// Export a vault in plain text (the PC's Export unencrypted): `ready` gets the file once the master password
    /// was right. CSV leaves the archive out (for another password manager), JSON keeps it.
    public func exportFile(_ vaultId: String, json: Bool, password: String, _ ready: @escaping (ExportFile) -> Void) {
        withMasterPassword(password) { open in
            guard let data = open.data[vaultId] else { throw AppError("That vault is not open.") }
            let (text, count) = json ? try Importers.exportJson(data) : try Importers.exportCsv(data)
            let file = ExportFile(name: "\(open.account.username)-passwords.\(json ? "json" : "csv")", text: text,
                                  count: count, json: json)
            self.ui { if self.open === open { ready(file) } }
        }
    }

    /// After the file was written (the share sheet or the document picker).
    public func exported(_ count: Int) {
        say("Exported \(count) account(s) in plain text. Delete the file once you are done with it.")
    }

    // ------------------------------------------------------------------ getting in
    /// The unlock card's line under its title.
    public func unlockSubtitle(_ chosen: String) -> String {
        store.listAccounts().count > 1 ? "Pick your account and enter its master password."
            : "Enter the master password of “\(chosen)”."
    }

    public static func canSignIn(url: String, username: String, password: String) -> Bool {
        url.count > 8 && !trim(username).isEmpty && !password.isEmpty
    }

    // ------------------------------------------------------------------ a new account
    public static func canStartCreate(onServer: Bool, url: String, username: String, password: String, again: String) -> Bool {
        (!onServer || url.count > 8) && !trim(username).isEmpty && !password.isEmpty && password == again
    }

    public static func againNote(_ password: String, _ again: String) -> (String, Bool) {
        if !again.isEmpty && again != password { return ("The two passwords differ.", true) }
        return ("Nobody can reset it for you: keep it in your head, or written down somewhere safe.", false)
    }

    /// Step 2's Next: the kit must have been saved (the box ticked). Nil when it may go on, else the error.
    public func kitSaved(_ saved: Bool) -> String? {
        if saved {
            screen = .createWords
            return nil
        }
        return "Save or print the kit, then tick the box."
    }

    public static let CHECK_WORDS = NewAccount.CHECK_WORDS

    public static func checkWordsHeading() -> String {
        let w = NewAccount.CHECK_WORDS
        return "Type words \(w.dropLast().map(String.init).joined(separator: ", ")) and \(w.last!) from your paper copy."
    }

    /// Step 4's button: the typed words checked, then the account made. Nil, or the error to show.
    public func createChecked(_ typed: [Int: String], code: String) -> String? {
        guard let creating else { return nil }
        let wrong = creating.made.phraseMismatches(typed)
        if !wrong.isEmpty {
            return "Word " + wrong.map(String.init).joined(separator: ", ") + (wrong.count == 1 ? " does" : " do") +
                " not match. Look at your paper copy again."
        }
        finishCreate(code: code)
        return nil
    }

    // ------------------------------------------------------------------ recovery
    public func recoverHere(_ username: String) -> Bool {
        !Self.trim(username).isEmpty && store.accountExists(Self.trim(username))
    }

    public func recoverPasswordNote() -> String {
        guard let opened = recovering else { return "" }
        return "Choose a new master password for “\(opened.username)”." +
            (opened.server != nil ? " The server is changed first; your other devices then sign in again with it." : "")
    }

    public var newPhraseNote: String {
        "Write these 12 words on paper, in order. When you save them, the old words stop working" +
            (newPhrase?.account.server != nil ? ", here and on the server." : ".")
    }

    // ------------------------------------------------------------------ AutoFill
    /// What AutoFill offers for a site or an app: the entries made for it
    /// first; with a query, every entry that matches. (vault name, entry).
    public func autofillEntries(webDomain: String?, webScheme: String?, appId: String, query: String) -> [(String, Obj)] {
        guard let open else { return [] }
        let all = open.vaults().flatMap { v in open.entries(v.id).map { (v.name, $0) } }
        let q = Self.trim(query).lowercased()
        if q.isEmpty { return all.filter { Matching.matches($0.1, webDomain: webDomain, webScheme: webScheme, appId: appId) } }
        // Searching does not get around the rule: on an http page a login saved for https is refused here too.
        return Self.found(all, q).filter { Matching.schemeAllows(Py.text($0.1, "url"), webScheme) }
    }

    private static func found(_ all: [(String, Obj)], _ q: String) -> [(String, Obj)] {
        all.filter { (_, e) in ["site", "username", "url"].contains { Py.text(e, $0).lowercased().contains(q) } }
    }

    /// Under the search on an unencrypted page: how many entries it found and may not fill there, and what to do; nil: none.
    public func autofillRefused(webScheme: String?, query: String) -> String? {
        let q = Self.trim(query).lowercased()
        guard let open, !q.isEmpty else { return nil }
        let all = open.vaults().flatMap { v in open.entries(v.id).map { (v.name, $0) } }
        let n = Self.found(all, q).filter { !Matching.schemeAllows(Py.text($0.1, "url"), webScheme) }.count
        if n == 0 { return nil }
        return (n == 1 ? "1 entry is" : "\(n) entries are") + " not saved for an http:// address and cannot be filled on " +
            "this unencrypted page. If this is your own device, give the entry its http:// address in SecretSpace."
    }

    public static func autofillEmpty(query: String, webDomain: String?) -> String {
        trim(query).isEmpty ? "Nothing saved for this \(webDomain != nil ? "site" : "app") yet: search for the entry."
            : "No entry matches."
    }

    /// What the user should know about the page before a password goes there; nil: nothing (https, or no page).
    public static func autofillPageNote(webDomain: String?, webScheme: String?) -> String? {
        guard let webDomain, !webDomain.isEmpty, webScheme != "https" else { return nil }
        guard let webScheme else {
            return "iOS does not say if this page is encrypted. In a browser, look at the address bar before you fill."
        }
        return "This page is not encrypted (\(webScheme)). Logins saved for https are not offered here."
    }

    /// More than one vault: each AutoFill row names its vault.
    public var autofillNamesVaults: Bool { Set(open?.vaults().map { $0.name } ?? []).count > 1 }
}

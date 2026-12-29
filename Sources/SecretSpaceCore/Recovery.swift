import Foundation

/// Recovering an account with its 12-word phrase, and making a new phrase
/// (the PC's recovery.py). The phrase opens a second copy of the account's
/// keyset: with it, the same keys go under a new master password and a new
/// phrase replaces the old one. The phone keeps its Secret Key sealed under
/// the master password, which is forgotten, so a recovery here always makes
/// a new Secret Key and a new Emergency Kit (as the PC does on Linux).
///
/// An account on a server is changed there first: if the server cannot be
/// reached, nothing changes anywhere.
public enum Recovery {
    /// The keyset, opened with the phrase. `server`: {"url", "ca_file"} or nil.
    public struct Opened {
        public let username: String
        public let keyset: Keyset
        public let server: JSON?
        public let local: Bool
    }

    /// Everything a recovery will write, made in memory and shown before `save` writes it.
    public final class Pending {
        public let opened: Opened
        public let password: String
        private let secret: Data
        public let recoveryPhrase: String
        private let sealedKeyset: String
        private let loginKey: Data
        private let sealedRecovery: String
        public let secretKeyText: String

        init(_ opened: Opened, _ password: String, _ secret: Data, _ recoveryPhrase: String, _ sealedKeyset: String,
             _ loginKey: Data, _ sealedRecovery: String) {
            self.opened = opened; self.password = password; self.secret = secret; self.recoveryPhrase = recoveryPhrase
            self.sealedKeyset = sealedKeyset; self.loginKey = loginKey; self.sealedRecovery = sealedRecovery
            secretKeyText = AccountCrypto.formatSecretKey(secret)
        }

        public var username: String { opened.username }

        /// The server first, then this phone; returns the account, open.
        public func save(_ store: AccountStore) throws -> Account {
            if let server = opened.server {
                let url = server.text("url")!
                let ca = server.text("ca_file") ?? ""
                let remote = try AccountServer(url, caFile: ca)
                try remote.checkApi()
                if !(try remote.hasRecovery()) {
                    throw SyncError("This server cannot recover accounts yet: it needs SecretSpace Server 2.0.0 or newer. " +
                                    "Nothing was changed.")
                }
                try remote.recover(.object([
                    ("username", .string(username)),
                    ("recovery_proof", .string(AccountCrypto.b64(try AccountCrypto.recoveryProof(opened.keyset)))),
                    ("login_key", .string(AccountCrypto.b64(loginKey))),
                    ("keyset", .string(sealedKeyset)),
                    ("recovery", .string(sealedRecovery)),
                    ("recovery_sig", .string(try AccountCrypto.signRecovery(opened.keyset, username, sealedRecovery))),
                ]))
                // The server holds the new keys; this phone takes them from there as a sign-in does.
                let account: Account
                do {
                    account = try AccountSync.signIn(store, url, ca, username, password, secretKeyText).account
                } catch {
                    throw SyncError("The account was recovered on the server, but this phone could not sign in " +
                                    "afterwards (\(messageOf(error))). Use \u{201C}Sign in from a server\u{201D} with the " +
                                    "new master password and the new Emergency Kit.")
                }
                // Made here, whether or not the server keeps its signature: the copy of the old phrase goes.
                try account.setRecovery(sealedRecovery)
                return account
            }
            try store.replaceKeys(username, opened.keyset, sealedKeyset, sealedRecovery, secret, password)
            return try store.unlock(username, password)
        }
    }

    /// Step 1: open the keyset with the phrase. CryptoError for a phrase that
    /// is mistyped or not this account's; SyncError for the server. An
    /// account not on this phone comes from `url`.
    public static func openWithPhrase(_ store: AccountStore, _ username: String, _ phrase: String, url: String = "",
                                      caFile: String = "") throws -> Opened {
        var name = Py.strip(username)
        if name.isEmpty { throw ValueError("Enter the account name.") }
        _ = try AccountCrypto.phraseToEntropy(phrase)                      // typos first, offline
        let sealed: String?                                                // nil: this phone's own (recoverHere)
        let server: JSON?
        let local: Bool
        if store.accountExists(name) {
            sealed = nil
            let s = try store.readAnyInfo(name).obj("server")
            server = (s?.text("url") ?? "").isEmpty ? nil : s
            local = true
        } else {
            var address = Substring(Py.strip(url))
            while address.hasSuffix("/") { address = address.dropLast() }
            if address.isEmpty {
                throw ValueError("This phone has no account \u{201C}\(name)\u{201D}. Enter the address of the server it is on.")
            }
            if !address.hasPrefix("http://") && !address.hasPrefix("https://") {
                throw ValueError("The server address starts with http:// or https://.")
            }
            let remote = try AccountServer(String(address), caFile: caFile)
            try remote.checkApi()
            if !(try remote.hasRecovery()) {
                throw SyncError("This server cannot recover accounts yet: it needs SecretSpace Server 2.0.0 or newer.")
            }
            let reply = try remote.recoveryCopy(name)
            name = try AccountSync.sameName(name, reply)
            sealed = reply.text("recovery") ?? ""
            server = .object([("url", .string(String(address))), ("ca_file", .string(caFile))])
            local = false
        }
        let keyset: Keyset
        do {
            keyset = try sealed.map { try AccountCrypto.recoverAccount(username: name, phrase: phrase, sealedRecovery: $0) }
                ?? store.recoverHere(name, phrase)
        } catch let e as CryptoError {
            guard local, let server else { throw e }
            // The phrase may have been changed on another device: the server has the newest copy.
            let remote = try AccountServer(server.text("url")!, caFile: server.text("ca_file") ?? "")
            try remote.checkApi()
            if !(try remote.hasRecovery()) { throw e }
            keyset = try AccountCrypto.recoverAccount(username: name, phrase: phrase,
                                                      sealedRecovery: try remote.recoveryCopy(name).text("recovery") ?? "")
        }
        return Opened(username: name, keyset: keyset, server: server, local: local)
    }

    /// Step 2: the same keys under a new password, a new phrase and a new Secret Key; nothing written yet.
    public static func prepare(_ opened: Opened, _ newPassword: String, passes: Int = AccountCrypto.ARGON2_PASSES,
                               memoryKib: Int = AccountCrypto.ARGON2_MEMORY_KIB,
                               lanes: Int = AccountCrypto.ARGON2_LANES) throws -> Pending {
        if newPassword.isEmpty { throw ValueError("Enter a new master password.") }
        let secret = AccountCrypto.newSecretKey()
        let (sealed, login) = try AccountCrypto.resealWithNewPassword(username: opened.username, keyset: opened.keyset,
                                                                      newPassword: newPassword, secretKey: secret,
                                                                      passes: passes, memoryKib: memoryKib, lanes: lanes)
        let phrase = AccountCrypto.newRecoveryPhrase()
        return Pending(opened, newPassword, secret, phrase, sealed, login,
                       try AccountCrypto.sealRecovery(phrase: phrase, username: opened.username, keyset: opened.keyset))
    }

    /// A new phrase for an open account: shown first, then `save` makes it the one (the PC's NewPhrase).
    public final class NewPhrase {
        public let account: Account
        public let recoveryPhrase: String = AccountCrypto.newRecoveryPhrase()

        public init(_ account: Account) { self.account = account }

        public func save() throws {
            let sealed = try AccountCrypto.sealRecovery(phrase: recoveryPhrase, username: account.username,
                                                        keyset: account.keyset)
            if account.server != nil {
                let remote = try AccountSync.loggedIn(account)
                defer { remote.logout() }
                if !(try remote.hasRecovery()) {
                    throw SyncError("The server cannot take a new recovery phrase yet: it needs SecretSpace Server 2.0.0 " +
                                    "or newer. Nothing was changed.")
                }
                try remote.putRecovery(sealed, try AccountCrypto.signRecovery(account.keyset, account.username, sealed))
            }
            try account.setRecovery(sealed)
        }
    }
}

/// The Emergency Kit as a text file (accounts.emergency_kit_text), with the
/// server named -- or none, for an account on this phone only. For a new
/// account and for a recovery, which makes a new kit too.
public func kitText(_ username: String, _ secretKeyText: String, _ serverUrl: String?,
                    created: String = Disk.utcNow()) -> String {
    var server = Substring(serverUrl ?? "")
    while server.hasSuffix("/") { server = server.dropLast() }
    return [
        "SecretSpace Emergency Kit",
        "=====================",
        "",
        "Account:      \(username)",
        "Secret Key:   \(secretKeyText)",
        "Server:       " + (serverUrl == nil ? "(none - this account is on this phone only)" : String(server)),
        "Master password: ______________________________",
        "",
        "Made: \(created)",
        "",
        "You need the Secret Key and your master password to open this",
        "account on another device, or on this one after it is reset.",
        "Print this page or keep the file somewhere safe and offline. Do not",
        "keep it in the same place as your master password.",
        "",
        "Your 12-word recovery phrase is NOT on this page, on purpose: it",
        "opens the account on its own. Keep it apart from this kit.",
        "",
    ].joined(separator: "\n")
}

/// A delay after repeated wrong master passwords at the unlock screen (the
/// PC's lockout.py): a speed bump against someone holding the phone, not a
/// boundary -- the account files are what the key derivation protects.
///
/// Counted on the phone's uptime (Uptime), not on the time of day, which
/// anyone holding the phone can set forward. A restart starts that clock
/// again: then only the time since the restart counts, so restarting never
/// shortens a delay, and no delay is ever longer than the longest one.
public final class Lockout {
    /// Wrong attempts allowed before any delay.
    public static let FREE_ATTEMPTS = 3
    /// Seconds to wait after the 4th, 5th, 6th ... consecutive failure.
    public static let PENALTIES = [5, 15, 60, 300]

    public static func penaltyFor(_ failures: Int) -> Int {
        failures <= FREE_ATTEMPTS ? 0 : PENALTIES[min(failures - FREE_ATTEMPTS, PENALTIES.count) - 1]
    }

    let file: URL
    let uptime: () -> Double

    public init(_ file: URL, uptime: @escaping () -> Double = { Uptime.seconds }) {
        self.file = file
        self.uptime = uptime
    }

    private func load() -> JSON {
        guard let text = try? Disk.readText(file), let j = try? JSON.parse(text), case .object = j else { return .emptyObject }
        return j
    }

    private func entry(_ username: String) -> JSON? { load().obj(username) }

    static func number(_ j: JSON?) -> Double? {
        switch j {
        case .int(let i)?: return Double(i)
        case .double(let d)?: return d
        case .string(let s)?: return Double(s)
        default: return nil
        }
    }

    /// Seconds still to wait, or 0.
    public func remaining(_ username: String) -> Int {
        guard let entry = entry(username) else { return 0 }
        let longest = Double(Self.penaltyFor(failures(username)))
        if longest == 0 { return 0 }
        // A file from before 5.4 has only a time of day, which proves nothing: that delay runs once more, from now.
        guard let wait = Self.number(entry["wait"]), let at = Self.number(entry["at"]) else {
            try? write(username, failures(username), Int(longest))
            return Int(longest)
        }
        let now = uptime()
        let gone = at.isFinite && at <= now ? now - at : now      // later than now: the phone was restarted since
        let left = max(0, Int(((wait.isFinite ? min(wait, longest) : longest) - gone).rounded(.up)))
        // Counted from here on, or the delay would start once more when the uptime passes the old `at`.
        if !(at <= now) { try? write(username, failures(username), left) }
        return left
    }

    public func failures(_ username: String) -> Int {
        Self.number(entry(username)?["failures"]).flatMap { Int(exactly: $0.rounded()) } ?? 0
    }

    private func write(_ username: String, _ failures: Int, _ wait: Int) throws {
        try Disk.writeText(file, load().with((username, .object([
            ("failures", .int(Int64(failures))), ("wait", .int(Int64(wait))), ("at", .double(uptime())),
        ]))).dumps())
    }

    /// A wrong password: returns the seconds of waiting now in force.
    @discardableResult
    public func recordFailure(_ username: String) throws -> Int {
        let failures = failures(username) + 1
        let wait = Self.penaltyFor(failures)
        try write(username, failures, wait)
        return wait
    }

    public func reset(_ username: String) throws {
        let state = load()
        if state.has(username) { try Disk.writeText(file, state.without(username).dumps()) }
    }
}

import Foundation

/// An account made on this phone, in memory until `createOn` puts it on a
/// server and writes it here (the PC's accounts.NewAccount followed by
/// account_sync.connect), or `createHere` writes it on this phone only (the
/// PC's NewAccount.save; AccountSync.connect can put it on a server later).
/// The app shows the Emergency Kit and the recovery phrase first; leaving
/// half-way writes nothing, and a failed `createOn` (a mistyped sign-up
/// code, no network) can be tried again with the same Secret Key and words
/// the user already wrote down.
public final class NewAccount {
    /// The words the user types back from the paper copy (dialogs.CHECK_WORDS).
    public static let CHECK_WORDS = [3, 7, 11]

    public let username: String
    private var password: String?
    private let keyset: Keyset
    private let secret: Data
    private let loginKey: Data
    private let loginSeed: Data
    private let sealedKeyset: String
    private let sealedRecovery: String
    public let secretKeyText: String
    public let recoveryPhrase: String
    /// Made once, so that trying again after a failure is the same account.
    private let vaultId: Data = AccountCrypto.newVaultId()
    public let fingerprint: String

    private init(_ username: String, _ password: String, _ keyset: Keyset, _ secret: Data, _ loginKey: Data, _ loginSeed: Data,
                 _ sealedKeyset: String, _ sealedRecovery: String, _ secretKeyText: String, _ recoveryPhrase: String) throws {
        self.username = username; self.password = password; self.keyset = keyset; self.secret = secret
        self.loginKey = loginKey; self.loginSeed = loginSeed; self.sealedKeyset = sealedKeyset; self.sealedRecovery = sealedRecovery
        self.secretKeyText = secretKeyText; self.recoveryPhrase = recoveryPhrase
        fingerprint = try AccountCrypto.ownFingerprint(keyset)
    }

    /// accounts.prepare_account: checks the name and makes the keys, writes nothing.
    public static func prepare(_ store: AccountStore, _ username: String, _ password: String,
                               passes: Int = AccountCrypto.ARGON2_PASSES, memoryKib: Int = AccountCrypto.ARGON2_MEMORY_KIB,
                               lanes: Int = AccountCrypto.ARGON2_LANES) throws -> NewAccount {
        let ac = AccountCrypto.self
        let name = try Disk.validateUsername(username)
        if password.isEmpty { throw ValueError("Master password is required.") }
        if store.accountExists(name) { throw StateError("There is already an account \u{201C}\(name)\u{201D}.") }
        let secret = ac.newSecretKey()
        let salt = ac.randomBytes(16)
        let (auk, login, seed) = try ac.deriveAccountKeys(password, secretKey: secret, username: name, salt: salt,
                                                          passes: passes, memoryKib: memoryKib, lanes: lanes)
        let keyset = ac.newKeyset()
        let phrase = ac.newRecoveryPhrase()
        return try NewAccount(name, password, keyset, secret, login, seed,
                              try ac.sealKeyset(key: auk, keyset: keyset, salt: salt, kdf: ac.KDF_ARGON2ID, passes: passes,
                                                memoryKib: memoryKib, lanes: lanes),
                              try ac.sealRecovery(phrase: phrase, username: name, keyset: keyset),
                              ac.formatSecretKey(secret), phrase)
    }

    /// dialogs.phrase_mismatches: the word numbers in `typed` that are not the phrase's.
    public func phraseMismatches(_ typed: [Int: String]) -> [Int] {
        let words = recoveryPhrase.split(separator: " ").map(String.init)
        return typed.keys.sorted().filter { n in
            !(1...words.count).contains(n) || Py.strip(typed[n]!).lowercased() != words[n - 1]
        }
    }

    /// The Emergency Kit as a text file: accounts.emergency_kit_text, with
    /// the server named -- or none, for an account on this phone only.
    public func emergencyKitText(_ serverUrl: String?, created: String = Disk.utcNow()) -> String {
        kitText(username, secretKeyText, serverUrl, created: created)
    }

    /// Put the account on the server at `url` (account_sync.connect: the
    /// server's token is the sign-up code), then write it on this phone with
    /// an empty personal vault. If the server already has it -- an earlier
    /// try got that far -- the login simply works. Nothing is written here
    /// unless the server has the account.
    public func createOn(_ store: AccountStore, _ url: String, _ caFile: String, _ signUpCode: String) throws -> Account {
        guard let pw = password else { throw StateError("This account was already created.") }
        let server = try AccountServer(url, caFile: caFile)
        try server.checkApi()
        if store.accountExists(username) { throw StateError("There is already an account \u{201C}\(username)\u{201D}.") }
        defer { server.logout() }
        let enrol: Bool
        do {
            enrol = try server.login(username, loginKey, loginSeed)
        } catch is LoginFailed {
            if Py.strip(signUpCode).isEmpty { throw LoginFailed("Enter the server's sign-up code to create the account there.") }
            // A 5.0 server takes a new account only with its post-quantum keys (decision I: not before iOS 26).
            if !AccountCrypto.pqAvailable { throw SyncError(AccountCrypto.PQ_SIGN_UP_NEEDS_IOS) }
            try signUp(server, Py.strip(signUpCode))
            enrol = try server.login(username, loginKey, loginSeed)
        }
        // The account was made there with its login signature, now or at the try before this one: no backup from
        // before 6.0 can be the reason, so there is nothing to ask.
        if enrol {
            throw SyncError("The server says that it does not know the login of the account it has just made. This may " +
                            "not be the real server. Nothing was written on this phone.")
        }
        try AccountSync.checkPersonalVault(server, username, vaultId.hex)
        let account = try write(store, pw, .object([("url", .string(server.url)), ("ca_file", .string(caFile))]))
        password = nil
        try account.noteLoginKnown(server.url)
        // Made with its post-quantum keys (5.0); an earlier try's account without them gets them now.
        do {
            try AccountSync.publishPqKeys(account, server)
        } catch is SyncError {
            // the next sync publishes them
        }
        return account
    }

    private func signUp(_ server: AccountServer, _ code: String) throws {
        try AccountSync.signUp(server, code, username, .object([
            ("username", .string(username)),
            ("login_key", .string(AccountCrypto.b64(loginKey))),
            ("login_public", .string(try AccountCrypto.loginPublicOf(loginSeed))),
            ("keyset", .string(sealedKeyset)),
            ("recovery", .string(sealedRecovery)),
            ("recovery_sig", .string(try AccountCrypto.signRecovery(keyset, username, sealedRecovery))),
            ("public_key", .string(AccountCrypto.b64(try AccountCrypto.publicKeyOf(keyset)))),
            ("signing_key", .string(AccountCrypto.b64(try AccountCrypto.signingKeyOf(keyset)))),
            ("recovery_proof", .string(AccountCrypto.b64(try AccountCrypto.recoveryProof(keyset)))),
            ("personal_vault", .string(vaultId.hex)),
            // The four post-quantum fields: a 5.0 server requires them.
        ] + (try AccountCrypto.signPqKeys(keyset, username)).sorted { $0.key < $1.key }.map { ($0.key, JSON.string($0.value)) }))
    }

    /// Write the account on this phone only, with an empty personal vault
    /// and no server (the PC's NewAccount.save). Settings -> Sync server can
    /// put it on one later.
    public func createHere(_ store: AccountStore) throws -> Account {
        guard let pw = password else { throw StateError("This account was already created.") }
        if store.accountExists(username) { throw StateError("There is already an account \u{201C}\(username)\u{201D}.") }
        let account = try write(store, pw, .null)
        password = nil
        return account
    }

    /// NewAccount.save, with the server remembered: account.json last, as it makes it an account.
    private func write(_ store: AccountStore, _ password: String, _ server: JSON) throws -> Account {
        let folder = try store.accountDir(username)
        if folder.exists {
            throw StateError("A folder for \u{201C}\(username)\u{201D} is already there (\(folder.path)) but holds no " +
                             "account. Move it away to use this name.")
        }
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        } catch {
            throw IOError("Could not make \(folder.path).")
        }
        do {
            let info: JSON = .object([
                ("format", .int(Int64(AccountStore.ACCOUNT_FORMAT))),
                ("username", .string(username)),
                ("mode", .string(AccountStore.MODE_PERSONAL)),
                ("created_at", .string(Disk.utcNow())),
                ("public_key", .string(AccountCrypto.b64(try AccountCrypto.publicKeyOf(keyset)))),
                ("personal_vault", .string(vaultId.hex)),
                ("secret_key", try store.secrets.protect(secret, username: username, password: password)),
                ("server", server),
                ("fingerprints_seen", .emptyObject),
                ("recovery_sig", .string(try AccountCrypto.signRecovery(keyset, username, sealedRecovery))),
            ])
            try Disk.writeText(folder.appendingPathComponent(AccountStore.KEYSET_FILE), sealedKeyset)
            try Disk.writeText(folder.appendingPathComponent(AccountStore.RECOVERY_FILE), sealedRecovery)
            let account = try Account(store, username, info, keyset, secret, loginKey, loginSeed)
            try account.saveVault(Entries.emptyVault())
            try store.writeInfo(username, info, try SealedInfo.key(keyset))
            return account
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
    }
}

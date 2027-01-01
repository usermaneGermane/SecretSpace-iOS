import Foundation

/// This device does not hold the account's Secret Key: ask for the Emergency Kit.
public final class SecretKeyNeeded: SecretSpaceError, @unchecked Sendable {
    public let username: String
    public init(username: String) {
        self.username = username
        super.init("Enter the Secret Key from the Emergency Kit of \u{201C}\(username)\u{201D}.")
    }
}

/// An account still in the format of SecretSpace 3. The phone never converts one.
public final class NeedsConversion: SecretSpaceError, @unchecked Sendable {
    public let username: String
    public init(username: String) {
        self.username = username
        super.init("The account \u{201C}\(username)\u{201D} is still in the format of SecretSpace 3. Open it once with " +
                   "SecretSpace on a PC, which converts it, then sign in here again. Nothing was changed.")
    }
}

/// A key this vault had before its present one: whoever was removed since still has it, so it is never taken again.
public final class OldKey: SecretSpaceError, @unchecked Sendable {}

/// Not the password the Secret Key on this phone is kept under (AccountSync.takeNewPassword).
public final class WrongOldPassword: SecretSpaceError, @unchecked Sendable {
    public init() {
        super.init("The old master password is not right. Nothing on this phone was changed.")
    }
}

/// The accounts on this device, in the PC's folder layout (accounts.py):
///
///     <home>/accounts/<username>/account.json, keyset.ssk, recovery.ssk,
///                               vaults/<id>.ssv (+ .bak, + .base)
///     recovery-earlier.ssk      only after a server gave this phone another
///                               recovery copy without the account's
///                               signature: the one from before it
///
/// One made on a PC opens here, Secret Key storage permitting. One written
/// here is format 3 since 5.1.8: the names of vaults and contacts in its
/// account.json are sealed (SealedInfo), as the PC does from 5.3.7 on.
public final class AccountStore {
    public static let ACCOUNTS_DIR = "accounts"
    public static let ACCOUNT_FILE = "account.json"
    public static let KEYSET_FILE = "keyset.ssk"
    public static let RECOVERY_FILE = "recovery.ssk"
    /// The recovery copy from before a server handed out another one that the account did not sign (receiveRecovery).
    public static let EARLIER_RECOVERY_FILE = "recovery-earlier.ssk"
    public static let VAULTS_DIR = "vaults"
    public static let VAULT_SUFFIX = ".ssv"
    /// In the clear, as the PC and SecretSpace up to 5.1.7 write it: read, and sealed at the next unlock.
    public static let ACCOUNT_FORMAT = 2
    public static let OLD_ACCOUNT_FORMAT = 1
    public static let MODE_PERSONAL = "personal"
    public static let PERSONAL_NAME = "Personal"
    public static let ROLE_OWNER = "owner"
    public static let ROLE_EDITOR = "editor"
    public static let ROLE_READER = "reader"
    public static let ROLES = [ROLE_OWNER, ROLE_EDITOR, ROLE_READER]
    /// How much of a vault's id the server's admin web page shows, and so the
    /// app too (5.1.1, the PC's accounts.SHORT_ID_LENGTH): a vault's name is
    /// sealed, so the server never sees it, and this short id is how the two
    /// tell the same vault apart.
    public static let SHORT_ID_LENGTH = 8

    /// The first characters of a vault id, as the server's admin page shows
    /// them: `4c7f7ed9`. "" for no id (accounts.short_vault_id).
    public static func shortVaultId(_ vaultId: String?) -> String {
        String(String.UnicodeScalarView(Py.strip(vaultId ?? "").unicodeScalars.prefix(SHORT_ID_LENGTH)))
    }

    /// Is this how a vault's id is written, exactly? It names the vault's
    /// files, so "AB..." or "ab c..." could mean another vault's.
    public static func validVaultId(_ vaultId: String?) -> Bool {
        guard let u = vaultId?.utf8, u.count == 32 else { return false }
        return u.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// A vault name as it is stored, or ValueError saying what is wrong.
    public static func cleanVaultName(_ name: String?) throws -> String {
        let clean = Py.split(name ?? "").joined(separator: " ")
        if clean.isEmpty { throw ValueError("Give the vault a name.") }
        if Py.len(clean) > AccountCrypto.VAULT_NAME_CHARS || clean.utf8.count > AccountCrypto.VAULT_NAME_BYTES {
            throw ValueError("A vault name can be up to \(AccountCrypto.VAULT_NAME_CHARS) characters.")
        }
        if clean.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 }) {
            throw ValueError("A vault name cannot contain control characters.")
        }
        return clean
    }

    public let home: URL
    public let secrets: SecretStore
    /// The AutoFill extension: accounts are opened, and account.json is never written. What it learns
    /// there (a vault this account was removed from) counts for that session only; the app settles it.
    public let readOnly: Bool
    /// One change of an account.json at a time: the window and work still running share the process.
    private static let infoLock = NSRecursiveLock()
    /// By account folder: whose turn it is there, whichever object it comes from, and how often account.json was written.
    private nonisolated(unsafe) static var turns: [String: NSRecursiveLock] = [:]
    private nonisolated(unsafe) static var writes: [String: Int] = [:]

    func turn(_ username: String) throws -> NSRecursiveLock {
        let folder = try accountDir(username).path
        return Self.locked {
            if let there = Self.turns[folder] { return there }
            let made = NSRecursiveLock()
            Self.turns[folder] = made
            return made
        }
    }

    func timesWritten(_ username: String) -> Int {
        guard let folder = try? accountDir(username).path else { return 0 }
        return Self.locked { Self.writes[folder] ?? 0 }
    }

    /// How account.json reaches the disk (the tests let it fail).
    var writeFile: (URL, String) throws -> Void = { try Disk.writeText($0, $1) }

    public init(_ home: URL, secrets: SecretStore = PasswordSecretStore(), readOnly: Bool = false) {
        self.home = home
        self.secrets = secrets
        self.readOnly = readOnly
    }

    public var accountsDir: URL { home.appendingPathComponent(Self.ACCOUNTS_DIR) }
    public func accountDir(_ username: String) throws -> URL {
        accountsDir.appendingPathComponent(try Disk.validateUsername(username))
    }
    func path(_ username: String, _ name: String) throws -> URL { try accountDir(username).appendingPathComponent(name) }

    public func listAccounts() -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: accountsDir.path)) ?? []
        let found = names.filter { name in
            (try? Disk.validateUsername(name)) == name
                && accountsDir.appendingPathComponent(name).appendingPathComponent(Self.ACCOUNT_FILE).isFile
        }
        return Py.sorted(found) { Py.less($0.lowercased(), $1.lowercased()) }
    }

    public func accountExists(_ username: String) -> Bool { (try? path(username, Self.ACCOUNT_FILE))?.isFile ?? false }

    func readAnyInfo(_ username: String) throws -> JSON {
        let file = try path(username, Self.ACCOUNT_FILE)
        if !file.isFile { throw NotFoundError("There is no account \u{201C}\(username)\u{201D} on this device.") }
        guard let info = try? JSON.parse(try file.readString()), case .object = info else {
            throw StateError("The account file of \u{201C}\(username)\u{201D} is damaged.")
        }
        if ![SealedInfo.FORMAT, Self.ACCOUNT_FORMAT, Self.OLD_ACCOUNT_FORMAT].contains(info.int("format") ?? -1)
            || SealedInfo.isNewer(info) {
            throw StateError("The account \u{201C}\(username)\u{201D} was made by a newer SecretSpace; update this one.")
        }
        return info
    }

    /// Before the first file of a change is written.
    func requireWritable() throws {
        if readOnly { throw StateError("AutoFill does not change accounts. Open SecretSpace for that.") }
    }

    /// `stored` as it is: already sealed, or a file whose names are left as they were.
    func writeStored(_ username: String, _ stored: JSON) throws {
        try requireWritable()
        try writeFile(try path(username, Self.ACCOUNT_FILE), Disk.prettyJson(stored))
        let folder = try accountDir(username).path
        Self.locked { Self.writes[folder, default: 0] += 1 }
    }

    /// All of `info`, sealed under `key` (SealedInfo): how account.json is always written.
    func writeInfo(_ username: String, _ info: JSON, _ key: Data) throws {
        try writeStored(username, try SealedInfo.seal(info, key, username))
    }

    private static func locked<T>(_ work: () throws -> T) rethrows -> T {
        infoLock.lock()
        defer { infoLock.unlock() }
        return try work()
    }

    /// An open account's settings, written with the Secret Key record that is
    /// on disk NOW: an account opened before that record was renewed must not
    /// put its old one back. The same goes for the servers that know the login
    /// (LoginsKnown): none is ever forgotten. Returns what was written.
    func writeSettings(_ username: String, _ info: JSON, _ key: Data) throws -> JSON {
        if readOnly { return info }
        return try Self.locked {
            var fresh = info
            if let stored = try? readAnyInfo(username) {      // else not written yet, or unreadable: as the caller has it
                if let record = stored["secret_key"] { fresh = fresh.with(("secret_key", record)) }
                fresh = LoginsKnown.adding((try? SealedInfo.open(stored, key, username)).map(LoginsKnown.of) ?? [], to: fresh)
            }
            try writeInfo(username, fresh, key)
            return fresh
        }
    }

    /// Only the Secret Key record, in account.json as it is now (names sealed
    /// or not). Returns the whole file. With `replacing`: nil, and nothing
    /// written, when the record there is another one by now.
    @discardableResult
    func writeSecretRecord(_ username: String, _ record: JSON, replacing old: JSON? = nil) throws -> JSON? {
        try Self.locked {
            let now = try readAnyInfo(username)
            if let old, now["secret_key"]?.dumps() != old.dumps() { return nil }
            let fresh = now.with(("secret_key", record))
            try writeStored(username, fresh)
            return fresh
        }
    }

    /// After an unlock: a file from before 5.1.8 gets its names sealed. It is
    /// read again here, so whatever was written meanwhile (the Secret Key's new
    /// record, for one) is kept. The sealed file is opened to check it, then
    /// replaces the old one in one step; if anything fails the old one stays,
    /// the unlock goes on, and the next one tries again.
    private func sealOldInfo(_ username: String, _ key: Data) {
        if readOnly { return }
        Self.locked {
            guard let now = try? readAnyInfo(username), now.int("format") == Self.ACCOUNT_FORMAT,
                  !SealedInfo.isSealed(now) else { return }
            try? writeInfo(username, now, key)
        }
    }

    /// An account whose keyset is open, with `stored`'s names read; if they
    /// are damaged, it says so (Account.namesDamaged).
    private func opened(_ username: String, _ stored: JSON, _ keyset: Keyset, _ secret: Data, _ loginKey: Data,
                        _ loginSeed: Data, written: Int? = nil) throws -> Account {
        do {
            let info = try SealedInfo.open(stored, try SealedInfo.key(keyset), username)
            return try Account(self, username, info, keyset, secret, loginKey, loginSeed, written: written)
        } catch is NamesDamaged {
            return try Account(self, username, SealedInfo.withoutSealed(stored), keyset, secret, loginKey, loginSeed,
                               namesDamaged: true)
        }
    }

    /// Open an account: SecretKeyNeeded when this device does not hold the
    /// Secret Key and none was given, CryptoError("Wrong master password or
    /// Secret Key.") for a wrong one. A Secret Key typed in is stored once it
    /// has opened the account. A stored one in an older form is put in the
    /// newer one (the device key, 5.1.7) once it has opened the account, and
    /// the names in an older account.json are sealed (5.1.8); neither ever
    /// fails an unlock.
    public func unlock(_ username: String, _ password: String, secretKeyText: String? = nil) throws -> Account {
        let written = timesWritten(username)            // what is written from here on, the account reads again
        var info = try readAnyInfo(username)
        if info.int("format") == Self.OLD_ACCOUNT_FORMAT { throw NeedsConversion(username: username) }
        let sealed = try Disk.readText(try path(username, Self.KEYSET_FILE))
        let typed = try secretKeyText.flatMap { Py.strip($0).isEmpty ? nil : try AccountCrypto.parseSecretKey($0) }
        let secret: Data
        if let typed {
            secret = typed
        } else {
            do {
                secret = try secrets.unprotect(info["secret_key"], username: username, password: password)
            } catch is SecretKeyUnavailable {
                throw SecretKeyNeeded(username: username)
            }
        }
        let opened = try AccountCrypto.unlockAccount(username: username, masterPassword: password, secretKey: secret,
                                                     sealedKeyset: sealed)
        if let typed {
            if !readOnly {
                info = try writeSecretRecord(username, try secrets.protect(typed, username: username, password: password)) ?? info
            }
        }
        let better = typed == nil ? upgradeSecret(username, info, secret, password) : nil
        let account = try self.opened(username, better ?? info, opened.keyset, secret, opened.loginKey,
                                      opened.loginSeed, written: written)
        account.secretKeyUpgraded = better != nil
        if !SealedInfo.isSealed(better ?? info) { sealOldInfo(username, try SealedInfo.key(opened.keyset)) }
        return account
    }

    /// The account's info with its Secret Key in a better record, written; nil
    /// when nothing was changed (none to be had, or anything failed: the old
    /// record stays). Only that record changes, and only if account.json still
    /// holds the one that was opened.
    private func upgradeSecret(_ username: String, _ info: JSON, _ secret: Data, _ password: String) -> JSON? {
        guard let old = info["secret_key"],
              let record = secrets.upgraded(old, secret: secret, username: username, password: password) else { return nil }
        return (try? writeSecretRecord(username, record, replacing: old)) ?? nil
    }

    /// The Secret Key this device keeps for an account, or SecretKeyNeeded --
    /// also when it is sealed under a password that is no longer the account's.
    public func storedSecret(_ username: String, _ password: String) throws -> Data {
        let info = try readAnyInfo(username)
        do {
            return try secrets.unprotect(info["secret_key"], username: username, password: password)
        } catch is SecretKeyUnavailable {
            throw SecretKeyNeeded(username: username)
        } catch is CryptoError {
            throw SecretKeyNeeded(username: username)
        }
    }

    /// ... for someone who says that the password was changed elsewhere and types the old one: WrongOldPassword when it
    /// is not, SecretKeyNeeded when no password would do.
    func secretUnder(oldPassword: String, _ username: String) throws -> Data {
        do {
            return try secrets.unprotect(try readAnyInfo(username)["secret_key"], username: username, password: oldPassword)
        } catch is SecretKeyUnavailable {
            throw SecretKeyNeeded(username: username)
        } catch is CryptoError {
            throw WrongOldPassword()
        }
    }

    /// {"url", "ca_file"} of the server an account is on, which can be read while it is locked; nil when it is on none.
    public func serverOf(_ username: String) -> JSON? {
        guard let server = (try? readAnyInfo(username))?.obj("server"), !(server.text("url") ?? "").isEmpty else { return nil }
        return server
    }

    /// Write what a server holds for an account onto this device (`me` is
    /// the server's /v2/me, its keyset already opened by the caller). An
    /// account already here keeps its vault files; one with the same name and
    /// another personal vault is someone else's and is left alone. If its names
    /// are damaged they stay so (Account.namesDamaged): signing in again is not
    /// how the known contacts are forgotten.
    public func adoptFromServer(_ username: String, _ me: JSON, _ keyset: Keyset, _ secret: Data, _ loginKey: Data,
                                _ loginSeed: Data, _ password: String, _ server: JSON) throws -> Account {
        try requireWritable()
        let turn = try turn(username)
        turn.lock()
        defer { turn.unlock() }
        guard let vaultId = me.text("personal_vault"), Self.validVaultId(vaultId) else {
            throw StateError("The server's answer about this account cannot be used. Nothing was changed.")
        }
        let folder = try accountDir(username)
        let key = try SealedInfo.key(keyset)
        var info: JSON
        if accountExists(username) {
            info = try readAnyInfo(username)
            if info.text("personal_vault") != vaultId {
                throw StateError("This device already has a different account called \u{201C}\(username)\u{201D}. Delete it first.")
            }
            if info.int("format") == Self.OLD_ACCOUNT_FORMAT { throw NeedsConversion(username: username) }
            do {
                info = try SealedInfo.open(info, key, username)
            } catch is NamesDamaged {
                let stored = info.with(("server", server),
                                       ("secret_key", try secrets.protect(secret, username: username, password: password)))
                try Disk.writeText(folder.appendingPathComponent(Self.KEYSET_FILE), me.text("keyset") ?? "")
                _ = try receiveRecovery(username, keyset, .emptyObject, me.text("recovery"), me.text("recovery_sig"))
                try writeStored(username, stored)
                return try opened(username, stored, keyset, secret, loginKey, loginSeed)
            }
        } else if folder.exists {
            throw StateError("A folder for \u{201C}\(username)\u{201D} is already there (\(folder.path)) but holds no " +
                             "account. Move it away to use this name.")
        } else {
            do {
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            } catch {
                throw IOError("Could not make \(folder.path).")
            }
            info = .object([
                ("format", .int(Int64(Self.ACCOUNT_FORMAT))), ("username", .string(username)),
                ("mode", .string(Self.MODE_PERSONAL)), ("created_at", .string(Disk.utcNow())),
                ("personal_vault", .string(vaultId)), ("fingerprints_seen", .emptyObject), ("vaults", .emptyObject),
            ])
        }
        info = info.with(("public_key", me["public_key"] ?? .null), ("server", server),
                         ("secret_key", try secrets.protect(secret, username: username, password: password)))
            .without("convert")
        try Disk.writeText(folder.appendingPathComponent(Self.KEYSET_FILE), me.text("keyset") ?? "")
        info = try receiveRecovery(username, keyset, info, me.text("recovery"), me.text("recovery_sig"))
        try writeInfo(username, info, key)                  // last: it makes it an account
        return try Account(self, username, info, keyset, secret, loginKey, loginSeed)
    }

    /// Account.loginKnown for a sign-in: the account may be on this phone
    /// already, and is not open yet. `keyset` is its open one. When what the
    /// phone kept is damaged nobody can tell, so the user is asked.
    func loginKnownHere(_ username: String, _ keyset: Keyset, _ url: String) throws -> Bool {
        guard accountExists(username) else { return false }
        do {
            let info = try SealedInfo.open(try readAnyInfo(username), try SealedInfo.key(keyset), username)
            return LoginsKnown.of(info).contains(Servers.name(url))
        } catch is NamesDamaged {
            return true
        }
    }

    /// The recovery copy on this phone (an account in the format of SecretSpace 3 is not opened here).
    public func readRecoveryCopy(_ username: String) throws -> String {
        if try readAnyInfo(username).int("format") == Self.OLD_ACCOUNT_FORMAT { throw NeedsConversion(username: username) }
        return readOptional(username, Self.RECOVERY_FILE)
    }

    /// A file of the account, "" when it has none.
    func readOptional(_ username: String, _ name: String) -> String {
        guard let file = try? path(username, name), file.isFile else { return "" }
        return (try? Disk.readText(file)) ?? ""
    }

    /// How many recovery copies that were replaced are remembered (their hashes).
    static let RECOVERY_REPLACED_KEPT = 20

    private static func copyHash(_ sealed: String) -> String { AccountCrypto.sha256(Data(sealed.utf8)).hex }

    /// `sealed` is the account's recovery copy, by its own signature: the
    /// copies here before it go -- one kept beside it would still open with the
    /// old phrase. Returns `info` with what is to be kept.
    func replaceRecovery(_ username: String, _ info: JSON, _ sealed: String, _ signature: String) throws -> JSON {
        let before = [readOptional(username, Self.EARLIER_RECOVERY_FILE), readOptional(username, Self.RECOVERY_FILE)]
        try Disk.writeText(try path(username, Self.RECOVERY_FILE), sealed)
        try path(username, Self.EARLIER_RECOVERY_FILE).delete()
        let hash = Self.copyHash(sealed)
        var replaced = (info["recovery_replaced"]?.arrayValue ?? []).compactMap { $0.stringValue }.filter { $0 != hash }
        for copy in before where !copy.isEmpty && copy != sealed && !replaced.contains(Self.copyHash(copy)) {
            replaced.append(Self.copyHash(copy))
        }
        return info.with(("recovery_sig", .string(signature)),
                         ("recovery_replaced", .array(replaced.suffix(Self.RECOVERY_REPLACED_KEPT).map { .string($0) })))
    }

    /// A recovery copy from a server, which must not be able to take the
    /// user's way back in away. Returns `info` with what is to be kept.
    ///
    /// - One that is no recovery copy, or has a signature that is not this
    ///   account's, is ignored; so is one that was replaced here before.
    /// - With the account's signature it replaces the one here (a new phrase
    ///   was made on another device; the old phrase opens nothing any more).
    /// - Without a signature (an older server or app) nobody can tell a new
    ///   phrase from junk: it is taken, and the copy from before is kept beside
    ///   it. A recovery tries both (`recoverHere`).
    func receiveRecovery(_ username: String, _ keyset: Keyset, _ info: JSON, _ offered: String?,
                         _ signed: String?) throws -> JSON {
        let sealed = offered ?? "", signature = signed ?? ""
        if !AccountCrypto.isRecoveryCopy(sealed) ||
            (!signature.isEmpty && !AccountCrypto.recoverySigned(keyset, username, sealed, signature)) ||
            (info["recovery_replaced"]?.arrayValue ?? []).contains(where: { $0.stringValue == Self.copyHash(sealed) }) {
            return info
        }
        let current = readOptional(username, Self.RECOVERY_FILE), earlier = readOptional(username, Self.EARLIER_RECOVERY_FILE)
        if !signature.isEmpty {
            if sealed == current && earlier.isEmpty && info.text("recovery_sig") == signature { return info }
            return try replaceRecovery(username, info, sealed, signature)
        }
        if sealed == current || sealed == earlier { return info }
        if !current.isEmpty && earlier.isEmpty { try Disk.writeText(try path(username, Self.EARLIER_RECOVERY_FILE), current) }
        try Disk.writeText(try path(username, Self.RECOVERY_FILE), sealed)
        return info
    }

    /// The keyset from the 12 words and this phone's recovery copy, or the one from before it. CryptoError when they
    /// open neither.
    public func recoverHere(_ username: String, _ phrase: String) throws -> Keyset {
        var problem: CryptoError? = nil
        for sealed in [try readRecoveryCopy(username), readOptional(username, Self.EARLIER_RECOVERY_FILE)] where !sealed.isEmpty {
            do {
                return try AccountCrypto.recoverAccount(username: username, phrase: phrase, sealedRecovery: sealed)
            } catch let e as CryptoError { problem = problem ?? e }
        }
        throw problem ?? CryptoError("There is no recovery copy of this account on this phone.")
    }

    /// After a recovery of an account on this phone only: the same keys under
    /// the new password and phrase, and the new Secret Key stored for the new
    /// password. The vault files are not touched (the PC's replace_keys).
    public func replaceKeys(_ username: String, _ keyset: Keyset, _ sealedKeyset: String, _ sealedRecovery: String,
                            _ secret: Data, _ password: String) throws {
        try requireWritable()
        let info = try readAnyInfo(username)
        if info.int("format") == Self.OLD_ACCOUNT_FORMAT { throw NeedsConversion(username: username) }
        try Disk.writeText(try path(username, Self.KEYSET_FILE), sealedKeyset)
        let record = try secrets.protect(secret, username: username, password: password)
        let key = try SealedInfo.key(keyset)
        let whole = try? SealedInfo.open(info, key, username)          // nil: damaged, said at the unlock that follows
        let kept = try replaceRecovery(username, whole ?? .emptyObject, sealedRecovery,
                                       try AccountCrypto.signRecovery(keyset, username, sealedRecovery))
        if whole != nil { try writeInfo(username, kept, key) }
        try writeSecretRecord(username, record)
    }

    /// Remove the account's folder, then its device key. The caller has checked the password.
    public func deleteAccount(_ username: String) throws {
        try requireWritable()
        let folder = try accountDir(username)
        if !folder.appendingPathComponent(Self.ACCOUNT_FILE).isFile {
            throw NotFoundError("There is no account \u{201C}\(username)\u{201D} on this device.")
        }
        try FileManager.default.removeItem(at: folder)
        secrets.forget(username)
    }
}

/// Which vaults a newer app has changed (shared by an account and its vault files, which a sync uses beside the app).
final class TooNew: @unchecked Sendable {
    private let lock = NSLock()
    private var map: [String: String] = [:]

    subscript(hex: String) -> String? {
        get { lock.lock(); defer { lock.unlock() }; return map[hex] }
        set { lock.lock(); defer { lock.unlock() }; map[hex] = newValue }
    }
}

/// One vault of an unlocked account: id, name and key in memory, its files
/// on disk (accounts.VaultFile).
public final class VaultFile {
    public let id: Data
    private let key: Data
    public let name: String
    public let personal: Bool
    public let generation: Int
    public let role: String
    /// The format the vault has on the server; the file here is always the current one.
    public let fmt: Format
    private let tooNew: TooNew
    public let hex: String
    public let path: URL

    init(_ folder: URL, _ id: Data, _ key: Data, _ name: String, _ personal: Bool, generation: Int = 0,
         role: String = AccountStore.ROLE_OWNER, fmt: Format = AccountCrypto.NOW, tooNew: TooNew = TooNew()) {
        self.id = id; self.key = key; self.name = name; self.personal = personal; self.generation = generation
        self.role = role; self.fmt = fmt; self.tooNew = tooNew
        hex = id.hex
        path = folder.appendingPathComponent(hex + AccountStore.VAULT_SUFFIX)
    }

    public var basePath: URL { URL(fileURLWithPath: path.path + Disk.BASE_SUFFIX) }
    var backupPath: URL { URL(fileURLWithPath: path.path + Disk.BACKUP_SUFFIX) }
    /// The vault under its new key while the key is being changed here (Account.rekeyVault).
    var rekeyPath: URL { URL(fileURLWithPath: path.path + ".rekey") }
    public var hasFile: Bool { path.exists }
    public var canWrite: Bool { role != AccountStore.ROLE_READER && tooNew[hex] == nil }

    private func noteLevel(_ data: Obj) {
        tooNew[hex] = Entries.tooNew(data) ? Entries.neededVersion(data) : nil
    }

    var gen32: UInt32 { UInt32(clamping: generation) }

    /// `data` under this vault's key, as this device stores it (validated in place, as on the PC).
    public func encrypt(_ data: Obj) throws -> String {
        try AccountCrypto.encryptVault(vaultKey: key, vaultId: id, keyGeneration: gen32,
                                       data: Py.json(try Entries.validateVault(data)))
    }

    /// ... and as the server and the other members' apps expect it: in the vault's own format.
    public func encryptForServer(_ data: Obj) throws -> String {
        try AccountCrypto.encryptVault(vaultKey: key, vaultId: id, keyGeneration: gen32,
                                       data: Py.json(try Entries.validateVault(data)), fmt: fmt)
    }

    /// A blob of this vault, in either format (it must name this vault).
    public func decrypt(_ blob: String) throws -> Obj {
        try Entries.validateVault(Py.native(try AccountCrypto.decryptVault(vaultKey: key, blob: blob, expectVaultId: id)))
    }

    /// The vault's data; falls back to .bak like the PC does, and to the copy of a key change that was cut off.
    public func load() throws -> Obj {
        var first: Error? = nil
        for file in [path, backupPath, rekeyPath] where file.exists {
            do {
                let data = try decrypt(try Disk.readText(file))
                noteLevel(data)
                return data
            } catch let e where e is CryptoError || e is ValueError || e is IOError {
                if first == nil { first = e }
            }
        }
        throw first ?? NotFoundError("The vault \u{201C}\(name)\u{201D} is missing on this device.")
    }

    public func save(_ data: Obj) throws {
        Disk.rotateBackup(path)
        try Disk.writeText(path, try encrypt(data))
        noteLevel(data)
    }

    /// The vault as last agreed with the server, or nil.
    public func loadBase() -> Obj? { try? decrypt(try Disk.readText(basePath)) }

    /// What a base says both sides had, without the note of where that was.
    static func agreed(_ base: Obj) -> Obj {
        let data = base.copy()
        data.remove(Disk.BASE_ORIGIN_KEY)
        return data
    }

    static func same(_ a: Obj, _ b: Obj) -> Bool { Py.dumps(a, sortKeys: true) == Py.dumps(b, sortKeys: true) }

    /// Is `data` what this phone last agreed on with the server at `url`?
    func isBase(_ data: Obj, on url: String) -> Bool {
        guard let base = loadBase(), Servers.baseMatches(base, url, Int.max) else { return false }
        return Self.same(Self.agreed(base), data)
    }

    public func saveBase(_ data: Obj, _ origin: Obj) throws {
        let copy = data.copy()
        copy[Disk.BASE_ORIGIN_KEY] = origin
        try Disk.writeText(basePath, try encrypt(copy))
    }

    public func sealedName() throws -> String { try AccountCrypto.sealVaultName(vaultKey: key, vaultId: id, name: name, fmt: fmt) }
    public func openName(_ sealed: String) throws -> String { try AccountCrypto.openVaultName(vaultKey: key, vaultId: id, sealed: sealed) }
    var vaultKey: Data { key }

    public func removeFiles() {
        for f in [path, backupPath, basePath, rekeyPath] { f.delete() }
    }
}

/// account.json's "logins_known": the servers this account has logged in to
/// with a signature from this phone (6.0), as Servers.name writes them. Such a
/// server has the login's public key, and one that asks for it again is not
/// believed (LoginForgotten). Sealed like the other names, never cleared.
enum LoginsKnown {
    static let FIELD = "logins_known"

    static func of(_ info: JSON) -> [String] { (info[FIELD]?.arrayValue ?? []).compactMap { $0.stringValue } }

    static func adding(_ more: [String], to info: JSON) -> JSON {
        let known = of(info)
        var all = known
        for name in more where !all.contains(name) { all.append(name) }
        return all.count == known.count ? info : info.with((FIELD, .array(all.map { .string($0) })))
    }
}

/// An unlocked account: its keys in memory, its files on disk (accounts.Account).
public final class Account {
    public let store: AccountStore
    public let username: String
    /// The user's changes and a sync that runs beside them (6.0.1) take turns: whoever reads something of this account
    /// in order to change it, in memory or on disk, holds this meanwhile. Only ever for a moment: never while the
    /// server is asked, the user is, or the main thread is waited for. Two objects of one account (one is left from
    /// before a lock, a sync still at work with it) share the turn, and see what the other one wrote.
    private let turn: NSRecursiveLock
    /// account.json was written so often when `held` was read or written.
    private var seen: Int

    private func takeTurn() {
        turn.lock()
        let now = store.timesWritten(username)
        if now == seen { return }
        seen = now
        if namesDamaged || store.readOnly { return }
        guard let stored = try? store.readAnyInfo(username), let there = try? SealedInfo.open(stored, namesKey, username) else { return }
        held = there
        vaultKeys = [:]
    }

    @discardableResult
    func locked<T>(_ work: () throws -> T) rethrows -> T {
        takeTurn()
        defer { turn.unlock() }
        return try work()
    }

    /// Everything account.json says, in the clear. It is sealed whenever it is written (SealedInfo).
    public private(set) var info: JSON {
        get { locked { held } }
        set { locked { held = newValue } }
    }
    private var held: JSON
    /// What this phone kept about vaults and contacts does not open: the
    /// account shows its Personal vault only, syncs and shares nothing and
    /// writes nothing over it, until `forgetNames`.
    public private(set) var namesDamaged: Bool
    private let namesKey: Data
    public let keyset: Keyset
    private let secret: Data
    /// What logs this account in to its server; only ever in memory.
    public var loginKey: Data?
    /// ... and what signs that login (6.0): kept exactly like it.
    public var loginSeed: Data?
    private var vaultKeys: [String: Data] = [:]
    let tooNew = TooNew()
    public var serverVersion: String? {
        get { locked { version } }
        set { locked { version = newValue } }
    }
    private var version: String? = nil
    /// This unlock put the stored Secret Key under the device key too (5.1.7): the app says so once.
    public internal(set) var secretKeyUpgraded = false
    private let folder: URL
    private let personalKey: Data

    init(_ store: AccountStore, _ username: String, _ info: JSON, _ keyset: Keyset, _ secret: Data, _ loginKey: Data?,
         _ loginSeed: Data?, namesDamaged: Bool = false, written: Int? = nil) throws {
        self.namesDamaged = namesDamaged
        namesKey = try SealedInfo.key(keyset)
        self.store = store
        self.username = username
        turn = try store.turn(username)
        seen = written ?? store.timesWritten(username)
        held = info
        self.keyset = keyset
        self.secret = secret
        self.loginKey = loginKey
        self.loginSeed = loginSeed
        folder = try store.accountDir(username).appendingPathComponent(AccountStore.VAULTS_DIR)
        personalKey = try AccountCrypto.unb64(keyset["personal_vault_key"], "vault key")
    }

    public var personalId: String { info.text("personal_vault")! }

    public var fingerprint: String {
        get throws { try AccountCrypto.ownFingerprint(keyset) }
    }
    public var signingKey: String { get throws { AccountCrypto.b64(try AccountCrypto.signingKeyOf(keyset)) } }
    public var secretKeyText: String { AccountCrypto.formatSecretKey(secret) }

    private func writeInfo(_ fresh: JSON) throws {
        takeTurn(); defer { turn.unlock() }
        try requireNames()
        info = try store.writeSettings(username, fresh, namesKey)
        seen = store.timesWritten(username)
    }

    /// NamesDamaged unless the vaults and contacts are known: before anything that trusts or changes them.
    public func requireNames() throws {
        if namesDamaged { throw NamesDamaged(username: username) }
    }

    /// The user's decision after NamesDamaged: start the lists again, as on a
    /// new phone. A sync brings back the vaults that are on the server; a
    /// vault on this phone only is lost, and every contact is new again (its
    /// fingerprint not compared). The part that does not open is kept in the
    /// file, unread: the keys of such a vault are in it.
    public func forgetNames() throws {
        takeTurn(); defer { turn.unlock() }
        if !namesDamaged || store.readOnly { return }
        // Which servers know its login was in there too: the one it is on is taken for known, so that a server which
        // asks for the login again is put to the user.
        let known = LoginsKnown.adding((server?.text("url")).map { [Servers.name($0)] } ?? [], to: info)
        info = try store.writeSettings(username, known.with(("fingerprints_seen", .emptyObject), ("vaults", .emptyObject)),
                                       namesKey)
        seen = store.timesWritten(username)
        namesDamaged = false
    }

    /// Settings that are this device's own (sync on unlock and the like).
    public func setInfo(_ key: String, _ value: JSON) throws { try locked { try writeInfo(info.with((key, value))) } }

    // -- other people ------------------------------------------------------
    /// Another account's keys. The post-quantum keys are kept only once their
    /// signatures checked out (AccountSync.lookupContact); nil if none.
    public struct Contact {
        public let publicKey: Data
        public let signingKey: Data
        public let verified: Bool
        public let mlkemPublic: Data?
        public let mldsaPublic: Data?
    }

    /// `name` as this device has it among its contacts. A server knows a name in any letter case; so do the contacts
    /// here, or "BOB" would be a stranger beside a known "bob".
    private func spelling(_ name: String) -> String {
        guard let seen = info.obj("fingerprints_seen"), !seen.has(name) else { return name }
        return seen.keys.first { $0.lowercased() == name.lowercased() } ?? name
    }

    /// The keys this device has seen for another account, or nil.
    public func contact(_ name: String) -> Contact? {
        guard let found = info.obj("fingerprints_seen")?.obj(spelling(name)),
              let pub = try? AccountCrypto.unb64(found.text("public_key"), "key"),
              let sig = try? AccountCrypto.unb64(found.text("signing_key"), "key") else { return nil }
        func pq(_ key: String) -> Data? {
            guard let text = found.text(key), !text.isEmpty else { return nil }
            return try? AccountCrypto.unb64(text, "key")
        }
        return Contact(publicKey: pub, signingKey: sig, verified: found.flag("verified"),
                       mlkemPublic: pq("mlkem_public"), mldsaPublic: pq("mldsa_public"))
    }

    /// Keep an account's keys, so a later change of them is noticed. The post-quantum keys only when checked (both or none).
    public func rememberContact(_ name: String, _ publicKey: Data, _ signingKey: Data, _ verified: Bool,
                                mlkemPublic: Data? = nil, mldsaPublic: Data? = nil) throws {
        takeTurn(); defer { turn.unlock() }
        var fields: [(String, JSON)] = [
            ("public_key", .string(AccountCrypto.b64(publicKey))), ("signing_key", .string(AccountCrypto.b64(signingKey))),
            ("verified", .bool(verified)), ("seen_at", .string(Disk.utcNow())),
        ]
        if let mlkemPublic, let mldsaPublic {
            fields.append(("mlkem_public", .string(AccountCrypto.b64(mlkemPublic))))
            fields.append(("mldsa_public", .string(AccountCrypto.b64(mldsaPublic))))
        }
        let seen = (info.obj("fingerprints_seen") ?? .emptyObject).with((spelling(name), .object(fields)))
        try writeInfo(info.with(("fingerprints_seen", seen)))
    }

    // Who may get a vault's key: the members this user gave access to, or
    // confirmed, on this device. A list per vault, name -> fingerprint, in the
    // vault's record (sealed). Never filled from what a server says.
    public func confirmedMembers(_ vaultId: String) -> [(String, String)] {
        (vaultRecord(vaultId).obj("confirmed_members")?.objectValue ?? []).compactMap { pair in
            pair.1.stringValue.map { (pair.0, $0) }
        }
    }

    private func writeConfirmed(_ vaultId: String, _ list: [(String, String)]) throws {
        try markVault(vaultId, ("confirmed_members", .object(list.map { ($0.0, .string($0.1)) })))
    }

    /// The user saw this fingerprint and wants them in this vault.
    func confirmMember(_ vaultId: String, _ name: String, _ fingerprint: String) throws {
        takeTurn(); defer { turn.unlock() }
        try writeConfirmed(vaultId, confirmedMembers(vaultId).filter { $0.0.lowercased() != name.lowercased() }
                           + [(name, fingerprint)])
    }

    /// Whoever is not in `names` is no member any more: should they come back, the user is asked again.
    func keepConfirmed(_ vaultId: String, _ names: [String]) throws {
        takeTurn(); defer { turn.unlock() }
        let names = Set(names.map { $0.lowercased() })
        let before = confirmedMembers(vaultId)
        let kept = before.filter { names.contains($0.0.lowercased()) }
        if kept.count != before.count { try writeConfirmed(vaultId, kept) }
    }

    /// Is this member confirmed for this vault, with the keys this device has for them now?
    public func memberConfirmed(_ vaultId: String, _ name: String) -> Bool {
        guard let seen = contact(name),
              let told = confirmedMembers(vaultId).first(where: { $0.0.lowercased() == name.lowercased() })?.1 else { return false }
        return told == AccountCrypto.accountFingerprint(publicKey: seen.publicKey, signingKey: seen.signingKey,
                                                        mlkemPublic: seen.mlkemPublic, mldsaPublic: seen.mldsaPublic)
    }

    public func signingKeyFor(_ name: String) -> Data? {
        name == username ? try? AccountCrypto.signingKeyOf(keyset) : contact(name)?.signingKey
    }

    /// The ML-DSA-65 key to check `name`'s post-quantum seals with
    /// (Changelog.pqChecked), or nil: this account's own (iOS 26 on), or a
    /// contact's that was stored once its signatures checked out.
    public func mldsaKeyFor(_ name: String) -> Data? {
        name == username ? try? AccountCrypto.mldsaPublicOf(keyset) : contact(name)?.mldsaPublic
    }

    // -- post-quantum protection (DESIGN-PQC.md §14: always on from 5.0) ------
    /// Always on from SecretSpace 5.0: the 0.2 - 0.4 Settings switch is gone.
    /// An account file that still says `pq_on: false` reads the same; the
    /// field is left as it is and no longer means anything.
    public var pqEnabled: Bool { true }

    /// Has the account's server got its post-quantum keys (seen in /v2/me)?
    /// (Whether the own vault keys must carry their post-quantum signature
    /// goes by `pqKeysSeen`, which never goes back.)
    public var pqPublished: Bool { info.flag("pq_published") }

    public func setPqPublished(_ published: Bool) throws {
        takeTurn(); defer { turn.unlock() }
        if pqPublished != published || (published && !pqKeysSeen) {
            var fresh = info.with(("pq_published", .bool(published)))
            if published { fresh = fresh.with(("pq_keys_seen", .bool(true))) }
            try writeInfo(fresh)
        }
    }

    /// Has this device ever seen the account's PQ keys on its server? It stays
    /// so (only another server forgets it), so a server that later hides or
    /// swaps the keys cannot reopen the back-fill window in which the
    /// account's own vault keys are taken on Ed25519 alone (AccountSync.checkKey).
    public var pqKeysSeen: Bool { info.flag("pq_keys_seen") }

    /// Does this account wrap, sign and seal post-quantum? Always from 5.0
    /// where this iPhone has ML-KEM / ML-DSA (iOS 26 or newer): the keys are
    /// derived from the keyset, so they need nothing published to be used
    /// (they are published at the next sync). Before iOS 26 never (owner
    /// decision I: the vaults that need it are skipped at sync).
    public var pqReady: Bool { AccountCrypto.pqAvailable }

    /// A vault key wrapped to this account's own keys: hybrid when `pq`
    /// (default: `pqReady`, and only in the current format), else classic in `fmt`.
    public func wrapForSelf(_ key: Data, _ vaultId: Data, pq: Bool? = nil, fmt: Format = AccountCrypto.NOW) throws -> String {
        if (pq ?? pqReady) && fmt == AccountCrypto.NOW {
            return try AccountCrypto.wrapKeyPq(recipientPublic: try AccountCrypto.publicKeyOf(keyset),
                                               recipientMlkemPublic: try AccountCrypto.mlkemPublicOf(keyset),
                                               vaultKey: key, vaultId: vaultId, member: username)
        }
        return try AccountCrypto.wrapKey(recipientPublic: try AccountCrypto.publicKeyOf(keyset), vaultKey: key,
                                         vaultId: vaultId, member: username, fmt: fmt)
    }

    // -- its vaults --------------------------------------------------------
    /// An id written another way ("AB...") would name another vault's files, the personal vault's too: left out.
    private func extra() -> JSON {
        .object((info.obj("vaults")?.objectValue ?? []).filter { AccountStore.validVaultId($0.0) && $0.0 != personalId })
    }

    /// The personal vault first, then the others by name.
    public func vaultIds() -> [String] {
        let extra = extra()
        let others = Py.sorted(extra.keys) { a, b in
            Py.cmp([(extra[a]?.text("name") ?? "").lowercased(), a], [(extra[b]?.text("name") ?? "").lowercased(), b]) < 0
        }
        return [personalId] + others
    }

    public func vaultRecord(_ vaultId: String) -> JSON { extra().obj(vaultId) ?? .emptyObject }

    /// The id the account's server keeps this vault under, or "" when the
    /// vault is not on a server: an account with no server, a vault the next
    /// sync has yet to put there, or one gone from it. The personal vault is
    /// on the server as soon as the account is (Account.server_vault_id).
    public func serverVaultId(_ vaultId: String?) -> String {
        guard server != nil, let vaultId, !vaultId.isEmpty else { return "" }
        if vaultId == personalId { return vaultId }
        let record = vaultRecord(vaultId)
        return record.flag("on_server") && !record.flag("gone_from_server") ? vaultId : ""
    }

    public func vaultRole(_ vaultId: String?) -> String {
        guard let vaultId, vaultId != personalId else { return AccountStore.ROLE_OWNER }
        if let role = vaultRecord(vaultId).text("role"), AccountStore.ROLES.contains(role) { return role }
        return AccountStore.ROLE_OWNER
    }

    /// Did this account make this vault, or was it ever its owner? Such a vault is never deleted because of what a
    /// server says.
    public func wasOwner(_ vaultId: String) -> Bool {
        vaultRole(vaultId) == AccountStore.ROLE_OWNER || vaultRecord(vaultId).flag("was_owner")
    }

    // -- the keys a vault has had --------------------------------------------
    // info["vault_keys_seen"]: vault id -> {"generation": the key generation
    // last held, "keys": every key held, as AccountCrypto.vaultKeyId, the
    // newest last}. It stays when the vault goes, so that a server cannot take
    // a vault away and bring it back under a key a removed member has.
    private func keysSeen(_ vaultId: String) -> (generation: Int, keys: [String]) {
        let found = info.obj("vault_keys_seen")?.obj(vaultId)
        var generation = found?.int("generation") ?? 0
        var keys = (found?["keys"]?.arrayValue ?? []).compactMap { $0.stringValue }
        // The key held now counts, also one from before this list was kept or one that an older version took meanwhile.
        if extra().has(vaultId), let file = try? vaultFile(vaultId) {
            let held = AccountCrypto.vaultKeyId(vaultId, file.vaultKey)
            if !keys.contains(held) { keys.append(held) }
            if held == keys.last { generation = file.generation }
        }
        return (generation, keys)
    }

    /// Is `key` one this vault had before? By its place in the list, and by
    /// its generation: a lower one is only taken with the very key that was
    /// last held (a vault put on a server again starts at 0 with it).
    func keyIsOld(_ vaultId: String, _ key: Data, _ generation: Int) -> Bool {
        let seen = keysSeen(vaultId)
        let offered = AccountCrypto.vaultKeyId(vaultId, key)
        if seen.keys.dropLast().contains(offered) { return true }
        return !seen.keys.isEmpty && offered != seen.keys.last && generation < seen.generation
    }

    private static func seenRecord(_ generation: Int, _ keys: [String]) -> JSON {
        .object([("generation", .int(Int64(generation))), ("keys", .array(keys.map { .string($0) }))])
    }

    /// info["vault_keys_seen"] with what is held of this vault now, and with `key` as its newest.
    private func withKeySeen(_ vaultId: String, _ key: Data? = nil, _ generation: Int = 0) -> JSON {
        var seen = keysSeen(vaultId)
        if let key {
            let offered = AccountCrypto.vaultKeyId(vaultId, key)
            if !seen.keys.contains(offered) { seen.keys.append(offered) }
            seen.generation = generation
        }
        return (info.obj("vault_keys_seen") ?? .emptyObject).with((vaultId, Self.seenRecord(seen.generation, seen.keys)))
    }

    public func needsNewerApp(_ vaultId: String?) -> Bool { tooNew[vaultId ?? personalId] != nil }
    public func canWrite(_ vaultId: String?) -> Bool {
        vaultRole(vaultId) != AccountStore.ROLE_READER && !needsNewerApp(vaultId)
    }

    public func vaultFormat(_ vaultId: String?) -> Format {
        guard let vaultId, vaultId != personalId, let wrapped = vaultRecord(vaultId).text("wrapped_key") else {
            return AccountCrypto.NOW
        }
        return (try? AccountCrypto.wrapFormat(wrapped)) ?? AccountCrypto.NOW
    }

    public func isShared(_ vaultId: String) -> Bool {
        (vaultRecord(vaultId).int("members") ?? 1) > 1 || vaultRole(vaultId) != AccountStore.ROLE_OWNER
    }

    public func vaultFile(_ vaultId: String? = nil) throws -> VaultFile {
        takeTurn(); defer { turn.unlock() }
        guard let vaultId, vaultId != personalId else {
            return VaultFile(folder, try personalId.fromHex(), personalKey, AccountStore.PERSONAL_NAME, true, tooNew: tooNew)
        }
        guard let record = extra().obj(vaultId) else { throw NotFoundError("This account has no vault \(vaultId).") }
        let key: Data
        if let k = vaultKeys[vaultId] {
            key = k
        } else {
            key = try AccountCrypto.unwrapKey(keyset, wrapped: record.text("wrapped_key") ?? "", vaultId: try vaultId.fromHex(),
                                              member: username)
            vaultKeys[vaultId] = key
        }
        return VaultFile(folder, try vaultId.fromHex(), key, record.text("name") ?? "", false,
                         generation: record.int("key_generation") ?? 0, role: vaultRole(vaultId),
                         fmt: vaultFormat(vaultId), tooNew: tooNew)
    }

    private func nameTaken(_ name: String, except exceptId: String? = nil) -> Bool {
        let wanted = name.lowercased()
        if wanted == AccountStore.PERSONAL_NAME.lowercased() { return true }
        let extra = extra()
        return extra.keys.contains { id in id != exceptId && extra[id]?.text("name")?.lowercased() == wanted }
    }

    private func writeVaults(_ extra: JSON, _ keysSeen: JSON? = nil) throws {
        var fresh = info.with(("vaults", extra))
        if let keysSeen { fresh = fresh.with(("vault_keys_seen", keysSeen)) }
        try writeInfo(fresh)
    }

    /// The record of a vault made here.
    private func ownRecord(_ name: String, _ wrapped: String) -> JSON {
        .object([("name", .string(name)), ("wrapped_key", .string(wrapped)), ("created_at", .string(Disk.utcNow())),
                 ("on_server", .bool(false)), ("key_signer", .string(username)), ("was_owner", .bool(true))])
    }

    /// A further vault, empty, made on this device; its key wrapped to this account.
    @discardableResult
    public func createVault(_ name: String) throws -> VaultFile {
        takeTurn(); defer { turn.unlock() }
        try requireNames()
        let clean = try AccountStore.cleanVaultName(name)
        if nameTaken(clean) { throw ValueError("There is already a vault called \u{201C}\(clean)\u{201D}.") }
        let id = AccountCrypto.newVaultId()
        let key = AccountCrypto.newVaultKey()
        let wrapped = try wrapForSelf(key, id)
        let made = VaultFile(folder, id, key, clean, false)
        try made.save(Entries.emptyVault())
        try writeVaults(extra().with((made.hex, ownRecord(clean, wrapped))), withKeySeen(made.hex, key))
        vaultKeys[made.hex] = key
        return made
    }

    /// This phone's copy of a vault as a new vault: a new id, a new key, the
    /// same name and entries. For a vault whose id the server has for another
    /// one. Its entries get new ids too (the other vault may have the same),
    /// and the change log stays behind: its lines are signed for the old vault.
    func renewVault(_ vaultId: String) throws -> VaultFile {
        takeTurn(); defer { turn.unlock() }
        try requireNames()
        if !extra().has(vaultId) { throw ValueError("That vault cannot be put on the server again.") }
        let old = try vaultFile(vaultId)
        let data = try old.load().copy()
        for key in ["changes", "change_seals"] { data.remove(key) }
        data["accounts"] = PyList(Entries.accountsOf(data).map { entry -> Any? in
            let copy = entry.copy()
            copy["id"] = Entries.newId()
            copy.remove(Entries.MOVED_KEY)
            return copy
        })
        let id = AccountCrypto.newVaultId()
        let key = AccountCrypto.newVaultKey()
        let made = VaultFile(folder, id, key, old.name, false)
        try made.save(data)
        try writeVaults(extra().without(vaultId).with((made.hex, ownRecord(old.name, try wrapForSelf(key, id)))),
                        withKeySeen(made.hex, key))
        vaultKeys[made.hex] = key
        vaultKeys[vaultId] = nil
        old.removeFiles()
        return made
    }

    /// A vault the server holds for this account that this device does not
    /// have yet. Its key must open with this account's and its name with the
    /// vault's key, or nothing is written. OldKey for a key the vault had before.
    @discardableResult
    public func adoptVault(_ vaultId: String, _ wrappedKey: String, _ sealedName: String,
                           role: String = AccountStore.ROLE_OWNER, keyGeneration: Int = 0, members: Int = 1) throws -> VaultFile {
        takeTurn(); defer { turn.unlock() }
        if !AccountStore.validVaultId(vaultId) || vaultIds().contains(vaultId) {
            throw ValueError("its id is not one for a new vault")
        }
        let raw = try vaultId.fromHex()
        let key = try AccountCrypto.unwrapKey(keyset, wrapped: wrappedKey, vaultId: raw, member: username)
        if keyIsOld(vaultId, key, keyGeneration) { throw OldKey("it is an old key of that vault") }
        let base = try AccountStore.cleanVaultName(try AccountCrypto.openVaultName(vaultKey: key, vaultId: raw, sealed: sealedName))
        var name = base
        var n = 2
        while nameTaken(name, except: vaultId) { name = "\(base) (\(n))"; n += 1 }
        try writeVaults(extra().with((vaultId, .object([
            ("name", .string(name)), ("wrapped_key", .string(wrappedKey)), ("created_at", .string(Disk.utcNow())),
            ("on_server", .bool(true)),
            ("role", .string(AccountStore.ROLES.contains(role) ? role : AccountStore.ROLE_OWNER)),
            ("was_owner", .bool(role != AccountStore.ROLE_EDITOR && role != AccountStore.ROLE_READER)),
            ("key_generation", .int(Int64(keyGeneration))), ("members", .int(Int64(max(1, members)))),
        ]))), withKeySeen(vaultId, key, keyGeneration))
        vaultKeys[vaultId] = key
        return try vaultFile(vaultId)
    }

    /// The vault has a new key: take it, and put this device's copy under it. OldKey, and nothing changed, for a key
    /// the vault had before.
    public func rekeyVault(_ vaultId: String, _ wrappedKey: String, _ generation: Int) throws {
        takeTurn(); defer { turn.unlock() }
        if vaultId == personalId || !extra().has(vaultId) { throw ValueError("That vault has no key to change.") }
        let newKey = try AccountCrypto.unwrapKey(keyset, wrapped: wrappedKey, vaultId: try vaultId.fromHex(), member: username)
        if keyIsOld(vaultId, newKey, generation) { throw OldKey("it is an old key of that vault") }
        let old = try vaultFile(vaultId)
        let data = old.hasFile ? try? old.load() : nil
        let base = old.loadBase()
        // The copy under the new key is there before the key changes: cut off at any point (iOS ends an app in the
        // background without a word), the vault still opens, with what was not synced yet.
        if let data {
            let ahead = VaultFile(folder, old.id, newKey, old.name, false, generation: generation, role: old.role, fmt: old.fmt)
            try Disk.writeText(ahead.rekeyPath, try ahead.encrypt(data))
        }
        // What each member's copy of the old key was is no longer known.
        try writeVaults(extra().with((vaultId, vaultRecord(vaultId).with(
            ("wrapped_key", .string(wrappedKey)), ("key_generation", .int(Int64(generation)))).without("wrap_kinds"))),
                        withKeySeen(vaultId, newKey, generation))
        vaultKeys[vaultId] = newKey
        let new = try vaultFile(vaultId)
        if let data { try new.save(data) } else { old.removeFiles() }
        new.backupPath.delete()
        new.rekeyPath.delete()
        new.basePath.delete()
        let origin = base?.remove(Disk.BASE_ORIGIN_KEY) as? Obj
        if let base, let origin, !origin.isEmpty { try new.saveBase(base, origin) }
    }

    /// `pending` marks a name the server has not been told yet.
    public func renameVault(_ vaultId: String, _ name: String, pending: Bool = true) throws {
        takeTurn(); defer { turn.unlock() }
        let clean = try AccountStore.cleanVaultName(name)
        if vaultId == personalId || !extra().has(vaultId) { throw ValueError("That vault cannot be renamed.") }
        if nameTaken(clean, except: vaultId) { throw ValueError("There is already a vault called \u{201C}\(clean)\u{201D}.") }
        let record = vaultRecord(vaultId)
        try writeVaults(extra().with((vaultId, record.with(("name", .string(clean)),
                                                           ("rename_pending", .bool(pending && record.flag("on_server")))))))
    }

    /// The server was told `name`: nothing waits any more, unless the user renamed the vault once more meanwhile.
    func renameTold(_ vaultId: String, _ name: String) throws {
        try locked {
            if vaultRecord(vaultId).text("name") == name { try markVault(vaultId, ("rename_pending", .bool(false))) }
        }
    }

    /// The server's name for a vault called `from` here, unless the user gave it another one meanwhile.
    func takeName(_ vaultId: String, _ name: String, from: String) throws -> Bool {
        try locked {
            let record = vaultRecord(vaultId)
            if record.flag("rename_pending") || record.text("name") != from { return false }
            try renameVault(vaultId, name, pending: false)
            return true
        }
    }

    /// Set flags of a vault's record. An owner's vault stays marked `was_owner` whatever the role becomes.
    public func markVault(_ vaultId: String, _ flags: (String, JSON)...) throws {
        takeTurn(); defer { turn.unlock() }
        if !extra().has(vaultId) { return }
        var record = vaultRecord(vaultId)
        if wasOwner(vaultId) || flags.contains(where: { $0.0 == "role" && $0.1.stringValue == AccountStore.ROLE_OWNER }) {
            record = record.with(("was_owner", .bool(true)))
        }
        try writeVaults(extra().with((vaultId, record.with(flags))))
    }

    public func deleteVault(_ vaultId: String) throws {
        takeTurn(); defer { turn.unlock() }
        if vaultId == personalId || !extra().has(vaultId) { throw ValueError("That vault cannot be deleted.") }
        let target = try vaultFile(vaultId)
        try writeVaults(extra().without(vaultId), withKeySeen(vaultId))      // the keys it had stay known: keyIsOld
        vaultKeys[vaultId] = nil
        if !store.readOnly { target.removeFiles() }
    }

    // -- the personal vault --------------------------------------------------
    public func loadVault() throws -> Obj { try vaultFile().load() }
    public func saveVault(_ data: Obj) throws { try vaultFile().save(data) }
    public var hasVaultFile: Bool { (try? vaultFile())?.hasFile ?? false }

    // -- the server ----------------------------------------------------------
    /// {"url", "ca_file"} of the server this account syncs with, or nil.
    public var server: JSON? {
        guard let s = info.obj("server"), let url = s.text("url"), !url.isEmpty else { return nil }
        return s
    }

    /// Has this account logged in with a signature to the server at `url` from this phone (LoginsKnown)?
    func loginKnown(_ url: String) -> Bool { LoginsKnown.of(info).contains(Servers.name(url)) }

    /// This server has the login's public key. Never forgotten, also when the
    /// account leaves the server and comes back. (While the names are damaged
    /// nothing is written; `forgetNames` sees to it.)
    func noteLoginKnown(_ url: String) throws {
        try locked {
            if !namesDamaged && !loginKnown(url) { try writeInfo(LoginsKnown.adding([Servers.name(url)], to: info)) }
        }
    }

    /// Remember the server (nil forgets it); account.json only (the PC's
    /// Account.set_server). The same server at a changed address keeps what
    /// this device knows about its vaults there; another server, or none,
    /// makes them this device's own again, to go on whichever comes next.
    public func setServer(_ url: String?, caFile: String = "") throws {
        takeTurn(); defer { turn.unlock() }
        let before = server?.text("url")
        var trimmed = Substring(url ?? "")
        while trimmed.hasSuffix("/") { trimmed = trimmed.dropLast() }
        let after: String? = trimmed.isEmpty ? nil : String(trimmed)
        var fresh = info.with(("server", after.map { .object([("url", .string($0)), ("ca_file", .string(caFile))]) } ?? .null))
        if after != before && !Servers.same(after, before) {
            let serverOnly: Set<String> = ["on_server", "gone_from_server", "rename_pending", "role", "key_generation", "members",
                                           "wrap_kinds", "id_taken", "confirmed_members", "check_members"]
            // (The same name there is another person's account, so nobody is confirmed as a member. The keys the
            // vaults had stay known; the generations were that server's.)
            let extra = extra()
            let known = info.obj("vault_keys_seen")?.keys ?? []
            fresh = fresh.with(("vault_keys_seen", .object((known + extra.keys.filter { !known.contains($0) }).map { id in
                (id, Self.seenRecord(0, keysSeen(id).keys))
            })))
            fresh = fresh.with(("vaults", .object(extra.keys.map { id in
                (id, .object((extra[id]?.objectValue ?? []).filter { !serverOnly.contains($0.0) }))
            }))).without("pq_published").without("pq_keys_seen")     // that server had the PQ keys
        }
        try writeInfo(fresh)
    }

    /// The same keyset under a new password; the vault files are not touched.
    /// `beforeWrite(sealedKeyset, loginKey, loginSeed)` runs first (AccountSync tells
    /// the server there): if it throws, nothing changes here either.
    public func changePassword(_ newPassword: String, beforeWrite: ((String, Data, Data) throws -> Void)? = nil) throws {
        try store.requireWritable()
        let (sealed, login, seed) = try AccountCrypto.resealWithNewPassword(username: username, keyset: keyset,
                                                                            newPassword: newPassword, secretKey: secret)
        try beforeWrite?(sealed, login, seed)
        let record = try store.secrets.protect(secret, username: username, password: newPassword)
        try Disk.writeText(try store.path(username, AccountStore.KEYSET_FILE), sealed)
        try store.writeSecretRecord(username, record)    // only the record: the names stay as they are, damaged ones too
        locked { info = info.with(("secret_key", record)) }
        loginKey = login
        loginSeed = seed
    }

    public func checkPassword(_ password: String) -> Bool {
        guard let sealed = try? Disk.readText(try store.path(username, AccountStore.KEYSET_FILE)) else { return false }
        return (try? AccountCrypto.unlockAccount(username: username, masterPassword: password, secretKey: secret,
                                                 sealedKeyset: sealed)) != nil
    }

    /// A new recovery copy made on this phone (a new phrase); the old copy is replaced, not kept.
    public func setRecovery(_ sealedRecovery: String) throws {
        takeTurn(); defer { turn.unlock() }
        try store.requireWritable()
        let kept = try store.replaceRecovery(username, info, sealedRecovery,
                                             try AccountCrypto.signRecovery(keyset, username, sealedRecovery))
        if !namesDamaged { try writeInfo(kept) }
    }

    /// The recovery copy the server has, as far as it can be believed (AccountStore.receiveRecovery).
    func takeRecovery(_ sealedRecovery: String?, _ signature: String?) throws {
        takeTurn(); defer { turn.unlock() }
        try store.requireWritable()
        let kept = try store.receiveRecovery(username, keyset, info, sealedRecovery, signature)
        if kept.dumps() != info.dumps() { try writeInfo(kept) }
    }

    /// The sealed keyset and recovery copy, as stored, and the account's signature on the copy ("" when this phone
    /// cannot vouch for it).
    public func sealedFiles() throws -> [String: String] {
        let recovery = store.readOptional(username, AccountStore.RECOVERY_FILE)
        let signature = info.text("recovery_sig") ?? ""
        return ["keyset": try Disk.readText(try store.path(username, AccountStore.KEYSET_FILE)), "recovery": recovery,
                "recovery_sig": AccountCrypto.recoverySigned(keyset, username, recovery, signature) ? signature : ""]
    }
}

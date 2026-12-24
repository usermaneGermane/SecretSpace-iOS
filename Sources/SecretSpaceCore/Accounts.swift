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

/// The accounts on this device, in the PC's folder layout (accounts.py):
///
///     <home>/accounts/<username>/account.json, keyset.ssk, recovery.ssk,
///                               vaults/<id>.ssv (+ .bak, + .base)
///
/// One made on a PC opens here, Secret Key storage permitting. One written
/// here is format 3 since 5.1.8: the names of vaults and contacts in its
/// account.json are sealed (SealedInfo), as the PC does from 5.3.7 on.
public final class AccountStore {
    public static let ACCOUNTS_DIR = "accounts"
    public static let ACCOUNT_FILE = "account.json"
    public static let KEYSET_FILE = "keyset.ssk"
    public static let RECOVERY_FILE = "recovery.ssk"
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
    /// put its old one back. Returns what was written.
    func writeSettings(_ username: String, _ info: JSON, _ key: Data) throws -> JSON {
        if readOnly { return info }
        return try Self.locked {
            var fresh = info
            if let stored = (try? readAnyInfo(username))?["secret_key"] { fresh = info.with(("secret_key", stored)) }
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
    private func opened(_ username: String, _ stored: JSON, _ keyset: Keyset, _ secret: Data, _ loginKey: Data) throws -> Account {
        do {
            let info = try SealedInfo.open(stored, try SealedInfo.key(keyset), username)
            return try Account(self, username, info, keyset, secret, loginKey)
        } catch is NamesDamaged {
            return try Account(self, username, SealedInfo.withoutSealed(stored), keyset, secret, loginKey, namesDamaged: true)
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
        let account = try self.opened(username, better ?? info, opened.keyset, secret, opened.loginKey)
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

    /// Write what a server holds for an account onto this device (`me` is
    /// the server's /v2/me, its keyset already opened by the caller). An
    /// account already here keeps its vault files; one with the same name and
    /// another personal vault is someone else's and is left alone. If its names
    /// are damaged they stay so (Account.namesDamaged): signing in again is not
    /// how the known contacts are forgotten.
    public func adoptFromServer(_ username: String, _ me: JSON, _ keyset: Keyset, _ secret: Data, _ loginKey: Data,
                                _ password: String, _ server: JSON) throws -> Account {
        try requireWritable()
        guard let vaultId = me.text("personal_vault") else { throw StateError("The server named no personal vault.") }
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
                try Disk.writeText(folder.appendingPathComponent(Self.RECOVERY_FILE), me.text("recovery") ?? "")
                try writeStored(username, stored)
                return try opened(username, stored, keyset, secret, loginKey)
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
        try Disk.writeText(folder.appendingPathComponent(Self.RECOVERY_FILE), me.text("recovery") ?? "")
        try writeInfo(username, info, key)                  // last: it makes it an account
        return try Account(self, username, info, keyset, secret, loginKey)
    }

    /// The recovery copy on this phone (an account in the format of SecretSpace 3 is not opened here).
    public func readRecoveryCopy(_ username: String) throws -> String {
        if try readAnyInfo(username).int("format") == Self.OLD_ACCOUNT_FORMAT { throw NeedsConversion(username: username) }
        return try Disk.readText(try path(username, Self.RECOVERY_FILE))
    }

    /// After a recovery of an account on this phone only: the same keys under
    /// the new password and phrase, and the new Secret Key stored for the new
    /// password. The vault files are not touched (the PC's replace_keys).
    public func replaceKeys(_ username: String, _ sealedKeyset: String, _ sealedRecovery: String, _ secret: Data,
                            _ password: String) throws {
        try requireWritable()
        let info = try readAnyInfo(username)
        if info.int("format") == Self.OLD_ACCOUNT_FORMAT { throw NeedsConversion(username: username) }
        try Disk.writeText(try path(username, Self.KEYSET_FILE), sealedKeyset)
        try Disk.writeText(try path(username, Self.RECOVERY_FILE), sealedRecovery)
        try writeSecretRecord(username, try secrets.protect(secret, username: username, password: password))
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

/// Which vaults a newer app has changed (shared by an account and its vault files).
final class TooNew {
    var map: [String: String] = [:]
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
    public var hasFile: Bool { path.exists }
    public var canWrite: Bool { role != AccountStore.ROLE_READER && tooNew.map[hex] == nil }

    private func noteLevel(_ data: Obj) {
        if Entries.tooNew(data) { tooNew.map[hex] = Entries.neededVersion(data) } else { tooNew.map[hex] = nil }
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

    /// The vault's data; falls back to .bak like the PC does.
    public func load() throws -> Obj {
        var first: Error? = nil
        for file in [path, backupPath] where file.exists {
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

    public func saveBase(_ data: Obj, _ origin: Obj) throws {
        let copy = data.copy()
        copy[Disk.BASE_ORIGIN_KEY] = origin
        try Disk.writeText(basePath, try encrypt(copy))
    }

    public func sealedName() throws -> String { try AccountCrypto.sealVaultName(vaultKey: key, vaultId: id, name: name, fmt: fmt) }
    public func openName(_ sealed: String) throws -> String { try AccountCrypto.openVaultName(vaultKey: key, vaultId: id, sealed: sealed) }
    var vaultKey: Data { key }

    public func removeFiles() {
        for f in [path, backupPath, basePath] { f.delete() }
    }
}

/// An unlocked account: its keys in memory, its files on disk (accounts.Account).
public final class Account {
    public let store: AccountStore
    public let username: String
    /// Everything account.json says, in the clear. It is sealed whenever it is written (SealedInfo).
    public private(set) var info: JSON
    /// What this phone kept about vaults and contacts does not open: the
    /// account shows its Personal vault only, syncs and shares nothing and
    /// writes nothing over it, until `forgetNames`.
    public private(set) var namesDamaged: Bool
    private let namesKey: Data
    public let keyset: Keyset
    private let secret: Data
    /// What logs this account in to its server; only ever in memory.
    public var loginKey: Data?
    private var vaultKeys: [String: Data] = [:]
    let tooNew = TooNew()
    public var serverVersion: String? = nil
    /// This unlock put the stored Secret Key under the device key too (5.1.7): the app says so once.
    public internal(set) var secretKeyUpgraded = false
    private let folder: URL
    private let personalKey: Data

    init(_ store: AccountStore, _ username: String, _ info: JSON, _ keyset: Keyset, _ secret: Data, _ loginKey: Data?,
         namesDamaged: Bool = false) throws {
        self.namesDamaged = namesDamaged
        namesKey = try SealedInfo.key(keyset)
        self.store = store
        self.username = username
        self.info = info
        self.keyset = keyset
        self.secret = secret
        self.loginKey = loginKey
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
        try requireNames()
        info = try store.writeSettings(username, fresh, namesKey)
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
        if !namesDamaged || store.readOnly { return }
        info = try store.writeSettings(username, info.with(("fingerprints_seen", .emptyObject), ("vaults", .emptyObject)),
                                       namesKey)
        namesDamaged = false
    }

    /// Settings that are this device's own (sync on unlock and the like).
    public func setInfo(_ key: String, _ value: JSON) throws { try writeInfo(info.with((key, value))) }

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

    /// The keys this device has seen for another account, or nil.
    public func contact(_ name: String) -> Contact? {
        guard let found = info.obj("fingerprints_seen")?.obj(name),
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
        var fields: [(String, JSON)] = [
            ("public_key", .string(AccountCrypto.b64(publicKey))), ("signing_key", .string(AccountCrypto.b64(signingKey))),
            ("verified", .bool(verified)), ("seen_at", .string(Disk.utcNow())),
        ]
        if let mlkemPublic, let mldsaPublic {
            fields.append(("mlkem_public", .string(AccountCrypto.b64(mlkemPublic))))
            fields.append(("mldsa_public", .string(AccountCrypto.b64(mldsaPublic))))
        }
        let seen = (info.obj("fingerprints_seen") ?? .emptyObject).with((name, .object(fields)))
        try writeInfo(info.with(("fingerprints_seen", seen)))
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
    private func extra() -> JSON { info.obj("vaults") ?? .emptyObject }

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

    public func needsNewerApp(_ vaultId: String?) -> Bool { tooNew.map[vaultId ?? personalId] != nil }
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

    private func writeVaults(_ extra: JSON) throws { try writeInfo(info.with(("vaults", extra))) }

    /// A further vault, empty, made on this device; its key wrapped to this account.
    @discardableResult
    public func createVault(_ name: String) throws -> VaultFile {
        try requireNames()
        let clean = try AccountStore.cleanVaultName(name)
        if nameTaken(clean) { throw ValueError("There is already a vault called \u{201C}\(clean)\u{201D}.") }
        let id = AccountCrypto.newVaultId()
        let key = AccountCrypto.newVaultKey()
        let wrapped = try wrapForSelf(key, id)
        let made = VaultFile(folder, id, key, clean, false)
        try made.save(Entries.emptyVault())
        try writeVaults(extra().with((made.hex, .object([
            ("name", .string(clean)), ("wrapped_key", .string(wrapped)), ("created_at", .string(Disk.utcNow())),
            ("on_server", .bool(false)), ("key_signer", .string(username)),
        ]))))
        vaultKeys[made.hex] = key
        return made
    }

    /// A vault the server holds for this account that this device does not
    /// have yet. Its key must open with this account's and its name with the
    /// vault's key, or nothing is written.
    @discardableResult
    public func adoptVault(_ vaultId: String, _ wrappedKey: String, _ sealedName: String,
                           role: String = AccountStore.ROLE_OWNER, keyGeneration: Int = 0, members: Int = 1) throws -> VaultFile {
        let raw = try vaultId.fromHex()
        let key = try AccountCrypto.unwrapKey(keyset, wrapped: wrappedKey, vaultId: raw, member: username)
        let base = try AccountStore.cleanVaultName(try AccountCrypto.openVaultName(vaultKey: key, vaultId: raw, sealed: sealedName))
        var name = base
        var n = 2
        while nameTaken(name, except: vaultId) { name = "\(base) (\(n))"; n += 1 }
        try writeVaults(extra().with((vaultId, .object([
            ("name", .string(name)), ("wrapped_key", .string(wrappedKey)), ("created_at", .string(Disk.utcNow())),
            ("on_server", .bool(true)),
            ("role", .string(AccountStore.ROLES.contains(role) ? role : AccountStore.ROLE_OWNER)),
            ("key_generation", .int(Int64(keyGeneration))), ("members", .int(Int64(max(1, members)))),
        ]))))
        vaultKeys[vaultId] = key
        return try vaultFile(vaultId)
    }

    /// The vault has a new key: take it, and put this device's copy under it.
    public func rekeyVault(_ vaultId: String, _ wrappedKey: String, _ generation: Int) throws {
        if vaultId == personalId || !extra().has(vaultId) { throw ValueError("That vault has no key to change.") }
        let newKey = try AccountCrypto.unwrapKey(keyset, wrapped: wrappedKey, vaultId: try vaultId.fromHex(), member: username)
        let old = try vaultFile(vaultId)
        let data = old.hasFile ? try? old.load() : nil
        let base = old.loadBase()
        // What each member's copy of the old key was is no longer known.
        try writeVaults(extra().with((vaultId, vaultRecord(vaultId).with(
            ("wrapped_key", .string(wrappedKey)), ("key_generation", .int(Int64(generation)))).without("wrap_kinds"))))
        vaultKeys[vaultId] = newKey
        let new = try vaultFile(vaultId)
        if let data { try new.save(data) } else { old.removeFiles() }
        new.backupPath.delete()
        new.basePath.delete()
        let origin = base?.remove(Disk.BASE_ORIGIN_KEY) as? Obj
        if let base, let origin, !origin.isEmpty { try new.saveBase(base, origin) }
    }

    /// `pending` marks a name the server has not been told yet.
    public func renameVault(_ vaultId: String, _ name: String, pending: Bool = true) throws {
        let clean = try AccountStore.cleanVaultName(name)
        if vaultId == personalId || !extra().has(vaultId) { throw ValueError("That vault cannot be renamed.") }
        if nameTaken(clean, except: vaultId) { throw ValueError("There is already a vault called \u{201C}\(clean)\u{201D}.") }
        let record = vaultRecord(vaultId)
        try writeVaults(extra().with((vaultId, record.with(("name", .string(clean)),
                                                           ("rename_pending", .bool(pending && record.flag("on_server")))))))
    }

    public func markVault(_ vaultId: String, _ flags: (String, JSON)...) throws {
        if !extra().has(vaultId) { return }
        try writeVaults(extra().with((vaultId, vaultRecord(vaultId).with(flags))))
    }

    public func deleteVault(_ vaultId: String) throws {
        if vaultId == personalId || !extra().has(vaultId) { throw ValueError("That vault cannot be deleted.") }
        let target = try vaultFile(vaultId)
        try writeVaults(extra().without(vaultId))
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

    /// Remember the server (nil forgets it); account.json only (the PC's
    /// Account.set_server). The same server at a changed address keeps what
    /// this device knows about its vaults there; another server, or none,
    /// makes them this device's own again, to go on whichever comes next.
    public func setServer(_ url: String?, caFile: String = "") throws {
        let before = server?.text("url")
        var trimmed = Substring(url ?? "")
        while trimmed.hasSuffix("/") { trimmed = trimmed.dropLast() }
        let after: String? = trimmed.isEmpty ? nil : String(trimmed)
        var fresh = info.with(("server", after.map { .object([("url", .string($0)), ("ca_file", .string(caFile))]) } ?? .null))
        if after != before && !Servers.same(after, before) {
            let serverOnly: Set<String> = ["on_server", "gone_from_server", "rename_pending", "role", "key_generation", "members",
                                           "wrap_kinds"]
            let extra = extra()
            fresh = fresh.with(("vaults", .object(extra.keys.map { id in
                (id, .object((extra[id]?.objectValue ?? []).filter { !serverOnly.contains($0.0) }))
            }))).without("pq_published").without("pq_keys_seen")     // that server had the PQ keys
        }
        try writeInfo(fresh)
    }

    /// The same keyset under a new password; the vault files are not touched.
    /// `beforeWrite(sealedKeyset, loginKey)` runs first (AccountSync tells
    /// the server there): if it throws, nothing changes here either.
    public func changePassword(_ newPassword: String, beforeWrite: ((String, Data) throws -> Void)? = nil) throws {
        try store.requireWritable()
        let (sealed, login) = try AccountCrypto.resealWithNewPassword(username: username, keyset: keyset,
                                                                      newPassword: newPassword, secretKey: secret)
        try beforeWrite?(sealed, login)
        let record = try store.secrets.protect(secret, username: username, password: newPassword)
        try Disk.writeText(try store.path(username, AccountStore.KEYSET_FILE), sealed)
        try store.writeSecretRecord(username, record)    // only the record: the names stay as they are, damaged ones too
        info = info.with(("secret_key", record))
        loginKey = login
    }

    public func checkPassword(_ password: String) -> Bool {
        guard let sealed = try? Disk.readText(try store.path(username, AccountStore.KEYSET_FILE)) else { return false }
        return (try? AccountCrypto.unlockAccount(username: username, masterPassword: password, secretKey: secret,
                                                 sealedKeyset: sealed)) != nil
    }

    public func setRecovery(_ sealedRecovery: String) throws {
        try store.requireWritable()
        try Disk.writeText(try store.path(username, AccountStore.RECOVERY_FILE), sealedRecovery)
    }

    public func sealedFiles() throws -> [String: String] {
        ["keyset": try Disk.readText(try store.path(username, AccountStore.KEYSET_FILE)),
         "recovery": try Disk.readText(try store.path(username, AccountStore.RECOVERY_FILE))]
    }
}

import Foundation

/// The errors of the core that say something to the user, as a class tree
/// (Kotlin's exception classes): `catch let e as SyncError` also catches a
/// LoginFailed.
open class SecretSpaceError: Error, @unchecked Sendable, LocalizedError, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// This device cannot read the stored Secret Key: ask for the Emergency Kit.
public final class SecretKeyUnavailable: SecretSpaceError, @unchecked Sendable {}

/// The phone's key store did not answer (the phone is locked, for one). The
/// key may well be there, so this is neither a lost key (SecretKeyUnavailable)
/// nor a wrong password (CryptoError): nothing is changed, and trying again
/// later can work.
public final class DeviceKeyUnreadable: SecretSpaceError, @unchecked Sendable {}

/// How this device keeps an account's Secret Key, so that unlocking needs
/// only the master password (the PC's secret_store). A record is a small
/// JSON object in account.json; `scheme` says which kind it is.
public protocol SecretStore {
    func protect(_ secret: Data, username: String, password: String) throws -> JSON

    /// The Secret Key, SecretKeyUnavailable, or CryptoError for a wrong password.
    /// DeviceKeyUnreadable when the phone's key store does not answer now.
    func unprotect(_ record: JSON?, username: String, password: String) throws -> Data

    /// A better record for a secret that `record` just gave, already proven to
    /// give the same secret back; nil when there is none to be had. Never throws:
    /// the old record goes on working.
    func upgraded(_ record: JSON?, secret: Data, username: String, password: String) -> JSON?

    /// The account was removed from this device: drop what is kept for it outside account.json.
    func forget(_ username: String)
}

extension SecretStore {
    public func upgraded(_ record: JSON?, secret: Data, username: String, password: String) -> JSON? { nil }
    public func forget(_ username: String) {}
}

/// The PC's "password" scheme, byte for byte: Argon2id of the master
/// password with its own salt, then AES-GCM bound to the account. A record
/// written here opens on the PC and the other way round. The iPhone app uses
/// DeviceSecretStore (below), which falls back to this one.
public struct PasswordSecretStore: SecretStore, Sendable {
    public static let SCHEME = "password"
    public static let RECORD_VERSION = 2

    let passes: Int, memoryKib: Int, lanes: Int

    public init(passes: Int = AccountCrypto.ARGON2_PASSES, memoryKib: Int = AccountCrypto.ARGON2_MEMORY_KIB,
                lanes: Int = AccountCrypto.ARGON2_LANES) {
        self.passes = passes
        self.memoryKib = memoryKib
        self.lanes = lanes
    }

    public init(_ passes: Int, _ memoryKib: Int, _ lanes: Int) { self.init(passes: passes, memoryKib: memoryKib, lanes: lanes) }

    public static func context(_ username: String) -> Data {
        Data("SecretSpace 4 Secret Key\u{0}".utf8) + Data(username.utf8)
    }

    fileprivate func key(_ password: String, _ salt: Data, _ passes: Int, _ memoryKib: Int, _ lanes: Int) throws -> Data {
        try AccountCrypto.checkCost(passes: passes, memoryKib: memoryKib, lanes: lanes)
        return try AccountCrypto.argon2id(AccountCrypto.nfkc(password), salt: salt, passes: passes,
                                          memoryKib: memoryKib, lanes: lanes)
    }

    public func protect(_ secret: Data, username: String, password: String) throws -> JSON {
        try seal(secret, username: username, password: password, scheme: Self.SCHEME) { $0 }
    }

    /// A record of `scheme`; `finish` makes the AES key of the stretched password.
    fileprivate func seal(_ secret: Data, username: String, password: String, scheme: String,
                          finish: (Data) -> Data) throws -> JSON {
        let ac = AccountCrypto.self
        let salt = ac.randomBytes(ac.SALT_LEN)
        let nonce = ac.randomBytes(ac.NONCE_LEN)
        let sealed = try ac.gcmSeal(key: finish(try key(password, salt, passes, memoryKib, lanes)), nonce: nonce,
                                    plain: secret, aad: Self.context(username))
        return .object([
            ("scheme", .string(scheme)), ("v", .int(Int64(Self.RECORD_VERSION))),
            ("salt", .string(ac.b64(salt))), ("nonce", .string(ac.b64(nonce))),
            ("passes", .int(Int64(passes))), ("memory_kib", .int(Int64(memoryKib))),
            ("lanes", .int(Int64(lanes))), ("sealed", .string(ac.b64(sealed))),
        ])
    }

    public func unprotect(_ record: JSON?, username: String, password: String) throws -> Data {
        guard let record, case .object = record else {
            throw SecretKeyUnavailable("This device does not hold the Secret Key yet.")
        }
        switch record.text("scheme") {
        case Self.SCHEME?: break
        case "dpapi"?: throw SecretKeyUnavailable("The Secret Key was stored by Windows.")
        default: throw SecretKeyUnavailable("The stored Secret Key is in a form this SecretSpace does not know.")
        }
        return try open(record, username: username, password: password) { $0 }
    }

    /// The secret in a record of the scheme `finish` belongs to (as in `seal`).
    fileprivate func open(_ record: JSON, username: String, password: String, finish: (Data) -> Data) throws -> Data {
        // A record without "v" was written by SecretSpace 3, which never ran here.
        if record.int("v") != Self.RECORD_VERSION { throw SecretKeyUnavailable("The stored Secret Key is damaged.") }
        let parts: [Data]
        do {
            parts = try ["salt", "nonce", "sealed"].map { try AccountCrypto.unb64(record.text($0), "Secret Key") }
        } catch is CryptoError {
            throw SecretKeyUnavailable("The stored Secret Key is damaged.")
        }
        let cost = try ["passes", "memory_kib", "lanes"].map {
            guard let n = record.int($0) else { throw SecretKeyUnavailable("The stored Secret Key is damaged.") }
            return n
        }
        guard let raw = AccountCrypto.gcmOpen(key: finish(try key(password, parts[0], cost[0], cost[1], cost[2])),
                                              nonce: parts[1], sealed: parts[2], aad: Self.context(username)) else {
            throw CryptoError("Wrong master password or Secret Key.")
        }
        if raw.count != AccountCrypto.SECRET_KEY_LEN { throw SecretKeyUnavailable("The stored Secret Key is damaged.") }
        return raw
    }
}

/// Where this phone keeps an account's device key: 32 random bytes that never
/// leave it. On an iPhone a Keychain item (KeychainDeviceKeys); a fake in the tests.
public protocol DeviceKeys {
    /// The key, or nil when there surely is none. Throws when the key store
    /// does not answer (the phone is locked, no permission): that is not "none".
    func read(_ username: String) throws -> Data?
    /// Keep a new key. Throws when one is there already; it never replaces one.
    func add(_ username: String, _ key: Data) throws
    func delete(_ username: String)
}

/// The iPhone's "device" scheme: the "password" record, but its AES key needs
/// the master password AND this phone's device key, so a copy of the app's
/// files (or a backup of the phone) is no use for guessing the password:
///
///     HKDF-SHA256(Argon2id(password) || device key, info: LABEL)
///
/// `device_key` in the record names the key (a short hash of its 32 random
/// bytes), so another key is not taken for a wrong password. When the key
/// store does not work, new records are made with the "password" scheme, and
/// records of that scheme always open. The PC and Android do not know the
/// "device" scheme: they ask for the Emergency Kit, as for any other device's.
public struct DeviceSecretStore: SecretStore {
    public static let SCHEME = "device"
    public static let KEY_LEN = 32
    static let LABEL = Data("SecretSpace 5 Secret Key, password and device key, 1".utf8)
    static let ID_LABEL = Data("SecretSpace 5 device key id, 1\u{0}".utf8)

    let keys: DeviceKeys
    let password: PasswordSecretStore
    let upgrades: Bool

    /// `upgrades`: false in the AutoFill extension, which reads accounts and leaves changing them to the app.
    public init(_ keys: DeviceKeys, password: PasswordSecretStore = PasswordSecretStore(), upgrades: Bool = true) {
        self.keys = keys
        self.password = password
        self.upgrades = upgrades
    }

    /// Names a device key without telling anything about it.
    static func keyId(_ key: Data) -> String { Data(AccountCrypto.sha256(ID_LABEL, key).prefix(8)).hex }

    static func finish(_ stretched: Data, _ deviceKey: Data) -> Data {
        AccountCrypto.hkdf(stretched + deviceKey, salt: Data(), info: LABEL)
    }

    /// The account's device key: the one kept, else a new one, used only once it
    /// reads back the same. Nil when the key store does not work. One that is
    /// there is never replaced, not even a damaged one.
    private func usableKey(_ username: String) -> Data? {
        do {
            if let kept = try keys.read(username) { return kept.count == Self.KEY_LEN ? kept : nil }
            let fresh = AccountCrypto.randomBytes(Self.KEY_LEN)
            try keys.add(username, fresh)
            return try keys.read(username) == fresh ? fresh : nil
        } catch {
            return nil
        }
    }

    private func sealed(_ secret: Data, _ username: String, _ password: String, _ key: Data) throws -> JSON {
        try self.password.seal(secret, username: username, password: password, scheme: Self.SCHEME) { Self.finish($0, key) }
            .with(("device_key", .string(Self.keyId(key))))
    }

    public func protect(_ secret: Data, username: String, password: String) throws -> JSON {
        guard let key = usableKey(username) else {
            return try self.password.protect(secret, username: username, password: password)
        }
        return try sealed(secret, username, password, key)
    }

    public func unprotect(_ record: JSON?, username: String, password: String) throws -> Data {
        guard let record, record.text("scheme") == Self.SCHEME else {
            return try self.password.unprotect(record, username: username, password: password)
        }
        let kept: Data?
        do {
            kept = try keys.read(username)
        } catch {
            throw DeviceKeyUnreadable("This iPhone's Keychain did not answer (\(messageOf(error))). Unlock the iPhone and " +
                                      "try again. Nothing was changed.")
        }
        guard let kept else { throw SecretKeyUnavailable("This iPhone no longer holds the account's device key.") }
        guard kept.count == Self.KEY_LEN, record.text("device_key") == Self.keyId(kept) else {
            throw SecretKeyUnavailable("The Secret Key was stored with another device key.")
        }
        return try self.password.open(record, username: username, password: password) { Self.finish($0, kept) }
    }

    /// From "password" to "device".
    public func upgraded(_ record: JSON?, secret: Data, username: String, password: String) -> JSON? {
        guard upgrades, record?.text("scheme") == PasswordSecretStore.SCHEME, let key = usableKey(username),
              let fresh = try? sealed(secret, username, password, key),
              let back = try? unprotect(fresh, username: username, password: password), back == secret else { return nil }
        return fresh
    }

    public func forget(_ username: String) { keys.delete(username) }
}

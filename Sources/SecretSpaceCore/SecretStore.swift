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

/// How this device keeps an account's Secret Key, so that unlocking needs
/// only the master password (the PC's secret_store). A record is a small
/// JSON object in account.json; `scheme` says which kind it is.
public protocol SecretStore {
    func protect(_ secret: Data, username: String, password: String) throws -> JSON

    /// The Secret Key, SecretKeyUnavailable, or CryptoError for a wrong password.
    func unprotect(_ record: JSON?, username: String, password: String) throws -> Data
}

/// The PC's "password" scheme, byte for byte: Argon2id of the master
/// password with its own salt, then AES-GCM bound to the account. A record
/// written here opens on the PC and the other way round. (The app will add
/// the Secure Enclave / Keychain as a scheme of its own.)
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

    private func key(_ password: String, _ salt: Data, _ passes: Int, _ memoryKib: Int, _ lanes: Int) throws -> Data {
        try AccountCrypto.checkCost(passes: passes, memoryKib: memoryKib, lanes: lanes)
        return try AccountCrypto.argon2id(AccountCrypto.nfkc(password), salt: salt, passes: passes,
                                          memoryKib: memoryKib, lanes: lanes)
    }

    public func protect(_ secret: Data, username: String, password: String) throws -> JSON {
        let ac = AccountCrypto.self
        let salt = ac.randomBytes(ac.SALT_LEN)
        let nonce = ac.randomBytes(ac.NONCE_LEN)
        let sealed = try ac.gcmSeal(key: try key(password, salt, passes, memoryKib, lanes), nonce: nonce, plain: secret,
                                    aad: Self.context(username))
        return .object([
            ("scheme", .string(Self.SCHEME)), ("v", .int(Int64(Self.RECORD_VERSION))),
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
        guard let raw = AccountCrypto.gcmOpen(key: try key(password, parts[0], cost[0], cost[1], cost[2]),
                                              nonce: parts[1], sealed: parts[2], aad: Self.context(username)) else {
            throw CryptoError("Wrong master password or Secret Key.")
        }
        if raw.count != AccountCrypto.SECRET_KEY_LEN { throw SecretKeyUnavailable("The stored Secret Key is damaged.") }
        return raw
    }
}

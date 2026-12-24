import Foundation

/// What this phone keeps about the account's vaults and contacts cannot be
/// read: the sealed part of account.json is damaged, missing or was changed
/// by someone. Never taken for "no vaults, nobody known yet".
public final class NamesDamaged: SecretSpaceError, @unchecked Sendable {
    public let username: String
    public init(username: String) {
        self.username = username
        super.init("The list of vaults and known contacts of \u{201C}\(username)\u{201D} on this phone is damaged or was " +
                   "changed. Your Personal vault still opens. Nothing was synced or changed.")
    }
}

/// account.json from 5.1.8 on (format 3): what names vaults or contacts, or
/// shows who shares what, is one AES-256-GCM blob that opens only once the
/// account is unlocked. In the clear stays only what is needed before that
/// (CLEAR); anything else, also a field a later version adds, is sealed.
///
///     "sealed": {"v": 1, "nonce": <12 bytes, base64>, "ciphertext": <base64>}
///
/// key:   HKDF-SHA256(personal vault key, no salt, "SecretSpace4 account file key|v1")
/// AAD:   "SecretSpace4 account file" 0x00 "v1" 0x00 username (NFKC)
/// plain: the sealed fields as a JSON object, UTF-8
///
/// The PC apps (5.3.7, account_crypto.seal_account_info) and the Android app
/// write the same. SecretSpace 5.1.7 and older refuse format 3 ("made by a
/// newer SecretSpace; update this one") and change nothing.
enum SealedInfo {
    static let FORMAT = 3
    static let FIELD = "sealed"
    /// A sealed part that did not open and that the user chose to go on without: kept, unread (the PC keeps it too).
    static let DAMAGED = "sealed_damaged"
    static let VERSION = 1

    /// format: which kind of file this is. username: whose. secret_key: opens
    /// the account. personal_vault: which vault file the account key is for,
    /// and whether a sign-in is for this same account. server: a recovery
    /// with the 12 words asks it before anything is open.
    static let CLEAR: Set<String> = ["format", "username", "secret_key", "personal_vault", "server", DAMAGED]

    private static let KEY_LABEL = "SecretSpace4 account file key|v1"
    private static let LABEL = "SecretSpace4 account file\u{0}v1\u{0}"

    private static func aad(_ username: String) -> Data { Data(LABEL.utf8) + AccountCrypto.nfkc(username) }

    /// The key of the blob, from an opened keyset.
    static func key(_ keyset: Keyset) throws -> Data {
        AccountCrypto.hkdf(try AccountCrypto.unb64(keyset["personal_vault_key"], "vault key"), salt: Data(),
                           info: Data(KEY_LABEL.utf8))
    }

    /// Is `stored` (an account.json) sealed, or meant to be?
    static func isSealed(_ stored: JSON) -> Bool { stored.int("format") == FORMAT || stored[FIELD] != nil }

    /// The blob's version is one only a later SecretSpace knows.
    static func isNewer(_ stored: JSON) -> Bool { (stored.obj(FIELD)?.int("v") ?? VERSION) > VERSION }

    private static func fields(_ info: JSON, _ wanted: (String) -> Bool) -> [(String, JSON)] {
        (info.objectValue ?? []).filter { wanted($0.0) }
    }

    /// Only what stands in the clear in `stored`.
    static func clear(_ stored: JSON) -> JSON {
        JSON.object(fields(stored) { CLEAR.contains($0) }).with(("format", .int(Int64(FORMAT))))
    }

    /// What is left of `stored` when its sealed part does not open: that part goes along unread, as DAMAGED.
    static func withoutSealed(_ stored: JSON) -> JSON {
        guard let bad = stored[FIELD], bad != .null else { return clear(stored) }
        return clear(stored).with((DAMAGED, bad))
    }

    /// `info`, all in the clear, as it goes into account.json: opened again to check it first.
    static func seal(_ info: JSON, _ key: Data, _ username: String) throws -> JSON {
        let hidden = JSON.object(fields(info) { !CLEAR.contains($0) && $0 != FIELD })
        let nonce = AccountCrypto.randomBytes(AccountCrypto.NONCE_LEN)
        let sealed = try AccountCrypto.gcmSeal(key: key, nonce: nonce, plain: Data(hidden.dumps(sortKeys: true).utf8),
                                               aad: aad(username))
        let stored = clear(info).with((FIELD, .object([
            ("v", .int(Int64(VERSION))), ("nonce", .string(AccountCrypto.b64(nonce))),
            ("ciphertext", .string(AccountCrypto.b64(sealed))),
        ])))
        try check(stored, holds: info, key, username)
        return stored
    }

    /// `stored`, read again as from the disk, says what `info` says; else StateError.
    static func check(_ stored: JSON, holds info: JSON, _ key: Data, _ username: String) throws {
        let whole = info.without(FIELD).with(("format", .int(Int64(FORMAT))))
        let again = try? open(try JSON.parse(Disk.prettyJson(stored)), key, username)
        if again?.dumps(sortKeys: true) != whole.dumps(sortKeys: true) {
            throw StateError("The account file could not be sealed.")
        }
    }

    /// Everything in `stored` in the clear. A file from before 5.1.8 comes
    /// back as it is; a sealed one whose blob does not open is NamesDamaged.
    /// Fields beside the blob that belong in it are not believed.
    static func open(_ stored: JSON, _ key: Data, _ username: String) throws -> JSON {
        if !isSealed(stored) { return stored }
        guard let blob = stored.obj(FIELD), blob.int("v") == VERSION,
              let nonce = try? AccountCrypto.unb64(blob.text("nonce"), "nonce"), nonce.count == AccountCrypto.NONCE_LEN,
              let sealed = try? AccountCrypto.unb64(blob.text("ciphertext"), "blob"),
              let plain = AccountCrypto.gcmOpen(key: key, nonce: nonce, sealed: sealed, aad: aad(username)),
              let hidden = try? JSON.parse(plain), case .object = hidden else { throw NamesDamaged(username: username) }
        return .object(fields(hidden) { !CLEAR.contains($0) } + (clear(stored).objectValue ?? []))
    }
}

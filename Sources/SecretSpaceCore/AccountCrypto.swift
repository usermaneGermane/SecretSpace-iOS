import CArgon2
import Crypto
import Foundation

/// A sentence the user can be shown: wrong password, damaged file, typo.
public struct CryptoError: Error, Equatable, CustomStringConvertible, LocalizedError {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// What differs between the account formats (the PC's account_crypto.Format):
/// the word every label starts with, the file markers, how a Secret Key is
/// spelled. Algorithms and layouts are the same in both.
public struct Format: Equatable, Sendable, CustomStringConvertible {
    public let number: Int
    public let prefix: String
    public let keysetMagic: String
    public let keysetVersion: UInt8
    public let vaultMagic: String
    public let secretPrefix: String
    public let wrapVersion: UInt8

    public func label(_ what: String) -> Data { Data("\(prefix) \(what)".utf8) }
    public var description: String { "<Format \(number)>" }
}

/// The keyset: base64 secrets by name (x25519_private, personal_vault_key,
/// ed25519_seed, recovery_proof).
public typealias Keyset = [String: String]

/// The cryptography of SecretSpace accounts, ported from the PC client's
/// account_crypto.py. Every value it makes must be the PC's byte for byte:
/// Tests/SecretSpaceCoreTests/vectors.json is made by the PC's own code.
public enum AccountCrypto {
    public static let KEY_LEN = 32
    public static let SALT_LEN = 16
    public static let NONCE_LEN = 12
    public static let SECRET_KEY_LEN = 16
    public static let VAULT_ID_LEN = 16
    static let TAG_LEN = 16

    public static let ARGON2_MEMORY_KIB = 64 * 1024
    public static let ARGON2_PASSES = 3
    public static let ARGON2_LANES = 1
    public static let ARGON2_MAX_MEMORY_KIB = 1024 * 1024
    public static let ARGON2_MAX_PASSES = 20
    public static let ARGON2_MAX_LANES = 16

    /// What the PC writes now; and what SecretSpace 3 wrote (read only).
    public static let NOW = Format(number: 2, prefix: "SecretSpace4", keysetMagic: "SSK4", keysetVersion: 2,
                                   vaultMagic: "SSV4", secretPrefix: "A4", wrapVersion: 2)
    public static let OLD = Format(number: 1, prefix: "PassMan3", keysetMagic: "PMK3", keysetVersion: 1,
                                   vaultMagic: "PMV3", secretPrefix: "A3", wrapVersion: 1)
    static let FORMATS = [NOW, OLD]

    /// The Format for a stored number; unknown or missing is OLD.
    public static func formatOf(_ number: Int?) -> Format { number == NOW.number ? NOW : OLD }

    public static func randomBytes(_ n: Int) -> Data {
        var g = SystemRandomNumberGenerator()
        return Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &g) })
    }

    public static func b64(_ raw: Data) -> String { raw.base64EncodedString() }

    /// Strict, as Python's b64decode(validate=True).
    public static func unb64(_ text: String?, _ what: String) throws -> Data {
        guard let text, let raw = Data(base64Encoded: text) else {
            throw CryptoError("The \(what) is damaged (not valid base64).")
        }
        return raw
    }

    public static func sha256(_ parts: Data...) -> Data {
        var h = SHA256()
        for p in parts { h.update(data: p) }
        return Data(h.finalize())
    }

    public static func hkdf(_ ikm: Data, salt: Data, info: Data, length: Int = 32) -> Data {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt,
                                         info: info, outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    // ------------------------------------------------------------------ AES-GCM
    public static func gcmSeal(key: Data, nonce: Data, plain: Data, aad: Data) throws -> Data {
        let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key),
                                   nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
        return box.ciphertext + box.tag
    }

    /// The plain bytes, or nil when the key or the data is wrong.
    public static func gcmOpen(key: Data, nonce: Data, sealed: Data, aad: Data) -> Data? {
        guard sealed.count >= TAG_LEN, key.count == 16 || key.count == 24 || key.count == 32 else { return nil }
        let cut = sealed.count - TAG_LEN
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                            ciphertext: Data(sealed.prefix(cut)), tag: Data(sealed.suffix(TAG_LEN)))
            return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
        } catch {
            return nil
        }
    }

    // ------------------------------------------------------------------ Argon2id
    public static func argon2id(_ secret: Data, salt: Data, passes: Int = ARGON2_PASSES,
                                memoryKib: Int = ARGON2_MEMORY_KIB, lanes: Int = ARGON2_LANES,
                                length: Int = 32) throws -> Data {
        var out = [UInt8](repeating: 0, count: length)
        let pwd = [UInt8](secret), saltBytes = [UInt8](salt)
        let rc = pwd.withUnsafeBufferPointer { p in
            saltBytes.withUnsafeBufferPointer { s in
                out.withUnsafeMutableBufferPointer { o in
                    argon2id_hash_raw(UInt32(passes), UInt32(memoryKib), UInt32(lanes),
                                      p.baseAddress, p.count, s.baseAddress, s.count,
                                      o.baseAddress, o.count)
                }
            }
        }
        guard rc == ARGON2_OK.rawValue else {
            throw CryptoError("Argon2id failed: " + String(cString: argon2_error_message(rc)))
        }
        return Data(out)
    }

    static func checkCost(passes: Int, memoryKib: Int, lanes: Int) throws {
        guard (1...ARGON2_MAX_PASSES).contains(passes), memoryKib >= 8 * lanes,
              memoryKib <= ARGON2_MAX_MEMORY_KIB, (1...ARGON2_MAX_LANES).contains(lanes) else {
            throw CryptoError("The account file asks for an unreasonable key derivation cost; " +
                              "it is damaged or not SecretSpace's.")
        }
    }

    // ------------------------------------------------------------------ Secret Key
    static let B32 = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".unicodeScalars)

    static func base32(_ raw: Data) -> String {
        var out = String.UnicodeScalarView()
        var buffer = 0, bits = 0
        for b in raw {
            buffer = ((buffer << 8) | Int(b)) & 0xFFFF
            bits += 8
            while bits >= 5 { out.append(B32[(buffer >> (bits - 5)) & 31]); bits -= 5 }
        }
        if bits > 0 { out.append(B32[(buffer << (5 - bits)) & 31]) }
        return String(out)
    }

    static func unbase32(_ text: [Unicode.Scalar], bytes: Int) -> Data {
        var out = Data()
        var buffer = 0, bits = 0
        for c in text {
            buffer = ((buffer << 5) | B32.firstIndex(of: c)!) & 0xFFFF
            bits += 5
            if bits >= 8 { out.append(UInt8((buffer >> (bits - 8)) & 0xFF)); bits -= 8 }
        }
        return Data(out.prefix(bytes))
    }

    static func secretCheckChar(_ raw: Data, _ fmt: Format = NOW) -> Unicode.Scalar {
        B32[Int(sha256(fmt.label("secret key"), raw)[0]) % 32]
    }

    public static func newSecretKey() -> Data { randomBytes(SECRET_KEY_LEN) }

    /// `A4-XXXXX-XXXXX-XXXXX-XXXXXX-XXXXXX`, with a check character.
    public static func formatSecretKey(_ raw: Data) -> String {
        precondition(raw.count == SECRET_KEY_LEN, "a Secret Key is 16 bytes")
        let body = Array((base32(raw) + String(secretCheckChar(raw))).unicodeScalars)
        let cuts = [0, 5, 10, 15, 21, 27]
        let groups = (0..<5).map { String(String.UnicodeScalarView(body[cuts[$0]..<cuts[$0 + 1]])) }
        return NOW.secretPrefix + "-" + groups.joined(separator: "-")
    }

    /// The 16 bytes of a typed Secret Key, or CryptoError saying what is wrong.
    public static func parseSecretKey(_ text: String?) throws -> Data {
        // Python: "".join(text.split()).replace("-", "").upper()
        let joined = String(String.UnicodeScalarView((text ?? "").unicodeScalars.filter {
            !$0.properties.isWhitespace && $0 != "-"
        }))
        let cleaned = Array(joined.uppercased().unicodeScalars)
        if cleaned.isEmpty { throw CryptoError("Enter your Secret Key (it starts with A4-).") }
        guard let fmt = FORMATS.first(where: { cleaned.starts(with: $0.secretPrefix.unicodeScalars) }) else {
            throw CryptoError("A Secret Key starts with A4- (A3- on an Emergency Kit from " +
                              "SecretSpace 3); check your Emergency Kit.")
        }
        let body = Array(cleaned.dropFirst(fmt.secretPrefix.unicodeScalars.count))
        if body.count != 27 {
            throw CryptoError("A Secret Key has 27 characters after \(fmt.secretPrefix)-; this one has \(body.count).")
        }
        let bad = Set(body.filter { !B32.contains($0) }).sorted { $0.value < $1.value }
        if !bad.isEmpty {
            let hint = bad.contains(where: { $0 == "0" || $0 == "1" })
                ? " (0 and 1 are never used: did you mean O or I?)" : ""
            throw CryptoError("A Secret Key uses only A-Z and 2-7; this one also has " +
                              bad.map { String($0) }.joined(separator: " ") + hint + ".")
        }
        let raw = unbase32(Array(body[0..<26]), bytes: SECRET_KEY_LEN)
        if Array(base32(raw).unicodeScalars) != Array(body[0..<26]) || secretCheckChar(raw, fmt) != body[26] {
            throw CryptoError("That Secret Key has a typo; check it against your Emergency Kit.")
        }
        return raw
    }

    // ------------------------------------------------------------------ AUK + Login Key + login seed
    /// The same password typed on Windows, Linux or an iPhone can arrive in
    /// different Unicode forms; NFKC makes them one.
    public static func nfkc(_ text: String) -> Data {
        Data(text.precomposedStringWithCompatibilityMapping.utf8)
    }

    /// (AUK, Login Key, login seed); all need the password AND the Secret Key.
    /// The login seed (6.0) is the private half of the key pair that signs a
    /// login; it never leaves the phone. Its label is always the current
    /// format's: SecretSpace 3 had none.
    public static func deriveAccountKeys(_ masterPassword: String, secretKey: Data, username: String,
                                         salt: Data, passes: Int = ARGON2_PASSES,
                                         memoryKib: Int = ARGON2_MEMORY_KIB, lanes: Int = ARGON2_LANES,
                                         fmt: Format = NOW) throws -> (auk: Data, login: Data, seed: Data) {
        if masterPassword.isEmpty { throw CryptoError("Enter the master password.") }
        precondition(secretKey.count == SECRET_KEY_LEN && salt.count == SALT_LEN, "bad Secret Key or salt length")
        try checkCost(passes: passes, memoryKib: memoryKib, lanes: lanes)
        let stretched = try argon2id(nfkc(masterPassword), salt: salt, passes: passes,
                                     memoryKib: memoryKib, lanes: lanes)
        let who = nfkc(username)
        return (hkdf(stretched, salt: secretKey, info: fmt.label("account unlock key|") + who),
                hkdf(stretched, salt: secretKey, info: fmt.label("login key|") + who),
                loginSeed(stretched, secretKey, username))
    }

    /// The third of `deriveAccountKeys`, from the password as Argon2id left it.
    static func loginSeed(_ stretched: Data, _ secretKey: Data, _ username: String) -> Data {
        hkdf(stretched, salt: secretKey, info: NOW.label("login signature|") + nfkc(username))
    }

    // ------------------------------------------------------------------ sealed keysets
    public static let KDF_NONE = 0
    public static let KDF_ARGON2ID = 1
    static let KEYSET_HEADER_LEN = 28           // >4sBBIBB16s

    public struct KeysetHeader: Sendable {
        public let kdf: Int, memoryKib: Int, passes: Int, lanes: Int
        public let salt: Data
        public let format: Int
    }

    static func bigEndian(_ v: UInt32) -> Data { Data([UInt8(v >> 24), UInt8((v >> 16) & 0xFF),
                                                       UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]) }

    static func readUInt32(_ d: Data, at offset: Int) -> UInt32 {
        let s = d.startIndex + offset
        return UInt32(d[s]) << 24 | UInt32(d[s + 1]) << 16 | UInt32(d[s + 2]) << 8 | UInt32(d[s + 3])
    }

    static func keysetHeaderBytes(_ magic: String, _ version: UInt8, kdf: Int, memoryKib: Int,
                                  passes: Int, lanes: Int, salt: Data) -> Data {
        Data(magic.utf8) + Data([version, UInt8(kdf)]) + bigEndian(UInt32(memoryKib))
            + Data([UInt8(passes), UInt8(lanes)]) + salt
    }

    /// Always the current format, as the PC does.
    public static func sealKeyset(key: Data, keyset: Keyset, salt: Data, kdf: Int = KDF_ARGON2ID,
                                  passes: Int = ARGON2_PASSES, memoryKib: Int = ARGON2_MEMORY_KIB,
                                  lanes: Int = ARGON2_LANES) throws -> String {
        let header = keysetHeaderBytes(NOW.keysetMagic, NOW.keysetVersion, kdf: kdf, memoryKib: memoryKib,
                                       passes: passes, lanes: lanes, salt: salt)
        let nonce = randomBytes(NONCE_LEN)
        let body = Data(JSON(try completeKeyset(keyset)).dumps(sortKeys: true).utf8)
        return b64(header + nonce + (try gcmSeal(key: key, nonce: nonce, plain: body, aad: header)))
    }

    public static func keysetHeader(_ blob: String) throws -> KeysetHeader {
        let raw = try unb64(blob, "account file")
        if raw.count < KEYSET_HEADER_LEN + NONCE_LEN + TAG_LEN {
            throw CryptoError("The account file is too short to be SecretSpace's.")
        }
        let b = [UInt8](raw.prefix(KEYSET_HEADER_LEN))
        let magic = String(decoding: b[0..<4], as: UTF8.self)
        let version = b[4], kdf = Int(b[5])
        let memoryKib = Int(readUInt32(raw, at: 6))
        let passes = Int(b[10]), lanes = Int(b[11])
        let salt = Data(b[12..<28])
        guard b[0..<4].allSatisfy({ $0 < 0x80 }), let fmt = FORMATS.first(where: { $0.keysetMagic == magic }) else {
            throw CryptoError("That is not a SecretSpace account file.")
        }
        if version != fmt.keysetVersion {
            throw CryptoError("The account file was written by a newer SecretSpace; update this one.")
        }
        if kdf != KDF_ARGON2ID && kdf != KDF_NONE {
            throw CryptoError("The account file uses an unknown key derivation.")
        }
        if kdf == KDF_ARGON2ID { try checkCost(passes: passes, memoryKib: memoryKib, lanes: lanes) }
        return KeysetHeader(kdf: kdf, memoryKib: memoryKib, passes: passes, lanes: lanes, salt: salt,
                            format: fmt.number)
    }

    /// Which format a sealed keyset (or recovery copy) is in.
    public static func keysetFormat(_ blob: String) throws -> Format { formatOf(try keysetHeader(blob).format) }

    public static func openKeyset(key: Data, blob: String) throws -> Keyset {
        _ = try keysetHeader(blob)                       // format errors before key errors
        let raw = try unb64(blob, "account file")
        let header = Data(raw.prefix(KEYSET_HEADER_LEN))
        let nonce = Data(raw[(raw.startIndex + KEYSET_HEADER_LEN)..<(raw.startIndex + KEYSET_HEADER_LEN + NONCE_LEN)])
        guard let body = gcmOpen(key: key, nonce: nonce, sealed: Data(raw.dropFirst(KEYSET_HEADER_LEN + NONCE_LEN)),
                                 aad: header) else {
            throw CryptoError("Wrong master password or Secret Key.")
        }
        guard let pairs = try JSON.parse(body).objectValue else {
            throw CryptoError("The account file is damaged.")
        }
        var keyset = Keyset()
        for (k, v) in pairs {
            guard let s = v.stringValue else { throw CryptoError("The account file is damaged.") }
            keyset[k] = s
        }
        return try completeKeyset(keyset)
    }

    /// A fresh account: an X25519 key pair, the personal vault's key, the
    /// seed of its signing key and the secret it proves a recovery with.
    public static func newKeyset() -> Keyset {
        ["x25519_private": b64(Curve25519.KeyAgreement.PrivateKey().rawRepresentation),
         "personal_vault_key": b64(randomBytes(KEY_LEN)),
         "ed25519_seed": b64(randomBytes(KEY_LEN)),
         "recovery_proof": b64(randomBytes(KEY_LEN))]
    }

    /// A keyset from SecretSpace 3 derives its two missing secrets once.
    public static func completeKeyset(_ keyset: Keyset) throws -> Keyset {
        if (keyset["ed25519_seed"] != nil && keyset["recovery_proof"] != nil) || keyset["x25519_private"] == nil {
            return keyset
        }
        let priv = try unb64(keyset["x25519_private"], "account key")
        var done = keyset
        if done["ed25519_seed"] == nil {
            done["ed25519_seed"] = b64(hkdf(priv, salt: OLD.label("signing"), info: OLD.label("signing key")))
        }
        if done["recovery_proof"] == nil {
            done["recovery_proof"] = b64(hkdf(priv, salt: OLD.label("recovery proof"),
                                              info: OLD.label("recovery proof|v1")))
        }
        return done
    }

    static func x25519Private(_ keyset: Keyset) throws -> Curve25519.KeyAgreement.PrivateKey {
        do {
            return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: try unb64(keyset["x25519_private"],
                                                                                       "account key"))
        } catch let e as CryptoError {
            throw e
        } catch {
            throw CryptoError("The account key is damaged.")
        }
    }

    public static func publicKeyOf(_ keyset: Keyset) throws -> Data {
        try x25519Private(keyset).publicKey.rawRepresentation
    }

    // ------------------------------------------------------------------ wrapped vault keys
    static func wrapContext(_ vaultId: Data, _ member: String, _ fmt: Format) -> Data {
        fmt.label("wrap|") + vaultId + Data("|".utf8) + nfkc(member)
    }

    static func x25519(_ priv: Curve25519.KeyAgreement.PrivateKey, _ pub: Data) throws -> Data {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub)
        return try priv.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }

    /// `vaultKey` sealed so only `recipientPublic`'s owner can open it.
    public static func wrapKey(recipientPublic: Data, vaultKey: Data, vaultId: Data, member: String,
                               fmt: Format = NOW) throws -> String {
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let ephPub = ephemeral.publicKey.rawRepresentation
        let key = hkdf(try x25519(ephemeral, recipientPublic), salt: ephPub + recipientPublic,
                       info: fmt.label("wrap key"))
        let nonce = randomBytes(NONCE_LEN)
        return b64(Data([fmt.wrapVersion]) + ephPub + nonce +
                   (try gcmSeal(key: key, nonce: nonce, plain: vaultKey, aad: wrapContext(vaultId, member, fmt))))
    }

    /// Which format a wrapped key is in (by its first byte). A hybrid wrap (version 3) is only ever the current one.
    public static func wrapFormat(_ wrapped: String) throws -> Format {
        let raw = try unb64(wrapped, "shared vault key")
        if raw.first == WRAP_VERSION_PQ { return NOW }
        return FORMATS.first { raw.first == $0.wrapVersion } ?? OLD
    }

    /// "pq" for a hybrid (X25519 + ML-KEM-768) wrap, else "classic".
    public static func wrapKind(_ wrapped: String) -> String {
        guard let raw = try? unb64(wrapped, "shared vault key") else { return "classic" }
        return raw.first == WRAP_VERSION_PQ ? "pq" : "classic"
    }

    public static func unwrapKey(_ keyset: Keyset, wrapped: String, vaultId: Data, member: String) throws -> Data {
        let raw = try unb64(wrapped, "shared vault key")
        if raw.first == WRAP_VERSION_PQ { return try unwrapKeyPq(keyset, raw, vaultId, member) }
        guard raw.count == WRAPPED_CLASSIC_LEN,
              let fmt = FORMATS.first(where: { raw.first == $0.wrapVersion }) else {
            throw CryptoError("A shared vault key is damaged or from a newer SecretSpace.")
        }
        let bytes = [UInt8](raw)
        let ephPub = Data(bytes[1..<33])
        let nonce = Data(bytes[33..<(33 + NONCE_LEN)])
        let ct = Data(bytes[(33 + NONCE_LEN)...])
        let priv = try x25519Private(keyset)
        let shared: Data
        do { shared = try x25519(priv, ephPub) } catch {
            throw CryptoError("This shared vault key was not made for this account and vault.")
        }
        let key = hkdf(shared, salt: ephPub + priv.publicKey.rawRepresentation, info: fmt.label("wrap key"))
        guard let out = gcmOpen(key: key, nonce: nonce, sealed: ct, aad: wrapContext(vaultId, member, fmt)) else {
            throw CryptoError("This shared vault key was not made for this account and vault.")
        }
        return out
    }

    // ------------------------------------------------------------------ post-quantum (DESIGN-PQC.md)
    // The account's ML-KEM-768 / ML-DSA-65 keys and the hybrid wrap (version 3).
    // On an iPhone they are CryptoKit's (iOS 26 or newer); elsewhere (the
    // tests on Linux) swift-crypto's, the same API over BoringSSL.

    /// Wrap version of a hybrid X25519 + ML-KEM-768 wrap (current format only).
    public static let WRAP_VERSION_PQ: UInt8 = 3
    public static let WRAPPED_CLASSIC_LEN = 1 + 32 + 12 + 32 + 16                       // 93
    public static let MLKEM_PUBLIC_LEN = 1184
    public static let MLKEM_CT_LEN = 1088
    public static let MLDSA_PUBLIC_LEN = 1952
    public static let MLDSA_SIG_LEN = 3309
    public static let ED25519_SIG_LEN = 64
    public static let WRAPPED_PQ_LEN = 1 + 32 + 1088 + 12 + 32 + 16                     // 1181

    /// Said where the phone's iOS has no ML-KEM / ML-DSA (before iOS 26).
    public static let PQ_NEEDS_IOS = "Post-quantum protection needs iOS 26 or newer on this iPhone."

    /// SecretSpace 5.0 before iOS 26 (owner decision I, DESIGN-PQC.md §14):
    /// shown once (a dialog), always in Settings, and in a sync's summary when
    /// vaults were skipped. Not an error.
    public static let PQ_VAULTS_NEED_IOS = "Vaults other than your personal one need iOS 26 or newer on this iPhone, " +
        "because SecretSpace 5.0 protects them post-quantum. Everything else works: your personal vault, its entries " +
        "and passwords, and accounts on this phone only. Until then those vaults are skipped at sync."

    /// ... and putting an account made here onto a 5.0 server (its sign-up
    /// carries the post-quantum keys, which this iPhone cannot make yet).
    public static let PQ_SIGN_UP_NEEDS_IOS = "A SecretSpace 5.0 server takes new accounts only with their " +
        "post-quantum keys, which need iOS 26 or newer on this iPhone. Make the account on this phone only for now, " +
        "or on a computer. Nothing was changed."

    /// Can this device compute post-quantum keys (iOS 26 or newer; always off Apple platforms)?
    public static var pqAvailable: Bool {
        if pqHiddenForTests { return false }
        if #available(iOS 26, macOS 26, *) { return true }
        return false
    }

    /// Tests play an iPhone before iOS 26 with this (the seals' gates, step 2b); never set by the app.
    nonisolated(unsafe) static var pqHiddenForTests = false

    /// (ML-KEM-768 seed d||z, 64 bytes; ML-DSA-65 seed xi, 32 bytes), derived
    /// from the keyset's personal vault key -- so every device of the account
    /// has the same post-quantum keys without the keyset changing (DESIGN-PQC.md §3).
    public static func pqSeeds(_ keyset: Keyset) throws -> (mlkem: Data, mldsa: Data) {
        let pvk = try unb64(keyset["personal_vault_key"], "vault key")
        let salt = NOW.label("pq seed")
        return (hkdf(pvk, salt: salt, info: NOW.label("ml-kem-768"), length: 64),
                hkdf(pvk, salt: salt, info: NOW.label("ml-dsa-65"), length: 32))
    }

    @available(iOS 26, macOS 26, *)
    static func mlkemPrivate(_ keyset: Keyset) throws -> MLKEM768.PrivateKey {
        do { return try MLKEM768.PrivateKey(seedRepresentation: try pqSeeds(keyset).mlkem, publicKey: nil) } catch let e as CryptoError {
            throw e
        } catch {
            throw CryptoError("The account's post-quantum key cannot be made.")
        }
    }

    @available(iOS 26, macOS 26, *)
    static func mldsaPrivate(_ keyset: Keyset) throws -> MLDSA65.PrivateKey {
        do { return try MLDSA65.PrivateKey(seedRepresentation: try pqSeeds(keyset).mldsa, publicKey: nil) } catch let e as CryptoError {
            throw e
        } catch {
            throw CryptoError("The account's post-quantum signing key cannot be made.")
        }
    }

    /// The account's ML-KEM-768 public key (1184 bytes).
    public static func mlkemPublicOf(_ keyset: Keyset) throws -> Data {
        guard #available(iOS 26, macOS 26, *) else { throw CryptoError(PQ_NEEDS_IOS) }
        return try mlkemPrivate(keyset).publicKey.rawRepresentation
    }

    /// The account's ML-DSA-65 public key (1952 bytes).
    public static func mldsaPublicOf(_ keyset: Keyset) throws -> Data {
        guard #available(iOS 26, macOS 26, *) else { throw CryptoError(PQ_NEEDS_IOS) }
        return try mldsaPrivate(keyset).publicKey.rawRepresentation
    }

    /// What both signatures on an account's PQ keys cover.
    public static func pqKeysMessage(_ username: String, _ mlkemPublic: Data, _ mldsaPublic: Data) -> Data {
        NOW.label("pq keys|") + nfkc(username) + mlkemPublic + mldsaPublic
    }

    /// ML-DSA-65 (pure, empty context, hedged with fresh randomness, as the PC's `cryptography` signs).
    public static func mldsaSign(_ keyset: Keyset, _ message: Data) throws -> Data {
        guard #available(iOS 26, macOS 26, *) else { throw CryptoError(PQ_NEEDS_IOS) }
        do { return try mldsaPrivate(keyset).signature(for: message) } catch let e as CryptoError {
            throw e
        } catch {
            throw CryptoError("The post-quantum signature could not be made.")
        }
    }

    /// Never throws; false where the device has no ML-DSA.
    public static func mldsaVerify(_ publicKey: Data, _ message: Data, _ signature: Data) -> Bool {
        guard #available(iOS 26, macOS 26, *) else { return false }
        guard publicKey.count == MLDSA_PUBLIC_LEN, signature.count == MLDSA_SIG_LEN,
              let key = try? MLDSA65.PublicKey(rawRepresentation: publicKey) else { return false }
        return key.isValidSignature(signature, for: message)
    }

    /// The body of PUT /v2/me/pq-keys: both public keys, vouched for by the
    /// account's Ed25519 signing key (`pq_sig`) and by the new ML-DSA key
    /// itself (`pq_sig_mldsa`, proof of possession).
    public static func signPqKeys(_ keyset: Keyset, _ username: String) throws -> [String: String] {
        let mlkemPub = try mlkemPublicOf(keyset)
        let mldsaPub = try mldsaPublicOf(keyset)
        let message = pqKeysMessage(username, mlkemPub, mldsaPub)
        return ["mlkem_public": b64(mlkemPub), "mldsa_public": b64(mldsaPub),
                "pq_sig": try sign(keyset, message), "pq_sig_mldsa": b64(try mldsaSign(keyset, message))]
    }

    /// (ML-KEM public, ML-DSA public) from another account's published
    /// fields, or CryptoError. Both signatures must hold: Ed25519 by
    /// `signingKey` (the account's key this device already has) and ML-DSA-65
    /// by the published ML-DSA key.
    public static func verifyPqKeys(_ signingKey: Data, _ username: String,
                                    _ fields: [String: String]) throws -> (mlkem: Data, mldsa: Data) {
        guard pqAvailable else { throw CryptoError(PQ_NEEDS_IOS) }
        var decoded: [Data] = []
        for name in ["mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"] {
            guard let raw = Data(base64Encoded: fields[name] ?? "") else {
                throw CryptoError("The post-quantum keys are damaged.")
            }
            decoded.append(raw)
        }
        let (mlkemPub, mldsaPub, sig, sigMldsa) = (decoded[0], decoded[1], decoded[2], decoded[3])
        guard mlkemPub.count == MLKEM_PUBLIC_LEN, mldsaPub.count == MLDSA_PUBLIC_LEN,
              sig.count == ED25519_SIG_LEN, sigMldsa.count == MLDSA_SIG_LEN else {
            throw CryptoError("The post-quantum keys have the wrong length.")
        }
        let message = pqKeysMessage(username, mlkemPub, mldsaPub)
        if !verify(signingKey: signingKey, message: message, signature: b64(sig)) {
            throw CryptoError("The post-quantum keys are not signed by the account's signing key.")
        }
        if !mldsaVerify(mldsaPub, message, sigMldsa) {
            throw CryptoError("The post-quantum keys' ML-DSA signature does not hold.")
        }
        return (mlkemPub, mldsaPub)
    }

    /// ML-DSA-65 signature (3309 bytes, base64) by the account's PQ key --
    /// step 2a: `key_sig_pq` next to the Ed25519 `key_sig`. ML-DSA signing is
    /// randomised, so two signatures over one message differ; both verify.
    /// Before iOS 26 it throws PQ_NEEDS_IOS.
    public static func signPq(_ keyset: Keyset, _ message: Data) throws -> String {
        b64(try mldsaSign(keyset, message))
    }

    /// Did the owner of `mldsaPublic` (ML-DSA-65) sign `message`? Never
    /// throws: junk, a wrong length or an empty signature is simply no (and
    /// so is everything before iOS 26 -- callers say why first).
    public static func verifyPq(_ mldsaPublic: Data, _ message: Data, _ signature: String) -> Bool {
        guard let raw = Data(base64Encoded: signature) else { return false }
        return raw.count == MLDSA_SIG_LEN && mldsaPublic.count == MLDSA_PUBLIC_LEN &&
            mldsaVerify(mldsaPublic, message, raw)
    }

    static func pqWrapKey(ssK: Data, ssX: Data, ephPub: Data, ct: Data, xPub: Data, mlkemPub: Data) -> Data {
        hkdf(ssK + ssX, salt: ephPub + ct + xPub + sha256(mlkemPub), info: NOW.label("wrap key pq"))
    }

    /// `vaultKey` sealed with a hybrid X25519 + ML-KEM-768 wrap (version 3,
    /// 1181 bytes): it stays secret while either algorithm stands. Only in the
    /// current format; the wrap context (vault id + member) is the classic one.
    public static func wrapKeyPq(recipientPublic: Data, recipientMlkemPublic: Data, vaultKey: Data, vaultId: Data,
                                 member: String, fmt: Format = NOW) throws -> String {
        if fmt != NOW { throw ValueError("A post-quantum wrap is only written in the current format.") }
        guard #available(iOS 26, macOS 26, *) else { throw CryptoError(PQ_NEEDS_IOS) }
        guard recipientMlkemPublic.count == MLKEM_PUBLIC_LEN, recipientPublic.count == 32 else {
            throw CryptoError("The member's keys have the wrong length.")
        }
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let ephPub = ephemeral.publicKey.rawRepresentation
        let ssX: Data, ssK: Data, ct: Data
        do {
            ssX = try x25519(ephemeral, recipientPublic)
            let encapsulated = try MLKEM768.PublicKey(rawRepresentation: recipientMlkemPublic).encapsulate()
            ssK = encapsulated.sharedSecret.withUnsafeBytes { Data($0) }
            ct = encapsulated.encapsulated
        } catch {
            throw CryptoError("The member's keys cannot be used.")
        }
        let key = pqWrapKey(ssK: ssK, ssX: ssX, ephPub: ephPub, ct: ct, xPub: recipientPublic, mlkemPub: recipientMlkemPublic)
        let nonce = randomBytes(NONCE_LEN)
        return b64(Data([WRAP_VERSION_PQ]) + ephPub + ct + nonce +
                   (try gcmSeal(key: key, nonce: nonce, plain: vaultKey, aad: wrapContext(vaultId, member, NOW))))
    }

    static func unwrapKeyPq(_ keyset: Keyset, _ raw: Data, _ vaultId: Data, _ member: String) throws -> Data {
        guard raw.count == WRAPPED_PQ_LEN else {
            throw CryptoError("A shared vault key is damaged or from a newer SecretSpace.")
        }
        guard #available(iOS 26, macOS 26, *) else {
            throw CryptoError("This vault's key is protected post-quantum, which needs iOS 26 or newer on this iPhone.")
        }
        let bytes = [UInt8](raw)
        let ephPub = Data(bytes[1..<33])
        let ct = Data(bytes[33..<(33 + MLKEM_CT_LEN)])
        let nonce = Data(bytes[(33 + MLKEM_CT_LEN)..<(33 + MLKEM_CT_LEN + NONCE_LEN)])
        let sealed = Data(bytes[(33 + MLKEM_CT_LEN + NONCE_LEN)...])
        let priv = try x25519Private(keyset)
        let kem = try mlkemPrivate(keyset)
        let ssX: Data, ssK: Data
        do {
            ssX = try x25519(priv, ephPub)
            ssK = try kem.decapsulate(ct).withUnsafeBytes { Data($0) }
        } catch {
            throw CryptoError("A shared vault key is damaged.")
        }
        let key = pqWrapKey(ssK: ssK, ssX: ssX, ephPub: ephPub, ct: ct, xPub: priv.publicKey.rawRepresentation,
                            mlkemPub: kem.publicKey.rawRepresentation)
        guard let out = gcmOpen(key: key, nonce: nonce, sealed: sealed, aad: wrapContext(vaultId, member, NOW)) else {
            throw CryptoError("This shared vault key was not made for this account and vault.")
        }
        return out
    }

    /// Six groups of four digits, read aloud before the first share.
    public static func fingerprint(_ publicKey: Data) -> String { digits(sha256(NOW.label("fingerprint"), publicKey)) }

    /// SecretSpace 5.0 (DESIGN-PQC.md §14 item 6): SHA-256 over
    /// label("fingerprint v2") + X25519 + Ed25519 + ML-KEM-768 + ML-DSA-65
    /// public keys, in the same 6 x 4 digits.
    public static func fingerprintV2(publicKey: Data, signingKey: Data, mlkemPublic: Data, mldsaPublic: Data) -> String {
        digits(sha256(NOW.label("fingerprint v2"), publicKey + signingKey + mlkemPublic + mldsaPublic))
    }

    /// The fingerprint two people compare before the first share: it covers
    /// all of an account's public keys, so one check vouches for the keys a
    /// vault key is wrapped to *and* the keys the account signs with.
    ///
    /// From 5.0 on it is `fingerprintV2`, over the post-quantum keys too. An
    /// account without post-quantum keys (an app that never published them)
    /// still has the first one, over X25519 + Ed25519, which is also what that
    /// older app shows.
    public static func accountFingerprint(publicKey: Data, signingKey: Data, mlkemPublic: Data? = nil,
                                          mldsaPublic: Data? = nil) -> String {
        if let mlkemPublic, let mldsaPublic, !mlkemPublic.isEmpty, !mldsaPublic.isEmpty {
            return fingerprintV2(publicKey: publicKey, signingKey: signingKey, mlkemPublic: mlkemPublic,
                                 mldsaPublic: mldsaPublic)
        }
        return fingerprint(publicKey + signingKey)
    }

    /// This account's fingerprint as its owner reads it out: version 2 (the
    /// post-quantum keys come from the keyset). Before iOS 26 this iPhone
    /// cannot make those keys, and shows the first one (decision I: it shares
    /// nothing until then).
    public static func ownFingerprint(_ keyset: Keyset) throws -> String {
        let pub = try publicKeyOf(keyset)
        let signing = try signingKeyOf(keyset)
        guard pqAvailable else { return accountFingerprint(publicKey: pub, signingKey: signing) }
        return accountFingerprint(publicKey: pub, signingKey: signing, mlkemPublic: try mlkemPublicOf(keyset),
                                  mldsaPublic: try mldsaPublicOf(keyset))
    }

    /// int.from_bytes(digest[:12], "big") % 10**24, in decimal, 24 digits, in six groups of four.
    static func digits(_ digest: Data) -> String {
        var number = [UInt8](digest.prefix(12))
        var decimal: [Character] = []
        while number.contains(where: { $0 != 0 }) {          // long division by 10
            var rest = 0
            for i in number.indices {
                let cur = rest * 256 + Int(number[i])
                number[i] = UInt8(cur / 10)
                rest = cur % 10
            }
            decimal.append(Character(String(rest)))
        }
        while decimal.count < 24 { decimal.append("0") }
        let digits = String(decimal.prefix(24).reversed())
        return stride(from: 0, to: 24, by: 4).map { i in
            String(digits.dropFirst(i).prefix(4))
        }.joined(separator: " ")
    }

    // ------------------------------------------------------------------ signing
    static func signingPrivate(_ keyset: Keyset) throws -> Curve25519.Signing.PrivateKey {
        let seed = try unb64(try completeKeyset(keyset)["ed25519_seed"], "signing key")
        do { return try Curve25519.Signing.PrivateKey(rawRepresentation: seed) } catch {
            throw CryptoError("The signing key is damaged.")
        }
    }

    /// The public half of the account's signing key (32 bytes).
    public static func signingKeyOf(_ keyset: Keyset) throws -> Data {
        try signingPrivate(keyset).publicKey.rawRepresentation
    }

    /// Ed25519. (Off Apple platforms the signature is the PC's byte for byte;
    /// Apple's CryptoKit adds randomness, which every verifier accepts.)
    public static func sign(_ keyset: Keyset, _ message: Data) throws -> String {
        b64(try signingPrivate(keyset).signature(for: message))
    }

    /// Did the owner of `signingKey` sign `message`? Never throws.
    public static func verify(signingKey: Data, message: Data, signature: String) -> Bool {
        guard let sig = Data(base64Encoded: signature),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: signingKey) else { return false }
        return key.isValidSignature(sig, for: message)
    }

    // ------------------------------------------------------------------ vaults
    public static let VAULT_VERSION: UInt8 = 1
    static let VAULT_HEADER_LEN = 25            // >4sB16sI

    public struct VaultHeader: Sendable {
        public let vaultId: Data
        public let keyGeneration: UInt32
        public let format: Int
    }

    public static func newVaultId() -> Data { randomBytes(VAULT_ID_LEN) }
    public static func newVaultKey() -> Data { randomBytes(KEY_LEN) }

    public static func encryptVault(vaultKey: Data, vaultId: Data, keyGeneration: UInt32, data: JSON,
                                    fmt: Format = NOW) throws -> String {
        let header = Data(fmt.vaultMagic.utf8) + Data([VAULT_VERSION]) + vaultId + bigEndian(keyGeneration)
        let nonce = randomBytes(NONCE_LEN)
        return b64(header + nonce + (try gcmSeal(key: vaultKey, nonce: nonce, plain: Data(data.dumps().utf8),
                                                 aad: header)))
    }

    public static func vaultHeader(_ blob: String) throws -> VaultHeader {
        let raw = try unb64(blob, "vault")
        if raw.count < VAULT_HEADER_LEN + NONCE_LEN + TAG_LEN {
            throw CryptoError("The vault file is too short to be a SecretSpace vault.")
        }
        let b = [UInt8](raw.prefix(VAULT_HEADER_LEN))
        let magic = String(decoding: b[0..<4], as: UTF8.self)
        guard b[0..<4].allSatisfy({ $0 < 0x80 }), let fmt = FORMATS.first(where: { $0.vaultMagic == magic }) else {
            throw CryptoError("That is not a SecretSpace vault.")
        }
        if b[4] != VAULT_VERSION { throw CryptoError("The vault was written by a newer SecretSpace; update this one.") }
        return VaultHeader(vaultId: Data(b[5..<21]), keyGeneration: readUInt32(raw, at: 21), format: fmt.number)
    }

    /// Constant time, as hmac.compare_digest.
    static func sameBytes(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        return zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }

    public static func decryptVault(vaultKey: Data, blob: String, expectVaultId: Data? = nil) throws -> JSON {
        let head = try vaultHeader(blob)
        if let expectVaultId, !sameBytes(head.vaultId, expectVaultId) {
            throw CryptoError("That file belongs to a different vault.")
        }
        let raw = try unb64(blob, "vault")
        let header = Data(raw.prefix(VAULT_HEADER_LEN))
        let nonce = Data(raw.dropFirst(VAULT_HEADER_LEN).prefix(NONCE_LEN))
        guard let body = gcmOpen(key: vaultKey, nonce: nonce, sealed: Data(raw.dropFirst(VAULT_HEADER_LEN + NONCE_LEN)),
                                 aad: header) else {
            throw CryptoError("The vault could not be decrypted: wrong key, or the file is damaged.")
        }
        return try JSON.parse(body)
    }

    // ------------------------------------------------------------------ vault names
    public static let VAULT_NAME_CHARS = 60
    public static let VAULT_NAME_BYTES = 200

    static func nameKey(_ vaultKey: Data, _ vaultId: Data, _ fmt: Format) -> Data {
        hkdf(vaultKey, salt: vaultId, info: fmt.label("vault name"))
    }

    public static func sealVaultName(vaultKey: Data, vaultId: Data, name: String, fmt: Format = NOW) throws -> String {
        let raw = Data(name.utf8)
        if raw.isEmpty || raw.count > VAULT_NAME_BYTES { throw CryptoError("A vault name must be 1 to 200 bytes long.") }
        let nonce = randomBytes(NONCE_LEN)
        return b64(nonce + (try gcmSeal(key: nameKey(vaultKey, vaultId, fmt), nonce: nonce, plain: raw, aad: vaultId)))
    }

    public static func openVaultName(vaultKey: Data, vaultId: Data, sealed: String) throws -> String {
        let raw = try unb64(sealed, "vault name")
        if raw.count < NONCE_LEN + 1 + TAG_LEN { throw CryptoError("The vault's name is damaged.") }
        for fmt in FORMATS {
            if let plain = gcmOpen(key: nameKey(vaultKey, vaultId, fmt), nonce: Data(raw.prefix(NONCE_LEN)),
                                   sealed: Data(raw.dropFirst(NONCE_LEN)), aad: vaultId),
               let name = String(data: plain, encoding: .utf8) {
                return name
            }
        }
        throw CryptoError("The vault's name could not be read: wrong key, or it is damaged.")
    }

    // ------------------------------------------------------------------ recovery phrase
    public static let PHRASE_WORDS = 12
    public static let WORDS: [String] = bip39English
    static let INDEX: [String: Int] = Dictionary(uniqueKeysWithValues: bip39English.enumerated().map { ($1, $0) })

    /// BIP39: 128 bits + the first 4 bits of their SHA-256 -> 12 words.
    public static func entropyToPhrase(_ entropy: Data) -> String {
        precondition(entropy.count == 16, "a 12-word phrase holds 16 bytes")
        var bits: [Bool] = []
        for byte in entropy { for i in (0..<8).reversed() { bits.append(byte >> i & 1 == 1) } }
        let check = sha256(entropy)[0] >> 4
        for i in (0..<4).reversed() { bits.append(check >> i & 1 == 1) }
        return (0..<PHRASE_WORDS).map { w in
            WORDS[bits[(w * 11)..<(w * 11 + 11)].reduce(0) { $0 << 1 | ($1 ? 1 : 0) }]
        }.joined(separator: " ")
    }

    public static func newRecoveryPhrase() -> String { entropyToPhrase(randomBytes(16)) }

    /// The 16 bytes behind a typed phrase, or CryptoError naming the problem.
    public static func phraseToEntropy(_ phrase: String?) throws -> Data {
        let words = (phrase ?? "").lowercased().split(whereSeparator: { $0.isWhitespace }).map(String.init)
        if words.count != PHRASE_WORDS {
            throw CryptoError("The recovery phrase has \(PHRASE_WORDS) words; \(words.count) were entered.")
        }
        let unknown = words.enumerated().filter { INDEX[$0.element] == nil }
            .map { "\($0.offset + 1). \u{201C}\($0.element)\u{201D}" }
        if !unknown.isEmpty {
            throw CryptoError("Not in the word list: " + unknown.joined(separator: ", ") +
                              ". Check the spelling against your paper.")
        }
        var bits: [Bool] = []
        for w in words { let n = INDEX[w]!; for i in (0..<11).reversed() { bits.append(n >> i & 1 == 1) } }
        let entropy = Data((0..<16).map { b in
            bits[(b * 8)..<(b * 8 + 8)].reduce(UInt8(0)) { $0 << 1 | ($1 ? 1 : 0) }
        })
        let check = bits[128..<132].reduce(UInt8(0)) { $0 << 1 | ($1 ? 1 : 0) }
        if sha256(entropy)[0] >> 4 != check {
            throw CryptoError("Those words are all in the list, but not in this order: two may be swapped or one replaced.")
        }
        return entropy
    }

    /// The key that seals the recovery copy of the keyset (no slow KDF: the
    /// phrase is 128 random bits).
    public static func recoveryKey(_ phrase: String, username: String, fmt: Format = NOW) throws -> Data {
        hkdf(try phraseToEntropy(phrase), salt: fmt.label("recovery"), info: fmt.label("recovery key|") + nfkc(username))
    }

    // ------------------------------------------------------------------ what a login signs (6.0, DESIGN-SEC-6.0.md)
    /// What is signed for. LOGIN by the login seed's key; the other two, which
    /// change how the account logs in, by the account's signing key. Ed25519
    /// only: an iPhone before iOS 26 has no ML-DSA and must log in too.
    static let LOGIN = "login"
    static let LOGIN_KEY = "login key"
    static let RECOVER = "recover"

    /// The bytes a server checks: they name the account, a one-time number and
    /// the server this phone is really connected to (the SHA-256 of the
    /// certificate it sees there, and its address), so that a signature given
    /// to one server is worth nothing at another. No field may hold a line
    /// end: it could pass for the next one.
    static func loginMessage(_ what: String, _ username: String, _ nonce: String, _ certificate: String, _ origin: String,
                             _ extra: String = "-") throws -> Data {
        let fields = ["SecretSpace 6 \(what)", username, nonce, certificate, origin, extra]
        // Byte by byte: to Swift CR LF is one character, and neither CR nor LF.
        if fields.contains(where: { $0.utf8.contains { $0 == 0x0A || $0 == 0x0D } }) {
            throw CryptoError("The login cannot be signed: one of its details has a line end in it.")
        }
        return Data(fields.joined(separator: "\n").utf8)
    }

    private static func loginPrivate(_ loginSeed: Data) throws -> Curve25519.Signing.PrivateKey {
        do { return try Curve25519.Signing.PrivateKey(rawRepresentation: loginSeed) } catch {
            throw CryptoError("The login cannot be signed: its key is damaged.")
        }
    }

    /// The public half of the login's key pair, as a server gets it.
    public static func loginPublicOf(_ loginSeed: Data) throws -> String {
        b64(try loginPrivate(loginSeed).publicKey.rawRepresentation)
    }

    static func signLogin(_ loginSeed: Data, _ message: Data) throws -> String {
        b64(try loginPrivate(loginSeed).signature(for: message))
    }

    /// The last field of a recovery's message: all that it replaces.
    static func recoverExtra(_ loginPublic: String, _ sealedKeyset: String, _ sealedRecovery: String) -> String {
        ([loginPublic] + [sealedKeyset, sealedRecovery].map { sha256(Data($0.utf8)).hex }).joined(separator: " ")
    }

    // ------------------------------------------------------------------ one account
    public struct NewAccount {
        public let keyset: Keyset
        public let publicKey: Data
        public let secretKey: Data
        public let secretKeyText: String
        public let recoveryPhrase: String
        public let loginKey: Data
        public let loginSeed: Data
        public let sealedKeyset: String
        public let sealedRecovery: String
    }

    /// Everything a new account needs, made on this device.
    public static func createAccount(username: String, masterPassword: String, passes: Int = ARGON2_PASSES,
                                     memoryKib: Int = ARGON2_MEMORY_KIB, lanes: Int = ARGON2_LANES) throws -> NewAccount {
        let secret = newSecretKey()
        let salt = randomBytes(SALT_LEN)
        let (auk, login, seed) = try deriveAccountKeys(masterPassword, secretKey: secret, username: username, salt: salt,
                                                       passes: passes, memoryKib: memoryKib, lanes: lanes)
        let keyset = newKeyset()
        let phrase = newRecoveryPhrase()
        return NewAccount(keyset: keyset, publicKey: try publicKeyOf(keyset), secretKey: secret,
                          secretKeyText: formatSecretKey(secret), recoveryPhrase: phrase, loginKey: login,
                          loginSeed: seed,
                          sealedKeyset: try sealKeyset(key: auk, keyset: keyset, salt: salt, kdf: KDF_ARGON2ID,
                                                       passes: passes, memoryKib: memoryKib, lanes: lanes),
                          sealedRecovery: try sealRecovery(phrase: phrase, username: username, keyset: keyset))
    }

    /// The keyset, the login key of its format, and the login seed.
    public static func unlockAccount(username: String, masterPassword: String, secretKey: Data,
                                     sealedKeyset: String) throws -> (keyset: Keyset, loginKey: Data, loginSeed: Data) {
        let head = try keysetHeader(sealedKeyset)
        if head.kdf != KDF_ARGON2ID { throw CryptoError("That is a recovery copy, not the account file.") }
        let (auk, login, seed) = try deriveAccountKeys(masterPassword, secretKey: secretKey, username: username,
                                                       salt: head.salt, passes: head.passes, memoryKib: head.memoryKib,
                                                       lanes: head.lanes, fmt: formatOf(head.format))
        return (try openKeyset(key: auk, blob: sealedKeyset), login, seed)
    }

    /// A keyset from SecretSpace 3 sealed again in the current format, salt
    /// and cost KEPT (every device then arrives at the same new login key).
    public static func convertKeyset(username: String, masterPassword: String, secretKey: Data,
                                     sealedKeyset: String)
        throws -> (keyset: Keyset, sealedKeyset: String, loginKey: Data, oldLoginKey: Data) {
        let head = try keysetHeader(sealedKeyset)
        if head.kdf != KDF_ARGON2ID { throw CryptoError("That is a recovery copy, not the account file.") }
        let (keyset, oldLogin, _) = try unlockAccount(username: username, masterPassword: masterPassword,
                                                   secretKey: secretKey, sealedKeyset: sealedKeyset)
        let (auk, login, _) = try deriveAccountKeys(masterPassword, secretKey: secretKey, username: username,
                                                    salt: head.salt, passes: head.passes, memoryKib: head.memoryKib,
                                                    lanes: head.lanes)
        return (keyset, try sealKeyset(key: auk, keyset: keyset, salt: head.salt, kdf: KDF_ARGON2ID,
                                       passes: head.passes, memoryKib: head.memoryKib, lanes: head.lanes),
                login, oldLogin)
    }

    /// The login key this keyset's password and salt give in `fmt`.
    public static func loginKeyFor(username: String, masterPassword: String, secretKey: Data,
                                   sealedKeyset: String, fmt: Format) throws -> Data {
        let head = try keysetHeader(sealedKeyset)
        return try deriveAccountKeys(masterPassword, secretKey: secretKey, username: username, salt: head.salt,
                                     passes: head.passes, memoryKib: head.memoryKib, lanes: head.lanes, fmt: fmt).login
    }

    /// The keyset under a recovery phrase: the account's recovery copy.
    public static func sealRecovery(phrase: String, username: String, keyset: Keyset) throws -> String {
        try sealKeyset(key: try recoveryKey(phrase, username: username), keyset: keyset,
                       salt: Data(count: SALT_LEN), kdf: KDF_NONE, passes: 0, memoryKib: 0, lanes: 0)
    }

    /// What `recovery_sig` covers: whose recovery copy, and which one (the PC's recovery_message).
    static func recoveryMessage(_ username: String, _ sealedRecovery: String) -> Data {
        Data(Py.dumps(PyList([String(decoding: NOW.label("recovery copy"), as: UTF8.self), username,
                              sha256(Data(sealedRecovery.utf8)).hex]), compact: true).utf8)
    }

    /// `recovery_sig`: the account vouches for a recovery copy it just made,
    /// so its other devices know it from junk a server made up. Ed25519 only,
    /// so that every device can check it (an iPhone before iOS 26 has no
    /// ML-DSA): it protects no secret, the copy opens with the phrase alone.
    public static func signRecovery(_ keyset: Keyset, _ username: String, _ sealedRecovery: String) throws -> String {
        try sign(keyset, recoveryMessage(username, sealedRecovery))
    }

    /// Is `signature` this account's own over this recovery copy?
    public static func recoverySigned(_ keyset: Keyset, _ username: String, _ sealedRecovery: String,
                                      _ signature: String) -> Bool {
        guard !signature.isEmpty, let key = try? signingKeyOf(keyset) else { return false }
        return verify(signingKey: key, message: recoveryMessage(username, sealedRecovery), signature: signature)
    }

    /// No recovery copy is near this long (one is under 1 KB).
    static let MAX_RECOVERY_CHARS = 16 * 1024

    /// Does this look like a recovery copy? (Whether it opens, only the 12 words can tell.)
    public static func isRecoveryCopy(_ sealed: String) -> Bool {
        sealed.utf8.count <= MAX_RECOVERY_CHARS && (try? keysetHeader(sealed))?.kdf == KDF_NONE
    }

    /// A vault key's name in the list of keys a vault has had (Account.keyIsOld). It says nothing about the key.
    static func vaultKeyId(_ vaultId: String, _ vaultKey: Data) -> String {
        String(sha256(NOW.label("vault key id|") + Data(vaultId.utf8) + vaultKey).hex.prefix(32))
    }

    public static func recoveryProof(_ keyset: Keyset) throws -> Data {
        try unb64(try completeKeyset(keyset)["recovery_proof"], "recovery proof")
    }

    /// The keyset from the recovery phrase alone (personal accounts).
    public static func recoverAccount(username: String, phrase: String, sealedRecovery: String) throws -> Keyset {
        let head = try keysetHeader(sealedRecovery)
        if head.kdf != KDF_NONE { throw CryptoError("That is the account file, not its recovery copy.") }
        do {
            return try openKeyset(key: try recoveryKey(phrase, username: username, fmt: formatOf(head.format)),
                                  blob: sealedRecovery)
        } catch let e as CryptoError where e.message.contains("Wrong master password") {
            throw CryptoError("That recovery phrase is not the one for this account.")
        }
    }

    /// The same keyset under a new password, with a fresh salt: (sealed, login key, login seed).
    public static func resealWithNewPassword(username: String, keyset: Keyset, newPassword: String, secretKey: Data,
                                             passes: Int = ARGON2_PASSES, memoryKib: Int = ARGON2_MEMORY_KIB,
                                             lanes: Int = ARGON2_LANES) throws
        -> (sealed: String, loginKey: Data, loginSeed: Data) {
        let salt = randomBytes(SALT_LEN)
        let (auk, login, seed) = try deriveAccountKeys(newPassword, secretKey: secretKey, username: username, salt: salt,
                                                       passes: passes, memoryKib: memoryKib, lanes: lanes)
        return (try sealKeyset(key: auk, keyset: keyset, salt: salt, kdf: KDF_ARGON2ID, passes: passes,
                               memoryKib: memoryKib, lanes: lanes), login, seed)
    }
}

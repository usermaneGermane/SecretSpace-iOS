import Crypto
import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Post-quantum protection, step 1 (DESIGN-PQC.md): the account's ML-KEM-768
/// / ML-DSA-65 keys derived from its keyset, their signed publication and the
/// hybrid wrap (version 3) -- the PC's tests/test_pq.py, parts A to C, and the
/// PC's vectors (tools/make_vectors.py, from its make_pq_vectors.py). Android's
/// PqCryptoTest, test for test.
final class PqCryptoTests: XCTestCase {
    private static let v: JSON = {
        let url = Bundle.module.url(forResource: "vectors", withExtension: "json")!
        return try! JSON.parse(try! Data(contentsOf: url))
    }()
    private var v: JSON { Self.v }

    override func setUpWithError() throws {
        // CryptoKit has ML-KEM / ML-DSA from iOS 26 / macOS 26 on; swift-crypto (Linux) always.
        guard ac.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
    }

    private func list(_ name: String) -> [JSON] { v[name]!.arrayValue! }
    private func s(_ c: JSON, _ key: String) -> String { c[key]!.stringValue! }
    private func b(_ c: JSON, _ key: String) -> Data { try! ac.unb64(s(c, key), key) }
    private func map(_ c: JSON, _ key: String) -> [String: String] {
        Dictionary(uniqueKeysWithValues: c[key]!.objectValue!.map { ($0.0, $0.1.stringValue ?? "") })
    }
    private func unb64(_ text: String) -> Data { Data(base64Encoded: text)! }

    /// HKDF-SHA256 called here, not ac.hkdf: the design's inputs, checked independently.
    private func hkdf(_ ikm: Data, _ salt: Data, _ info: Data, _ length: Int = 32) -> Data {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info,
                               outputByteCount: length).withUnsafeBytes { Data($0) }
    }

    private func label(_ text: String) -> Data { Data("SecretSpace4 \(text)".utf8) }

    private func flipped(_ d: Data, _ at: Int, _ bit: UInt8 = 1) -> Data {
        var raw = [UInt8](d)
        raw[at] ^= bit
        return Data(raw)
    }

    // ===================================================================== A. the account's PQ keys
    func testTheSeedsAreHkdfOfThePersonalVaultKeyAsDesigned() throws {
        let ks = ac.newKeyset()
        let pvk = unb64(ks["personal_vault_key"]!)
        let (kem, dsa) = try ac.pqSeeds(ks)
        XCTAssertEqual(hkdf(pvk, label("pq seed"), label("ml-kem-768"), 64), kem)
        XCTAssertEqual(hkdf(pvk, label("pq seed"), label("ml-dsa-65"), 32), dsa)
    }

    func testThePublicKeysComeFromTheSeedsAndOnlyFromTheVaultKey() throws {
        guard #available(iOS 26, macOS 26, *) else { return }
        let ks = ac.newKeyset()
        let (kem, dsa) = try ac.pqSeeds(ks)
        XCTAssertEqual(try MLKEM768.PrivateKey(seedRepresentation: kem, publicKey: nil).publicKey.rawRepresentation,
                       try ac.mlkemPublicOf(ks))
        XCTAssertEqual(try MLDSA65.PrivateKey(seedRepresentation: dsa, publicKey: nil).publicKey.rawRepresentation,
                       try ac.mldsaPublicOf(ks))
        XCTAssertEqual(try ac.mlkemPublicOf(ks).count, 1184)
        XCTAssertEqual(try ac.mldsaPublicOf(ks).count, 1952)
        // ... from the personal vault key, never from the X25519 key (Shor)
        var otherX = ks
        otherX["x25519_private"] = ac.newKeyset()["x25519_private"]
        XCTAssertEqual(try ac.mlkemPublicOf(ks), try ac.mlkemPublicOf(otherX))
        var otherV = ks
        otherV["personal_vault_key"] = ac.newKeyset()["personal_vault_key"]
        XCTAssertNotEqual(try ac.mlkemPublicOf(otherV), try ac.mlkemPublicOf(ks))
        XCTAssertNotEqual(try ac.mldsaPublicOf(otherV), try ac.mldsaPublicOf(ks))
    }

    func testPublishedKeysVerifyAndEveryTamperingIsRefused() throws {
        let ks = ac.newKeyset()
        let other = ac.newKeyset()
        let fields = try ac.signPqKeys(ks, "alex")
        let signing = try ac.signingKeyOf(ks)
        let (k, d) = try ac.verifyPqKeys(signing, "alex", fields)
        XCTAssertEqual(try ac.mlkemPublicOf(ks), k)
        XCTAssertEqual(try ac.mldsaPublicOf(ks), d)
        // NFKC: the same name in another Unicode form is the same name
        _ = try ac.verifyPqKeys(signing, "fiancé", try ac.signPqKeys(ks, "ﬁancé"))

        func with(_ name: String, _ value: String) -> [String: String] { var f = fields; f[name] = value; return f }
        func flip(_ name: String, at: Int = 3) -> [String: String] {
            with(name, ac.b64(flipped(unb64(fields[name]!), at)))
        }
        let bad: [[String: String]] = [
            flip("mlkem_public"), flip("mldsa_public"), flip("pq_sig"), flip("pq_sig_mldsa", at: 200),
            with("mlkem_public", try ac.signPqKeys(other, "alex")["mlkem_public"]!),
            with("pq_sig", ""), [:], with("pq_sig_mldsa", "not base64!"),
        ]
        for (n, f) in bad.enumerated() {
            assertThrows(SecretSpaceCore.CryptoError.self, "case \(n)") { try ac.verifyPqKeys(signing, "alex", f) }
        }
        assertThrows(SecretSpaceCore.CryptoError.self) { try ac.verifyPqKeys(signing, "alexa", fields) }
        assertThrows(SecretSpaceCore.CryptoError.self) { try ac.verifyPqKeys(try ac.signingKeyOf(other), "alex", fields) }
    }

    func testTheEd25519SignatureIsOverTheDesignedMessage() throws {
        let ks = ac.newKeyset()
        let fields = try ac.signPqKeys(ks, "alex")
        let message = Data("SecretSpace4 pq keys|alex".utf8) + (try ac.mlkemPublicOf(ks)) + (try ac.mldsaPublicOf(ks))
        XCTAssertEqual(message, ac.pqKeysMessage("alex", try ac.mlkemPublicOf(ks), try ac.mldsaPublicOf(ks)))
        XCTAssertTrue(ac.verify(signingKey: try ac.signingKeyOf(ks), message: message, signature: fields["pq_sig"]!))
        XCTAssertTrue(ac.mldsaVerify(try ac.mldsaPublicOf(ks), message, unb64(fields["pq_sig_mldsa"]!)))
        XCTAssertFalse(ac.mldsaVerify(try ac.mldsaPublicOf(ks), message + Data([0]), unb64(fields["pq_sig_mldsa"]!)))
    }

    // ===================================================================== B. the hybrid wrap
    private func wrap(_ ks: Keyset, _ member: String = "alex") throws -> (wrapped: String, vaultId: Data, key: Data) {
        let id = ac.newVaultId(), key = ac.newVaultKey()
        return (try ac.wrapKeyPq(recipientPublic: try ac.publicKeyOf(ks), recipientMlkemPublic: try ac.mlkemPublicOf(ks),
                                 vaultKey: key, vaultId: id, member: member), id, key)
    }

    func testAHybridWrapRoundTripsAndIsVersion3Of1181Bytes() throws {
        let ks = ac.newKeyset()
        let w = try wrap(ks)
        let raw = unb64(w.wrapped)
        XCTAssertEqual(raw.count, 1181)
        XCTAssertEqual(raw.count, ac.WRAPPED_PQ_LEN)
        XCTAssertEqual(raw.first, 3)
        XCTAssertEqual(try ac.unwrapKey(ks, wrapped: w.wrapped, vaultId: w.vaultId, member: "alex"), w.key)
        XCTAssertEqual(ac.wrapKind(w.wrapped), "pq")
        XCTAssertEqual(try ac.wrapFormat(w.wrapped), ac.NOW)
    }

    /// An independent unwrap from the layout in DESIGN-PQC.md §4.
    func testTheHybridKeyIsDerivedExactlyAsDesigned() throws {
        guard #available(iOS 26, macOS 26, *) else { return }
        let ks = ac.newKeyset()
        let w = try wrap(ks, "Mária")
        let raw = [UInt8](unb64(w.wrapped))
        let eph = Data(raw[1..<33]), ct = Data(raw[33..<1121]), nonce = Data(raw[1121..<1133])
        let sealed = Data(raw[1133...])
        let ssX = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: unb64(ks["x25519_private"]!))
            .sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: eph))
            .withUnsafeBytes { Data($0) }
        let ssK = try MLKEM768.PrivateKey(seedRepresentation: try ac.pqSeeds(ks).mlkem, publicKey: nil)
            .decapsulate(ct).withUnsafeBytes { Data($0) }
        let xPub = try ac.publicKeyOf(ks)
        let kemPub = try ac.mlkemPublicOf(ks)
        let k = hkdf(ssK + ssX, eph + ct + xPub + Data(SHA256.hash(data: kemPub)), label("wrap key pq"))
        let aad = Data("SecretSpace4 wrap|".utf8) + w.vaultId + Data("|Mária".utf8)
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: sealed.prefix(sealed.count - 16),
                                        tag: sealed.suffix(16))
        XCTAssertEqual(try AES.GCM.open(box, using: SymmetricKey(data: k), authenticating: aad), w.key)
    }

    func testAHybridWrapOpensOnlyForItsAccountVaultAndMember() throws {
        let ks = ac.newKeyset()
        let w = try wrap(ks)
        assertThrows(SecretSpaceCore.CryptoError.self) { try ac.unwrapKey(ks, wrapped: w.wrapped, vaultId: w.vaultId, member: "alexa") }
        assertThrows(SecretSpaceCore.CryptoError.self) { try ac.unwrapKey(ks, wrapped: w.wrapped, vaultId: ac.newVaultId(), member: "alex") }
        assertThrows(SecretSpaceCore.CryptoError.self) { try ac.unwrapKey(ac.newKeyset(), wrapped: w.wrapped, vaultId: w.vaultId, member: "alex") }
        // The same X25519 key but another vault key (so other ML-KEM keys): the X25519 half alone opens nothing.
        var half = ks
        half["personal_vault_key"] = ac.newKeyset()["personal_vault_key"]
        assertThrows(SecretSpaceCore.CryptoError.self) { try ac.unwrapKey(half, wrapped: w.wrapped, vaultId: w.vaultId, member: "alex") }
    }

    func testAnyChangedByteOfAHybridWrapIsRefused() throws {
        let ks = ac.newKeyset()
        let w = try wrap(ks)
        for at in [0, 1, 32, 33, 600, 1120, 1121, 1132, 1133, 1180] {
            let raw = flipped(unb64(w.wrapped), at, 0x40)
            assertThrows(SecretSpaceCore.CryptoError.self, "byte \(at)") {
                try ac.unwrapKey(ks, wrapped: ac.b64(raw), vaultId: w.vaultId, member: "alex")
            }
            assertThrows(SecretSpaceCore.CryptoError.self, "byte \(at), one short") {
                try ac.unwrapKey(ks, wrapped: ac.b64(raw.dropLast()), vaultId: w.vaultId, member: "alex")
            }
        }
    }

    func testHybridIsOnlyWrittenInTheCurrentFormat() throws {
        let ks = ac.newKeyset()
        assertThrows(ValueError.self) {
            try ac.wrapKeyPq(recipientPublic: try ac.publicKeyOf(ks), recipientMlkemPublic: try ac.mlkemPublicOf(ks),
                             vaultKey: ac.newVaultKey(), vaultId: ac.newVaultId(), member: "alex", fmt: ac.OLD)
        }
        assertThrows(SecretSpaceCore.CryptoError.self) {
            try ac.wrapKeyPq(recipientPublic: try ac.publicKeyOf(ks), recipientMlkemPublic: try ac.mlkemPublicOf(ks).dropLast(),
                             vaultKey: ac.newVaultKey(), vaultId: ac.newVaultId(), member: "alex")
        }
    }

    func testClassicWrapsAreUnchangedInBothFormats() throws {
        let ks = ac.newKeyset()
        for (fmt, version) in [(ac.NOW, UInt8(2)), (ac.OLD, UInt8(1))] {
            let id = ac.newVaultId(), key = ac.newVaultKey()
            let wrapped = try ac.wrapKey(recipientPublic: try ac.publicKeyOf(ks), vaultKey: key, vaultId: id,
                                         member: "alex", fmt: fmt)
            let raw = unb64(wrapped)
            XCTAssertEqual(raw.count, 93)
            XCTAssertEqual(raw.first, version)
            XCTAssertEqual(ac.wrapKind(wrapped), "classic")
            XCTAssertEqual(try ac.wrapFormat(wrapped), fmt)
            XCTAssertEqual(try ac.unwrapKey(ks, wrapped: wrapped, vaultId: id, member: "alex"), key)
        }
        XCTAssertEqual(ac.wrapKind("not base64!"), "classic")
    }

    private func newAccount(_ name: String) throws -> (AccountStore, Account) {
        let store = AccountStore(tempDir(name), secrets: cheap)
        let account = try NewAccount.prepare(store, name, "pw", passes: 1, memoryKib: 64, lanes: 1).createHere(store)
        return (store, account)
    }

    /// A vault still in the SecretSpace 3 format keeps classic wraps in that format, even with the switch on.
    func testAnOldFormatVaultNeverGetsAHybridWrap() throws {
        let (_, account) = try newAccount("olda")
        try account.setPqEnabled(true)
        try account.setPqPublished(true)
        XCTAssertTrue(account.pqReady)
        let key = ac.newVaultKey(), id = ac.newVaultId()
        let wrapped = try account.wrapForSelf(key, id, fmt: ac.OLD)
        XCTAssertEqual(unb64(wrapped).first, 1)
        XCTAssertEqual(try ac.wrapFormat(wrapped), ac.OLD)
        XCTAssertEqual(unb64(try account.wrapForSelf(key, id)).first, 3)
        XCTAssertEqual(try ac.unwrapKey(account.keyset, wrapped: wrapped, vaultId: id, member: "olda"), key)
        // ... and the switch alone (keys not on a server) is not enough
        try account.setPqPublished(false)
        XCTAssertEqual(unb64(try account.wrapForSelf(key, id)).first, 2)
    }

    /// Settings: an account on no server just keeps the choice, for when it goes on one.
    func testAnAccountOnNoServerJustStoresTheChoice() throws {
        let (store, account) = try newAccount("solo")
        XCTAssertFalse(account.pqEnabled)
        XCTAssertTrue(OpenAccount(account).pqHint().hasPrefix("Off."))
        XCTAssertEqual(try AccountSync.setPqProtection(account, true), "stored")
        XCTAssertTrue(try store.unlock("solo", "pw").pqEnabled)
        XCTAssertFalse(account.pqPublished)
        XCTAssertEqual(OpenAccount(account).pqHint(), "On. Your keys are published when this account goes on a server.")
        // a vault made now stays classic: nobody has the keys yet
        let made = try account.createVault("Box")
        XCTAssertEqual(ac.wrapKind(account.vaultRecord(made.hex).text("wrapped_key")!), "classic")
        XCTAssertEqual(try AccountSync.setPqProtection(account, false), "off")
        XCTAssertFalse(try store.unlock("solo", "pw").pqEnabled)
    }

    // ===================================================================== C. the vectors every port is held to
    func testTheDeterministicVectorsAreWhatThisCodeMakes() throws {
        XCTAssertEqual(list("pq_keys").count, 3)
        for c in list("pq_keys") {
            let ks = map(c, "keyset")
            let (kem, dsa) = try ac.pqSeeds(ks)
            XCTAssertEqual(ac.b64(kem), s(c, "mlkem_seed"))
            XCTAssertEqual(ac.b64(dsa), s(c, "mldsa_seed"))
            let fields = try ac.signPqKeys(ks, s(c, "username"))
            XCTAssertEqual(fields["mlkem_public"], s(c, "mlkem_public"))
            XCTAssertEqual(fields["mldsa_public"], s(c, "mldsa_public"))
            #if !canImport(CryptoKit)
            XCTAssertEqual(fields["pq_sig"], s(c, "pq_sig"))             // Ed25519: deterministic (not CryptoKit's)
            #endif
            XCTAssertEqual(ac.b64(ac.pqKeysMessage(s(c, "username"), b(c, "mlkem_public"), b(c, "mldsa_public"))),
                           s(c, "message"))
            XCTAssertEqual(try ac.publicKeyOf(ks), b(c, "public_key"))
            XCTAssertEqual(try ac.signingKeyOf(ks), b(c, "signing_key"))
            // the PC's ML-DSA signature (randomised: verify only) holds here, and ours holds too
            XCTAssertTrue(ac.mldsaVerify(b(c, "mldsa_public"), b(c, "message"), b(c, "pq_sig_mldsa")))
            var published: [String: String] = [:]
            for (k, value) in c.objectValue! { if let text = value.stringValue { published[k] = text } }
            let (k, d) = try ac.verifyPqKeys(b(c, "signing_key"), s(c, "username"), published)
            XCTAssertEqual(k, b(c, "mlkem_public"))
            XCTAssertEqual(d, b(c, "mldsa_public"))
            _ = try ac.verifyPqKeys(b(c, "signing_key"), s(c, "username"), fields)
        }
        for c in list("pq_key_messages") {
            let message = try AccountSync.keyMessage(s(c, "vault_hex"), Int(c["generation"]!.intValue!), s(c, "member"),
                                                     s(c, "wrapped"), s(c, "signer"))
            XCTAssertEqual(ac.b64(message), s(c, "message"))
            XCTAssertTrue(ac.verify(signingKey: try ac.signingKeyOf(map(list("pq_keys")[0], "keyset")), message: message,
                                    signature: s(c, "signature")))
            #if !canImport(CryptoKit)
            XCTAssertEqual(try ac.sign(map(list("pq_keys")[0], "keyset"), message), s(c, "signature"))
            #endif
        }
    }

    func testEveryVectorWrapOpensAndEveryBadOneIsRefused() throws {
        XCTAssertGreaterThanOrEqual(list("pq_wraps").count, 6)
        for c in list("pq_wraps") {
            XCTAssertEqual(ac.wrapKind(s(c, "wrapped")), "pq")
            XCTAssertEqual(try ac.unwrapKey(map(c, "keyset"), wrapped: s(c, "wrapped"), vaultId: b(c, "vault_id"),
                                            member: s(c, "member")), b(c, "vault_key"))
        }
        XCTAssertGreaterThanOrEqual(list("pq_wrap_errors").count, 9)
        for c in list("pq_wrap_errors") {
            assertThrows(SecretSpaceCore.CryptoError.self, s(c, "why")) {
                try ac.unwrapKey(map(c, "keyset"), wrapped: s(c, "wrapped"), vaultId: b(c, "vault_id"), member: s(c, "member"))
            }
        }
        XCTAssertGreaterThanOrEqual(list("pq_keys_bad").count, 7)
        for c in list("pq_keys_bad") {
            assertThrows(SecretSpaceCore.CryptoError.self, s(c, "why")) {
                try ac.verifyPqKeys(b(c, "signing_key"), s(c, "username"), map(c, "fields"))
            }
        }
    }
}

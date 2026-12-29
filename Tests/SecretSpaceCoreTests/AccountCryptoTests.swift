import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Every expected value here was made by the PC client's own code (tools/make_vectors.py).
final class AccountCryptoTests: XCTestCase {
    private static let v: JSON = {
        let url = Bundle.module.url(forResource: "vectors", withExtension: "json")!
        return try! JSON.parse(try! Data(contentsOf: url))
    }()
    private var v: JSON { Self.v }

    private func list(_ name: String) -> [JSON] { v[name]!.arrayValue! }

    private func vaultOwner() -> Keyset { map(list("keysets")[0], "keyset") }

    func testArgon2idMatches() throws {
        for c in list("argon2id") {
            XCTAssertEqual(try ac.argon2id(b(c, "secret"), salt: b(c, "salt"), passes: i(c, "passes"),
                                           memoryKib: i(c, "memory_kib"), lanes: i(c, "lanes")), b(c, "out"))
        }
    }

    func testSecretKeysAreSpelledAlike() throws {
        for c in list("secret_keys") {
            XCTAssertEqual(ac.formatSecretKey(b(c, "raw")), s(c, "text"))
            XCTAssertEqual(try ac.parseSecretKey(s(c, "text")), b(c, "raw"))
        }
        for c in list("secret_key_spellings") { XCTAssertEqual(try ac.parseSecretKey(s(c, "text")), b(c, "raw")) }
    }

    func testAWrongSecretKeyIsExplainedAlike() {
        for c in list("secret_key_errors") {
            XCTAssertEqual(error { try ac.parseSecretKey(s(c, "text")) }, s(c, "error"), s(c, "text"))
        }
    }

    func testAccountKeysMatchInBothFormats() throws {
        for c in list("account_keys") {
            let (auk, login, _) = try ac.deriveAccountKeys(s(c, "password"), secretKey: b(c, "secret_key"),
                                                        username: s(c, "username"), salt: b(c, "salt"),
                                                        passes: i(c, "passes"), memoryKib: i(c, "memory_kib"),
                                                        lanes: i(c, "lanes"), fmt: ac.formatOf(i(c, "format")))
            XCTAssertEqual(auk, b(c, "auk"))
            XCTAssertEqual(login, b(c, "login_key"))
        }
    }

    /// 6.0: what signs a login, from both formats.
    func testLoginSeedsMatchInBothFormats() throws {
        XCTAssertEqual(list("login_seeds").count, 6)
        for c in list("login_seeds") {
            let seed = try ac.deriveAccountKeys(s(c, "password"), secretKey: b(c, "secret_key"), username: s(c, "username"),
                                                salt: b(c, "salt"), passes: i(c, "passes"), memoryKib: i(c, "memory_kib"),
                                                lanes: i(c, "lanes"), fmt: ac.formatOf(i(c, "format"))).seed
            XCTAssertEqual(seed, b(c, "login_seed"))
            XCTAssertEqual(try ac.loginPublicOf(seed), s(c, "login_public"))
        }
    }

    func testAKeysetFromThePcOpens() throws {
        for c in list("keysets") {
            let opened = try ac.unlockAccount(username: s(c, "username"), masterPassword: s(c, "password"),
                                              secretKey: b(c, "secret_key"), sealedKeyset: s(c, "sealed"))
            XCTAssertEqual(opened.keyset, map(c, "keyset"))
            XCTAssertEqual(opened.loginKey, b(c, "login_key"))
            XCTAssertEqual(try ac.keysetFormat(s(c, "sealed")).number, i(c, "format"))
            XCTAssertEqual(try ac.publicKeyOf(opened.keyset), b(c, "public_key"))
            XCTAssertEqual(try ac.signingKeyOf(opened.keyset), b(c, "signing_key"))
            XCTAssertEqual(ac.accountFingerprint(publicKey: try ac.publicKeyOf(opened.keyset),
                                                 signingKey: try ac.signingKeyOf(opened.keyset)), s(c, "fingerprint"))
            let hello = Data("hello".utf8)
            #if !canImport(CryptoKit)
            // swift-crypto over BoringSSL signs as the PC does; Apple's
            // CryptoKit adds randomness, so only verification is compared there.
            XCTAssertEqual(try ac.sign(opened.keyset, hello), s(c, "signature_of_hello"))
            #endif
            XCTAssertTrue(ac.verify(signingKey: b(c, "signing_key"), message: hello,
                                    signature: try ac.sign(opened.keyset, hello)))
            XCTAssertTrue(ac.verify(signingKey: b(c, "signing_key"), message: hello, signature: s(c, "signature_of_hello")))
            XCTAssertFalse(ac.verify(signingKey: b(c, "signing_key"), message: Data("hellO".utf8),
                                     signature: s(c, "signature_of_hello")))
            XCTAssertEqual(try ac.recoveryProof(opened.keyset), b(c, "recovery_proof"))
            XCTAssertEqual(error {
                try ac.unlockAccount(username: s(c, "username"), masterPassword: s(c, "password") + "x",
                                     secretKey: b(c, "secret_key"), sealedKeyset: s(c, "sealed"))
            }, "Wrong master password or Secret Key.")
        }
    }

    func testAKeysetSealedHereOpensWithTheSamePasswordAndIsTheCurrentFormat() throws {
        let c = list("keysets")[0]
        let keyset = map(c, "keyset")
        let (sealed, login, seed) = try ac.resealWithNewPassword(username: "alex", keyset: keyset, newPassword: "new-pass",
                                                           secretKey: b(c, "secret_key"), passes: 1, memoryKib: 64,
                                                           lanes: 1)
        XCTAssertEqual(try ac.keysetHeader(sealed).format, 2)
        let opened = try ac.unlockAccount(username: "alex", masterPassword: "new-pass", secretKey: b(c, "secret_key"),
                                          sealedKeyset: sealed)
        XCTAssertEqual(opened.keyset, keyset)
        XCTAssertEqual(opened.loginKey, login)
        XCTAssertEqual(opened.loginSeed, seed)
    }

    func testAnOldKeysetIsConvertedWithItsSaltAndCost() throws {
        let c = list("keysets")[1]                             // format 1
        XCTAssertEqual(i(c, "format"), 1)
        let done = try ac.convertKeyset(username: s(c, "username"), masterPassword: s(c, "password"),
                                        secretKey: b(c, "secret_key"), sealedKeyset: s(c, "sealed"))
        XCTAssertEqual(done.oldLoginKey, b(c, "login_key"))
        XCTAssertEqual(done.keyset, map(c, "keyset"))
        let before = try ac.keysetHeader(s(c, "sealed")), after = try ac.keysetHeader(done.sealedKeyset)
        XCTAssertEqual(after.format, 2)
        XCTAssertEqual(after.salt, before.salt)
        XCTAssertEqual([after.passes, after.memoryKib, after.lanes], [before.passes, before.memoryKib, before.lanes])
        XCTAssertEqual(try ac.loginKeyFor(username: s(c, "username"), masterPassword: s(c, "password"),
                                          secretKey: b(c, "secret_key"), sealedKeyset: s(c, "sealed"), fmt: ac.NOW),
                       done.loginKey)
    }

    func testAnOldKeysetDerivesItsMissingSecretsAsThePcDoes() throws {
        let c = v["completed_keyset"]!
        XCTAssertEqual(try ac.completeKeyset(map(c, "in")), map(c, "out"))
    }

    func testPhrasesMatch() throws {
        for c in list("phrases") {
            XCTAssertEqual(ac.entropyToPhrase(b(c, "entropy")), s(c, "phrase"))
            XCTAssertEqual(try ac.phraseToEntropy(s(c, "phrase").uppercased()), b(c, "entropy"))
            XCTAssertEqual(try ac.recoveryKey(s(c, "phrase"), username: s(c, "username")), b(c, "recovery_key"))
            XCTAssertEqual(try ac.recoveryKey(s(c, "phrase"), username: s(c, "username"), fmt: ac.OLD),
                           b(c, "recovery_key_old"))
            XCTAssertEqual(try ac.recoverAccount(username: s(c, "username"), phrase: s(c, "phrase"),
                                                 sealedRecovery: s(c, "sealed_recovery")), map(c, "keyset"))
        }
        let other = s(list("phrases")[1], "phrase")
        XCTAssertEqual(error {
            try ac.recoverAccount(username: "alex", phrase: other, sealedRecovery: s(list("phrases")[0], "sealed_recovery"))
        }, "That recovery phrase is not the one for this account.")
    }

    func testAWrongPhraseIsExplainedAlike() {
        for c in list("phrase_errors") {
            XCTAssertEqual(error { try ac.phraseToEntropy(s(c, "phrase")) }, s(c, "error"))
        }
    }

    func testVaultsFromThePcOpenInBothFormats() throws {
        let owner = vaultOwner()
        for c in list("vaults") {
            let id = b(c, "vault_id")
            XCTAssertEqual(try ac.wrapFormat(s(c, "wrapped")).number, i(c, "format"))
            XCTAssertEqual(try ac.unwrapKey(owner, wrapped: s(c, "wrapped"), vaultId: id, member: s(c, "member")),
                           b(c, "vault_key"))
            XCTAssertNotNil(error { try ac.unwrapKey(owner, wrapped: s(c, "wrapped"), vaultId: id, member: "maria") })
            let head = try ac.vaultHeader(s(c, "blob"))
            XCTAssertEqual(head.format, i(c, "format"))
            XCTAssertEqual(Int(head.keyGeneration), i(c, "key_generation"))
            XCTAssertEqual(try ac.decryptVault(vaultKey: b(c, "vault_key"), blob: s(c, "blob"), expectVaultId: id),
                           c["data"]!)
            XCTAssertEqual(error {
                try ac.decryptVault(vaultKey: b(c, "vault_key"), blob: s(c, "blob"), expectVaultId: Data(count: 16))
            }, "That file belongs to a different vault.")
            XCTAssertEqual(try ac.openVaultName(vaultKey: b(c, "vault_key"), vaultId: id, sealed: s(c, "sealed_name")),
                           s(c, "name"))
        }
    }

    func testWhatIsMadeHereOpensHere() throws {
        let owner = vaultOwner()
        let id = ac.newVaultId(), key = ac.newVaultKey()
        let wrapped = try ac.wrapKey(recipientPublic: try ac.publicKeyOf(owner), vaultKey: key, vaultId: id, member: "alex")
        XCTAssertEqual(try ac.unwrapKey(owner, wrapped: wrapped, vaultId: id, member: "alex"), key)
        let data = list("vaults")[0]["data"]!
        XCTAssertEqual(try ac.decryptVault(vaultKey: key, blob: try ac.encryptVault(vaultKey: key, vaultId: id,
                                                                                    keyGeneration: 3, data: data),
                                           expectVaultId: id), data)
        XCTAssertEqual(try ac.openVaultName(vaultKey: key, vaultId: id,
                                            sealed: try ac.sealVaultName(vaultKey: key, vaultId: id, name: "Ünïcode ✓")),
                       "Ünïcode ✓")
        let phrase = ac.newRecoveryPhrase()
        XCTAssertEqual(try ac.recoverAccount(username: "alex", phrase: phrase,
                                             sealedRecovery: try ac.sealRecovery(phrase: phrase, username: "alex",
                                                                                 keyset: owner)), owner)
        let made = try ac.createAccount(username: "Mária", masterPassword: "ﬁancé Ω", passes: 1, memoryKib: 64, lanes: 1)
        let opened = try ac.unlockAccount(username: "Mária", masterPassword: "fiancé Ω",          // NFKC: ﬁ == fi
                                          secretKey: try ac.parseSecretKey(made.secretKeyText),
                                          sealedKeyset: made.sealedKeyset)
        XCTAssertEqual(opened.keyset, made.keyset)
        XCTAssertEqual(opened.loginKey, made.loginKey)
    }

    func testJsonIsSpelledAsOnThePc() throws {
        for c in list("json_dumps") {
            let value = c["value"]!
            XCTAssertEqual(value.dumps(), s(c, "plain"))
            XCTAssertEqual(value.dumps(sortKeys: true), s(c, "sorted"))
            XCTAssertEqual(try JSON.parse(s(c, "plain")), value)
        }
    }

    func testDamagedFilesAreNamed() throws {
        XCTAssertEqual(error { try ac.keysetHeader("not base64!") }, "The account file is damaged (not valid base64).")
        XCTAssertEqual(error { try ac.keysetHeader(ac.b64(Data(count: 80))) }, "That is not a SecretSpace account file.")
        XCTAssertEqual(error { try ac.vaultHeader(ac.b64(Data(count: 80))) }, "That is not a SecretSpace vault.")
        var raw = try ac.unb64(s(list("keysets")[0], "sealed"), "x")
        raw[raw.startIndex + 6] = 0x7F                                     // memory: far too much
        XCTAssertEqual(error { try ac.keysetHeader(ac.b64(raw)) },
                       "The account file asks for an unreasonable key derivation cost; it is damaged or not SecretSpace's.")
    }

    func testTheVectorsCoverWhatTheyShould() {
        XCTAssertEqual(list("vaults").count, 2)
        XCTAssertTrue(list("argon2id").contains { i($0, "memory_kib") == ac.ARGON2_MEMORY_KIB })
        XCTAssertEqual(Set(list("account_keys").map { i($0, "format") }), [1, 2])
    }

    // ------------------------------------------------------------------ helpers
    private func s(_ c: JSON, _ key: String) -> String { c[key]!.stringValue! }
    private func i(_ c: JSON, _ key: String) -> Int { Int(c[key]!.intValue!) }
    private func b(_ c: JSON, _ key: String) -> Data { try! ac.unb64(s(c, key), key) }
    private func map(_ c: JSON, _ key: String) -> Keyset {
        Dictionary(uniqueKeysWithValues: c[key]!.objectValue!.map { ($0.0, $0.1.stringValue!) })
    }

    /// The CryptoError's sentence, or nil when nothing was thrown.
    private func error<T>(_ body: () throws -> T) -> String? {
        do { _ = try body(); return nil } catch let e as CryptoError { return e.message } catch { return "\(error)" }
    }
}

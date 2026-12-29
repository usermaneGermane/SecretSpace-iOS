import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Whose vault key to take, and the Secret Key kept on the device -- against the PC's own output.
final class KeyTrustTests: XCTestCase {
    private var v: Obj { Vectors.crypto }
    private func list(_ name: String) -> [Obj] { (v[name] as! PyList).objs }
    private func s(_ o: Obj, _ key: String) -> String { o[key] as! String }

    private var owner: Keyset {
        Dictionary(uniqueKeysWithValues: (list("keysets")[0]["keyset"] as! Obj).map { ($0.key, $0.value as! String) })
    }

    /// alex, open, on a phone of its own (no server: these checks need none).
    private func alex() throws -> Account {
        let store = AccountStore(tempDir("phone"), secrets: cheap)
        let info: JSON = .object([("format", .int(2)), ("personal_vault", .string(String(repeating: "00", count: 16)))])
        try FileManager.default.createDirectory(at: try store.accountDir("alex"), withIntermediateDirectories: true)
        try store.writeInfo("alex", info, try SealedInfo.key(owner))
        return try Account(store, "alex", info, owner, Data(count: 16), nil, nil)
    }

    private func noServer() throws -> AccountServer { try AccountServer("http://127.0.0.1:9") }

    func testTheSignedMessageIsThePcsByteForByte() throws {
        for c in list("key_messages") {
            let made = try AccountSync.keyMessage(s(c, "vault_hex"), c["generation"] as! Int, s(c, "member"),
                                                  s(c, "wrapped"), s(c, "signer"))
            XCTAssertEqual(made, try ac.unb64(s(c, "message"), "message"), s(c, "member"))
            XCTAssertTrue(ac.verify(signingKey: try ac.signingKeyOf(owner), message: made, signature: s(c, "signature")))
        }
    }

    private func offered(member: String = "alex", generation: Int = 0, signer: String = "alex", sig: String? = nil,
                         wrapped: String? = nil) throws -> JSON {
        let wrapped = wrapped ?? s(list("vaults")[0], "wrapped")
        let vault = try ac.unb64(s(list("vaults")[0], "vault_id"), "id").hex
        let signature = try sig ?? ac.sign(owner, try AccountSync.keyMessage(vault, generation, member, wrapped, signer))
        return .object([("id", .string(vault)), ("key_generation", .int(Int64(generation))), ("wrapped_key", .string(wrapped)),
                        ("key_signer", .string(signer)), ("key_sig", .string(signature))])
    }

    func testAKeySignedByThisAccountIsTaken() throws {
        XCTAssertEqual(try AccountSync.checkKey(try alex(), try noServer(), try offered(), "Team"), "alex")
    }

    func testAKeyWithoutASignatureIsRefused() throws {
        let e = assertThrows(KeyNotTrusted.self) { try AccountSync.checkKey(try alex(), try noServer(), try offered(sig: ""), "Team") }
        XCTAssertTrue(e?.message.contains("has no signature") ?? false)
    }

    func testAKeyTheSignatureDoesNotCoverIsRefused() throws {
        let good = try offered()
        let swapped = good.with(("wrapped_key", .string(s(list("vaults")[1], "wrapped"))))
        let e = assertThrows(KeyNotTrusted.self) { try AccountSync.checkKey(try alex(), try noServer(), swapped, "Team") }
        XCTAssertTrue(e?.message.contains("is not signed by") ?? false)
        let otherGeneration = good.with(("key_generation", .int(1)))
        assertThrows(KeyNotTrusted.self) { try AccountSync.checkKey(try alex(), try noServer(), otherGeneration, "Team") }
    }

    func testANewKeyFromSomeoneNeverCheckedIsRefusedForAVaultHeldHere() throws {
        let account = try alex()
        let server = try noServer()
        // maria's keys are alex's own here, so her signature checks out -- only trust is missing.
        try account.rememberContact("maria", try ac.publicKeyOf(owner), try ac.signingKeyOf(owner), false)
        let fromMaria = try offered(generation: 3, signer: "maria")
        let e = assertThrows(KeyNotTrusted.self) {
            try AccountSync.checkKey(account, server, fromMaria, "Team", heldFrom: "alex")
        }
        XCTAssertTrue(e?.message.contains("never checked") ?? false)
        // the one who signed the key held now may change it ...
        XCTAssertEqual(try AccountSync.checkKey(account, server, fromMaria, "Team", heldFrom: "maria"), "maria")
        // ... and so may anyone whose fingerprint the user compared
        try account.rememberContact("maria", try ac.publicKeyOf(owner), try ac.signingKeyOf(owner), true)
        XCTAssertEqual(try AccountSync.checkKey(account, server, fromMaria, "Team", heldFrom: "alex"), "maria")
        // for a vault new to this phone, a known signer is enough
        try account.rememberContact("maria", try ac.publicKeyOf(owner), try ac.signingKeyOf(owner), false)
        XCTAssertEqual(try AccountSync.checkKey(account, server, fromMaria, "Team"), "maria")
    }

    func testASecretKeyKeptByThePcOpensHere() throws {
        let store = PasswordSecretStore()
        for c in list("secret_store") {
            let record = Py.json(c["record"])
            XCTAssertEqual(try store.unprotect(record, username: s(c, "username"), password: s(c, "password")),
                           try ac.unb64(s(c, "secret"), "s"))
            let e = assertThrows(CryptoError.self) {
                try store.unprotect(record, username: s(c, "username"), password: s(c, "password") + "x")
            }
            XCTAssertEqual(e?.message, "Wrong master password or Secret Key.")
            // bound to its account: another name does not open it
            assertThrows(CryptoError.self) { try store.unprotect(record, username: "someone", password: s(c, "password")) }
        }
    }

    func testASecretKeyKeptHereOpensHereAndOnlyWithItsPassword() throws {
        let store = cheap
        let secret = ac.newSecretKey()
        let record = try store.protect(secret, username: "M\u{e1}ria", password: "\u{fb01}anc\u{e9} \u{3a9}")
        XCTAssertEqual(record.int("passes"), 1)
        XCTAssertEqual(try store.unprotect(record, username: "M\u{e1}ria", password: "fianc\u{e9} \u{3a9}"), secret)  // NFKC
        assertThrows(SecretKeyUnavailable.self) { try store.unprotect(nil, username: "M\u{e1}ria", password: "x") }
        assertThrows(SecretKeyUnavailable.self) {
            try store.unprotect(.object([("scheme", .string("dpapi"))]), username: "M\u{e1}ria", password: "x")
        }
    }
}

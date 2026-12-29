import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Files made HERE, for the PC's code to open (tools/check_on_pc.py): the
/// other half of vectors.json. Written to build/made-on-iphone.json in the
/// repository (or to $SECRETSPACE_EXPORT).
final class ExportForPcTests: XCTestCase {
    func testExport() throws {
        let secret = ac.newSecretKey()
        let (sealed, login, seed) = try ac.resealWithNewPassword(username: "alex", keyset: ac.newKeyset(),
                                                           newPassword: "pässwörd ﬁ", secretKey: secret,
                                                           passes: 1, memoryKib: 64, lanes: 1)
        let keyset = try ac.unlockAccount(username: "alex", masterPassword: "pässwörd ﬁ", secretKey: secret,
                                          sealedKeyset: sealed).keyset
        let id = ac.newVaultId(), key = ac.newVaultKey()
        let phrase = ac.newRecoveryPhrase()
        let data = try JSON.parse(#"{"accounts":[{"id":"x","site":"Bänk ✓","password":"p\"q\n","n":1.5}]}"#)
        // How account.json keeps the Secret Key from 5.1.7 on: the PC must ask for the Emergency Kit.
        let stored = try DeviceSecretStore(FakeDeviceKeys(), password: cheap)
            .protect(secret, username: "alex", password: "pässwörd ﬁ")
        // 6.0: what a login, a new password and a recovery sign here
        let loginPublic = try ac.loginPublicOf(seed)
        let fields = ["alex", String(repeating: "N", count: 40), String(repeating: "ab", count: 32),
                      try AccountServer.originOf("https://Pass.Example.com")]
        func message(_ what: String, _ extra: String) throws -> Data {
            try ac.loginMessage(what, fields[0], fields[1], fields[2], fields[3], extra)
        }
        let out: JSON = .object([
            ("login_seed", .string(ac.b64(seed))), ("login_public", .string(loginPublic)),
            ("signed_fields", .array(fields.map { .string($0) })),
            ("signed_login", .string(try ac.signLogin(seed, try message(ac.LOGIN, "-")))),
            ("signed_login_key", .string(try ac.sign(keyset, try message(ac.LOGIN_KEY, loginPublic)))),
            ("signed_recover", .string(try ac.sign(keyset, try message(
                ac.RECOVER, ac.recoverExtra(loginPublic, sealed, "copy ✓"))))),
            ("stored_secret_key", stored),
            ("username", .string("alex")), ("password", .string("pässwörd ﬁ")),
            ("secret_key_text", .string(ac.formatSecretKey(secret))), ("sealed_keyset", .string(sealed)),
            ("login_key", .string(ac.b64(login))),
            ("keyset", JSON(keyset)),
            ("vault_id", .string(ac.b64(id))), ("vault_key", .string(ac.b64(key))),
            ("wrapped", .string(try ac.wrapKey(recipientPublic: try ac.publicKeyOf(keyset), vaultKey: key,
                                               vaultId: id, member: "alex"))),
            ("blob", .string(try ac.encryptVault(vaultKey: key, vaultId: id, keyGeneration: 4, data: data))),
            ("data", data),
            ("sealed_name", .string(try ac.sealVaultName(vaultKey: key, vaultId: id, name: "Wörk ✓"))),
            ("phrase", .string(phrase)),
            ("sealed_recovery", .string(try ac.sealRecovery(phrase: phrase, username: "alex", keyset: keyset))),
            ("signature", .string(try ac.sign(keyset, Data("hello".utf8)))),
        ])
        let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let target = ProcessInfo.processInfo.environment["SECRETSPACE_EXPORT"].map { URL(fileURLWithPath: $0) }
            ?? repo.appendingPathComponent("build/made-on-iphone.json")
        try FileManager.default.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(out.dumps().utf8).write(to: target)
    }

    /// Post-quantum (DESIGN-PQC.md §7): the PQ keys, their two signatures,
    /// hybrid wraps, (step 2a, §11) key_sig / key_sig_pq pairs and (step 2b, §13) a change log with its
    /// post-quantum seals made HERE, for the PC's code to check and open
    /// (tools/check_on_pc.py). Written to build/iphone-pq-made.json (or to
    /// $SECRETSPACE_PQ_EXPORT).
    func testExportPostQuantum() throws {
        guard ac.pqAvailable else { throw XCTSkip("no ML-KEM / ML-DSA before iOS 26 / macOS 26") }
        var accounts: [JSON] = []
        for user in ["alex", "Mária", "ﬁancé"] {
            let keyset = ac.newKeyset()
            let (kem, dsa) = try ac.pqSeeds(keyset)
            let fields = try ac.signPqKeys(keyset, user)
            var wraps: [JSON] = []
            var keySigs: [JSON] = []
            for _ in 0..<2 {
                let id = ac.newVaultId(), key = ac.newVaultKey()
                let wrapped = try ac.wrapKeyPq(recipientPublic: try ac.publicKeyOf(keyset),
                                               recipientMlkemPublic: try ac.mlkemPublicOf(keyset),
                                               vaultKey: key, vaultId: id, member: user)
                wraps.append(.object([
                    ("vault_id", .string(ac.b64(id))), ("vault_key", .string(ac.b64(key))),
                    ("wrapped", .string(wrapped)),
                ]))
                // step 2a: key_sig_pq (ML-DSA-65) next to key_sig (Ed25519), over the same key message
                for (member, generation) in [(user, 0), ("bob \u{2713}", 3)] {
                    let message = try AccountSync.keyMessage(id.hex, generation, member, wrapped, user)
                    keySigs.append(.object([
                        ("vault_hex", .string(id.hex)), ("generation", .int(Int64(generation))),
                        ("member", .string(member)), ("wrapped", .string(wrapped)), ("signer", .string(user)),
                        ("message", .string(ac.b64(message))), ("key_sig", .string(try ac.sign(keyset, message))),
                        ("key_sig_pq", .string(try ac.signPq(keyset, message))),
                    ]))
                }
            }
            // step 2b: a change log signed here and its post-quantum seals (two syncs' worth)
            let vaultHex = ac.newVaultId().hex
            let lines: [Obj] = try (0..<3).map { n in
                let line = Obj([("id", ac.randomBytes(8).hex), ("at", "2026-12-06T09:0\(n):00+00:00"), ("by", user),
                                ("action", Changelog.EDITED), ("entry", "e\(n)"), ("title", "Bänk ✓ \(n)"),
                                ("fields", PyList(["password", "notes"])), ("count", 0), ("sig", ""),
                                ("v", ac.NOW.number)])
                line["sig"] = try ac.sign(keyset, Changelog.message(vaultHex, line))
                return line
            }
            let first = try XCTUnwrap(try Changelog.makeSeal(keyset, vaultHex, user, Array(lines.prefix(2))))
            let second = try XCTUnwrap(try Changelog.makeSeal(keyset, vaultHex, user, lines, [first]))
            let hashed = lines.map { line -> Obj in
                let copy = line.copy()
                copy["hash"] = Changelog.lineHash(vaultHex, line)
                return copy
            }
            let changeLog: JSON = .object([
                ("vault_hex", .string(vaultHex)),
                ("lines", Py.json(PyList(hashed))),
                ("seals", Py.json(PyList([first, second]))),
                ("messages", .array([first, second].map { .string(ac.b64(Changelog.sealMessage(vaultHex, $0))) })),
            ])
            accounts.append(.object([
                ("username", .string(user)), ("keyset", JSON(keyset)),
                ("mlkem_seed", .string(ac.b64(kem))), ("mldsa_seed", .string(ac.b64(dsa))),
                ("fields", .object(["mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"].map { ($0, .string(fields[$0]!)) })),
                ("wraps", .array(wraps)),
                ("mldsa_hello", .string(ac.b64(try ac.mldsaSign(keyset, Data("hello".utf8))))),
                ("key_sigs", .array(keySigs)),
                ("change_log", changeLog),
                // 5.0: the fingerprint v2 this iPhone reads out (DESIGN-PQC.md §14 item 6), and the 4.x one
                ("fingerprint_v2", .string(try ac.ownFingerprint(keyset))),
                ("fingerprint_v1", .string(ac.accountFingerprint(publicKey: try ac.publicKeyOf(keyset),
                                                                 signingKey: try ac.signingKeyOf(keyset)))),
            ]))
        }
        let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let target = ProcessInfo.processInfo.environment["SECRETSPACE_PQ_EXPORT"].map { URL(fileURLWithPath: $0) }
            ?? repo.appendingPathComponent("build/iphone-pq-made.json")
        try FileManager.default.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(JSON.object([("accounts", .array(accounts))]).dumps().utf8).write(to: target)
    }
}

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
        let (sealed, login) = try ac.resealWithNewPassword(username: "alex", keyset: ac.newKeyset(),
                                                           newPassword: "pässwörd ﬁ", secretKey: secret,
                                                           passes: 1, memoryKib: 64, lanes: 1)
        let keyset = try ac.unlockAccount(username: "alex", masterPassword: "pässwörd ﬁ", secretKey: secret,
                                          sealedKeyset: sealed).keyset
        let id = ac.newVaultId(), key = ac.newVaultKey()
        let phrase = ac.newRecoveryPhrase()
        let data = try JSON.parse(#"{"accounts":[{"id":"x","site":"Bänk ✓","password":"p\"q\n","n":1.5}]}"#)
        let out: JSON = .object([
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
}

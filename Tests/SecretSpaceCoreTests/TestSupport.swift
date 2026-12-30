import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// The test data the PC's own code made (tools/make_vectors.py, tools/make_merge_vectors.py).
enum Vectors {
    static func load(_ name: String) -> Obj {
        let url = Bundle.module.url(forResource: name, withExtension: "json")!
        return try! Py.loads(String(decoding: try! Data(contentsOf: url), as: UTF8.self)) as! Obj
    }
    nonisolated(unsafe) static let crypto: Obj = load("vectors")
    nonisolated(unsafe) static let merge: Obj = load("merge-vectors")
}

/// Python's `==` on two values, with both spelled out when they differ.
func assertPy(_ a: Any?, _ b: Any?, _ message: @autoclosure () -> String = "", file: StaticString = #filePath,
              line: UInt = #line) {
    if !Py.eq(a, b) {
        XCTFail("\(message())\n  got:      \(Py.dumps(Py.norm(a), sortKeys: true))\n  expected: \(Py.dumps(Py.norm(b), sortKeys: true))",
                file: file, line: line)
    }
}

/// The error `body` threw, which must be an `E`.
@discardableResult
func assertThrows<E: Error, T>(_ errorType: E.Type, _ message: @autoclosure () -> String = "", file: StaticString = #filePath,
                               line: UInt = #line, _ body: () throws -> T) -> E? {
    do {
        _ = try body()
        XCTFail("nothing was thrown, \(E.self) expected. \(message())", file: file, line: line)
    } catch let e as E {
        return e
    } catch {
        XCTFail("\(type(of: error)) (\(messageOf(error))) thrown, \(E.self) expected. \(message())", file: file, line: line)
    }
    return nil
}

func tempDir(_ tag: String) -> URL {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("ss-\(tag)-\(UUID().uuidString)")
    try! FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

/// A Secret Key store as cheap as the tests' Argon2 settings.
let cheap = PasswordSecretStore(1, 64, 1)

/// An account on this phone only, made the way a sign-in writes one (the
/// Kotlin tests' `local()`); `phrase`: its recovery phrase.
func localAccount(phrase: String = ac.newRecoveryPhrase()) throws -> (AccountStore, OpenAccount) {
    let store = AccountStore(tempDir("phone"), secrets: cheap)
    let keyset = ac.newKeyset()
    let secret = ac.newSecretKey()
    let salt = ac.randomBytes(16)
    let (auk, login, seed) = try ac.deriveAccountKeys("pw", secretKey: secret, username: "dana", salt: salt, passes: 1,
                                                      memoryKib: 64, lanes: 1)
    let me: JSON = .object([
        ("personal_vault", .string(ac.newVaultId().hex)),
        ("public_key", .string(ac.b64(try ac.publicKeyOf(keyset)))),
        ("keyset", .string(try ac.sealKeyset(key: auk, keyset: keyset, salt: salt, kdf: ac.KDF_ARGON2ID, passes: 1,
                                             memoryKib: 64, lanes: 1))),
        ("recovery", .string(try ac.sealRecovery(phrase: phrase, username: "dana", keyset: keyset))),
    ])
    let account = try store.adoptFromServer("dana", me, keyset, secret, login, seed, "pw", .emptyObject)
    try account.saveVault(Entries.emptyVault())
    let open = OpenAccount(try store.unlock("dana", "pw"))
    open.load()
    return (store, open)
}

func sites(_ list: [Obj]) -> [String] { list.map { Py.text($0, "site") } }

/// tools/lab_server.py: a real server the PC's code filled, and the PC's
/// code on call. Without it the lab tests are skipped -- except in CI, which
/// sets SECRETSPACE_LAB_REQUIRED so a lab that did not start fails instead.
enum Lab {
    static var file: String? {
        let f = ProcessInfo.processInfo.environment["SECRETSPACE_LAB"] ?? ""
        return f.isEmpty ? nil : f
    }

    nonisolated(unsafe) static var cached: JSON? = nil

    static var lab: JSON {
        if cached == nil { cached = try! JSON.parse(try! URL(fileURLWithPath: file!).readString()) }
        return cached!
    }

    /// Skips the test without a lab (fails instead when one is required).
    static func need(file: StaticString = #filePath, line: UInt = #line) throws {
        if ProcessInfo.processInfo.environment["SECRETSPACE_LAB_REQUIRED"] == "1" && Lab.file == nil {
            XCTFail("SECRETSPACE_LAB is not set: the lab server did not start", file: file, line: line)
        }
        if Lab.file == nil { throw XCTSkip("no lab server (tools/lab_server.py)") }
    }

    static func s(_ key: String) -> String { lab[key]!.stringValue! }
    static func person(_ who: String) -> [String: String] {
        Dictionary(uniqueKeysWithValues: lab[who]!.objectValue!.map { ($0.0, $0.1.stringValue!) })
    }
    static var url: String { s("url") }
    static var ca: String { s("ca_file") }

    /// One step on a PC, done by the PC's own code.
    @discardableResult
    static func pc(_ action: String, _ body: Obj = Obj(), file: StaticString = #filePath, line: UInt = #line) -> Obj {
        var request = URLRequest(url: URL(string: s("control") + "/" + action)!, timeoutInterval: 180)
        request.httpMethod = "POST"
        request.httpBody = Data(Py.dumps(body).utf8)
        let (data, status, error) = Http.send(request, session: URLSession(configuration: .ephemeral, delegate: Collector(), delegateQueue: nil))
        if let error {
            XCTFail("the PC could not \(action): \(error)", file: file, line: line)
            return Obj()
        }
        let reply = (try? Py.loads(String(decoding: data, as: UTF8.self))) as? Obj ?? Obj()
        if status != 200 {
            XCTFail("the PC could not \(action): \(Py.str(reply["error"]))\n\(Py.str(reply["trace"]))", file: file, line: line)
        }
        return reply
    }

    /// `who` signed in on a fresh phone.
    static func signIn(_ who: String, tag: String, secrets: SecretStore = PasswordSecretStore()) throws -> OpenAccount {
        let p = person(who)
        let store = AccountStore(tempDir(tag), secrets: secrets)
        let signed = try AccountSync.signIn(store, url, ca, who, p["password"]!, p["secret_key_text"]!)
        let open = OpenAccount(signed.account)
        open.load()
        return open
    }

    /// A Sync with no question to answer.
    @discardableResult
    static func sync(_ open: OpenAccount, file: StaticString = #filePath, line: UInt = #line) throws -> OpenAccount.SyncReport {
        try open.sync { _, result in
            XCTFail("no conflicts expected: \(result.conflicts)", file: file, line: line)
            return nil
        }
    }

    /// The PC's vaults of `who` after its sync: name -> {data, log, role, gone}.
    static func pcVaults(_ who: String) -> Obj { pc("sync", ["who": who])["vaults"] as? Obj ?? Obj() }

    static func sitesIn(_ vault: Any?) -> [String] { sites(Entries.accountsOf((vault as? Obj)?["data"] as? Obj ?? Obj())) }
}

extension Account {
    /// The vault under another, newer key here than on the server (which is what a server offering an older one looks
    /// like). Only a higher number would not do: since 5.4 the key itself counts.
    func holdNewerKey(_ id: String, _ generation: Int) throws {
        try rekeyVault(id, try wrapForSelf(AccountCrypto.newVaultKey(), try id.fromHex()), generation)
    }

    /// Back to `key`, as the server has it, as if there had never been another one.
    func holdKeyAgain(_ id: String, _ key: Data, _ record: JSON) throws {
        try setInfo("vault_keys_seen", .emptyObject)
        try rekeyVault(id, try wrapForSelf(key, try id.fromHex()), 1_000)
        try setInfo("vault_keys_seen", .emptyObject)
        try markVault(id, ("key_generation", .int(Int64(record.int("key_generation") ?? 0))),
                      ("wrapped_key", record["wrapped_key"]!))
    }
}

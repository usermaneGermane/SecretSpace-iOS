import Foundation
import XCTest
@testable import SecretSpaceCore

/// A server in memory for the account "dana" that does what a server does, and
/// lies where a test tells it to. No lab needed.
final class EvilServer: AccountServer {
    struct Person {
        let name: String
        let keyset: Keyset
        init(_ name: String) { self.name = name; keyset = AccountCrypto.newKeyset() }

        func publicKeys(as shown: String? = nil) throws -> JSON {
            .object([("username", .string(shown ?? name)),
                     ("public_key", .string(AccountCrypto.b64(try AccountCrypto.publicKeyOf(keyset)))),
                     ("signing_key", .string(AccountCrypto.b64(try AccountCrypto.signingKeyOf(keyset))))]
                    + (try AccountCrypto.signPqKeys(keyset, name)).map { ($0.key, JSON.string($0.value)) })
        }

        /// This person's copy of a vault key, or one they make for `to`: (wrapped, key_sig, key_sig_pq).
        func wrap(_ key: Data, _ vaultId: String, _ generation: Int, to: Person, recipient: Keyset? = nil) throws
            -> (String, String, String) {
            let theirs = recipient ?? to.keyset
            let wrapped = try AccountCrypto.wrapKeyPq(recipientPublic: try AccountCrypto.publicKeyOf(theirs),
                                                      recipientMlkemPublic: try AccountCrypto.mlkemPublicOf(theirs),
                                                      vaultKey: key, vaultId: try vaultId.fromHex(), member: to.name)
            let message = try AccountSync.keyMessage(vaultId, generation, to.name, wrapped, name)
            return (wrapped, try AccountCrypto.sign(keyset, message), try AccountCrypto.signPq(keyset, message))
        }
    }

    final class Vault {
        var name = "", blob: String? = nil, revision = 0, generation = 0
        var members: [(name: String, role: String, wrap: String)] = []
        var wrapped = "", sig = "", sigPq = "", signer = ""
    }

    let account: Account
    var people: [String: Person] = [:]
    var vaults: [String: Vault] = [:]
    /// Ids that belong to a vault of somebody else.
    var taken: Set<String> = []
    /// Vaults it says nothing about any more.
    var hidden: Set<String> = []
    /// Listed in /v2/me as they stand.
    var extraListed: [JSON] = []
    /// What dana is, by its word.
    var roles: [String: String] = [:]
    var recovery: String? = nil
    var recoverySig: String? = nil
    /// Its answer about a name, instead of the true one.
    var answers: [String: JSON] = [:]
    var sent: [(method: String, path: String, body: JSON?)] = []
    var onCreate: ((String) -> Void)? = nil
    /// What happens on the phone while a request is on its way, and while its answer is.
    var before: ((_ method: String, _ path: String) throws -> Void)? = nil
    var after: ((_ method: String, _ path: String) throws -> Void)? = nil

    init(_ open: OpenAccount) throws {
        account = open.account
        try account.setServer("https://evil.example")
        try super.init("https://evil.example")
    }

    func rotates() -> [JSON] { sent.filter { $0.path.hasSuffix("/rotate") }.compactMap { $0.body } }

    /// It puts someone into a vault by itself.
    func smuggle(_ who: String, into id: String, wrap: String = "classic") {
        if people[who] == nil { people[who] = Person(who) }
        vaults[id]!.members.append((who, "editor", wrap))
    }

    /// A vault of `owner`'s, shared with dana.
    func shareWithDana(_ id: String, by owner: Person, key: Data, generation: Int, name: String, role: String) throws {
        let v = vaults[id] ?? Vault()
        let dana = Person("dana")
        (v.wrapped, v.sig, v.sigPq) = try owner.wrap(key, id, generation, to: dana, recipient: account.keyset)
        v.signer = owner.name
        v.generation = generation
        v.name = try AccountCrypto.sealVaultName(vaultKey: key, vaultId: try id.fromHex(), name: name)
        v.members = [(owner.name, "owner", "pq"), ("dana", role, "pq")]
        vaults[id] = v
        roles[id] = role
        people[owner.name] = owner
    }

    private func whatItSays() throws -> JSON {
        var list: [JSON] = [.object([("id", .string(account.personalId)), ("kind", .string("personal")),
                                     ("revision", .int(Int64(vaults[account.personalId]?.revision ?? 0)))])]
        for (id, v) in vaults.sorted(by: { $0.key < $1.key }) where id != account.personalId && !hidden.contains(id) {
            list.append(.object([
                ("id", .string(id)), ("kind", .string("shared")), ("name", .string(v.name)),
                ("revision", .int(Int64(v.revision))), ("role", .string(roles[id] ?? "owner")),
                ("members", .int(Int64(v.members.count))), ("key_generation", .int(Int64(v.generation))),
                ("wrapped_key", .string(v.wrapped)), ("key_sig", .string(v.sig)), ("key_sig_pq", .string(v.sigPq)),
                ("key_signer", .string(v.signer)),
            ]))
        }
        var out: [(String, JSON)] = [
            ("username", .string("dana")), ("personal_vault", .string(account.personalId)), ("can_recover", .bool(true)),
            ("signing_key", .string(try account.signingKey)),
            ("mlkem_public", .string(AccountCrypto.b64(try AccountCrypto.mlkemPublicOf(account.keyset)))),
            ("vaults", .array(list + extraListed)),
        ]
        if let recovery { out.append(("recovery", .string(recovery))) }
        if let recoverySig { out.append(("recovery_sig", .string(recoverySig))) }
        return .object(out)
    }

    /// Another device changes a vault on the server.
    func elsewhere(_ id: String, _ change: (Obj) throws -> Void) throws {
        let file = try account.vaultFile(id)
        let data = try vaults[id]!.blob.map { try file.decrypt($0) } ?? Entries.emptyVault()
        try change(data)
        vaults[id]!.blob = try file.encryptForServer(data)
        vaults[id]!.revision += 1
    }

    /// What the server holds of a vault.
    func holds(_ id: String) throws -> Obj { try account.vaultFile(id).decrypt(vaults[id]!.blob!) }

    override func exchange(_ method: String, _ path: String, _ body: JSON? = nil, headers: [String: String] = [:],
                           signed: SignedBody? = nil) throws -> JSON {
        try before?(method, path)
        let reply = try answer(method, path, body)
        try after?(method, path)
        return reply
    }

    private func answer(_ method: String, _ path: String, _ body: JSON?) throws -> JSON {
        sent.append((method, path, body))
        let parts = path.split(separator: "/").map(String.init)
        if path == "/health" {
            return .object([("version", .string("6.0.0")), ("api", .array([.int(1), .int(2)])),
                            ("features", .array(["vaults", "sharing", "recovery", "signed-keys", "format-2", "pq1", "pq2", "pq-only",
                                                   "login-sig"]
                                .map { .string($0) }))])
        }
        if path == "/v2/challenge" { return .object([("nonce", .string(String(repeating: "A", count: 40)))]) }
        if path == "/v2/login" { return .object([("session", .string("s"))]) }
        if path == "/v2/me" { return try whatItSays() }
        if path == "/v2/me/recovery" {
            recovery = body?.text("recovery")
            recoverySig = body?.text("recovery_sig")
            return .emptyObject
        }
        if parts.count == 4 && parts[1] == "accounts" {
            let asked = parts[2].lowercased()
            if let lie = answers[asked] { return lie }
            guard let them = people[asked] else { throw SyncError("No such account.") }
            return try them.publicKeys()
        }
        guard parts.count >= 2, parts[1] == "vaults" else { return .emptyObject }
        if parts.count == 2 {
            let id = body!.text("id")!
            onCreate?(id)
            if taken.contains(id) || vaults[id] != nil { throw Conflict409("The server already has another vault with this id.") }
            let v = Vault()
            v.name = body!.text("name")!
            (v.wrapped, v.sig, v.sigPq, v.signer) = (body!.text("wrapped_key")!, body!.text("key_sig")!, body!.text("key_sig_pq")!, "dana")
            v.members = [("dana", "owner", "pq")]
            vaults[id] = v
            return .emptyObject
        }
        let id = parts[2]
        if id == account.personalId && vaults[id] == nil { vaults[id] = Vault() }
        guard let v = vaults[id] else { throw SyncError("No such vault.") }
        switch (method, parts.count > 3 ? parts[3] : "") {
        case ("GET", ""):
            return .object([("blob", v.blob.map { .string($0) } ?? .null), ("revision", .int(Int64(v.revision)))])
        case ("PUT", ""):
            v.blob = body!.text("blob")
            v.revision += 1
            return .object([("revision", .int(Int64(v.revision)))])
        case ("DELETE", ""):
            vaults[id] = nil
        case ("GET", "members"):
            return .object([("key_generation", .int(Int64(v.generation))), ("members", .array(v.members.map {
                .object([("username", .string($0.name)), ("role", .string($0.role)), ("format", .int(2)), ("wrap", .string($0.wrap))])
            }))])
        case ("PUT", "members"):
            v.members.append((parts[4], body!.text("role")!, "pq"))
        case ("POST", "rotate"):
            v.generation = body!.int("generation")!
            let keys = body!.obj("wrapped_keys")!
            v.members = v.members.filter { keys.has($0.name) }.map { ($0.name, $0.role, "pq") }
            (v.wrapped, v.signer) = (keys.text("dana")!, "dana")
            v.sig = body!.obj("key_sigs")!.text("dana")!
            v.sigPq = body!.obj("key_sigs_pq")!.text("dana")!
            v.name = body!.text("name")!
            v.blob = body!.text("blob")
            v.revision += 1
            return .object([("revision", .int(Int64(v.revision)))])
        default: break
        }
        return .emptyObject
    }
}

/// A TCP server on this machine that answers each connection with the given bytes, then goes on sending `more`.
final class RawServer: @unchecked Sendable {
    let port: UInt16
    private let listener: Int32
    private let lock = NSLock()
    private var _requests: [String] = []
    var requests: [String] { lock.lock(); defer { lock.unlock() }; return _requests }

    init(_ head: String, body: Data = Data(), repeats: Int = 1) throws {
        #if canImport(Glibc)
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        #else
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        #endif
        listener = fd
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = UInt32(0x7F00_0001).bigEndian
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &address) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { a in
                bind(fd, a, size) == 0 && listen(fd, 8) == 0 && getsockname(fd, a, &size) == 0
            }
        }
        if !bound { throw IOError("no local server") }
        port = UInt16(bigEndian: address.sin_port)
        Thread.detachNewThread { [self] in
            while true {
                let c = accept(fd, nil, nil)
                if c < 0 { return }
                var buffer = [UInt8](repeating: 0, count: 65536)
                let n = recv(c, &buffer, buffer.count, 0)
                lock.lock()
                _requests.append(String(decoding: buffer.prefix(max(0, n)), as: UTF8.self))
                lock.unlock()
                #if canImport(Glibc)
                let flags = Int32(MSG_NOSIGNAL)
                #else
                let flags: Int32 = 0
                #endif
                func put(_ data: Data) -> Bool {
                    data.withUnsafeBytes { raw in
                        var at = 0
                        while at < raw.count {
                            let k = send(c, raw.baseAddress! + at, raw.count - at, flags)
                            if k <= 0 { return false }
                            at += k
                        }
                        return true
                    }
                }
                if put(Data(head.utf8)) { for _ in 0..<repeats where !put(body) { break } }
                close(c)
            }
        }
    }

    var url: String { "http://127.0.0.1:\(port)" }
    func stop() { shutdown(listener, 2); close(listener) }
}

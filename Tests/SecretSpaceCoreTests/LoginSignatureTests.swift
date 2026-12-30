import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// 6.0, a login that is worth nothing anywhere else (DESIGN-SEC-6.0.md): what
/// is derived and signed, against the vectors every app and the server share
/// (login-vectors.json, from the server's repository), and what is kept.
final class LoginSignatureTests: XCTestCase {
    private let v = Vectors.load("login-vectors")
    private var cases: [Obj] { (v["cases"] as! PyList).objs }
    private func s(_ o: Obj, _ key: String) -> String { o[key] as! String }

    // ------------------------------------------------------------------ the vectors
    func testTheLoginSeedIsTheOneOfTheVectors() throws {
        XCTAssertEqual(cases.count, 3)
        for c in cases {
            let seed = ac.loginSeed(try s(v, "stretched").fromHex(), try s(v, "secret_key").fromHex(), s(c, "username"))
            XCTAssertEqual(seed.hex, s(c, "login_seed"))
            XCTAssertEqual(try ac.loginPublicOf(seed), s(c, "login_public"))
        }
    }

    func testTheMessagesAndSignaturesAreThoseOfTheVectors() throws {
        let keyset: Keyset = ["ed25519_seed": ac.b64(try s(v, "signing_seed").fromHex()), "recovery_proof": "x"]
        XCTAssertEqual(ac.b64(try ac.signingKeyOf(keyset)), s(v, "signing_key"))
        for c in cases {
            let extras = [ac.LOGIN: "-", ac.LOGIN_KEY: s(c, "login_public"),
                          ac.RECOVER: ac.recoverExtra(s(c, "login_public"), s(v, "keyset"), s(v, "recovery"))]
            for (what, extra) in extras {
                let want = c[what] as! Obj
                let message = try ac.loginMessage(what, s(c, "username"), s(c, "nonce"), s(c, "certificate"), s(c, "origin"), extra)
                XCTAssertEqual(extra, s(want, "extra"))
                XCTAssertEqual(message, Data(s(want, "message").utf8))
                let made = what == ac.LOGIN ? try ac.signLogin(try s(c, "login_seed").fromHex(), message) : try ac.sign(keyset, message)
                #if !canImport(CryptoKit)
                XCTAssertEqual(made, s(want, "signature"))
                #endif
                // Apple's CryptoKit adds randomness to a signature: there, both are checked instead.
                let signer = try ac.unb64(what == ac.LOGIN ? s(c, "login_public") : s(v, "signing_key"), "x")
                XCTAssertTrue(ac.verify(signingKey: signer, message: message, signature: made))
                XCTAssertTrue(ac.verify(signingKey: signer, message: message, signature: s(want, "signature")))
            }
            XCTAssertEqual(try AccountServer.originOf(s(c, "origin")), s(c, "origin"))
        }
    }

    func testTheSeedIsTheSameInTheOldFormatAndIsNoneOfTheOtherKeys() throws {
        let secret = ac.newSecretKey(), salt = ac.randomBytes(16)
        func keys(_ salt: Data, _ fmt: SecretSpaceCore.Format) throws -> (auk: Data, login: Data, seed: Data) {
            try ac.deriveAccountKeys("pw", secretKey: secret, username: "dana", salt: salt, passes: 1, memoryKib: 64, lanes: 1, fmt: fmt)
        }
        let now = try keys(salt, ac.NOW), old = try keys(salt, ac.OLD)
        XCTAssertEqual(now.seed, old.seed)
        XCTAssertEqual(Set([now.auk, now.login, now.seed, old.login]).count, 4)
        XCTAssertNotEqual(now.seed, try keys(ac.randomBytes(16), ac.NOW).seed)
    }

    func testALineEndCannotMakeOneFieldIntoTwo() {
        // "\r\n" too: to Swift that is one character, and neither of the two
        for end in ["\n", "\r", "\r\n"] {
            for field in 0..<5 {
                var f = ["alice", "N", "-", "http://a:1", "-"]
                f[field] += end + "x"
                let e = assertThrows(CryptoError.self) { try ac.loginMessage("login", f[0], f[1], f[2], f[3], f[4]) }
                XCTAssertTrue(e.map { messageOf($0) }?.contains("cannot be signed") == true)
            }
        }
    }

    // ------------------------------------------------------------------ the address
    func testTheAddressAsItIsSigned() throws {
        for (url, origin) in [
            ("https://pass.example.com", "https://pass.example.com:443"),
            ("http://pass.example.com", "http://pass.example.com:80"),
            ("https://Pass.Example.COM:59872/some/path/", "https://pass.example.com:59872"),
            ("HTTPS://10.0.0.5:443", "https://10.0.0.5:443"),
            ("https://[2001:DB8::7]:59872", "https://[2001:db8::7]:59872"),
            ("https://[2001:db8::7]", "https://[2001:db8::7]:443"),
            ("https://m\u{fc}ller.example", "https://xn--mller-kva.example:443"),
            ("https://my_nas:59872", "https://my_nas:59872"),
            (" http://127.0.0.1:8787 ", "http://127.0.0.1:8787"),
        ] {
            XCTAssertEqual(try AccountServer.originOf(url), origin, url)
        }
    }

    func testAnAddressThatIsNone() {
        for url in ["", "ftp://a", "https://", "https://a:99999", "https://a:0", "https://a b/", "a",
                    "https://" + String(repeating: "\u{fc}", count: 80) + ".example"] {
            let e = assertThrows(SyncError.self, url) { try AccountServer.originOf(url) }
            XCTAssertTrue(e?.message.contains("not valid") == true, url)
        }
    }

    /// The origin that is signed and the Host the request names come from one parser.
    func testTheRequestGoesWhereTheSignatureSays() throws {
        for (url, host) in [("https://Pass.Example.COM:59872", "pass.example.com:59872"), ("https://a", "a"),
                            ("https://[2001:DB8::7]:59872", "[2001:db8::7]:59872"), ("http://h:443", "h:443")] {
            let head = try SignedRequest.head("PUT", URL(string: url + "/x/v2/login?a=b%20c")!, [("X", "y")], 7)
            let lines = String(decoding: head, as: UTF8.self).components(separatedBy: "\r\n")
            XCTAssertEqual(lines.first, "PUT /x/v2/login?a=b%20c HTTP/1.1")
            XCTAssertTrue(lines.contains("Host: \(host)"), "\(lines)")
            XCTAssertTrue(lines.contains("Content-Length: 7") && lines.contains("X: y") && lines.contains("Connection: close"))
            XCTAssertEqual(lines.suffix(2), ["", ""])
        }
        for bad in ["a\r\nB: c", "a\nB: c", "a\u{0}"] {
            assertThrows(AccountServer.Failure.self) { try SignedRequest.head("GET", URL(string: "https://a/")!, [("Authorization", bad)], 0) }
        }
    }

    /// As the PC writes them into "logins_known" (accounts._server_name).
    func testAServerHasOneNameHoweverItsAddressIsWritten() {
        for (url, name) in [
            ("https://Pass.Example.com/", "[pass.example.com]:443"),
            ("https://10.0.0.5:59872/a/b/", "[10.0.0.5]:59872/a/b"),
            ("http://10.0.0.5:59872", "[10.0.0.5]:59872"),
            ("https://[2001:DB8::7]:59872", "[2001:db8::7]:59872"),
            ("https://my_nas:59872/x", "[my_nas]:59872/x"),
            ("https://m\u{fc}ller.example", "[m\u{fc}ller.example]:443"),
        ] {
            XCTAssertEqual(Servers.name(url), name)
        }
        XCTAssertFalse(Servers.same("https://my_nas:1", "https://your_nas:1"))
        XCTAssertFalse(Servers.same("https://my_nas:1", "https://my_nas:2"))
    }

    // ------------------------------------------------------------------ one-time numbers of a server's own making
    private final class Answers: AccountServer {
        let nonce: JSON
        var logins = 0
        init(_ nonce: JSON) throws {
            self.nonce = nonce
            try super.init("http://test.invalid")
        }
        override func exchange(_ method: String, _ path: String, _ body: JSON? = nil, headers: [String: String] = [:],
                               signed: SignedBody? = nil) throws -> JSON {
            if path == "/v2/challenge" { return .object([("nonce", nonce)]) }
            _ = try signed!("-")
            logins += 1
            return .object([("session", .string("s"))])
        }
    }

    func testANumberThatIsNoneIsNotSigned() throws {
        let key = Data(count: 32), good = String(repeating: "A", count: 40)
        for bad: JSON in [.null, .int(7), .string(""), .string("short"), .string(String(repeating: "A", count: 300)),
                          .array([.string(good)]), .string(good + "\n"), .string(good + "\r\n"), .string(good + " x"),
                          .string(good + "==="), .string(good + "=A"), .string(good + "\u{301}"),
                          .string(good + "\n" + String(repeating: "ab", count: 32) + "\nhttps://real.example:443\n-")] {
            let server = try Answers(bad)
            let e = assertThrows(SyncError.self, "\(bad)") { try server.login("alice", key, key) }
            XCTAssertTrue(e?.message.contains("cannot be used") == true)
            XCTAssertEqual(server.logins, 0, "\(bad)")
        }
        let server = try Answers(.string(good + "=="))
        XCTAssertFalse(try server.login("alice", key, key))
        XCTAssertEqual(server.logins, 1)
    }

    // ------------------------------------------------------------------ the memory of known logins
    private let home = tempDir("known")
    private lazy var store = AccountStore(home, secrets: cheap)
    private var file: URL { home.appendingPathComponent("accounts/dana/account.json") }
    private let url = "https://10.0.0.5:59872"

    private func dana() throws -> Account {
        _ = try NewAccount.prepare(store, "dana", "pw", passes: 1, memoryKib: 64, lanes: 1).createHere(store)
        return try store.unlock("dana", "pw")
    }

    func testWhatIsRememberedIsSealedAndNeverCleared() throws {
        let account = try dana()
        XCTAssertFalse(account.loginKnown(url))
        try account.setServer(url)
        try account.noteLoginKnown(url + "/")
        let text = try file.readString()
        XCTAssertFalse(text.contains("logins_known") || text.contains("10.0.0.5]"))
        try account.setServer("https://10.0.0.6")                 // another server
        try account.noteLoginKnown("https://10.0.0.6")
        try account.setServer(nil)                                // none
        try AccountSync.changePassword(account, "pw-2")
        for a in [account, try store.unlock("dana", "pw-2")] {
            XCTAssertTrue(a.loginKnown(url) && a.loginKnown("https://10.0.0.6"))
            XCTAssertTrue(a.loginKnown("http://10.0.0.5:59872"), "HTTPS turned off or on: the same server")
            XCTAssertFalse(a.loginKnown("https://10.0.0.5"))
        }
        XCTAssertTrue(try store.loginKnownHere("dana", account.keyset, url))
        XCTAssertFalse(try store.loginKnownHere("dana", account.keyset, "https://10.0.0.7"))
        XCTAssertFalse(try store.loginKnownHere("nobody", account.keyset, url))
        XCTAssertEqual(try store.unlock("dana", "pw-2").info["logins_known"],
                       .array([.string("[10.0.0.5]:59872"), .string("[10.0.0.6]:443")]))
    }

    /// The same account opened twice (the app, and work still running for it): the one that knows less writes last.
    func testAnAccountOpenedEarlierDoesNotWipeIt() throws {
        _ = try dana()
        let early = try store.unlock("dana", "pw")
        try store.unlock("dana", "pw").noteLoginKnown(url)
        try early.setInfo("x", .int(1))
        XCTAssertTrue(try store.unlock("dana", "pw").loginKnown(url))
        XCTAssertTrue(early.loginKnown(url))
    }

    /// What the phone kept is damaged: nobody can tell any more, so the server it is on counts as known (the user is asked).
    func testDamageDoesNotOpenAWayBackToTheOldLogin() throws {
        let made = try dana()
        try made.setServer(url)
        try made.noteLoginKnown(url)
        let good = try JSON.parse(try file.readString())
        try Disk.writeText(file, Disk.prettyJson(good.with(("sealed", good.obj("sealed")!.with(("ciphertext", .string("AAAA")))))))
        let account = try store.unlock("dana", "pw")
        XCTAssertTrue(account.namesDamaged)
        let before = try Data(contentsOf: file)
        try account.noteLoginKnown(url)
        XCTAssertEqual(try Data(contentsOf: file), before, "nothing is written over the damage")
        XCTAssertTrue(try store.loginKnownHere("dana", account.keyset, url))
        try account.forgetNames()
        XCTAssertTrue(account.loginKnown(url))
        XCTAssertTrue(try store.unlock("dana", "pw").loginKnown(url))
    }

    func testAnAccountOpenWithoutItsSeedCountsAsEnded() throws {
        let account = try dana()
        try account.setServer("http://127.0.0.1:9")
        account.loginSeed = nil
        XCTAssertTrue(assertThrows(SyncError.self) { try AccountSync.loggedIn(account) }?.message.contains("Lock and unlock") == true)
        XCTAssertTrue(assertThrows(SyncError.self) { try AccountSync.connect(account, "http://127.0.0.1:9", "", "") }?
            .message.contains("Lock and unlock") == true)
    }

    func testTheErrorsSayWhatTheyMeanForTheRestOfTheSync() {
        XCTAssertTrue(LoginForgotten().endsSync)
        XCTAssertTrue(LoginForgotten().message.contains("Press Sync in the app"))
        XCTAssertTrue(LoginForgotten().message.contains("Nothing was changed"))
    }

    // ------------------------------------------------------------------ the answer to a signed request, read by the app itself
    private final class Pieces: ServerLine {
        let certificate: String
        var left: [Data]
        private(set) var sent: [Data] = []
        init(_ pieces: [String], certificate: String = "-") {
            left = pieces.map { Data($0.utf8) }
            self.certificate = certificate
        }
        func send(_ data: Data) { sent.append(data) }
        func receive() -> Data? { left.isEmpty ? nil : left.removeFirst() }
        func close() {}
    }

    private func answer(_ pieces: [String], limit: Int = 100) throws -> (Int, String) {
        let (status, data) = try SignedRequest.exchange(Pieces(pieces), "POST", URL(string: "https://a/v2/login")!, [], timeout: 5,
                                                        limit: limit) { _ in Data("{}".utf8) }
        return (status, String(decoding: data, as: UTF8.self))
    }

    func testAnAnswerIsReadHoweverItComes() throws {
        let whole = "HTTP/1.1 401 No\r\nContent-Type: x\r\ncontent-length: 5\r\n\r\nhello and more"
        for text in [whole, "HTTP/1.1 401\r\n\r\nhello", "HTTP/1.0 401 No\r\nX:\r\n\r\nhello",
                     "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 401 No\r\nContent-Length: 5\r\n\r\nhello",
                     "HTTP/1.1 401 No\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3;x=y\r\nllo\r\n0\r\n\r\n"] {
            for pieces in [[text], text.unicodeScalars.map(String.init)] {
                let (status, body) = try answer(pieces)
                XCTAssertEqual(status, 401, text)
                XCTAssertEqual(body, "hello", text)
            }
        }
        XCTAssertEqual(try answer(["HTTP/1.1 204 X\r\nContent-Length: 5\r\n\r\n"]).1, "")
    }

    func testAnAnswerThatIsNoneOrTooLongIsRefused() {
        let head = "HTTP/1.1 200 OK\r\n"
        let long = String(repeating: "y", count: 101)
        func failure(_ pieces: [String]) -> AccountServer.Failure? { assertThrows(AccountServer.Failure.self, pieces[0]) { try answer(pieces) } }
        for bad in [["SSH-2.0-x\r\n"], ["HTTP/1.1 abc\r\n\r\n"], ["HTTP/1.1 2000 OK\r\n\r\n"], [head + "no colon\r\n\r\n"], ["HTTP/1.1 200 OK\n\n"],
                    [head + "Content-Length: -1\r\n\r\n"], [head + "Content-Length: 5, 5\r\n\r\nhello"],
                    [head + "Transfer-Encoding: gzip\r\n\r\n"], [head + "Transfer-Encoding: chunked\r\n\r\n-1\r\n"],
                    [head + "Transfer-Encoding: chunked\r\n\r\n2\r\nhello\r\n0\r\n\r\n"],
                    [head + "X: " + String(repeating: "y", count: 70_000)]] {
            if case .other? = failure(bad) {} else { XCTFail("\(bad[0].prefix(80))") }
        }
        for cut in [[""], [head], [head + "Content-Length: 5\r\n\r\nhell"], [head + "Transfer-Encoding: chunked\r\n\r\n5\r\nhel"]] {
            if case .unreachable? = failure(cut) {} else { XCTFail("\(cut)") }
        }
        for large in [[head + "Content-Length: 101\r\n\r\n"], [head + "Content-Length: 99999999999999999999999\r\n\r\n"], [head + "\r\n" + long],
                      [head + "Transfer-Encoding: chunked\r\n\r\n65\r\n"], [head + "Transfer-Encoding: chunked\r\n\r\n7fffffffffffff\r\n"]] {
            if case .tooLarge? = failure(large) {} else { XCTFail("\(large[0].prefix(80))") }
        }
    }

    /// Nothing at all is sent when the body cannot be made.
    func testNoBodyNoRequest() {
        let line = Pieces([])
        assertThrows(CryptoError.self) {
            try SignedRequest.exchange(line, "POST", URL(string: "https://a/v2/login")!, [], timeout: 5, limit: 1) { _ in throw CryptoError("no") }
        }
        XCTAssertEqual(line.sent, [])
    }
}

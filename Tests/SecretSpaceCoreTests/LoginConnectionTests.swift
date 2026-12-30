import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import SecretSpaceCore
#if !canImport(Security)
import CCurlShim
#endif

private typealias ac = AccountCrypto

/// A signed login goes over the connection it was signed for, or nowhere
/// (SignedConnection.swift). tools/swap_server.py breaks its connections at
/// every point of a request, and every new connection shows another
/// certificate, which the app trusts as well.
///
/// On Linux the connection is libcurl's, on Apple systems Network.framework's:
/// the same tests run against either (CI has a Mac).
final class LoginConnectionTests: XCTestCase {
    private static let control = ProcessInfo.processInfo.environment["SECRETSPACE_SWAP"] ?? ""
    private static let stays = "stays", closed = "closed", reset = "reset", afterHead = "after head", afterBody = "after body"
    private static let nonce = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY="

    private var trusted = "", shown: [String] = [], started: [String] = []

    override func setUpWithError() throws {
        if Self.control.isEmpty {
            if ProcessInfo.processInfo.environment["SECRETSPACE_LAB_REQUIRED"] == "1" { XCTFail("SECRETSPACE_SWAP is not set") }
            throw XCTSkip("no tools/swap_server.py")
        }
        let info = ask("info")
        trusted = info["trusted"] as! String
        shown = (info["shown"] as! PyList).map { $0 as! String }
    }

    override func tearDown() { for id in started { ask("stop", ["id": id]) } }

    @discardableResult
    private func ask(_ what: String, _ body: Obj = Obj()) -> Obj {
        var request = URLRequest(url: URL(string: Self.control + "/" + what)!, timeoutInterval: 60)
        request.httpMethod = "POST"
        request.httpBody = Data(Py.dumps(body).utf8)
        let session = URLSession(configuration: .ephemeral, delegate: Collector(), delegateQueue: nil)
        let (data, status, error) = Http.send(request, session: session)
        XCTAssertEqual(status, 200, "\(what): \(String(describing: error)) \(String(decoding: data, as: UTF8.self))")
        return (try? Py.loads(String(decoding: data, as: UTF8.self))) as? Obj ?? Obj()
    }

    private struct Got { let certificate: Int, resumed: Bool, line: String, body: String? }

    /// Each connection as `plan` says -- (certificate, answers, end) -- the last one for all that follow.
    private struct Swapping { let id: String, url: String }

    private func server(_ plan: (Int, Int?, String)...) -> Swapping {
        let s = ask("start", ["plan": plan.map { [$0.0, $0.1, $0.2] as [Any?] }])
        started.append(s["id"] as! String)
        return Swapping(id: s["id"] as! String, url: s["url"] as! String)
    }

    /// Everything that arrived.
    private func got(_ s: Swapping) -> [Got] {
        (ask("got", ["id": s.id])["got"] as! PyList).map { each in
            let g = each as! Obj
            return Got(certificate: Int(Py.str(g["certificate"]))!, resumed: g["resumed"] as! Bool, line: g["line"] as! String,
                       body: g["body"] as? String)
        }
    }

    /// The requests that carry a signature.
    private func signed(_ s: Swapping) -> [Got] { got(s).filter { !$0.line.contains("/v2/challenge") } }

    private let key = Data(repeating: 1, count: 32), seed = Data(repeating: 2, count: 32), keyset = ac.newKeyset()

    /// What is wrong with a request that arrived: "" when it names the certificate of its connection and is signed so.
    private func wrong(_ s: Swapping, _ g: Got) throws -> String {
        guard let text = g.body else { return "" }
        let body = try JSON.parse(text)
        if body.text("certificate") != shown[g.certificate] { return "sent over a connection it was not signed for" }
        if body.text("origin") != s.url { return "another address" }
        let login = g.line.contains("/v2/login")
        let message = try ac.loginMessage(login ? ac.LOGIN : ac.LOGIN_KEY, "alice", Self.nonce, shown[g.certificate], s.url,
                                          login ? "-" : try ac.loginPublicOf(seed))
        let signer = login ? try ac.unb64(try ac.loginPublicOf(seed), "x") : try ac.signingKeyOf(keyset)
        return ac.verify(signingKey: signer, message: message, signature: body.text("signature")!) ? "" : "badly signed"
    }

    private func assertBound(_ s: Swapping, file: StaticString = #filePath, line: UInt = #line) throws {
        for g in signed(s) {
            XCTAssertEqual(try wrong(s, g), "", g.line, file: file, line: line)
            XCTAssertFalse(g.resumed, "a resumed connection shows no certificate", file: file, line: line)
        }
    }

    private var calls: [(String, (AccountServer) throws -> Void)] {
        [("login", { _ = try $0.login("alice", self.key, self.seed) }),
         ("login key", { try $0.putLoginKey("alice", self.keyset, self.seed) }),
         ("new password", { try $0.putKeyset("alice", self.keyset, self.key, self.seed, "sealed") })]
    }

    private func app(_ s: Swapping) throws -> AccountServer { try AccountServer(s.url, caFile: trusted, timeoutMs: 10_000) }

    // ------------------------------------------------------------------ the app
    func testALoginNamesTheCertificateOfItsConnection() throws {
        for (what, call) in calls {
            for n in 0...1 {
                let s = server((n, nil, Self.stays))
                try call(try app(s))
                let sent = signed(s)
                XCTAssertEqual(sent.map(\.certificate), [n], what)
                XCTAssertEqual(try JSON.parse(sent[0].body!).text("certificate"), shown[n])
                try assertBound(s)
            }
        }
    }

    /// The number came over a connection with one certificate, the login goes to the other: signed for that one.
    func testTheCertificateSeenBeforeIsNotTheOneThatIsSigned() throws {
        for (first, then) in [(0, 1), (1, 0)] {
            let s = server((first, 1, Self.closed), (then, nil, Self.stays))
            _ = try app(s).login("alice", key, seed)
            XCTAssertEqual(got(s).map(\.certificate), [first, then])
            try assertBound(s)
        }
    }

    /// Wherever the login's own connection breaks: an error, and nothing on the next connection.
    func testWhereverTheConnectionBreaksNothingGoesToAnotherCertificate() throws {
        var seen: [String: Int] = [:]
        for end in [Self.closed, Self.reset, Self.afterHead, Self.afterBody] {
            for (what, call) in calls {
                for _ in 0..<4 {
                    let s = server((0, 1, Self.closed), (0, 0, end), (1, nil, Self.stays))
                    assertThrows(ServerUnreachable.self, "\(end), \(what)") { try call(try app(s)) }
                    let sent = signed(s)
                    XCTAssertFalse(sent.contains { $0.certificate == 1 }, "sent again to another connection (\(end), \(what))")
                    XCTAssertLessThanOrEqual(sent.count, 1)
                    seen["\(end): \(sent.first.map { $0.body == nil ? "the head arrived" : "all of it arrived" } ?? "nothing arrived")",
                         default: 0] += 1
                    try assertBound(s)
                }
            }
        }
        print("LoginConnectionTests: \(seen)")
        XCTAssertEqual(seen["after body: all of it arrived"], 12)
        XCTAssertEqual(seen["after head: the head arrived"], 12)
    }

    func testACertificateThatIsNotTrustedGetsNothing() throws {
        let s = server((2, nil, Self.stays))
        let e = assertThrows(SyncError.self) { try app(s).login("alice", key, seed) }
        XCTAssertTrue(e?.message.contains("certificate") == true, e?.message ?? "")
        // also when only the login's own connection shows it
        let later = server((0, 1, Self.closed), (2, nil, Self.stays))
        let again = assertThrows(SyncError.self) { try app(later).login("alice", key, seed) }
        XCTAssertTrue(again?.message.contains("certificate") == true, again?.message ?? "")
        XCTAssertEqual(signed(s).count + signed(later).count, 0)
        // and without a certificate file
        let without = server((0, nil, Self.stays))
        assertThrows(SyncError.self) { try AccountServer(without.url).login("alice", key, seed) }
        XCTAssertEqual(got(without).count, 0)
    }

    // ------------------------------------------------------------------ the controls: what the tests above would show
    /// An app that signs for the certificate it saw last and sends it over a new connection: caught.
    func testACertificateRememberedFromAnEarlierConnectionIsCaught() throws {
        let s = server((0, 1, Self.closed), (1, nil, Self.stays))
        let server = try app(s)
        XCTAssertEqual(try server.challenge(), Self.nonce)
        let origin = try AccountServer.originOf(s.url)
        _ = try server.request("POST", "/v2/login", signed: { _ in
            let message = try ac.loginMessage(ac.LOGIN, "alice", Self.nonce, self.shown[0], origin)
            return .object([("certificate", .string(self.shown[0])), ("origin", .string(origin)),
                            ("signature", .string(try ac.signLogin(self.seed, message)))])
        })
        XCTAssertEqual(try signed(s).map { try wrong(s, $0) }, ["sent over a connection it was not signed for"])
    }

    #if !canImport(Security)
    /// Why the app does not leave it to an HTTP library: libcurl keeps its connection and, when that breaks, sends the
    /// request again by itself, to whoever answers there now.
    func testAnHttpLibrarySendsItAgainToTheOther() throws {
        let kept = ss_kept_new()
        defer { ss_kept_free(kept) }
        func send(_ s: Swapping, _ method: String, _ path: String, _ body: String) -> String? {
            var out = ss_http_result()
            let bytes = Array(body.utf8)
            ss_kept_request(kept, method, s.url + path, bytes, bytes.count, trusted, 10_000, 1 << 20, &out)
            ss_http_free(&out)
            return ss_kept_certificate(kept).flatMap { PinnedTrust.pemCertificates(String(cString: $0))?.first }.map { ac.sha256($0).hex }
        }
        let s = server((0, 1, Self.afterBody), (1, nil, Self.stays))
        XCTAssertEqual(send(s, "GET", "/v2/challenge", ""), shown[0])
        _ = send(s, "PUT", "/v2/me/keyset", "{\"certificate\": \"\(shown[0])\", \"origin\": \"\(s.url)\"}")
        XCTAssertEqual(signed(s).map(\.certificate), [0, 1], "the same body, at both")
        XCTAssertEqual(try wrong(s, signed(s)[1]), "sent over a connection it was not signed for")
    }
    #endif

    // ------------------------------------------------------------------ the check with a real iPhone, played through
    /// `swap_server.py --phone`: what it tells the person at the phone, and that this app passes it.
    func testTheCheckForARealIphonePasses() throws {
        let check = ask("phone")
        for says in (check["steps"] as! PyList).map({ $0 as! String }) {
            var said = ""
            do {
                _ = try AccountSync.signIn(AccountStore(tempDir("check"), secrets: cheap), check["url"] as! String,
                                           check["trusted"] as! String, check["username"] as! String, check["password"] as! String,
                                           check["secret_key_text"] as? String)
            } catch {
                said = messageOf(error)
            }
            XCTAssertTrue(said.contains(says), "“\(said)” instead of “\(says)”")
            XCTAssertEqual(ask("phone_step")["wrong"] as? String, "", says)
        }
    }
}

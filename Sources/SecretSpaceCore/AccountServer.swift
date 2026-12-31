import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Security)
import Security
#endif
#if canImport(Glibc)
import Glibc
#endif
#if !canImport(Security)
import CCurlShim
#endif

/// Anything that stopped a sync, phrased for the user.
open class SyncError: SecretSpaceError, @unchecked Sendable {
    /// Whether it stops the whole sync (no server, no login), not only the vault it happened with.
    open var endsSync: Bool { false }
}
public final class Conflict409: SyncError, @unchecked Sendable {}
/// No answer: not on its network, switched off, or the connection broke off. `detail` is the system's own word for it.
public final class ServerUnreachable: SyncError, @unchecked Sendable {
    public let url: String
    public let detail: String
    public override var endsSync: Bool { true }
    public init(_ url: String, _ detail: String) {
        self.url = url
        self.detail = detail
        super.init("Your server can't be reached (\(url)). Check that this phone is on its network or VPN, and that " +
                   "the server is on.")
    }
}
public final class LoginFailed: SyncError, @unchecked Sendable {
    public override var endsSync: Bool { true }
}
/// The server says it has never seen this account's login signature, though
/// this phone knows it has. It is not handed in again unasked: that is what a
/// server would say to get back to the login of 5.x. The honest cause is a
/// backup from before 6.0 that was put back; then the user says so
/// (`registerAgain`).
public final class LoginForgotten: SyncError, @unchecked Sendable {
    public override var endsSync: Bool { true }
    public init() {
        super.init("This server does not know this account's login any more, though it knew it before. Nothing was " +
                   "changed. Press Sync in the app: it says what that can mean and what you can do.")
    }
}
/// The account was locked while a sync that runs by itself was at it (AccountServer.stop). Nobody is told.
public final class SyncStopped: SyncError, @unchecked Sendable {
    public override var endsSync: Bool { true }
    public init() { super.init("The sync was stopped. The next one goes on with it.") }
}
/// A signed request has to be made anew: its one-time number is too old or was used.
public final class SignAgain: SyncError, @unchecked Sendable {}
public final class KeyNotTrusted: SyncError, @unchecked Sendable {}
public final class KeyChanged: SyncError, @unchecked Sendable {}
/// A new vault key was to go to members this user never gave access to on
/// this phone, nor confirmed (Account.confirmedMembers). Nothing was changed;
/// `names` says who, for the user to confirm or remove.
public final class MembersNotConfirmed: SyncError, @unchecked Sendable {
    public let names: [String]
    public init(_ names: [String]) {
        self.names = names
        super.init("Check the members of this vault first. Not confirmed on this phone: " + names.joined(separator: ", ") +
                   ". Nothing was changed.")
    }
}
public final class NeedsNewerApp: SyncError, @unchecked Sendable {}

/// One HTTP exchange, waited for (the core is synchronous, as on the PC and
/// Android: the app calls it off the main thread).
enum Http {
    /// The most this app reads of one reply, so that no server can fill its memory. A vault: what a server takes for
    /// one (8 MiB) with base64 and JSON around it. Everything else is far smaller.
    static let MAX_REPLY = 4 * 1024 * 1024
    static let MAX_VAULT_REPLY = 8 * 1024 * 1024 * 4 / 3 + 64 * 1024

    /// How many bytes the reply to this call may have.
    static func replyLimit(_ method: String, _ path: String) -> Int {
        let parts = path.split(separator: "?", omittingEmptySubsequences: false)[0]
            .split(separator: "/", omittingEmptySubsequences: false)
        let vaultItself = method == "GET" && parts.count == 4 && parts[1] == "v2" && parts[2] == "vaults" && !parts[3].isEmpty
        return vaultItself ? MAX_VAULT_REPLY : MAX_REPLY
    }

    struct TooLarge: Error {}

    /// `session` has a Collector as its delegate. The reply is read piece by piece and never past `limit`.
    static func send(_ request: URLRequest, session: URLSession, limit: Int = MAX_REPLY) -> (Data, Int, Error?) {
        guard let collector = session.delegate as? Collector else { return (Data(), 0, URLError(.unknown)) }
        let task = session.dataTask(with: request)
        let box = collector.expect(task, limit)
        task.resume()
        box.done.wait()
        return (box.data, box.status, box.tooLarge ? TooLarge() : box.error)
    }
}

/// Collects the replies of a URLSession, each up to its limit: what a reply
/// says about its own length is not believed, and what comes after the limit is
/// not read. It follows no redirect: the login would go along to wherever a
/// reply points.
class Collector: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    final class Box: @unchecked Sendable {
        let limit: Int
        let done = DispatchSemaphore(value: 0)
        var data = Data()
        var status = 0
        var error: Error?
        var tooLarge = false
        init(_ limit: Int) { self.limit = limit }
    }

    private let boxesLock = NSLock()
    private var boxes: [Int: Box] = [:]

    fileprivate func expect(_ task: URLSessionTask, _ limit: Int) -> Box {
        let box = Box(limit)
        boxesLock.lock()
        defer { boxesLock.unlock() }
        boxes[task.taskIdentifier] = box
        return box
    }

    private func box(_ task: URLSessionTask, last: Bool = false) -> Box? {
        boxesLock.lock()
        defer { boxesLock.unlock() }
        return last ? boxes.removeValue(forKey: task.taskIdentifier) : boxes[task.taskIdentifier]
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let box = box(dataTask) else { return completionHandler(.cancel) }
        box.status = (response as? HTTPURLResponse)?.statusCode ?? 0
        box.tooLarge = response.expectedContentLength > Int64(box.limit)
        completionHandler(box.tooLarge ? .cancel : .allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard let box = box(dataTask), !box.tooLarge else { return }
        if box.data.count + data.count > box.limit {
            box.tooLarge = true
            box.data = Data()
            dataTask.cancel()
        } else {
            box.data.append(data)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard let box = box(task, last: true) else { return }
        box.error = error
        box.done.signal()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

/// The certificates a private server is trusted by: exactly those in its
/// certificate file (PEM or DER), never the system's list.
final class PinnedTrust: Collector, @unchecked Sendable {
    let certificates: [Data]                 // DER
    private let lock = NSLock()
    private var _rejected: String? = nil
    var rejected: String? {
        get { lock.lock(); defer { lock.unlock() }; return _rejected }
        set { lock.lock(); _rejected = newValue; lock.unlock() }
    }

    init(_ certificates: [Data]) { self.certificates = certificates }

    /// The DER certificates in a PEM or DER file, or nil when there are none.
    static func load(_ path: String) -> [Data]? {
        guard let raw = FileManager.default.contents(atPath: path), !raw.isEmpty else { return nil }
        let text = String(decoding: raw, as: UTF8.self)
        guard let found = pemCertificates(text) else { return nil }
        if found.isEmpty && !text.contains("-----BEGIN") { return [raw] }       // a DER file
        return found.isEmpty ? nil : found
    }

    /// The DER certificates in a PEM text, in their order; nil when one is damaged.
    static func pemCertificates(_ text: String) -> [Data]? {
        var found: [Data] = []
        var rest = Substring(text)
        while let begin = rest.range(of: "-----BEGIN CERTIFICATE-----"),
              let end = rest.range(of: "-----END CERTIFICATE-----", range: begin.upperBound..<rest.endIndex) {
            let body = rest[begin.upperBound..<end.lowerBound].filter { !$0.isWhitespace }
            guard let der = Data(base64Encoded: String(body)) else { return nil }
            found.append(der)
            rest = rest[end.upperBound...]
        }
        return found
    }

    /// The same certificates as PEM text (what libcurl reads off Apple platforms).
    var pem: String {
        certificates.map { der in
            let b64 = der.base64EncodedString()
            var lines: [String] = []
            var i = b64.startIndex
            while i < b64.endIndex {
                let j = b64.index(i, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
                lines.append(String(b64[i..<j]))
                i = j
            }
            return "-----BEGIN CERTIFICATE-----\n" + lines.joined(separator: "\n") + "\n-----END CERTIFICATE-----\n"
        }.joined()
    }

    #if canImport(Security)
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        if let why = judge(trust).refused {
            rejected = why
            completionHandler(.cancelAuthenticationChallenge, nil)
        } else {
            completionHandler(.useCredential, URLCredential(trust: trust))
        }
    }

    /// Whether the certificate shown is believed, and which one it is. For
    /// URLSession and for the connection of a signed request (NetworkLine).
    ///
    /// The server's own certificate, given to this device, is the pin: the
    /// certificate the server shows must be exactly that one. Apple's TLS
    /// policy (SecPolicyCreateSSL) is not used: it also enforces the rules
    /// for publicly trusted certificates (at most 398 days valid, and so
    /// on), which a private server's long-lived self-signed certificate
    /// never meets ("... is not standards compliant"). The basic X.509
    /// check still rejects a broken signature or a certificate out of date.
    func judge(_ trust: SecTrust) -> (leaf: Data?, refused: String?) {
        let anchors = certificates.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        let shown = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first
        let leaf = shown.map { SecCertificateCopyData($0) as Data }
        SecTrustSetPolicies(trust, SecPolicyCreateBasicX509())
        SecTrustSetAnchorCertificates(trust, anchors as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var error: CFError?
        guard let leaf, certificates.contains(leaf) else { return (leaf, "not the server's certificate") }
        if SecTrustEvaluateWithError(trust, &error) { return (leaf, nil) }
        return (leaf, error.map { CFErrorCopyDescription($0) as String } ?? "not the server's certificate")
    }
    #endif
}

/// The server's API v2 (the PC's account_sync.AccountServer on
/// sync_client's transport). `token` is the session once `login` ran.
///
/// A private server has a self-signed certificate: with a `caFile` only that
/// certificate is trusted, never the system's list. On Apple platforms the
/// request goes through URLSession, whose delegate checks the server against
/// it (the server must show exactly that certificate, valid by date and
/// signature; Apple's public-certificate rules are not applied). A request
/// that is signed for the connection it goes over has one of its own
/// (SignedRequest).
/// Elsewhere (Linux, where the tests run) FoundationNetworking has no trust
/// delegate and no way to give it a certificate, so the request goes through
/// libcurl itself (CCurlShim) with the file as its only CA.
///
/// Open, so a test can stand in for an older server (one without "pq1", or
/// one that answers /members without "wrap"), as the PC's tests monkeypatch.
open class AccountServer {
    public static let API_VERSION = 2
    public static let FEATURE_VAULTS = "vaults"
    public static let FEATURE_SHARING = "sharing"
    public static let FEATURE_RECOVERY = "recovery"
    public static let FEATURE_SIGNED_KEYS = "signed-keys"
    public static let FEATURE_FORMAT_2 = "format-2"
    /// A server that keeps accounts' post-quantum keys and hybrid wrapped keys
    /// (DESIGN-PQC.md step 1: SecretSpace Server 2.6.0 Linux / 2.5.0 Windows).
    public static let FEATURE_PQ = "pq1"
    /// ... and of one that keeps an ML-DSA-65 signature (`key_sig_pq`) next to
    /// each wrapped key's Ed25519 one, and takes a missing one afterwards
    /// (POST /v2/vaults/{id}/key-sig-pq): DESIGN-PQC.md step 2a.
    public static let FEATURE_PQ2 = "pq2"
    /// ... and of SecretSpace Server 5.0, which takes only post-quantum wrapped
    /// keys, each with its ML-DSA signature (DESIGN-PQC.md §14). This version
    /// writes nothing else, so it needs that server (`MIN_SERVER`).
    public static let FEATURE_PQ_ONLY = "pq-only"
    /// ... and of SecretSpace Server 6.0, where a login is signed for the
    /// server it is made to (DESIGN-SEC-6.0.md). This version logs in no
    /// other way.
    public static let FEATURE_LOGIN_SIG = "login-sig"
    /// What this version needs of a server; one without is too old.
    static let NEEDED = [FEATURE_FORMAT_2, FEATURE_PQ_ONLY, FEATURE_LOGIN_SIG]
    /// This version syncs with nothing older (a test checks).
    public static let MIN_SERVER = "6.0.0"
    public static let CLIENT_HEADER = "X-SecretSpace-Client"

    /// A name in a path: everything but A-Z a-z 0-9 - . _ ~ percent-encoded.
    public static func quote(_ name: String) -> String {
        var out = ""
        for b in name.utf8 {
            let c = Unicode.Scalar(b)
            if (b < 0x80) && (c.properties.isAlphabetic || ("0"..."9").contains(c) || "-._~".unicodeScalars.contains(c)) {
                out.unicodeScalars.append(c)
            } else {
                out += String(format: "%%%02X", b)
            }
        }
        return out
    }

    /// Where an address leads: the scheme, the host as it is asked for (small
    /// letters, xn-- for a name with other letters, IPv6 in [ ]) and the port.
    /// `target` was read by the same parser as every request's address.
    static func place(of target: URL) throws -> (scheme: String, host: String, port: Int) {
        let notValid = SyncError("The server's address is not valid. It looks like https://name:port or https://10.0.0.5:port.")
        guard let scheme = target.scheme?.lowercased(), scheme == "http" || scheme == "https",
              var host = target.host?.lowercased(), !host.isEmpty else { throw notValid }
        host = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        let v6 = host.utf8.contains(0x3A)
        let allowed = Set((v6 ? "0123456789abcdefghijklmnopqrstuvwxyz:.%_~-" : "0123456789abcdefghijklmnopqrstuvwxyz._~-").utf8)
        let port = target.port ?? (scheme == "https" ? 443 : 80)
        guard host.utf8.allSatisfy({ allowed.contains($0) }), (1...65535).contains(port) else { throw notValid }
        return (scheme, v6 ? "[\(host)]" : host, port)
    }

    /// An address as a signature names it (6.0, the PC's origin_of):
    /// scheme://host:port, always with the port, and nothing after it.
    static func originOf(_ url: String) throws -> String {
        guard let target = URL(string: Py.strip(url)) else {
            throw SyncError("The server's address is not valid. It looks like https://name:port or https://10.0.0.5:port.")
        }
        let (scheme, host, port) = try place(of: target)
        return "\(scheme)://\(host):\(port)"
    }

    public let url: String
    let caFile: String
    let timeout: TimeInterval
    /// Every sync starts with GET /health: a server that is not there is known after this, not after `timeout`.
    static let FIRST_ANSWER: TimeInterval = 10
    private func timeout(for target: URL) -> TimeInterval { target.path.hasSuffix("/health") ? min(timeout, Self.FIRST_ANSWER) : timeout }
    public var token = ""
    public private(set) var version = ""
    /// Set by AccountSync.loggedIn: logs this session in again. A call the
    /// server answers 401 (the session expired, or another device ended it)
    /// runs it once and is sent again, so a long sync does not fail half-way
    /// (5.1.4, the PC's 5.1.3).
    public var relogin: (() throws -> Void)? = nil
    /// Member lists asked for in this session (`membersOnce`): one sync asks
    /// the server once per vault. Gone with the session; any change to a
    /// vault's members or key drops that vault's.
    var membersKept: [String: JSON] = [:]
    /// What /v2/me said about each vault in this session (`listed`): a sync
    /// asks /v2/me once, and a vault whose revision there is the one this
    /// phone last agreed with is not downloaded again (VaultSync). Gone with
    /// the session; anything sent about a vault drops its entry.
    var listedKept: [String: JSON] = [:]
    private var features: [String]? = nil
    private let stopLock = NSLock()
    private var stopAsked = false
    private var stopped: Bool { stopLock.lock(); defer { stopLock.unlock() }; return stopAsked }

    /// Ask it nothing more: the request that runs is dropped and every later one is SyncStopped. From any thread.
    public func stop() {
        stopLock.lock()
        defer { stopLock.unlock() }
        stopAsked = true
        #if canImport(Security)
        _session?.getAllTasks { $0.forEach { $0.cancel() } }
        #endif
    }

    private var trust: PinnedTrust? = nil
    private var trustLoaded = false
    private var pemPath: String? = nil
    #if canImport(Security)
    private var _session: URLSession? = nil

    /// One session per server object; its delegate holds the pinned certificates.
    private func session() -> URLSession {
        if let s = _session { return s }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout * 3
        config.urlCache = nil
        let s = URLSession(configuration: config, delegate: trust ?? PinnedTrust([]), delegateQueue: nil)
        stopLock.lock()
        defer { stopLock.unlock() }
        _session = s
        return s
    }
    #endif

    /// Where the app keeps its files (`<root>/servers/<host>.crt` holds a
    /// server's certificate). Set by the app at start.
    nonisolated(unsafe) public static var appRoot: URL? = nil

    /// The certificate file as stored, or -- when that path is gone -- the
    /// same file in today's app folder. iOS moves an app's data folder to a
    /// new path when the app is updated or reinstalled, so an absolute path
    /// saved by an earlier install no longer exists (owner, 5 Dec 2026: after
    /// the 0.2.0 update the certificate had to be picked again).
    static func locate(_ caFile: String) -> String {
        guard !caFile.isEmpty, !FileManager.default.fileExists(atPath: caFile), let root = appRoot else {
            return caFile
        }
        let name = URL(fileURLWithPath: caFile).lastPathComponent
        let moved = root.appendingPathComponent("servers").appendingPathComponent(name).path
        return FileManager.default.fileExists(atPath: moved) ? moved : caFile
    }

    public init(_ url: String, caFile: String = "", timeoutMs: Int = 20_000) throws {
        var u = Substring(url)
        while u.hasSuffix("/") { u = u.dropLast() }
        self.url = String(u)
        self.caFile = Self.locate(caFile)
        self.timeout = TimeInterval(timeoutMs) / 1000
        if self.url.isEmpty { throw SyncError("No server address configured.") }
    }

    deinit {
        #if canImport(Security)
        _session?.finishTasksAndInvalidate()
        #endif
        if let pemPath { unlink(pemPath) }
    }

    /// The pinned certificates, read once (nil: the system's trust, or plain HTTP).
    private func pinned() throws -> PinnedTrust? {
        if trustLoaded { return trust }
        guard url.lowercased().hasPrefix("https://"), !caFile.isEmpty else {
            trustLoaded = true
            return nil
        }
        guard let certs = PinnedTrust.load(caFile) else {
            throw SyncError("The server's certificate file cannot be read (\(caFile)).")
        }
        trust = PinnedTrust(certs)
        #if !canImport(Security)
        // libcurl reads PEM: the same certificates, written as PEM
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent("secretspace-ca-\(UUID().uuidString).pem").path
        do {
            try Disk.writeText(URL(fileURLWithPath: path), trust!.pem)
        } catch {
            throw SyncError("The server's certificate file cannot be read (\(caFile)).")
        }
        pemPath = path
        #endif
        trustLoaded = true
        return trust
    }

    /// Why a request got no answer, in the kinds the user is told apart.
    enum Failure: Error {
        case certificate(String)
        /// The secure connection was not made, and not because of the certificate.
        case noTls(String)
        case unreachable(String)
        case tooLarge
        case other(String)
    }

    #if canImport(Security)
    static func isCertificateError(_ e: URLError) -> Bool {
        [.serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot,
         .serverCertificateNotYetValid, .clientCertificateRejected,
         .clientCertificateRequired].contains(e.code)
    }

    static func isUnreachable(_ e: URLError) -> Bool {
        [.cannotConnectToHost, .cannotFindHost, .timedOut, .networkConnectionLost, .notConnectedToInternet,
         .dnsLookupFailed, .internationalRoamingOff, .dataNotAllowed, .callIsActive].contains(e.code)
    }

    /// URLSession, the pinned certificates checked by its delegate.
    private func send(_ method: String, _ target: URL, _ headers: [(String, String)], _ body: Data?,
                      _ trust: PinnedTrust?, limit: Int) -> Result<(Int, Data), Failure> {
        var request = URLRequest(url: target, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout(for: target))
        request.httpMethod = method
        for (k, v) in headers { request.setValue(v, forHTTPHeaderField: k) }
        request.httpBody = body
        trust?.rejected = nil
        let (data, status, error) = Http.send(request, session: session(), limit: limit)
        guard let error else { return .success((status, data)) }
        if error is Http.TooLarge { return .failure(.tooLarge) }
        if let reason = trust?.rejected { return .failure(.certificate(reason)) }
        guard let e = error as? URLError else { return .failure(.other(error.localizedDescription)) }
        let detail = "\(e.localizedDescription) [\(e.code.rawValue)]"
        if Self.isCertificateError(e) { return .failure(.certificate(detail)) }
        if e.code == .secureConnectionFailed { return .failure(.noTls(detail)) }
        if Self.isUnreachable(e) { return .failure(.unreachable(detail)) }
        return .failure(.other(detail))
    }
    #else
    /// libcurl, the pinned certificates as its only CA file.
    private func send(_ method: String, _ target: URL, _ headers: [(String, String)], _ body: Data?,
                      _ trust: PinnedTrust?, limit: Int) -> Result<(Int, Data), Failure> {
        let lines = headers.map { "\($0.0): \($0.1)" }
        let cLines: [UnsafeMutablePointer<CChar>?] = lines.map { strdup($0) }
        defer { cLines.forEach { free($0) } }
        let headerPointers: [UnsafePointer<CChar>?] = cLines.map { $0.map { UnsafePointer($0) } }
        var result = ss_http_result()
        defer { ss_http_free(&result) }
        let ca: String? = trust == nil ? nil : pemPath
        let millis = Int(timeout(for: target) * 1000)
        let code: Int32 = headerPointers.withUnsafeBufferPointer { hp in
            let payload = body ?? Data()
            return payload.withUnsafeBytes { raw in
                ss_http_request(method, target.absoluteString, hp.baseAddress, Int32(lines.count),
                                body == nil ? nil : raw.bindMemory(to: UInt8.self).baseAddress, payload.count,
                                ca, millis, limit, &result)
            }
        }
        let detail = withUnsafeBytes(of: result.error) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
        if result.too_large != 0 { return .failure(.tooLarge) }
        if code != 0 { return .failure(Self.curlFailure(code, detail)) }
        return .success((Int(result.status), result.body.map { Data(bytes: $0, count: result.body_len) } ?? Data()))
    }

    static func curlFailure(_ code: Int32, _ detail: String) -> Failure {
        switch code {
        case 35:                              // the TLS handshake, not the certificate
            return .noTls(detail)
        case 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91:      // TLS and certificates
            return .certificate(detail)
        case 5, 6, 7, 28, 45, 52, 55, 56:     // no proxy, no name, no connection, timeout, cut off
            return .unreachable(detail)
        default:
            return .other(detail)
        }
    }
    #endif

    /// Calls that are not made with the session (or that end it): a 401 on
    /// them is an answer, not an expired login.
    static let NO_RELOGIN = ["/v2/login", "/v2/logout", "/v2/prelogin/", "/v2/recovery", "/v2/challenge"]

    /// One call, with the session: what it changes drops what this session
    /// kept about that vault, and a 401 on a session that ended half-way logs
    /// in again once (`relogin`) and sends the call again. A second 401 is an
    /// answer. `signed` stands in for `body` where the body is signed for the
    /// connection it goes over.
    @discardableResult
    func request(_ method: String, _ path: String, _ body: JSON? = nil, headers: [String: String] = [:],
                 signed: SignedBody? = nil) throws -> JSON {
        if method != "GET" && path.hasPrefix("/v2/vaults/") {
            let parts = path.split(separator: "/", omittingEmptySubsequences: false)
            let vaultId = parts.count > 3 ? String(parts[3]) : ""
            // Whatever changes a vault's members or key makes a member list
            // asked for before it stale (a new blob does not) ...
            if !(method == "PUT" && path == "/v2/vaults/\(vaultId)") { membersKept[vaultId] = nil }
            // ... and its revision, key or members as /v2/me listed them:
            // the next sync of it downloads.
            listedKept[vaultId] = nil
        }
        if stopped { throw SyncStopped() }
        do {
            return try exchange(method, path, body, headers: headers, signed: signed)
        } catch let e where stopped {
            throw e is SyncStopped ? e : SyncStopped()          // whatever it says, it was cut off
        } catch let e as LoginFailed {
            guard let again = relogin, !token.isEmpty, !Self.NO_RELOGIN.contains(where: { path.hasPrefix($0) }),
                  !(method == "POST" && path == "/v2/accounts") else { throw e }
            // The session is gone: log in once more, then send the call again.
            relogin = nil
            defer { relogin = again }
            try again()
        }
        return try exchange(method, path, body, headers: headers, signed: signed)
    }

    /// One HTTP exchange. Answers are JSON objects.
    func exchange(_ method: String, _ path: String, _ body: JSON? = nil, headers: [String: String] = [:],
                  signed: SignedBody? = nil) throws -> JSON {
        guard let target = URL(string: url + path), let scheme = target.scheme?.lowercased(),
              scheme == "http" || scheme == "https", target.host != nil else {
            throw SyncError("That is not a server address: \(url)")
        }
        let trust = try pinned()
        var all: [(String, String)] = [("Authorization", "Bearer \(token)"),
                                       (Self.CLIENT_HEADER, "\(AppVersion.PLATFORM)/\(AppVersion.VERSION)")]
        // A header given here replaces the default of the same name (sent once).
        all.removeAll { name, _ in headers.keys.contains { $0.caseInsensitiveCompare(name) == .orderedSame } }
        all += headers.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
        var payload: Data? = nil
        if body != nil || signed != nil { all.append(("Content-Type", "application/json")) }
        if let body { payload = Data(body.dumps().utf8) }
        let status: Int
        let data: Data
        let limit = Http.replyLimit(method, path)
        switch try signed.map({ try sendSigned(method, target, all, trust, limit: limit, $0) })
            ?? send(method, target, all, payload, trust, limit: limit) {
        case .success(let answer):
            (status, data) = answer
        case .failure(.certificate(let detail)):
            throw SyncError("The server's certificate was rejected (\(detail)). If it is self-signed, " +
                            "give this device the server's certificate file.")
        case .failure(.unreachable(let detail)):
            throw ServerUnreachable(url, detail)
        case .failure(.tooLarge):
            throw SyncError("The server's answer is far larger than it can be. It was not read, and nothing was changed.")
        case .failure(.noTls(let detail)):
            throw SyncError("No secure connection to the server (\(detail)). Check the address and the port, then try again.")
        case .failure(.other(let detail)):
            throw SyncError("Unexpected reply from the server: \(detail)")
        }
        let text = String(decoding: data, as: UTF8.self)
        if (300..<400).contains(status) { throw SyncError(Self.REDIRECTED) }      // no SecretSpace server sends one
        if status >= 400 { throw httpError(status, text) }
        guard let reply = try? JSON.parse(text), case .object = reply else {
            throw SyncError("Unexpected reply from the server.")
        }
        return reply
    }

    /// Over a connection of its own, the one the body is signed for. What `signed` throws goes through.
    private func sendSigned(_ method: String, _ target: URL, _ headers: [(String, String)], _ trust: PinnedTrust?,
                            limit: Int, _ signed: SignedBody) throws -> Result<(Int, Data), Failure> {
        do {
            return .success(try SignedRequest.send(method, target, headers, trust, pemPath: pemPath, timeout: timeout,
                                                   limit: limit) { Data(try signed($0).dumps().utf8) })
        } catch let e as Failure {
            return .failure(e)
        }
    }

    static let REDIRECTED = "The server sent this app on to another address. SecretSpace does not follow, so that your " +
        "login goes to no other server. If the server has moved, enter its new address in Settings \u{2192} Sync server."

    func httpError(_ status: Int, _ text: String) -> SyncError {
        let message = (try? JSON.parse(text))?.text("error") ?? ""
        switch status {
        case 401: return LoginFailed(message.isEmpty ? "The server did not accept the login." : message)
        case 412: return SignAgain(message.isEmpty ? "The login took too long. Try again." : message)
        case 409, 428: return Conflict409(message.isEmpty ? "The vault changed on the server." : message)
        default: return SyncError(message.isEmpty ? "Server error \(status)." : message)
        }
    }

    // -- calls -----------------------------------------------------------------
    static func strings(_ j: JSON?) -> [String] {
        (j?.arrayValue ?? []).compactMap { v -> String? in
            switch v {
            case .string(let s): return s
            case .int(let i): return String(i)
            default: return nil
            }
        }
    }

    open func health() throws -> JSON { try request("GET", "/health") }

    public func checkApi() throws {
        let health = try health()
        let features = Self.strings(health["features"])
        self.features = features
        version = String((health.text("version") ?? "").prefix(32))
        let needed = health.obj("min_client")?.text(AppVersion.PLATFORM)
        if Disk.older(AppVersion.VERSION, needed) {
            throw SyncError("This server needs SecretSpace \(needed!) or newer on this device. Update SecretSpace, " +
                            "then sync again. Nothing was changed.")
        }
        let apis = health["api"]?.arrayValue.map { Self.strings(.array($0)).compactMap { Int($0) } } ?? [1]
        if !apis.contains(Self.API_VERSION) || !Self.NEEDED.allSatisfy(features.contains) {
            throw SyncError("This server is too old for this SecretSpace: it needs SecretSpace Server " +
                            "\(Self.MIN_SERVER) or newer. Update the server, then sync again. Nothing was changed.")
        }
    }

    private func has(_ feature: String) throws -> Bool {
        if features == nil { features = Self.strings(try health()["features"]) }
        return features!.contains(feature)
    }

    public func hasVaults() throws -> Bool { try has(Self.FEATURE_VAULTS) }
    public func hasSharing() throws -> Bool { try has(Self.FEATURE_SHARING) }
    public func hasRecovery() throws -> Bool { try has(Self.FEATURE_RECOVERY) }
    public func hasSignedKeys() throws -> Bool { try has(Self.FEATURE_SIGNED_KEYS) }
    public func hasPq() throws -> Bool { try has(Self.FEATURE_PQ) }
    public func hasPq2() throws -> Bool { try has(Self.FEATURE_PQ2) }

    static func obj(_ pairs: (String, String)...) -> JSON { .object(pairs.map { ($0.0, .string($0.1)) }) }

    public func prelogin(_ username: String) throws -> JSON { try request("GET", "/v2/prelogin/" + Self.quote(username)) }

    // -- logging in (6.0) -------------------------------------------------------
    /// A one-time number as a server gives it out: base64, [A-Za-z0-9+/]{16,200}={0,2}.
    static func isNonce(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        let letters = bytes.prefix { b in
            (0x41...0x5A).contains(b) || (0x61...0x7A).contains(b) || (0x30...0x39).contains(b) || b == 0x2B || b == 0x2F
        }.count
        return (16...200).contains(letters) && bytes.count - letters <= 2 && bytes[letters...].allSatisfy { $0 == 0x3D }
    }

    /// A one-time number for one signature.
    open func challenge() throws -> String {
        guard let nonce = try request("GET", "/v2/challenge")["nonce"]?.stringValue, Self.isNonce(nonce) else {
            throw SyncError("The server's answer to the login cannot be used. Nothing was changed.")
        }
        return nonce
    }

    /// A request with a signature that is good once and for this server only:
    /// `sign` (message -> base64) signs AccountCrypto.loginMessage. The
    /// certificate in it is the one of the very connection the request goes
    /// over, as this phone sees it (SignedRequest). A number that was refused
    /// is replaced once.
    private func signedRequest(_ method: String, _ path: String, _ what: String, _ username: String, _ extra: String,
                               _ body: [(String, String)], _ sign: @escaping (Data) throws -> String) throws -> JSON {
        let origin = try Self.originOf(url)
        func once() throws -> JSON {
            let nonce = try challenge()
            return try request(method, path, signed: { certificate in
                let message = try AccountCrypto.loginMessage(what, username, nonce, certificate, origin, extra)
                return .object((body + [("nonce", nonce), ("certificate", certificate), ("origin", origin),
                                        ("signature", try sign(message))]).map { ($0.0, .string($0.1)) })
            })
        }
        do { return try once() } catch is SignAgain { return try once() }
    }

    /// Open a session. True when the server says it does not have this login's
    /// public key ("enrol": an account from before 6.0): the session can then
    /// only hand it in (`putLoginKey`).
    @discardableResult
    public func login(_ username: String, _ loginKey: Data, _ loginSeed: Data) throws -> Bool {
        let reply = try signedRequest("POST", "/v2/login", AccountCrypto.LOGIN, username, "-",
                                      [("username", username), ("login_key", AccountCrypto.b64(loginKey))]) {
            try AccountCrypto.signLogin(loginSeed, $0)
        }
        guard let session = reply.text("session") else { throw SyncError("Unexpected reply from the server.") }
        token = session
        membersKept = [:]
        listedKept = [:]
        return reply.flag("enrol")
    }

    /// A request that says how the account logs in from now on, with its signing key (in `keyset`) vouching for it.
    private func putLogin(_ path: String, _ username: String, _ keyset: Keyset, _ loginSeed: Data,
                          _ body: [(String, String)]) throws {
        let key = try AccountCrypto.loginPublicOf(loginSeed)
        _ = try signedRequest("PUT", path, AccountCrypto.LOGIN_KEY, username, key, body + [("login_public", key)]) {
            try AccountCrypto.sign(keyset, $0)
        }
    }

    /// The login's public key, for an account that has none there. Set once
    /// (409 for another one). The account's signing key comes along: an account
    /// that never synced since 3.0 has none there either.
    open func putLoginKey(_ username: String, _ keyset: Keyset, _ loginSeed: Data) throws {
        try putLogin("/v2/me/login-key", username, keyset, loginSeed,
                     [("signing_key", AccountCrypto.b64(try AccountCrypto.signingKeyOf(keyset)))])
    }

    public func logout() {
        defer {
            membersKept = [:]
            listedKept = [:]
        }
        if token.isEmpty { return }
        // the session ends on the server by itself if this fails
        _ = try? request("POST", "/v2/logout", .emptyObject)
        token = ""
    }

    open func me() throws -> JSON {
        let reply = try request("GET", "/v2/me")
        var kept: [String: JSON] = [:]
        for v in reply["vaults"]?.arrayValue ?? [] {
            guard case .object = v, let id = v.text("id"), !id.isEmpty else { continue }
            kept[id] = v
        }
        listedKept = kept
        return reply
    }

    /// The vault as /v2/me listed it in this session, or nil (not asked, or
    /// something about it was sent since).
    open func listed(_ vaultId: String) -> JSON? { listedKept[vaultId] }

    /// `keyset` is what `sealedKeyset` holds, open.
    public func putKeyset(_ username: String, _ keyset: Keyset, _ loginKey: Data, _ loginSeed: Data,
                          _ sealedKeyset: String) throws {
        try putLogin("/v2/me/keyset", username, keyset, loginSeed,
                     [("login_key", AccountCrypto.b64(loginKey)), ("keyset", sealedKeyset)])
    }

    public func putSigningKey(_ signingKey: String) throws {
        try request("PUT", "/v2/me/signing-key", Self.obj(("signing_key", signingKey)))
    }

    /// The account's post-quantum public keys and their two signatures
    /// (AccountCrypto.signPqKeys). Set once; the server refuses a replacement (409).
    open func putPqKeys(_ fields: [String: String]) throws {
        try request("PUT", "/v2/me/pq-keys", .object(["mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"].map {
            ($0, .string(fields[$0] ?? ""))
        }))
    }

    public func putRecoveryProof(_ proof: Data) throws {
        try request("PUT", "/v2/me/recovery-proof", Self.obj(("recovery_proof", AccountCrypto.b64(proof))))
    }

    /// The account's recovery copy: it opens only with the 12 words.
    public func recoveryCopy(_ username: String) throws -> JSON { try request("GET", "/v2/recovery/" + Self.quote(username)) }

    /// The same keys under a new password and phrase, proven with the recovery
    /// proof and a signature by the account's signing key; `keyset` is the
    /// open one.
    public func recover(_ username: String, _ keyset: Keyset, _ loginKey: Data, _ loginSeed: Data, sealedKeyset: String,
                        sealedRecovery: String) throws {
        let ac = AccountCrypto.self
        let key = try ac.loginPublicOf(loginSeed)
        _ = try signedRequest("POST", "/v2/recovery", ac.RECOVER, username, ac.recoverExtra(key, sealedKeyset, sealedRecovery), [
            ("username", username),
            ("recovery_proof", ac.b64(try ac.recoveryProof(keyset))),
            ("login_key", ac.b64(loginKey)),
            ("login_public", key),
            ("keyset", sealedKeyset),
            ("recovery", sealedRecovery),
            ("recovery_sig", try ac.signRecovery(keyset, username, sealedRecovery)),
        ]) { try ac.sign(keyset, $0) }
    }

    /// A new recovery copy with the account's signature on it (a server before 5.4 does not keep the signature).
    public func putRecovery(_ sealedRecovery: String, _ signature: String) throws {
        try request("PUT", "/v2/me/recovery", Self.obj(("recovery", sealedRecovery), ("recovery_sig", signature)))
    }

    open func publicKeys(_ username: String) throws -> JSON {
        try request("GET", "/v2/accounts/" + Self.quote(username) + "/public-key")
    }

    open func members(_ vaultId: String) throws -> JSON { try request("GET", "/v2/vaults/\(vaultId)/members") }

    /// `members`, asked once per session: one sync's back-fill and its
    /// upgrade check share it. Never kept past the session (logout), so each
    /// sync -- and the membership check after every unlock -- asks the
    /// server again.
    public func membersOnce(_ vaultId: String) throws -> JSON {
        if let kept = membersKept[vaultId] { return kept }
        let found = try members(vaultId)
        membersKept[vaultId] = found
        return found
    }

    public func putKeySig(_ vaultId: String, _ keySig: String, _ keySigPq: String = "") throws {
        var body: [(String, JSON)] = [("key_sig", .string(keySig))]
        if !keySigPq.isEmpty { body.append(("key_sig_pq", .string(keySigPq))) }
        try request("PUT", "/v2/vaults/\(vaultId)/key-sig", .object(body))
    }

    /// Add the ML-DSA signature to `member`'s wrapped key, which this account
    /// signed with Ed25519 before (step 2a back-fill). Set once.
    public func putKeySigPq(_ vaultId: String, _ member: String, _ keySigPq: String) throws {
        try request("POST", "/v2/vaults/\(vaultId)/key-sig-pq", Self.obj(("member", member), ("key_sig_pq", keySigPq)))
    }

    @discardableResult
    public func createVault(_ vaultId: String, _ sealedName: String, _ wrappedKey: String, _ keySig: String = "",
                            _ keySigPq: String = "") throws -> JSON {
        var body: [(String, JSON)] = [("id", .string(vaultId)), ("name", .string(sealedName)),
                                      ("wrapped_key", .string(wrappedKey)), ("key_sig", .string(keySig))]
        if !keySigPq.isEmpty { body.append(("key_sig_pq", .string(keySigPq))) }
        return try request("POST", "/v2/vaults", .object(body))
    }

    @discardableResult
    public func renameVault(_ vaultId: String, _ sealedName: String) throws -> JSON {
        try request("PUT", "/v2/vaults/\(vaultId)/name", Self.obj(("name", sealedName)))
    }

    /// Add a member or change their role; a new member comes with their wrapped key and its signature.
    @discardableResult
    public func putMember(_ vaultId: String, _ username: String, _ role: String, wrappedKey: String? = nil,
                          keySig: String? = nil, keySigPq: String? = nil) throws -> JSON {
        var body: [(String, JSON)] = [("role", .string(role))]
        if let wrappedKey, !wrappedKey.isEmpty { body.append(("wrapped_key", .string(wrappedKey))) }
        if let keySig, !keySig.isEmpty { body.append(("key_sig", .string(keySig))) }
        if let keySigPq, !keySigPq.isEmpty { body.append(("key_sig_pq", .string(keySigPq))) }
        return try request("PUT", "/v2/vaults/\(vaultId)/members/" + Self.quote(username), .object(body))
    }

    /// A new key for the vault: every staying member's copy, the name and the vault under it, in one step.
    public func rotate(_ vaultId: String, _ body: JSON) throws -> JSON { try request("POST", "/v2/vaults/\(vaultId)/rotate", body) }

    /// What the server itself recorded about the vault (uploads, members, keys), for its owners.
    public func vaultLog(_ vaultId: String) throws -> [JSON] {
        (try request("GET", "/v2/vaults/\(vaultId)/log")["lines"]?.arrayValue ?? []).filter {
            if case .object = $0 { return true }
            return false
        }
    }

    /// The owner deletes the vault for every member.
    public func deleteVault(_ vaultId: String) throws { try request("DELETE", "/v2/vaults/\(vaultId)") }

    /// A member leaves (or an owner takes `username` out without a new key: not used by the app).
    public func leaveVault(_ vaultId: String, _ username: String) throws {
        try request("DELETE", "/v2/vaults/\(vaultId)/members/" + Self.quote(username))
    }

    public struct Stored {
        public let blob: String?
        public let revision: Int
    }

    public func getVault(_ vaultId: String) throws -> Stored {
        let reply = try request("GET", "/v2/vaults/\(vaultId)")
        let blob = reply.text("blob")
        return Stored(blob: (blob?.isEmpty ?? true) ? nil : blob, revision: reply.int("revision") ?? 0)
    }

    /// A new revision unless the server moved past `revision` (Conflict409).
    public func putVault(_ vaultId: String, _ blob: String, _ revision: Int) throws -> Int {
        let reply = try request("PUT", "/v2/vaults/\(vaultId)", Self.obj(("blob", blob)), headers: ["If-Match": "\(revision)"])
        return reply.int("revision") ?? (revision + 1)
    }
}

/// What a sync base records: the server and revision it was agreed at.
public func baseOrigin(_ url: String, _ revision: Int) -> Obj {
    var u = Substring(url)
    while u.hasSuffix("/") { u = u.dropLast() }
    return Obj([("url", String(u)), ("revision", revision)])
}

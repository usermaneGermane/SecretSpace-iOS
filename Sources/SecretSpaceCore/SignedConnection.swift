import Foundation
#if canImport(Network)
import Network
#endif
#if canImport(Security)
import Security
#endif
#if !canImport(Security)
import CCurlShim
#endif

/// Makes a request's body for the server whose certificate has this SHA-256
/// ("-" on a connection without TLS).
typealias SignedBody = (_ certificate: String) throws -> JSON

/// One connection to the server, made for one signed request and closed after
/// it (6.0, DESIGN-SEC-6.0.md).
protocol ServerLine: AnyObject {
    /// The SHA-256 (hex) of the certificate the other end of this very
    /// connection showed, "-" on one without TLS.
    var certificate: String { get }
    func send(_ data: Data) throws
    /// The next bytes, nil once the other end has closed.
    func receive() throws -> Data?
    func close()
}

/// A request whose body is signed for the connection it goes over.
///
/// URLSession cannot do that. It wants the body before it connects, it keeps
/// connections, it may send a request again over another one by itself, and it
/// asks about the certificate only at a full handshake: a resumed one is made
/// without a word. So a signed request does not go through it. The app opens a
/// connection of its own, waits until it stands, reads the certificate from
/// it, signs for that one, and writes the request into that same connection.
/// There is no second connection a signed body could reach, no certificate is
/// remembered, and what breaks off is an error (LoginConnectionTests).
///
/// Everything here is the same on an iPhone and on Linux, where it is tested;
/// only the connection is not: Network.framework there (NetworkLine), libcurl
/// here (CurlLine).
enum SignedRequest {
    static let NO_CERTIFICATE = "-"

    /// The status and the body of the answer. Throws AccountServer.Failure, or what `body` throws.
    static func send(_ method: String, _ target: URL, _ headers: [(String, String)], _ trust: PinnedTrust?, pemPath: String?,
                     timeout: TimeInterval, limit: Int, _ body: (String) throws -> Data) throws -> (Int, Data) {
        let line = try open(target, trust, pemPath, timeout)
        defer { line.close() }
        return try exchange(line, method, target, headers, timeout: timeout, limit: limit, body)
    }

    private static func open(_ target: URL, _ trust: PinnedTrust?, _ pemPath: String?, _ timeout: TimeInterval) throws -> ServerLine {
        #if canImport(Security)
        return try NetworkLine(target, trust ?? PinnedTrust([]), timeout)
        #else
        return try CurlLine(target, trust == nil ? nil : pemPath, timeout)
        #endif
    }

    static func exchange(_ line: ServerLine, _ method: String, _ target: URL, _ headers: [(String, String)],
                         timeout: TimeInterval, limit: Int, _ body: (String) throws -> Data) throws -> (Int, Data) {
        let raw = try body(line.certificate)
        try line.send(try head(method, target, headers, raw.count) + raw)
        var reply = Reply(line, limit, until: ProcessInfo.processInfo.systemUptime + timeout * 3)
        return try reply.read()
    }

    static func head(_ method: String, _ target: URL, _ headers: [(String, String)], _ length: Int) throws -> Data {
        let parts = URLComponents(url: target, resolvingAgainstBaseURL: false)
        var path = parts?.percentEncodedPath ?? ""
        if path.isEmpty { path = "/" }
        if let query = parts?.percentEncodedQuery { path += "?" + query }
        let (scheme, host, port) = try AccountServer.place(of: target)
        let standard = (scheme == "https" ? 443 : 80) == port
        let lines = [("Host", standard ? host : "\(host):\(port)"), ("User-Agent", "SecretSpace/\(AppVersion.VERSION)"),
                     ("Accept", "application/json"), ("Connection", "close"), ("Content-Length", String(length))] + headers
        // A line end in one (the session is the server's own text) would start another header.
        guard lines.allSatisfy({ $0.1.utf8.allSatisfy { $0 >= 0x20 && $0 != 0x7F } }) else {
            throw AccountServer.Failure.other("a part of the request has a line end in it")
        }
        return Data(("\(method) \(path) HTTP/1.1\r\n" + lines.map { "\($0.0): \($0.1)\r\n" }.joined() + "\r\n").utf8)
    }

    /// An HTTP/1.1 answer, read as it comes and never past its limit.
    struct Reply {
        static let MAX_HEAD = 64 * 1024
        private let line: ServerLine
        private let limit: Int
        private let until: TimeInterval
        private var got: [UInt8] = []          // not used yet

        init(_ line: ServerLine, _ limit: Int, until: TimeInterval) {
            self.line = line
            self.limit = limit
            self.until = until
        }

        private static let brokeOff = AccountServer.Failure.unreachable("The connection broke off.")
        private static let noHttp = AccountServer.Failure.other("not an HTTP answer")

        /// False at the end of the connection.
        private mutating func more() throws -> Bool {
            if ProcessInfo.processInfo.systemUptime > until { throw AccountServer.Failure.unreachable("The request timed out.") }
            guard let data = try line.receive() else { return false }
            got.append(contentsOf: data)
            return true
        }

        /// Up to the next CR LF, which is taken too.
        private mutating func textLine() throws -> String {
            var from = 0
            while true {
                if let end = got[from...].firstIndex(of: 0x0A) {
                    guard end > 0, got[end - 1] == 0x0D else { throw Self.noHttp }
                    let text = String(decoding: got[..<(end - 1)], as: UTF8.self)
                    got.removeSubrange(...end)
                    return text
                }
                from = got.count
                if from > Self.MAX_HEAD { throw Self.noHttp }
                if try !more() { throw Self.brokeOff }
            }
        }

        private mutating func exactly(_ n: Int) throws -> [UInt8] {
            while got.count < n { if try !more() { throw Self.brokeOff } }
            let out = Array(got[..<n])
            got.removeSubrange(..<n)
            return out
        }

        mutating func read() throws -> (Int, Data) {
            while true {
                let first = Array(try textLine().utf8)
                guard first.count >= 12, first.starts(with: Array("HTTP/1.".utf8)), first[8] == 0x20,
                      first.count == 12 || first[12] == 0x20, first[9..<12].allSatisfy({ (0x30...0x39).contains($0) }) else {
                    throw Self.noHttp
                }
                let status = first[9..<12].reduce(0) { $0 * 10 + Int($1 - 0x30) }
                var headers: [String: String] = [:], size = 0
                while true {
                    let text = try textLine()
                    if text.isEmpty { break }
                    size += text.utf8.count
                    guard size <= Self.MAX_HEAD, let colon = text.firstIndex(of: ":") else { throw Self.noHttp }
                    headers[text[..<colon].lowercased()] = Py.strip(String(text[text.index(after: colon)...]))
                }
                if (100..<200).contains(status) { continue }          // the answer is still to come
                return (status, try body(status, headers))
            }
        }

        private mutating func body(_ status: Int, _ headers: [String: String]) throws -> Data {
            if status == 204 || status == 304 { return Data() }
            if let coding = headers["transfer-encoding"] {
                guard coding.lowercased() == "chunked" else { throw Self.noHttp }
                var out = Data()
                while true {
                    let digits = Py.strip(String(try textLine().prefix { $0 != ";" }))
                    guard !digits.isEmpty, digits.utf8.count <= 15, digits.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                          let n = Int(digits, radix: 16) else { throw Self.noHttp }
                    if n == 0 { return out }                          // what may follow says nothing the app needs
                    if n > limit - out.count { throw AccountServer.Failure.tooLarge }
                    out.append(contentsOf: try exactly(n))
                    guard try textLine().isEmpty else { throw Self.noHttp }
                }
            }
            if let length = headers["content-length"] {
                guard !length.isEmpty, length.utf8.allSatisfy({ (0x30...0x39).contains($0) }) else { throw Self.noHttp }
                guard let n = Int(length), n <= limit else { throw AccountServer.Failure.tooLarge }
                return Data(try exactly(n))
            }
            repeat { if got.count > limit { throw AccountServer.Failure.tooLarge } } while try more()
            return Data(got)
        }
    }
}

#if canImport(Security)
/// A connection of Network.framework. It is one connection for its whole life:
/// it does not connect again once it stood, and nothing is sent before.
final class NetworkLine: ServerLine {
    private(set) var certificate = SignedRequest.NO_CERTIFICATE
    private let connection: NWConnection
    private let timeout: TimeInterval
    private var ended = false

    /// What the callbacks leave, on the connection's own queue, for the thread that waits.
    private final class Box<T>: @unchecked Sendable {
        private let lock = NSLock()
        private let ready = DispatchSemaphore(value: 0)
        private var value: T? = nil

        /// The first one counts.
        func put(_ new: T) {
            lock.lock()
            defer { lock.unlock() }
            if value != nil { return }
            value = new
            ready.signal()
        }

        func wait(_ seconds: TimeInterval) -> T? {
            _ = ready.wait(timeout: .now() + seconds)
            lock.lock()
            defer { lock.unlock() }
            return value
        }
    }

    /// The certificates the check below let through, and why it refused one.
    private final class Judged: @unchecked Sendable {
        private let lock = NSLock()
        private var _accepted: [Data] = []
        private var _refused: String? = nil
        var accepted: [Data] { lock.lock(); defer { lock.unlock() }; return _accepted }
        var refused: String? { lock.lock(); defer { lock.unlock() }; return _refused }
        func note(_ leaf: Data?, _ why: String?) {
            lock.lock()
            defer { lock.unlock() }
            if let why { _refused = why } else if let leaf { _accepted.append(leaf) }
        }
    }

    init(_ target: URL, _ trust: PinnedTrust, _ timeout: TimeInterval) throws {
        let (scheme, host, number) = try AccountServer.place(of: target)
        guard let port = NWEndpoint.Port(rawValue: UInt16(number)) else { throw AccountServer.Failure.other("bad port") }
        let queue = DispatchQueue(label: "secretspace.signed-request")
        let judged = Judged()
        let parameters: NWParameters
        if scheme == "https" {
            let tls = NWProtocolTLS.Options()
            let options = tls.securityProtocolOptions
            sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
            // Every connection shows its certificate: none goes on from an earlier one's keys.
            sec_protocol_options_set_tls_resumption_enabled(options, false)
            sec_protocol_options_set_tls_tickets_enabled(options, false)
            sec_protocol_options_set_verify_block(options, { _, shown, complete in
                let (leaf, why) = trust.judge(sec_trust_copy_ref(shown).takeRetainedValue())
                judged.note(leaf, why)
                complete(why == nil)
            }, queue)
            parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        } else {
            parameters = NWParameters(tls: nil, tcp: NWProtocolTCP.Options())
        }
        let bare = host.hasPrefix("[") ? String(host.dropFirst().dropLast()) : host
        connection = NWConnection(host: NWEndpoint.Host(bare), port: port, using: parameters)
        self.timeout = timeout

        let stands = Box<Result<Void, NWError>>()
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready: stands.put(.success(()))
            // "waiting" would try again when the network changes. The user is told now, as by URLSession.
            case .waiting(let error), .failed(let error): stands.put(.failure(error))
            case .cancelled: stands.put(.failure(.posix(.ECANCELED)))
            default: break
            }
        }
        connection.start(queue: queue)
        let outcome = stands.wait(timeout)
        do {
            switch outcome {
            case nil: throw AccountServer.Failure.unreachable("The request timed out.")
            case .failure(let error)?:
                if let why = judged.refused { throw AccountServer.Failure.certificate(why) }
                throw Self.failure(error)
            case .success?: break
            }
            if scheme == "https" {
                // From the connection that stands, not from the check: that is the one the body goes into.
                guard let leaf = Self.leaf(connection), judged.accepted.contains(leaf) else {
                    throw AccountServer.Failure.certificate("the server showed none, so nothing was sent")
                }
                certificate = AccountCrypto.sha256(leaf).hex
            }
        } catch {
            connection.cancel()
            throw error
        }
    }

    deinit { connection.cancel() }

    private static func leaf(_ connection: NWConnection) -> Data? {
        guard let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else { return nil }
        var first: Data? = nil
        _ = sec_protocol_metadata_access_peer_certificate_chain(tls.securityProtocolMetadata) { shown in
            if first == nil { first = SecCertificateCopyData(sec_certificate_copy_ref(shown).takeRetainedValue()) as Data }
        }
        return first
    }

    private static func failure(_ error: NWError) -> AccountServer.Failure {
        if case .tls = error { return .noTls("\(error)") }
        return .unreachable("\(error)")
    }

    func send(_ data: Data) throws {
        let sent = Box<NWError?>()
        connection.send(content: data, completion: .contentProcessed { sent.put($0) })
        guard let outcome = sent.wait(timeout) else { throw AccountServer.Failure.unreachable("The request timed out.") }
        if let error = outcome { throw Self.failure(error) }
    }

    func receive() throws -> Data? {
        if ended { return nil }
        let came = Box<(Data?, Bool, NWError?)>()
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, last, error in
            came.put((data, last, error))
        }
        guard let (data, last, error) = came.wait(timeout) else {
            throw AccountServer.Failure.unreachable("The request timed out.")
        }
        if last { ended = true }
        if let data, !data.isEmpty { return data }
        if let error { throw Self.failure(error) }
        return ended ? nil : Data()
    }

    func close() { connection.cancel() }
}
#else
/// A connection libcurl made and hands over (CURLOPT_CONNECT_ONLY): what is
/// written and read is this app's, as on an iPhone.
final class CurlLine: ServerLine {
    let certificate: String
    private let line: OpaquePointer
    private let timeout: Int

    init(_ target: URL, _ pemPath: String?, _ timeout: TimeInterval) throws {
        self.timeout = Int(timeout * 1000)
        var code: Int32 = 0
        var words = [CChar](repeating: 0, count: 256)
        guard let line = ss_line_open(target.absoluteString, pemPath, Int(timeout * 1000), &code, &words) else {
            throw AccountServer.curlFailure(code, String(decoding: words.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
        }
        self.line = line
        if target.scheme?.lowercased() == "https" {
            guard let pem = ss_line_certificate(line), let leaf = PinnedTrust.pemCertificates(String(cString: pem))?.first else {
                ss_line_close(line)
                throw AccountServer.Failure.certificate("the server showed none, so nothing was sent")
            }
            certificate = AccountCrypto.sha256(leaf).hex
        } else {
            certificate = SignedRequest.NO_CERTIFICATE
        }
    }

    deinit { ss_line_close(line) }

    func send(_ data: Data) throws {
        let code = data.withUnsafeBytes { ss_line_send(line, $0.bindMemory(to: UInt8.self).baseAddress, data.count, timeout) }
        if code != 0 { throw AccountServer.curlFailure(code, "the connection broke off") }
    }

    func receive() throws -> Data? {
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        let n = ss_line_receive(line, &buffer, buffer.count, timeout)
        if n < 0 { throw AccountServer.curlFailure(Int32(-n), "the connection broke off") }
        return n == 0 ? nil : Data(buffer[..<Int(n)])
    }

    /// The connection ends with this object.
    func close() {}
}
#endif

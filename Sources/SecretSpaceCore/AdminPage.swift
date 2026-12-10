import Foundation

/// The server's admin web page (DESIGN-ADMIN-WEB.md, 5.1; the PC's
/// account_sync.admin_page_url): served by the server itself on its own HTTPS
/// port, 443 unless its admin changed it. The app only links to it
/// (Settings → Sync server); it never calls the server's admin API.
///
/// What the app shows comes from the server's `GET /health` (asked without a
/// login): the link only when its features list "admin-web"; its port from
/// "admin_port" (SecretSpace Server 5.1.6), 443 when the field is missing,
/// and 0 meaning the page is turned off.
public enum AdminPage: Equatable {
    /// No link: the server has no admin page (no "admin-web"), or its address names no host.
    case hidden
    /// The server says its admin page is off (`admin_port` 0).
    case off
    /// The page's address: always https, on the sync address's host.
    case link(String)

    public static let FEATURE = "admin-web"
    public static let DEFAULT_PORT = 443
    public static let PATH = "/admin"
    public static let OFF_TEXT = "The server's admin page is off"

    /// The admin page for a sync address: `https://<host>[:port]/admin`, the
    /// port left out when it is 443 (as browsers do). Nil when the address
    /// names no host or the port is not 1 - 65535. The sync address's own
    /// scheme, port, login, path and query are not carried over.
    public static func url(_ serverUrl: String, port: Int = DEFAULT_PORT) -> String? {
        guard 0 < port && port < 65536, let host = host(serverUrl) else { return nil }
        let at = host.contains(":") ? "[\(host)]" : host           // an IPv6 address
        return "https://" + (port == DEFAULT_PORT ? at : "\(at):\(port)") + PATH
    }

    /// The host of a sync address, lower-cased, without brackets; nil when
    /// there is none or it has characters no host name or address has.
    static func host(_ address: String) -> String? {
        let text = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let sep = text.range(of: "://") else { return nil }
        var rest = text[sep.upperBound...]
        if let end = rest.firstIndex(where: { "/?#".contains($0) }) { rest = rest[..<end] }
        if let at = rest.lastIndex(of: "@") { rest = rest[rest.index(after: at)...] }   // no login
        var host: Substring
        if rest.hasPrefix("[") {
            guard let close = rest.firstIndex(of: "]") else { return nil }
            host = rest[rest.index(after: rest.startIndex)..<close]
            guard host.contains(":"),
                  host.allSatisfy({ $0.isHexDigit || $0 == ":" || $0 == "." }) else { return nil }
        } else {
            host = rest.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            guard host.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == ".") })
            else { return nil }
        }
        return host.isEmpty ? nil : host.lowercased()
    }

    /// The admin page port the server's /health names: 443 when it names
    /// none; nil when "admin_port" is there but not a port number (nor 0).
    public static func port(_ health: JSON) -> Int? {
        guard let value = health["admin_port"] else { return DEFAULT_PORT }
        guard let n = value.intValue, 0 <= n && n < 65536 else { return nil }
        return Int(n)
    }

    /// What Settings shows for a server: from its sync address and its /health reply.
    public static func from(serverUrl: String, health: JSON) -> AdminPage {
        guard AccountServer.strings(health["features"]).contains(FEATURE), let port = port(health) else { return .hidden }
        if port == 0 { return .off }
        return url(serverUrl, port: port).map { AdminPage.link($0) } ?? .hidden
    }

    /// The link as it may be opened: only an https address with a host.
    /// Anything else (http, another scheme, a broken address) is refused: nil.
    public static func openable(_ link: String) -> String? {
        guard link.lowercased().hasPrefix("https://"), host(link) != nil,
              !link.unicodeScalars.contains(where: { $0.value <= 0x20 || $0.value == 0x7F }) else { return nil }
        return link
    }
}

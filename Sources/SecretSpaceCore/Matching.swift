import Foundation

/// Which entries belong to the web site or app a login form is on, for
/// AutoFill. An entry's address decides for a site: the same host, or
/// one a subdomain of the other (www.bank.example and bank.example). An IP
/// address matches only itself, never as a "subdomain" of another one. For
/// an app (no web site known) its identifier's own words are compared with
/// the entry's name (an Android package, or an iOS bundle id). These are
/// suggestions; the user picks the entry.
///
/// Only a web address counts (the PC's site_match.py): an entry whose
/// address is ssh://, sftp://, rdp:// or any other scheme but http(s) is
/// never offered, on any site or app, not even one on the same host or IP
/// address.
public enum Matching {
    static let COMMON: Set<String> = ["com", "org", "net", "android", "app", "apps", "mobile", "client", "www", "io",
                                      "co", "de", "uk", "us", "eu", "google", "gms", "main", "release", "prod", "lite",
                                      "ios", "iphone", "ipad", "apple"]

    static func hasScheme(_ text: String) -> Bool {
        guard let r = text.range(of: "://") else { return false }
        return Weblink.isSchemeName(text[..<r.lowerBound])
    }

    /// The host of an entry's web address, lower case, without "www."; nil when there is none.
    public static func hostOf(_ url: String?) -> String? {
        let text = Py.strip(url ?? "")
        if text.isEmpty { return nil }
        let withScheme = hasScheme(text) ? text : "https://" + text
        guard var host = Weblink.hostname(withScheme), !host.unicodeScalars.contains(where: { Py.isSpace($0) }) else {
            return nil
        }
        while host.hasSuffix(".") { host.removeLast() }
        if host.hasPrefix("www.") { host = String(host.dropFirst(4)) }
        return host.isEmpty ? nil : host
    }

    /// Does an entry's address name a web page: http://, https:// or no
    /// scheme at all? An ssh://, sftp:// or rdp:// address does not.
    public static func isWebAddress(_ url: String?) -> Bool {
        let text = Py.strip(url ?? "")
        guard let r = text.range(of: "://"), Weblink.isSchemeName(text[..<r.lowerBound]) else { return true }
        return Weblink.SCHEMES.contains(text[..<r.lowerBound].lowercased())
    }

    public static func sameSite(_ entryHost: String, _ domain: String) -> Bool {
        var d = domain.lowercased()
        while d.hasSuffix(".") { d.removeLast() }
        if d.hasPrefix("www.") { d = String(d.dropFirst(4)) }
        if Ip.isIp(entryHost) || Ip.isIp(d) { return unbracketed(entryHost) == unbracketed(d) }
        return entryHost == d || d.hasSuffix("." + entryHost) || entryHost.hasSuffix("." + d)
    }

    static func unbracketed(_ host: String) -> String {
        var h = Substring(host)
        while h.hasPrefix("[") { h = h.dropFirst() }
        while h.hasSuffix("]") { h = h.dropLast() }
        return String(h)
    }

    static func appWords(_ appId: String) -> [String] {
        appId.lowercased().split(whereSeparator: { $0 == "." || $0 == "_" || $0 == "-" }).map(String.init)
            .filter { $0.count >= 3 && !COMMON.contains($0) }
    }

    /// `webDomain`: the site's host when the form is on a web page; else `appId` decides.
    public static func matches(_ entry: Obj, webDomain: String?, appId: String) -> Bool {
        if !isWebAddress(Py.text(entry, "url")) { return false }
        if let webDomain, !webDomain.isEmpty {
            guard let host = hostOf(Py.text(entry, "url")) else { return false }
            return sameSite(host, webDomain)
        }
        let name = (Py.text(entry, "site") + " " + Py.text(entry, "url")).lowercased()
        return appWords(appId).contains { name.contains($0) }
    }
}

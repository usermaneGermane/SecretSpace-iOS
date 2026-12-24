import Foundation

/// Which entries belong to the web site or app a login form is on, for
/// AutoFill. An entry's address decides for a site (sameSite): the same host,
/// or a page on a subdomain of the saved host. Never the other way round: an
/// entry saved for login.bank.example is not offered on bank.example. For an
/// app (no web site known) its identifier's own words are compared with the
/// entry's name (an Android package, or an iOS bundle id). These are
/// suggestions; the user picks the entry.
///
/// Only a web address counts (the PC's site_match.py): an entry whose
/// address is ssh://, sftp://, rdp:// or any other scheme but http(s) is
/// never offered, on any site or app, not even one on the same host or IP
/// address.
///
/// The page's scheme counts as on the PC (schemeAllows): on an http:// page
/// only an entry whose own address is http:// is offered. iOS does not always
/// say the scheme; pageOf then says nil, never "https".
public enum Matching {
    static let COMMON: Set<String> = ["com", "org", "net", "android", "app", "apps", "mobile", "client", "www", "io",
                                      "co", "de", "uk", "us", "eu", "google", "gms", "main", "release", "prod", "lite",
                                      "ios", "iphone", "ipad", "apple"]

    static func hasScheme(_ text: String) -> Bool {
        guard let r = text.range(of: "://") else { return false }
        return Weblink.isSchemeName(text[..<r.lowerBound])
    }

    static let MAX_HOST = 253, MAX_LABEL = 63

    /// The host of a web address or of the page iOS names, as a browser
    /// writes it: lower case, other alphabets in punycode, without port and
    /// without the dot at the end; an IPv6 address in full. Nil when there is
    /// none, or none that a browser could open.
    public static func siteOf(_ address: String?) -> String? {
        let text = Py.strip(address ?? "")
        if text.isEmpty || text.contains("\\") { return nil }
        let bare = text.hasPrefix("[") && text.hasSuffix("]") ? String(text.dropFirst().dropLast()) : text
        if let ip = Ip.canonical(bare) { return ip }
        let whole = hasScheme(text) ? text : "https://" + text
        guard let colon = whole.firstIndex(of: ":"),
              let host = try? Weblink.hostAndPort(whole[whole.index(after: colon)...]) else { return nil }
        return canonical(host)
    }

    private static func canonical(_ host: String) -> String? {
        if let ip = Ip.canonical(host) { return ip }
        var name = host
        if name.utf8.contains(where: { $0 > 127 }) {
            // One character at a time: what a letter becomes must not depend on its neighbours.
            let lower = name.precomposedStringWithCompatibilityMapping.unicodeScalars
                .map { $0.properties.lowercaseMapping }.joined()
            var out = String.UnicodeScalarView()
            for c in lower.precomposedStringWithCompatibilityMapping.unicodeScalars { out.append(c == "\u{3002}" ? "." : c) }
            name = String(out)
        } else {
            name = name.lowercased()
        }
        var scalars = Array(name.unicodeScalars)
        if scalars.last == "." { scalars.removeLast() }
        var labels: [String] = []
        for label in scalars.split(separator: ".", omittingEmptySubsequences: false) {
            let fine = label.allSatisfy { c in
                !c.isASCII || ("a"..."z").contains(c) || ("0"..."9").contains(c) || c == "-" || c == "_"
            }
            if !fine { return nil }
            var ascii = label.map { String($0) }.joined()
            if !label.allSatisfy({ $0.isASCII }) { ascii = "xn--" + Punycode.encode(label.map { Int($0.value) }) }
            if ascii.isEmpty || ascii.utf8.count > MAX_LABEL { return nil }
            labels.append(ascii)
        }
        let whole = labels.joined(separator: ".")
        return whole.utf8.count > MAX_HOST ? nil : Ip.canonical(whole) ?? whole
    }

    /// Does an entry's address name a web page: http://, https:// or no
    /// scheme at all? An ssh://, sftp:// or rdp:// address does not.
    public static func isWebAddress(_ url: String?) -> Bool {
        let text = Py.strip(url ?? "")
        guard let r = text.range(of: "://"), Weblink.isSchemeName(text[..<r.lowerBound]) else { return true }
        return Weblink.SCHEMES.contains(text[..<r.lowerBound].lowercased())
    }

    /// The one rule for sites: is an entry saved for `address` offered on
    /// `page`? Yes when the hosts are equal, or when the page's host is a
    /// subdomain of the saved one. "www." in front of the saved host does not
    /// count (www.bank.example is saved for all of bank.example), unless what
    /// is left is a public suffix: www.github.io is somebody's own site.
    ///
    /// A saved host that is a public suffix itself (github.io, co.uk: anyone
    /// can have a site under it) matches only that exact host, and so does an
    /// IP address or a single-label name (localhost, router). Nor is an entry
    /// for amazonaws.com offered on bucket.s3.amazonaws.com: s3.amazonaws.com is
    /// a public suffix, so that page is somebody else's.
    public static func sameSite(_ address: String?, _ page: String?) -> Bool {
        guard let saved = siteOf(address), let here = siteOf(page) else { return false }
        if saved == here { return true }
        if Ip.isIp(saved) || Ip.isIp(here) { return false }
        let short = saved.hasPrefix("www.") ? String(saved.dropFirst(4)) : saved
        if here != short && !here.hasSuffix("." + short) { return false }      // (the list is asked only for a likely match)
        let site = PublicSuffixes.isSuffix(short) ? saved : short
        return here == site || here.hasSuffix("." + site) && PublicSuffixes.labelsOf(here) < PublicSuffixes.count(site)
    }

    /// The scheme an entry's web address asks for: https unless it says
    /// http:// (a bare bank.example is https).
    public static func schemeOf(_ url: String?) -> String {
        Py.strip(url ?? "").lowercased().hasPrefix("http://") ? "http" : "https"
    }

    /// May an entry saved for `address` be filled on a page of this scheme?
    /// On https any web entry; on http only one saved for http:// (also for
    /// localhost, a router or an IP address: the PC makes no exception); on
    /// any other scheme none. `scheme` nil: iOS named only a domain, as it does
    /// for an app's own login form. The host alone then decides, as nothing
    /// would be offered there otherwise, and the screen says it is not known.
    public static func schemeAllows(_ address: String?, _ scheme: String?) -> Bool {
        switch scheme?.lowercased() {
        case nil, "https": return true
        case "http": return schemeOf(address) == "http"
        default: return false
        }
    }

    /// The page a login form is on, from the identifiers iOS gives (web
    /// addresses or bare domains, the most likely first): the first one's
    /// host, and its scheme. A bare domain has none; another identifier of the
    /// same host may say it. http or any other scheme counts before https.
    public static func pageOf(_ identifiers: [String]) -> (domain: String?, scheme: String?) {
        guard let first = identifiers.first, let domain = siteOf(first) else { return (nil, nil) }
        let schemes = identifiers.filter { siteOf($0) == domain }.compactMap { address -> String? in
            let text = Py.strip(address)
            guard hasScheme(text), let r = text.range(of: "://") else { return nil }
            return text[..<r.lowerBound].lowercased()
        }
        return (domain, schemes.first { $0 != "https" } ?? schemes.first)
    }

    static func appWords(_ appId: String) -> [String] {
        appId.lowercased().split(whereSeparator: { $0 == "." || $0 == "_" || $0 == "-" }).map(String.init)
            .filter { $0.count >= 3 && !COMMON.contains($0) }
    }

    /// `webDomain` and `webScheme`: the page the form is on, if it is on one; else `appId` decides.
    public static func matches(_ entry: Obj, webDomain: String?, webScheme: String?, appId: String) -> Bool {
        let url = Py.text(entry, "url")
        if !isWebAddress(url) { return false }
        if let webDomain, !webDomain.isEmpty {
            return schemeAllows(url, webScheme) && sameSite(url, webDomain)
        }
        let name = (Py.text(entry, "site") + " " + Py.text(entry, "url")).lowercased()
        return appWords(appId).contains { name.contains($0) }
    }
}

/// RFC 3492, the encoding half: a label in any alphabet as a browser sends it (after "xn--").
enum Punycode {
    private static let base = 36, tMin = 1, tMax = 26

    private static func digit(_ d: Int) -> Unicode.Scalar { Unicode.Scalar(UInt8(d < 26 ? 97 + d : 48 + d - 26)) }

    private static func adapt(_ delta: Int, _ points: Int, _ first: Bool) -> Int {
        var d = first ? delta / 700 : delta / 2
        d += d / points
        var k = 0
        while d > (base - tMin) * tMax / 2 {
            d /= base - tMin
            k += base
        }
        return k + (base - tMin + 1) * d / (d + 38)
    }

    /// Too long an answer for a label too long to be one (the numbers stay small).
    static func encode(_ points: [Int]) -> String {
        if points.count > 63 { return String(repeating: "-", count: 64) }
        var out = String.UnicodeScalarView()
        for c in points where c < 128 { out.append(Unicode.Scalar(UInt8(c))) }
        let basic = out.count
        if basic > 0 { out.append("-") }
        var n = 128, delta = 0, bias = 72, handled = basic
        while handled < points.count {
            let next = points.filter { $0 >= n }.min()!
            delta += (next - n) * (handled + 1)
            n = next
            for c in points {
                if c < n { delta += 1 }
                if c != n { continue }
                var q = delta, k = base
                while true {
                    let t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                    if q < t { break }
                    out.append(digit(t + (q - t) % (base - t)))
                    q = (q - t) / (base - t)
                    k += base
                }
                out.append(digit(q))
                bias = adapt(delta, handled + 1, handled == basic)
                delta = 0
                handled += 1
            }
            delta += 1
            n += 1
        }
        return String(out)
    }
}

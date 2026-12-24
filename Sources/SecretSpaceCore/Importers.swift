import Foundation

/// An entry's address (the PC's weblink.py). The field takes web addresses
/// (http, https) and, since 5.1.5, the addresses of an SSH, SFTP or
/// remote-desktop login (ssh, sftp, rdp). Only http and https are ever
/// opened; an ssh://, sftp:// or rdp:// address is shown and copied, never
/// handed to UIApplication.open, and AutoFill never offers its entry
/// (Matching). The address comes from the vault, and a shared vault can be
/// written by other people.
public enum Weblink {
    public static let MAX_CHARS = 2048
    /// The schemes a link may use: the only ones ever opened.
    public static let SCHEMES = ["http", "https"]
    /// Schemes the field also takes, for copying only: never opened, never offered by AutoFill.
    public static let COPY_ONLY_SCHEMES = ["ssh", "sftp", "rdp"]
    /// Every scheme the field takes.
    public static let ALLOWED_SCHEMES = SCHEMES + COPY_ONLY_SCHEMES
    /// What the form says about any other scheme.
    public static let SCHEME_PROBLEM = "only http://, https://, ssh://, sftp:// and rdp:// addresses can be saved."

    /// Where Python's urlsplit raises ValueError: a bad port, or brackets that are not an IPv6 address.
    struct Unreadable: Error {}

    static func isSchemeName(_ s: Substring) -> Bool {
        let u = Array(s.unicodeScalars)
        guard let first = u.first, first.isASCII, first.properties.isAlphabetic else { return false }
        return u.allSatisfy { $0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0) || "+.-".unicodeScalars.contains($0)) }
    }

    static func pyIsDigit(_ c: Unicode.Scalar) -> Bool {
        c.properties.numericType == .decimal || c.properties.numericType == .digit
    }

    /// (address to store, problem for the form or ""): weblink.clean. A bare
    /// github.com/login gets https:// in front; an ssh://, sftp:// or rdp://
    /// address is kept as typed, its scheme in lower case.
    public static func clean(_ text: String?) -> (String, String) {
        var value = Py.strip(text ?? "")
        if value.isEmpty { return ("", "") }
        if Py.len(value) > MAX_CHARS { return (value, "the address is too long.") }
        if value.unicodeScalars.contains(where: { Py.isSpace($0) }) { return (value, "an address has no spaces.") }
        if !value.contains("://") {
            if let colon = value.firstIndex(of: ":") {
                let scheme = value[..<colon].lowercased()
                let after = value[value.index(after: colon)...].unicodeScalars.first
                // "localhost:8080" and "10.0.0.1:443" are a host and a port, not a scheme.
                if !scheme.isEmpty && !(after.map(pyIsDigit) ?? false) {
                    return (value, SCHEME_PROBLEM)
                }
            }
            value = "https://" + value
        }
        let colon = value.firstIndex(of: ":")!
        let head = value[..<colon]
        let scheme = isSchemeName(head) ? head.lowercased() : ""
        let host: String?
        do {
            // urlsplit's .hostname and .port: "ssh:10.0.0.5" is read as host "ssh" and a port that is no number.
            host = scheme.isEmpty ? nil : try hostAndPort(value[value.index(after: colon)...])
        } catch {
            return (value, "the address cannot be read.")
        }
        if !ALLOWED_SCHEMES.contains(scheme) { return (value, SCHEME_PROBLEM) }
        if (host ?? "").isEmpty { return (value, "the address has no site or host name in it.") }
        if COPY_ONLY_SCHEMES.contains(scheme) { value = scheme + String(value[colon...]) }
        return (value, "")
    }

    /// The scheme of a stored address, lower case ("" when it has none).
    public static func scheme(_ address: String?) -> String {
        let value = Py.strip(address ?? "")
        guard let r = value.range(of: "://") else { return "" }
        return value[..<r.lowerBound].lowercased()
    }

    /// Is this an ssh://, sftp:// or rdp:// address: shown and copied, never opened?
    public static func copyOnly(_ address: String?) -> Bool { COPY_ONLY_SCHEMES.contains(scheme(address)) }

    /// The address if it is safe to hand to a browser, else nil: only ever an http or https address.
    public static func openable(_ address: String?) -> String? {
        let (v, problem) = clean(address)
        guard !v.isEmpty, problem.isEmpty, let colon = v.firstIndex(of: ":"),
              SCHEMES.contains(v[..<colon].lowercased()) else { return nil }
        return v
    }

    /// The address as the field would store it, or "" when the field would refuse it (for imports).
    public static func storable(_ address: String?) -> String {
        let (v, problem) = clean(address)
        return problem.isEmpty ? v : ""
    }

    /// urlsplit(...).hostname (the case kept) of what follows the scheme's colon, reading .port as well:
    /// throws where Python raises ValueError; nil when there is no "//" (no host).
    static func hostAndPort(_ rest: Substring) throws -> String? {
        guard rest.hasPrefix("//") else { return nil }
        let netloc = rest.dropFirst(2).prefix { $0 != "/" && $0 != "?" && $0 != "#" }
        if netloc.contains("[") != netloc.contains("]") { throw Unreadable() }
        let hostinfo = netloc.split(separator: "@", omittingEmptySubsequences: false).last.map(String.init) ?? ""
        let name: String
        var port: Substring
        if let open = hostinfo.firstIndex(of: "[") {
            guard open == hostinfo.startIndex else { throw Unreadable() }
            let inside = hostinfo[hostinfo.index(after: open)...]
            name = String(inside.prefix { $0 != "]" })
            if let close = inside.firstIndex(of: "]") {
                let after = inside[inside.index(after: close)...]
                if !after.isEmpty && !after.hasPrefix(":") { throw Unreadable() }
                port = after.dropFirst()
            } else {
                port = ""
            }
            let address = name.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            if !Ip.isV6(address) { throw Unreadable() }
        } else if let c = hostinfo.firstIndex(of: ":") {
            name = String(hostinfo[..<c])
            port = hostinfo[hostinfo.index(after: c)...]
        } else {
            name = hostinfo
            port = ""
        }
        if !port.isEmpty {
            guard port.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }) else { throw Unreadable() }
            while port.count > 1 && port.hasPrefix("0") { port = port.dropFirst() }
            guard port.count <= 5, let n = Int(port), n <= 65535 else { throw Unreadable() }
        }
        return name.isEmpty ? nil : name
    }
}

/// IP addresses as Python's ipaddress.ip_address reads them, without asking DNS.
public enum Ip {
    /// A dotted IPv4 address: four numbers 0-255, no leading zeros.
    public static func isV4(_ text: String) -> Bool {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { p in
            !p.isEmpty && p.count <= 3 && p.unicodeScalars.allSatisfy { ("0"..."9").contains($0) }
                && (p.count == 1 || !p.hasPrefix("0")) && Int(p)! <= 255
        }
    }

    /// An IPv6 address: up to eight hex groups, one "::" at most, an IPv4 address as the last two allowed.
    public static func isV6(_ text: String) -> Bool {
        if text.isEmpty || text.filter({ $0 == ":" }).count < 2 { return false }
        let halves = text.components(separatedBy: "::")
        if halves.count > 2 { return false }
        func groups(_ part: String) -> [String] {
            part.isEmpty ? [] : part.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        }
        let all = groups(halves[0]) + (halves.count == 2 ? groups(halves[1]) : [])
        var count = 0
        for (i, g) in all.enumerated() {
            if i == all.count - 1 && g.contains(".") {
                if !isV4(g) { return false }
                count += 2
            } else {
                let hex = g.unicodeScalars.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) || ("A"..."F").contains($0) }
                if g.isEmpty || g.count > 4 || !hex { return false }
                count += 1
            }
        }
        return halves.count == 2 ? count < 8 : count == 8
    }

    /// An IP address in its one spelling, to compare two of them (IPv6: all eight groups); nil for anything else.
    public static func canonical(_ text: String) -> String? {
        if isV4(text) { return text }
        if !isV6(text) { return nil }
        func groups(_ part: String) -> [Int] {
            part.split(separator: ":").flatMap { g -> [Int] in
                if !g.contains(".") { return [Int(g, radix: 16)!] }
                let b = g.split(separator: ".").map { Int($0)! }
                return [b[0] * 256 + b[1], b[2] * 256 + b[3]]
            }
        }
        let halves = text.components(separatedBy: "::")
        let head = groups(halves[0]), tail = halves.count == 2 ? groups(halves[1]) : []
        return (head + Array(repeating: 0, count: 8 - head.count - tail.count) + tail)
            .map { String($0, radix: 16) }.joined(separator: ":")
    }

    /// ipaddress.ip_address(host.strip("[]")) succeeds.
    public static func isIp(_ host: String) -> Bool {
        var h = Substring(host)
        while h.hasPrefix("[") { h = h.dropFirst() }
        while h.hasSuffix("]") { h = h.dropLast() }
        return isV4(String(h)) || isV6(String(h))
    }
}

/// Logins from another password manager or a browser (the PC's importers.py):
/// Chrome, Bitwarden, LastPass, KeePass and other CSV or JSON exports. What a
/// file holds that SecretSpace cannot store is named, not dropped quietly.
public enum Importers {
    public struct Row: Equatable {
        public let site: String, username: String, password: String, notes: String, totp: String, url: String
        public init(_ site: String, _ username: String, _ password: String, _ notes: String = "", _ totp: String = "",
                    _ url: String = "") {
            self.site = site; self.username = username; self.password = password
            self.notes = notes; self.totp = totp; self.url = url
        }
        public var any: Bool { ![site, username, password, notes, totp, url].allSatisfy { $0.isEmpty } }
        public var fields: [String] { [site, username, password, notes, totp, url] }
    }

    public struct Result {
        public let rows: [Row]
        public let dropped: [String]
    }

    static let NAME_KEYS = ["name", "title", "site", "web/app", "webapp", "account", "grouping"]
    static let URL_KEYS = ["url", "login_uri", "uri", "website", "hostname"]
    static let SITE_KEYS = NAME_KEYS + URL_KEYS
    static let USER_KEYS = ["username", "user", "login_username", "login", "email", "e-mail", "user/email",
                            "useremail", "user name"]
    static let PASS_KEYS = ["password", "login_password", "pass", "pwd", "passwd", "passphrase"]
    static let NOTE_KEYS = ["notes", "note", "comments", "comment", "extra", "description"]
    static let TOTP_KEYS = ["totp", "login_totp", "otp", "otpauth", "authenticator", "two_factor", "2fa"]
    static let LOSSY_KEYS = [("custom", "custom fields"), ("fields", "custom fields"), ("card", "card details"),
                             ("identity", "identity details"), ("attachment", "attachments"), ("history", "password history")]
    static let KNOWN = Set(SITE_KEYS + USER_KEYS + PASS_KEYS + NOTE_KEYS + TOTP_KEYS)

    /// Python's str() of a JSON value, as the PC applies it to a cell.
    static func cell(_ v: Any?) -> String { v as? String ?? Py.str(v) }

    static func pick(_ row: Obj, _ keys: [String], _ exclude: [String] = []) -> String {
        for k in keys where row.contains(k) && !Py.strip(cell(row[k])).isEmpty { return Py.strip(cell(row[k])) }
        for (header, value) in row {
            if exclude.contains(where: { header.contains($0) }) { continue }
            if keys.contains(where: { header.contains($0) }) && !Py.strip(cell(value)).isEmpty { return Py.strip(cell(value)) }
        }
        return ""
    }

    /// `\.[a-z]{2,}` found somewhere in `s`.
    static func hasTld(_ s: String) -> Bool {
        let u = Array(s.unicodeScalars)
        for i in u.indices where u[i] == "." && i + 2 < u.count {
            if ("a"..."z").contains(u[i + 1]) && ("a"..."z").contains(u[i + 2]) { return true }
        }
        return false
    }

    /// A URL-looking value as a tidy site name; plain names as they are.
    public static func cleanSite(_ value: String?) -> String {
        var v = Py.strip(value ?? "")
        let looksUrl = v.contains("://") || v.lowercased().hasPrefix("www.") || (!v.contains(" ") && hasTld(v.lowercased()))
        if looksUrl {
            if let r = v.range(of: "://") { v = String(v[r.upperBound...]) }
            if v.lowercased().hasPrefix("www.") { v = String(v.unicodeScalars.dropFirst(4)) }
            v = String(v.prefix { $0 != "/" })
        }
        return v.isEmpty ? Py.strip(value ?? "") : v
    }

    static func toRow(_ row: Obj) -> Row {
        let url = pick(row, URL_KEYS, ["pass", "user", "email"])
        let name = pick(row, NAME_KEYS, ["pass", "user", "email", "url", "uri", "host"])
        return Row(cleanSite(name.isEmpty ? url : name), pick(row, USER_KEYS, ["pass", "url", "uri", "totp", "note"]),
                   pick(row, PASS_KEYS, ["hint", "note", "totp", "reused", "weak"]),
                   pick(row, NOTE_KEYS, ["pass", "user", "totp"]), pick(row, TOTP_KEYS, ["pass", "user", "note"]), url)
    }

    static func dropped(_ rows: [Obj]) -> [String] {
        var found = Set<String>()
        for row in rows {
            for (header, value) in row {
                if !Py.truthy(value) || Py.strip(Py.str(value)).isEmpty { continue }
                for (fragment, label) in LOSSY_KEYS where header.contains(fragment) { found.insert(label) }
            }
        }
        return found.sorted { Py.less($0, $1) }
    }

    static func fromDicts(_ rows: [Obj]) -> Result { Result(rows: rows.map(toRow).filter { $0.any }, dropped: dropped(rows)) }

    /// What else the rows carry, for the question before importing.
    public static func importedFields(_ rows: [Row]) -> [String] {
        var out: [String] = []
        if rows.contains(where: { !$0.totp.isEmpty }) { out.append("TOTP / 2FA secrets") }
        if rows.contains(where: { !$0.notes.isEmpty }) { out.append("notes") }
        return out
    }

    /// A CSV or JSON export; `name` decides which (".json").
    public static func parse(_ name: String, _ text: String) throws -> Result {
        name.lowercased().hasSuffix(".json") ? try parseJson(text) : parseCsv(text)
    }

    static func withoutBom(_ s: String) -> String {
        s.unicodeScalars.first == "\u{FEFF}" ? String(String.UnicodeScalarView(s.unicodeScalars.dropFirst())) : s
    }

    public static func parseCsv(_ raw: String) -> Result {
        let text = withoutBom(raw)
        let sample = String(String.UnicodeScalarView(text.unicodeScalars.prefix(8192)))
        let rows = Csv.read(text, Csv.sniff(sample)).filter { r in r.contains { !Py.strip($0).isEmpty } }
        if rows.isEmpty { return Result(rows: [], dropped: []) }
        let headers = rows[0].map { Py.strip($0).lowercased() }
        if headers.filter({ KNOWN.contains($0) }).count >= 2 {
            return fromDicts(rows.dropFirst().map { r in
                let o = Obj()
                for i in 0..<min(headers.count, r.count) { o[headers[i]] = r[i] }
                return o
            })
        }
        // no header: site, username, password
        return Result(rows: rows.map { r in
            Row(r.isEmpty ? "" : cleanSite(r[0]), r.count > 1 ? Py.strip(r[1]) : "", r.count > 2 ? Py.strip(r[2]) : "")
        }, dropped: [])
    }

    public static func parseJson(_ text: String) throws -> Result {
        let data = try Py.loads(withoutBom(text))
        let items: [Any?]
        if let o = data as? Obj, o.contains("accounts") {
            guard let l = o["accounts"] as? PyList else { return Result(rows: [], dropped: []) }
            items = l.items
        } else if let l = data as? PyList {
            items = l.items
        } else if let o = data as? Obj {
            items = [o]
        } else {
            return Result(rows: [], dropped: [])
        }
        return fromDicts(items.compactMap { $0 as? Obj }.map { m in
            let o = Obj()
            for (k, v) in m { o[Py.strip(k).lowercased()] = v }
            return o
        })
    }

    // ------------------------------------------------------------------ export
    /// The vault in plain text as the PC's vault.export_csv writes it: no
    /// archived entries, a header row, Python's csv dialect (CRLF lines).
    public static func exportCsv(_ data: Obj) throws -> (String, Int) {
        let active = Entries.accountsOf(try Entries.validateVault(Py.deepCopyObj(data))).filter { !Entries.isArchived($0) }
        var out = ""
        Csv.writeRow(["name", "url", "username", "password", "notes", "totp"], &out)
        for a in active { Csv.writeRow(["site", "url", "username", "password", "notes", "totp"].map { Py.textNoOr(a, $0) }, &out) }
        return (out, active.count)
    }

    /// vault.export_json: every entry, the archive included, json.dumps(indent=2) as Python writes it.
    public static func exportJson(_ data: Obj) throws -> (String, Int) {
        let accounts = Entries.accountsOf(try Entries.validateVault(Py.deepCopyObj(data)))
        return (PyJson.indent(Obj([("accounts", PyList(accounts.map { $0 as Any? }))])), accounts.count)
    }
}

/// Python's csv module, excel dialect, as far as importing and exporting need it.
public enum Csv {
    public struct Dialect: Equatable {
        public let delimiter: Unicode.Scalar
        public init(_ delimiter: Unicode.Scalar) { self.delimiter = delimiter }
    }

    /// csv.Sniffer().sniff(sample, delimiters=",;\t"), or the excel dialect
    /// when it cannot tell: the delimiter that appears equally often on most
    /// lines (counted outside quotes), preferring "," then ";" then tab.
    public static func sniff(_ sample: String) -> Dialect {
        let lines = Array(sample.unicodeScalars).split(separator: "\n", omittingEmptySubsequences: false)
            .map { line -> String in
                var u = Array(line)
                while u.last == "\r" { u.removeLast() }
                return String(String.UnicodeScalarView(u))
            }
            .filter { !Py.strip($0).isEmpty }
        if lines.isEmpty { return Dialect(",") }
        var best: Unicode.Scalar? = nil
        var bestScore = 0.0
        for d in [",", ";", "\t"] as [Unicode.Scalar] {
            let counts = lines.map { countOutsideQuotes($0, d) }
            var freq: [Int: Int] = [:]
            for c in counts { freq[c, default: 0] += 1 }
            // the most frequent count; on a tie, the larger count
            guard let mode = freq.max(by: { ($0.value, $0.key) < ($1.value, $1.key) }) else { continue }
            if mode.key == 0 { continue }
            let score = Double(mode.value) / Double(lines.count)
            if score > bestScore { best = d; bestScore = score }
        }
        return Dialect(best ?? ",")
    }

    static func countOutsideQuotes(_ line: String, _ d: Unicode.Scalar) -> Int {
        var inQuotes = false
        var n = 0
        for c in line.unicodeScalars {
            if c == "\"" { inQuotes.toggle() } else if c == d && !inQuotes { n += 1 }
        }
        return n
    }

    /// csv.reader: quoted fields may hold the delimiter, doubled quotes and line breaks.
    public static func read(_ text: String, _ dialect: Dialect) -> [[String]] {
        let t = Array(text.unicodeScalars)
        var rows: [[String]] = []
        var row: [String] = []
        var field = String.UnicodeScalarView()
        var inQuotes = false
        var quotedField = false
        var started = false
        var i = 0
        func endField() { row.append(String(field)); field = String.UnicodeScalarView(); quotedField = false }
        func endRow() { endField(); rows.append(row); row = []; started = false }
        while i < t.count {
            let c = t[i]
            if inQuotes {
                if c == "\"" {
                    if i + 1 < t.count && t[i + 1] == "\"" { field.append("\""); i += 1 } else { inQuotes = false }
                } else {
                    field.append(c)
                }
            } else if c == "\"" && field.isEmpty && !quotedField {
                inQuotes = true; quotedField = true; started = true
            } else if c == dialect.delimiter {
                endField(); started = true
            } else if c == "\r" {
                if i + 1 < t.count && t[i + 1] == "\n" { i += 1 }
                endRow()
            } else if c == "\n" {
                endRow()
            } else {
                field.append(c); started = true
            }
            i += 1
        }
        if started || !field.isEmpty || !row.isEmpty { endRow() }
        return rows
    }

    /// csv.writer (QUOTE_MINIMAL, CRLF): quote a field holding the delimiter, a quote or a line break.
    public static func writeRow(_ cells: [String], _ out: inout String) {
        for (i, cell) in cells.enumerated() {
            if i > 0 { out += "," }
            if cell.unicodeScalars.contains(where: { $0 == "," || $0 == "\"" || $0 == "\r" || $0 == "\n" }) {
                out += "\"" + cell.replacingOccurrences(of: "\"", with: "\"\"") + "\""
            } else {
                out += cell
            }
        }
        out += "\r\n"
    }
}

/// json.dumps(value, indent=2) with Python's defaults (ensure_ascii, ", " / ": " separators).
public enum PyJson {
    public static func indent(_ value: Any?, sortKeys: Bool = false) -> String {
        var out = ""
        write(Py.norm(value), 0, sortKeys, &out)
        return out
    }

    static func write(_ value: Any?, _ level: Int, _ sortKeys: Bool, _ out: inout String) {
        let pad = String(repeating: "  ", count: level + 1)
        switch value {
        case let o as Obj:
            if o.isEmpty { out += "{}"; return }
            out += "{\n"
            let keys = sortKeys ? o.keys.sorted { Py.less($0, $1) } : o.keys
            for (i, k) in keys.enumerated() {
                if i > 0 { out += ",\n" }
                out += pad
                JSON.writeString(k, to: &out)
                out += ": "
                write(o[k], level + 1, sortKeys, &out)
            }
            out += "\n" + String(repeating: "  ", count: level) + "}"
        case let l as PyList:
            if l.isEmpty { out += "[]"; return }
            out += "[\n"
            for (i, v) in l.items.enumerated() {
                if i > 0 { out += ",\n" }
                out += pad
                write(v, level + 1, sortKeys, &out)
            }
            out += "\n" + String(repeating: "  ", count: level) + "]"
        default:
            out += Py.dumps(value)
        }
    }
}

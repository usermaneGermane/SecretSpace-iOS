import Foundation

/// An entry's web address (the PC's weblink.py): only http and https are
/// ever links. The address comes from the vault, and a shared vault can be
/// written by other people.
public enum Weblink {
    public static let MAX_CHARS = 2048

    static func isSchemeName(_ s: Substring) -> Bool {
        let u = Array(s.unicodeScalars)
        guard let first = u.first, first.isASCII, first.properties.isAlphabetic else { return false }
        return u.allSatisfy { $0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0) || "+.-".unicodeScalars.contains($0)) }
    }

    static func pyIsDigit(_ c: Unicode.Scalar) -> Bool {
        c.properties.numericType == .decimal || c.properties.numericType == .digit
    }

    /// (address to store, problem for the form or ""): weblink.clean.
    public static func clean(_ text: String?) -> (String, String) {
        var value = Py.strip(text ?? "")
        if value.isEmpty { return ("", "") }
        if Py.len(value) > MAX_CHARS { return (value, "the address is too long.") }
        if value.unicodeScalars.contains(where: { Py.isSpace($0) }) { return (value, "a web address has no spaces.") }
        if !value.contains("://") {
            if let colon = value.firstIndex(of: ":") {
                let scheme = value[..<colon].lowercased()
                let after = value[value.index(after: colon)...].unicodeScalars.first
                // "localhost:8080" and "10.0.0.1:443" are a host and a port, not a scheme.
                if !scheme.isEmpty && !(after.map(pyIsDigit) ?? false) {
                    return (value, "only http:// and https:// addresses can be links.")
                }
            }
            value = "https://" + value
        }
        let colon = value.firstIndex(of: ":")!
        let head = value[..<colon]
        let scheme = isSchemeName(head) ? head.lowercased() : ""
        if scheme != "http" && scheme != "https" { return (value, "only http:// and https:// addresses can be links.") }
        if (hostname(value) ?? "").isEmpty { return (value, "the address has no site name in it.") }
        return (value, "")
    }

    /// The address if it is safe to hand to a browser, else nil.
    public static func openable(_ address: String?) -> String? {
        let (v, problem) = clean(address)
        return !v.isEmpty && problem.isEmpty ? v : nil
    }

    /// urlsplit(value).hostname, for an address with a scheme.
    static func hostname(_ value: String) -> String? {
        guard let colon = value.firstIndex(of: ":") else { return nil }
        let rest = value[value.index(after: colon)...]
        guard rest.hasPrefix("//") else { return nil }
        let netloc = rest.dropFirst(2).prefix { $0 != "/" && $0 != "?" && $0 != "#" }
        let host = netloc.split(separator: "@", omittingEmptySubsequences: false).last.map(String.init) ?? ""
        let name: String
        if host.hasPrefix("[") {
            name = String(host.dropFirst().prefix { $0 != "]" })
        } else {
            name = String(host.prefix { $0 != ":" })
        }
        return name.isEmpty ? nil : name.lowercased()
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

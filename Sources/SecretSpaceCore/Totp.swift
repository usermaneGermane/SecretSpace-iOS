import Crypto
import Foundation

/// 2FA codes (TOTP, RFC 6238) from the secret stored with an entry: the PC's
/// totp.py. The secret is the plain base32 text a site shows under its QR
/// code, or an `otpauth://totp/...` link (what a QR code holds: the app's
/// scanner hands the scanned text to `parse` / `check` as it is).
public enum Totp {
    public struct Params: Equatable {
        public let key: Data
        public let digits: Int
        public let period: Int
        public let algorithm: String
    }

    public static let ALGORITHMS = ["SHA1", "SHA256", "SHA512"]
    public static let DEFAULT_DIGITS = 6
    public static let DEFAULT_PERIOD = 30
    static let B32 = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".unicodeScalars)

    /// Python's str.isprintable() for one character.
    static func printable(_ c: Unicode.Scalar) -> Bool {
        switch c.properties.generalCategory {
        case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator:
            return false
        case .spaceSeparator: return c == " "
        default: return true
        }
    }

    /// Python's repr() of a one-character str.
    static func pyRepr(_ c: Unicode.Scalar) -> String {
        if c == "'" { return "\"'\"" }
        if c == "\\" { return "'\\\\'" }
        if printable(c) { return "'\(c)'" }
        switch c.value {
        case 0x09: return "'\\t'"
        case 0x0A: return "'\\n'"
        case 0x0D: return "'\\r'"
        case ..<0x100: return "'\\x" + String(format: "%02x", c.value) + "'"
        case ..<0x10000: return "'\\u" + String(format: "%04x", c.value) + "'"
        default: return "'\\U" + String(format: "%08x", c.value) + "'"
        }
    }

    static func decodeSecret(_ text: String) throws -> Data {
        var u = Array(Py.split(text).joined().replacingOccurrences(of: "-", with: "").uppercased().unicodeScalars)
        while u.last == "=" { u.removeLast() }
        if u.isEmpty { throw ValueError("The 2FA secret is empty.") }
        let bad = Set(u.filter { !B32.contains($0) }).sorted { $0.value < $1.value }
        if !bad.isEmpty {
            throw ValueError("A 2FA secret uses only the letters A-Z and the digits 2-7; this one also has " +
                             bad.map(pyRepr).joined(separator: " ") + ".")
        }
        // base32 of whole 5-byte groups; a length no encoder makes means characters are missing
        if [1, 3, 6].contains(u.count % 8) {
            throw ValueError("That 2FA secret is not complete: some characters seem to be missing.")
        }
        var buffer: UInt64 = 0
        var bits = 0
        var out = Data()
        for c in u {
            buffer = (buffer << 5) | UInt64(B32.firstIndex(of: c)!)
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8((buffer >> UInt64(bits)) & 0xFF))
            }
        }
        if out.count < 10 { throw ValueError("That 2FA secret is too short to be a real one (fewer than 16 characters).") }
        return out
    }

    /// urllib.parse.unquote (unquote_plus with `plus`): %XX as UTF-8, a bad escape left as it is.
    static func unquote(_ s: String, plus: Bool) -> String {
        let b = Array(s.utf8)
        var out: [UInt8] = []
        var i = 0
        while i < b.count {
            if b[i] == UInt8(ascii: "%"), i + 2 < b.count, isHex(b[i + 1]), isHex(b[i + 2]),
               let v = UInt8(String(decoding: b[(i + 1)...(i + 2)], as: UTF8.self), radix: 16) {
                out.append(v)
                i += 3
                continue
            }
            out.append(plus && b[i] == UInt8(ascii: "+") ? UInt8(ascii: " ") : b[i])
            i += 1
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func isHex(_ c: UInt8) -> Bool {
        (0x30...0x39).contains(c) || (0x41...0x46).contains(c) || (0x61...0x66).contains(c)
    }

    /// int() of a str, or nil where Python raises.
    static func pyInt(_ s: String) -> Int? {
        let t = Py.strip(s)
        if t.hasPrefix("_") || t.hasSuffix("_") || t.contains("__") { return nil }
        return Int(t.replacingOccurrences(of: "_", with: ""))
    }

    /// The code settings in a stored secret, or ValueError saying why not.
    public static func parse(_ stored: String?) throws -> Params {
        let text = Py.strip(stored ?? "")
        if !text.lowercased().hasPrefix("otpauth://") {
            return Params(key: try decodeSecret(text), digits: DEFAULT_DIGITS, period: DEFAULT_PERIOD, algorithm: "SHA1")
        }
        // urlparse: netloc up to the path, then the fragment, then the query
        let rest = String(text.unicodeScalars.dropFirst("otpauth://".count))
        let netloc = String(rest.prefix { $0 != "/" && $0 != "?" && $0 != "#" })
        if netloc.lowercased() != "totp" {
            throw ValueError("Only time-based codes (otpauth://totp/...) are supported, not otpauth://\(netloc).")
        }
        let beforeFragment = rest.prefix { $0 != "#" }
        let queryText = beforeFragment.firstIndex(of: "?").map { String(beforeFragment[beforeFragment.index(after: $0)...]) } ?? ""
        // parse_qs: blank values dropped, the last of a name wins; then names lower-cased
        var names: [String] = []
        var values: [String: String] = [:]
        for part in queryText.split(separator: "&", omittingEmptySubsequences: false) {
            guard let eq = part.firstIndex(of: "=") else { continue }
            let rawValue = part[part.index(after: eq)...]
            if rawValue.isEmpty { continue }
            let name = unquote(String(part[..<eq]), plus: true)
            if values[name] == nil { names.append(name) }
            values[name] = unquote(String(rawValue), plus: true)
        }
        var query: [String: String] = [:]
        for name in names { query[name.lowercased()] = values[name] }
        guard let secret = query["secret"] else { throw ValueError("That otpauth:// link has no secret in it.") }
        let key = try decodeSecret(unquote(secret, plus: false))
        let algorithm = (query["algorithm"] ?? "SHA1").uppercased().replacingOccurrences(of: "-", with: "")
        if !ALGORITHMS.contains(algorithm) {
            throw ValueError("The algorithm \(algorithm) is not supported (SHA1, SHA256 or SHA512).")
        }
        let notANumber = ValueError("The digits or period in that otpauth:// link is not a number.")
        let digits = try query["digits"].map { guard let n = pyInt($0) else { throw notANumber }; return n } ?? DEFAULT_DIGITS
        let period = try query["period"].map { guard let n = pyInt($0) else { throw notANumber }; return n } ?? DEFAULT_PERIOD
        if !(6...8).contains(digits) { throw ValueError("Codes must have 6 to 8 digits.") }
        if !(1...300).contains(period) { throw ValueError("The code period must be 1 to 300 seconds.") }
        return Params(key: key, digits: digits, period: period, algorithm: algorithm)
    }

    /// "" if codes can be made from `stored` (or it is empty), else why not.
    public static func check(_ stored: String?) -> String {
        if Py.strip(stored ?? "").isEmpty { return "" }
        do {
            _ = try parse(stored)
            return ""
        } catch let e as ValueError {
            return e.message
        } catch {
            return "That 2FA secret cannot be used."
        }
    }

    public static func now() -> Double { Date().timeIntervalSince1970 }

    public static func code(_ params: Params, at: Double = now()) -> String {
        let counter = UInt64(max(0, (at / Double(params.period)).rounded(.down)))
        var message = Data()
        for shift in stride(from: 56, through: 0, by: -8) { message.append(UInt8((counter >> UInt64(shift)) & 0xFF)) }
        let key = SymmetricKey(data: params.key)
        let h: [UInt8]
        switch params.algorithm {
        case "SHA256": h = Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case "SHA512": h = Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        default: h = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        }
        let offset = Int(h.last! & 0x0F)
        let value = (UInt32(h[offset]) << 24 | UInt32(h[offset + 1]) << 16 | UInt32(h[offset + 2]) << 8
                     | UInt32(h[offset + 3])) & 0x7FFF_FFFF
        var pow: UInt32 = 1
        for _ in 0..<params.digits { pow *= 10 }
        let digits = String(value % pow)
        return String(repeating: "0", count: max(0, params.digits - digits.count)) + digits
    }

    /// Whole seconds until the code changes (1 to period).
    public static func secondsLeft(_ params: Params, at: Double = now()) -> Int {
        let p = Double(params.period)
        return params.period - Int(at - (at / p).rounded(.down) * p)
    }

    /// '123456' -> '123 456', '12345678' -> '1234 5678'.
    public static func spaced(_ digits: String) -> String {
        let half = digits.count != 6 ? (digits.count + 1) / 2 : 3
        return String(digits.prefix(half)) + " " + String(digits.dropFirst(half))
    }
}

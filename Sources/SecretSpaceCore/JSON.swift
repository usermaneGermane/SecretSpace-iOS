import Foundation

/// A JSON value that keeps the order of an object's keys, as Python's dict
/// does, and is written the way the PC writes it:
/// `json.dumps(value, separators=(",", ":"))` (ASCII only, `\uXXXX` escapes,
/// Python's spelling of floats). Equality ignores key order, as Python's does.
public enum JSON: Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSON])
    case object([(String, JSON)])

    public subscript(key: String) -> JSON? {
        if case .object(let pairs) = self { return pairs.first { $0.0 == key }?.1 }
        return nil
    }

    public var stringValue: String? { if case .string(let s) = self { return s }; return nil }
    public var intValue: Int64? { if case .int(let i) = self { return i }; return nil }
    public var arrayValue: [JSON]? { if case .array(let a) = self { return a }; return nil }
    public var objectValue: [(String, JSON)]? { if case .object(let o) = self { return o }; return nil }

    public static func == (a: JSON, b: JSON) -> Bool {
        switch (a, b) {
        case (.null, .null): return true
        case (.bool(let x), .bool(let y)): return x == y
        case (.int(let x), .int(let y)): return x == y
        case (.double(let x), .double(let y)): return x == y
        case (.int(let x), .double(let y)), (.double(let y), .int(let x)): return Double(x) == y
        case (.string(let x), .string(let y)): return x == y
        case (.array(let x), .array(let y)): return x == y
        case (.object(let x), .object(let y)):
            guard x.count == y.count else { return false }
            let other = Dictionary(y, uniquingKeysWith: { _, last in last })
            return x.allSatisfy { other[$0.0] == $0.1 }
        default: return false
        }
    }

    // ------------------------------------------------------------------ writing

    /// `json.dumps(self, separators=(",", ":"), sort_keys=sortKeys)`.
    public func dumps(sortKeys: Bool = false) -> String {
        var out = ""
        write(to: &out, sortKeys: sortKeys)
        return out
    }

    private func write(to out: inout String, sortKeys: Bool) {
        switch self {
        case .null: out += "null"
        case .bool(let b): out += b ? "true" : "false"
        case .int(let i): out += String(i)
        case .double(let d): out += JSON.pythonRepr(d)
        case .string(let s): JSON.writeString(s, to: &out)
        case .array(let items):
            out += "["
            for (n, item) in items.enumerated() {
                if n > 0 { out += "," }
                item.write(to: &out, sortKeys: sortKeys)
            }
            out += "]"
        case .object(let pairs):
            out += "{"
            let ordered = sortKeys ? pairs.sorted { JSON.pythonLess($0.0, $1.0) } : pairs
            for (n, (key, value)) in ordered.enumerated() {
                if n > 0 { out += "," }
                JSON.writeString(key, to: &out)
                out += ":"
                value.write(to: &out, sortKeys: sortKeys)
            }
            out += "}"
        }
    }

    /// Python orders str by code point.
    static func pythonLess(_ a: String, _ b: String) -> Bool {
        a.unicodeScalars.lexicographicallyPrecedes(b.unicodeScalars) { $0.value < $1.value }
    }

    private static let hex = Array("0123456789abcdef")

    private static func writeString(_ s: String, to out: inout String) {
        out += "\""
        for unit in s.utf16 {
            switch unit {
            case 0x22: out += "\\\""
            case 0x5C: out += "\\\\"
            case 0x0A: out += "\\n"
            case 0x0D: out += "\\r"
            case 0x09: out += "\\t"
            case 0x08: out += "\\b"
            case 0x0C: out += "\\f"
            case 0x20...0x7E: out.unicodeScalars.append(Unicode.Scalar(UInt8(unit)))
            default:   // ensure_ascii: everything else, surrogate pairs as two
                out += "\\u"
                for shift in stride(from: 12, through: 0, by: -4) {
                    out.append(hex[Int((unit >> UInt16(shift)) & 0xF)])
                }
            }
        }
        out += "\""
    }

    /// Python's repr(float): the shortest digits that read back the same
    /// (Swift's description finds those too), written as Python writes them:
    /// positional for 1e-4 <= |x| < 1e16, else `d.ddde+XX`.
    static func pythonRepr(_ d: Double) -> String {
        if d.isNaN { return "NaN" }
        if d.isInfinite { return d < 0 ? "-Infinity" : "Infinity" }
        if d == 0 { return d.sign == .minus ? "-0.0" : "0.0" }
        // Digits and exponent from Swift's shortest round-trip spelling.
        var text = "\(d.magnitude)"
        var exp10 = 0
        if let e = text.firstIndex(where: { $0 == "e" || $0 == "E" }) {
            exp10 = Int(text[text.index(after: e)...])!
            text = String(text[..<e])
        }
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        let intPart = String(parts[0])
        let fracPart = parts.count > 1 ? String(parts[1]) : ""
        var digits = intPart + fracPart
        var point = intPart.count + exp10          // decimal point after `point` digits
        while digits.hasPrefix("0") && digits.count > 1 { digits.removeFirst(); point -= 1 }
        while digits.hasSuffix("0") && digits.count > 1 { digits.removeLast() }
        let sciExp = point - 1
        var out = d.sign == .minus ? "-" : ""
        if sciExp < -4 || sciExp >= 16 {
            out += String(digits.first!)
            if digits.count > 1 { out += "." + digits.dropFirst() }
            out += "e" + (sciExp < 0 ? "-" : "+") + (abs(sciExp) < 10 ? "0" : "") + String(abs(sciExp))
        } else if point <= 0 {
            out += "0." + String(repeating: "0", count: -point) + digits
        } else if point >= digits.count {
            out += digits + String(repeating: "0", count: point - digits.count) + ".0"
        } else {
            let i = digits.index(digits.startIndex, offsetBy: point)
            out += digits[..<i] + "." + digits[i...]
        }
        return out
    }

    // ------------------------------------------------------------------ reading

    /// Parses JSON text (what Python's json.loads accepts, less NaN/Infinity).
    public static func parse(_ text: String) throws -> JSON {
        var p = Parser(Array(text.utf8))
        p.skipSpace()
        let value = try p.value()
        p.skipSpace()
        guard p.atEnd else { throw p.error("extra data") }
        return value
    }

    public static func parse(_ data: Data) throws -> JSON {
        guard let text = String(data: data, encoding: .utf8) else {
            throw CryptoError("The data is not valid UTF-8 text.")
        }
        return try parse(text)
    }

    private struct Parser {
        let bytes: [UInt8]
        var i = 0
        init(_ bytes: [UInt8]) { self.bytes = bytes }

        var atEnd: Bool { i >= bytes.count }
        func error(_ what: String) -> CryptoError { CryptoError("Damaged JSON (\(what) at \(i)).") }

        mutating func skipSpace() {
            while i < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[i]) { i += 1 }
        }

        mutating func literal(_ word: String, _ v: JSON) throws -> JSON {
            let w = Array(word.utf8)
            guard i + w.count <= bytes.count, Array(bytes[i..<i + w.count]) == w else { throw error("bad literal") }
            i += w.count
            return v
        }

        mutating func value() throws -> JSON {
            guard !atEnd else { throw error("unexpected end") }
            switch bytes[i] {
            case UInt8(ascii: "n"): return try literal("null", .null)
            case UInt8(ascii: "t"): return try literal("true", .bool(true))
            case UInt8(ascii: "f"): return try literal("false", .bool(false))
            case UInt8(ascii: "\""): return .string(try string())
            case UInt8(ascii: "["):
                i += 1; skipSpace()
                var items: [JSON] = []
                if !atEnd && bytes[i] == UInt8(ascii: "]") { i += 1; return .array(items) }
                while true {
                    skipSpace(); items.append(try value()); skipSpace()
                    guard !atEnd else { throw error("unclosed array") }
                    if bytes[i] == UInt8(ascii: ",") { i += 1; continue }
                    if bytes[i] == UInt8(ascii: "]") { i += 1; return .array(items) }
                    throw error("expected , or ]")
                }
            case UInt8(ascii: "{"):
                i += 1; skipSpace()
                var pairs: [(String, JSON)] = []
                if !atEnd && bytes[i] == UInt8(ascii: "}") { i += 1; return .object(pairs) }
                while true {
                    skipSpace()
                    guard !atEnd, bytes[i] == UInt8(ascii: "\"") else { throw error("expected a key") }
                    let key = try string()
                    skipSpace()
                    guard !atEnd, bytes[i] == UInt8(ascii: ":") else { throw error("expected :") }
                    i += 1; skipSpace()
                    let v = try value()
                    if let at = pairs.firstIndex(where: { $0.0 == key }) {
                        pairs[at].1 = v           // Python: the last one wins, first place kept
                    } else {
                        pairs.append((key, v))
                    }
                    skipSpace()
                    guard !atEnd else { throw error("unclosed object") }
                    if bytes[i] == UInt8(ascii: ",") { i += 1; continue }
                    if bytes[i] == UInt8(ascii: "}") { i += 1; return .object(pairs) }
                    throw error("expected , or }")
                }
            default: return try number()
            }
        }

        mutating func number() throws -> JSON {
            let start = i
            var isFloat = false
            if i < bytes.count, bytes[i] == UInt8(ascii: "-") { i += 1 }
            while i < bytes.count {
                let c = bytes[i]
                if c >= 0x30 && c <= 0x39 { i += 1; continue }
                if c == UInt8(ascii: ".") || c == UInt8(ascii: "e") || c == UInt8(ascii: "E")
                    || c == UInt8(ascii: "+") || (c == UInt8(ascii: "-") && i > start) {
                    isFloat = true; i += 1; continue
                }
                break
            }
            let text = String(decoding: bytes[start..<i], as: UTF8.self)
            if !isFloat, let n = Int64(text) { return .int(n) }
            if let d = Double(text), !text.isEmpty { return .double(d) }
            throw error("bad number")
        }

        mutating func hex4() throws -> UInt16 {
            guard i + 4 <= bytes.count,
                  let v = UInt16(String(decoding: bytes[i..<i + 4], as: UTF8.self), radix: 16)
            else { throw error("bad \\u escape") }
            i += 4
            return v
        }

        mutating func string() throws -> String {
            i += 1                                       // the opening quote
            var units: [UInt16] = []
            var run: [UInt8] = []
            func flush() { units.append(contentsOf: String(decoding: run, as: UTF8.self).utf16); run.removeAll() }
            while true {
                guard !atEnd else { throw error("unclosed string") }
                let c = bytes[i]
                if c == UInt8(ascii: "\"") { i += 1; break }
                if c == UInt8(ascii: "\\") {
                    flush()
                    i += 1
                    guard !atEnd else { throw error("bad escape") }
                    let e = bytes[i]; i += 1
                    switch e {
                    case UInt8(ascii: "\""): units.append(0x22)
                    case UInt8(ascii: "\\"): units.append(0x5C)
                    case UInt8(ascii: "/"): units.append(0x2F)
                    case UInt8(ascii: "b"): units.append(0x08)
                    case UInt8(ascii: "f"): units.append(0x0C)
                    case UInt8(ascii: "n"): units.append(0x0A)
                    case UInt8(ascii: "r"): units.append(0x0D)
                    case UInt8(ascii: "t"): units.append(0x09)
                    case UInt8(ascii: "u"): units.append(try hex4())
                    default: throw error("bad escape")
                    }
                    continue
                }
                if c < 0x20 { throw error("control character in a string") }
                run.append(c); i += 1
            }
            flush()
            return String(decoding: units, as: UTF16.self)
        }
    }
}

extension JSON {
    /// A `[String: String]` as a JSON object (a keyset).
    public init(_ map: [String: String]) {
        self = .object(map.sorted { JSON.pythonLess($0.key, $1.key) }.map { ($0.key, .string($0.value)) })
    }
}

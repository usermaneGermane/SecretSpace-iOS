import Foundation

/// The password generator and strength meter: the PC's password_generator.py.
public enum Passwords {
    static let UPPER = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ".unicodeScalars)
    static let LOWER = Array("abcdefghijklmnopqrstuvwxyz".unicodeScalars)
    static let DIGITS = Array("0123456789".unicodeScalars)
    static let SYMBOLS = Array("!@#$%^&*()-_=+[]{};:,.<>?/|~".unicodeScalars)

    /// A password with at least one character of each kind asked for (all four when none is).
    public static func generate(_ length: Int = 16, upper: Bool = true, lower: Bool = true, digits: Bool = true,
                                symbols: Bool = true) throws -> String {
        if length < 6 { throw ValueError("Password length should be at least 6 characters.") }
        var rng = SystemRandomNumberGenerator()            // the system's CSPRNG, as Python's secrets
        var pools: [[Unicode.Scalar]] = []
        if upper { pools.append(UPPER) }
        if lower { pools.append(LOWER) }
        if digits { pools.append(DIGITS) }
        if symbols { pools.append(SYMBOLS) }
        if pools.isEmpty { pools = [UPPER, LOWER, DIGITS, SYMBOLS] }
        let alphabet = pools.flatMap { $0 }
        var chars = Array(pools.map { $0.randomElement(using: &rng)! }.prefix(length))
        for _ in 0..<(length - min(length, pools.count)) { chars.append(alphabet.randomElement(using: &rng)!) }
        chars.shuffle(using: &rng)
        return String(String.UnicodeScalarView(chars))
    }

    static let COMMON: Set<String> = [
        "password", "passwd", "pass", "secret", "letmein", "welcome", "admin",
        "administrator", "login", "master", "qwerty", "qwertyuiop", "azerty",
        "abc", "abcd", "abcdef", "abcdefg", "monkey", "dragon", "sunshine",
        "princess", "football", "baseball", "iloveyou", "trustno", "starwars",
        "superman", "batman", "shadow", "michael", "jennifer", "jordan",
        "hunter", "freedom", "whatever", "zaq", "asdf", "asdfgh", "qazwsx",
        "changeme", "default", "test", "guest", "root", "user", "temp",
    ]
    static let ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop", "qwertzuiop", "1234567890"]

    static func az(_ c: Unicode.Scalar) -> Bool { ("a"..."z").contains(c) }

    /// The word under the decoration: lower case, no leading non-letters, no
    /// trailing digits or symbols, leetspeak undone.
    static func core(_ password: String) -> String {
        var u = Array(Py.strip(password.lowercased()).unicodeScalars)
        // re.sub(r"^[^a-z]+|[^a-z0-9]+$", "", c)
        if let first = u.firstIndex(where: az) {
            u = Array(u[first...])
            while let last = u.last, !(az(last) || ("0"..."9").contains(last)) { u.removeLast() }
        } else {
            u = []
        }
        // re.sub(r"[0-9]+$", "", c)
        while let last = u.last, ("0"..."9").contains(last) { u.removeLast() }
        var c = String(String.UnicodeScalarView(u))
        for (a, b) in [("@", "a"), ("4", "a"), ("3", "e"), ("1", "l"), ("0", "o"), ("$", "s"), ("5", "s"),
                       ("7", "t"), ("!", "i")] {
            c = c.replacingOccurrences(of: a, with: b)
        }
        return c
    }

    static func repeatedUnit(_ p: [Unicode.Scalar]) -> [Unicode.Scalar] {
        let n = p.count
        if n >= 2 {
            for size in 1...(n / 2) where n % size == 0 && (0..<n).allSatisfy({ p[$0] == p[$0 % size] }) {
                return Array(p[0..<size])
            }
        }
        return p
    }

    static func isCommon(_ password: String) -> Bool {
        let unit = String(String.UnicodeScalarView(repeatedUnit(Array(password.unicodeScalars))))
        for candidate in Set([core(password), core(unit)]) {
            if COMMON.contains(candidate) { return true }
            for row in ROWS where Py.len(candidate) >= 4 {
                if row.contains(candidate) || String(row.reversed()).contains(candidate) { return true }
            }
        }
        return false
    }

    /// Python's str.isalnum() for one character.
    static func isAlnum(_ c: Unicode.Scalar) -> Bool {
        switch c.properties.generalCategory {
        case .uppercaseLetter, .lowercaseLetter, .titlecaseLetter, .modifierLetter, .otherLetter: return true
        default: return c.properties.numericType != nil
        }
    }

    static func effectiveLength(_ p: [Unicode.Scalar]) -> Double {
        let unit = repeatedUnit(p)
        if unit.count != p.count { return effectiveLength(unit) + log2(Double(p.count / unit.count)) }
        var total = 1.0
        if p.count > 1 {
            for i in 1..<p.count {
                let prev = p[i - 1], cur = p[i]
                if cur == prev {
                    total += 0.15
                } else if abs(Int(cur.value) - Int(prev.value)) == 1 && isAlnum(prev) && isAlnum(cur) {
                    total += 0.25
                } else {
                    total += 1.0
                }
            }
        }
        return total
    }

    /// (label, fraction 0...1) as the PC shows it: "", Weak, Fair, Good or Strong.
    public static func strength(_ password: String) -> (String, Double) {
        if password.isEmpty { return ("", 0) }
        let u = Array(password.unicodeScalars)
        var pool = 0
        if u.contains(where: { LOWER.contains($0) }) { pool += 26 }
        if u.contains(where: { UPPER.contains($0) }) { pool += 26 }
        if u.contains(where: { DIGITS.contains($0) }) { pool += 10 }
        if u.contains(where: { SYMBOLS.contains($0) }) { pool += SYMBOLS.count }
        if u.contains(where: { !(LOWER + UPPER + DIGITS + SYMBOLS).contains($0) }) { pool += 32 }
        var entropy = effectiveLength(u) * (log(Double(max(pool, 1))) / log(2.0))
        if isCommon(password) { entropy = min(entropy, 20.0) }
        let fraction = min(entropy / 120.0, 1.0)
        let label = entropy < 40 ? "Weak" : entropy < 70 ? "Fair" : entropy < 100 ? "Good" : "Strong"
        return (label, fraction)
    }
}

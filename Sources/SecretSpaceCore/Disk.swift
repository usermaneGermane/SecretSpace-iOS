import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

/// What this app is, as the server is told (X-SecretSpace-Client) and as a
/// vault's "needs a newer app" names it.
public enum AppVersion {
    public static let PLATFORM = "ios"
    public static let VERSION = "5.1.11"
}

/// Files, names and JSON as the PC's vault.py and accounts.py have them.
public enum Disk {
    public static let BACKUP_SUFFIX = ".bak"
    public static let BASE_SUFFIX = ".base"
    public static let BASE_ORIGIN_KEY = "base_origin"

    static let RESERVED: Set<String> = Set(["con", "prn", "aux", "nul"] + (1...9).map { "com\($0)" }
                                           + (1...9).map { "lpt\($0)" })

    public static func utcNow() -> String { UTC.stamp(Date().timeIntervalSince1970) }

    /// The username if it is safe as a folder name (vault.validate_username).
    public static func validateUsername(_ username: String?) throws -> String {
        let name = Py.strip(username ?? "")
        if name.isEmpty { throw ValueError("Username is required.") }
        let u = Array(name.unicodeScalars)
        func alnum(_ c: Unicode.Scalar) -> Bool {
            ("A"..."Z").contains(c) || ("a"..."z").contains(c) || ("0"..."9").contains(c)
        }
        let ok = u.count <= 63 && alnum(u[0]) && u.dropFirst().allSatisfy { alnum($0) || ". _-".unicodeScalars.contains($0) }
        if !ok {
            throw ValueError("Usernames may only contain letters, digits, spaces, dots, hyphens and " +
                             "underscores, must start with a letter or digit, and can be at most 63 characters.")
        }
        var trimmed = u
        while let last = trimmed.last, last == "." || last == " " { trimmed.removeLast() }
        if RESERVED.contains(String(String.UnicodeScalarView(trimmed)).lowercased()) {
            throw ValueError("'\(name)' is a reserved device name on Windows.")
        }
        return name
    }

    /// Never a half-written file: the bytes go to a temporary file beside the
    /// target, reach the disk, and only then replace it.
    public static func writeAtomic(_ target: URL, _ payload: Data) throws {
        let folder = target.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let tmp = folder.appendingPathComponent(".tmp-\(UUID().uuidString).part").path
        let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        if fd < 0 { throw IOError("Could not write \(target.path).") }
        var ok = true
        payload.withUnsafeBytes { raw in
            var done = 0
            while done < raw.count {
                let n = write(fd, raw.baseAddress! + done, raw.count - done)
                if n <= 0 { ok = false; break }
                done += n
            }
        }
        if fsync(fd) != 0 { ok = false }
        close(fd)
        if !ok || rename(tmp, target.path) != 0 {
            unlink(tmp)
            throw IOError("Could not write \(target.path).")
        }
    }

    public static func writeText(_ target: URL, _ text: String) throws { try writeAtomic(target, Data(text.utf8)) }

    public static func readText(_ file: URL) throws -> String {
        guard let data = FileManager.default.contents(atPath: file.path) else {
            throw IOError("Could not read \(file.path).")
        }
        return Py.strip(String(decoding: data, as: UTF8.self))
    }

    /// The current file becomes its .bak before it is overwritten.
    public static func rotateBackup(_ file: URL) {
        guard let current = FileManager.default.contents(atPath: file.path), !current.isEmpty else { return }
        // a failed backup must never block the real save
        try? writeAtomic(URL(fileURLWithPath: file.path + BACKUP_SUFFIX), current)
    }

    /// `json.dumps(value, indent=2, sort_keys=True)`: how the PC writes account.json.
    public static func prettyJson(_ value: JSON) -> String { PyJson.indent(Py.native(value), sortKeys: true) }

    /// Is version `have` below `needed`? False for anything not a plain version.
    public static func older(_ have: String, _ needed: String?) -> Bool {
        func parts(_ s: Substring) -> [Int]? {
            let p = s.split(separator: ".", omittingEmptySubsequences: false)
            guard p.count == 3, p.allSatisfy({ (1...4).contains($0.count) && $0.allSatisfy { $0.isASCII && $0.isNumber } })
            else { return nil }
            return p.map { Int($0)! }
        }
        // `have` may go on after its three numbers ("1.0.0-rc.1"); `needed` may not.
        let lead = have.prefix { $0.isASCII && ($0.isNumber || $0 == ".") }
        var x: [Int]? = nil
        let pieces = lead.split(separator: ".", omittingEmptySubsequences: false)
        if pieces.count >= 3 { x = parts(pieces[0..<3].joined(separator: ".")[...]) }
        guard let x, let needed, let y = parts(needed[...]) else { return false }
        for i in 0..<3 where x[i] != y[i] { return x[i] < y[i] }
        return false
    }
}

extension URL {
    public var exists: Bool { FileManager.default.fileExists(atPath: path) }
    public var isFile: Bool {
        var dir: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &dir) && !dir.boolValue
    }
    public func readString() throws -> String {
        guard let d = FileManager.default.contents(atPath: path) else { throw IOError("Could not read \(path).") }
        return String(decoding: d, as: UTF8.self)
    }
    /// Delete it if it is there (Kotlin's File.delete()).
    @discardableResult public func delete() -> Bool { (try? FileManager.default.removeItem(at: self)) != nil }
}

/// UTC timestamps as the PC writes them, without a formatter's locale.
public enum UTC {
    /// (year, month, day) of a day count since 1970-01-01.
    static func civil(_ days: Int64) -> (Int64, Int, Int) {
        let z = days + 719_468
        let era = (z >= 0 ? z : z - 146_096) / 146_097
        let doe = z - era * 146_097
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let d = Int(doy - (153 * mp + 2) / 5 + 1)
        let m = Int(mp < 10 ? mp + 3 : mp - 9)
        return (yoe + era * 400 + (m <= 2 ? 1 : 0), m, d)
    }

    static func days(_ y: Int64, _ m: Int, _ d: Int) -> Int64 {
        let y = m <= 2 ? y - 1 : y
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let mm = Int64(m)
        let doy = (153 * (mm > 2 ? mm - 3 : mm + 9) + 2) / 5 + Int64(d) - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146_097 + doe - 719_468
    }

    private static func two(_ n: Int) -> String { n < 10 ? "0\(n)" : "\(n)" }

    /// "2026-11-26T20:20:38Z" (`micros`: "...38.123456Z").
    public static func stamp(seconds: Int64, micros: Int? = nil) -> String {
        let day = seconds >= 0 ? seconds / 86400 : (seconds - 86399) / 86400
        let rest = Int(seconds - day * 86400)
        let (y, m, d) = civil(day)
        var out = "\(String(format: "%04lld", y))-\(two(m))-\(two(d))T\(two(rest / 3600)):\(two(rest / 60 % 60)):\(two(rest % 60))"
        if let micros { out += "." + String(format: "%06d", micros) }
        return out + "Z"
    }

    public static func stamp(_ epoch: TimeInterval) -> String { stamp(seconds: Int64(epoch.rounded(.down))) }

    /// Seconds since 1970 of "YYYY-MM-DDTHH:MM:SS(.fraction)Z", or nil.
    public static func parse(_ text: String?) -> Double? {
        let s = Array((text ?? "").utf8)
        guard s.count >= 20, s.last == UInt8(ascii: "Z") else { return nil }
        func num(_ r: Range<Int>) -> Int? {
            guard r.upperBound <= s.count, s[r].allSatisfy({ (0x30...0x39).contains($0) }) else { return nil }
            return Int(String(decoding: s[r], as: UTF8.self))
        }
        guard let y = num(0..<4), s[4] == 0x2D, let mo = num(5..<7), s[7] == 0x2D, let d = num(8..<10),
              s[10] == UInt8(ascii: "T"), let h = num(11..<13), s[13] == 0x3A, let mi = num(14..<16), s[16] == 0x3A,
              let sec = num(17..<19), (1...12).contains(mo), (1...31).contains(d), h < 24, mi < 60, sec < 60
        else { return nil }
        var fraction = 0.0
        if s.count > 20 {
            guard s[19] == 0x2E, s.count > 21, let f = num(20..<(s.count - 1)) else { return nil }
            fraction = Double(f) / pow(10, Double(s.count - 21))
        } else if s.count != 20 {
            return nil
        }
        let maxDay = [31, (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1]
        guard d <= maxDay else { return nil }
        return Double(days(Int64(y), mo, d) * 86400 + Int64(h * 3600 + mi * 60 + sec)) + fraction
    }
}

// ------------------------------------------------------------------ JSON for account files
extension JSON {
    /// The string under `key`, or nil.
    public func text(_ key: String) -> String? { self[key]?.stringValue }

    /// An int, or a string holding one (as Kotlin's JsonPrimitive.intOrNull reads both).
    public func int(_ key: String) -> Int? {
        switch self[key] {
        case .int(let i)?: return Int(exactly: i)
        case .string(let s)?: return Int(s)
        default: return nil
        }
    }

    public func flag(_ key: String) -> Bool { if case .bool(true)? = self[key] { return true }; return false }

    public func obj(_ key: String) -> JSON? {
        if case .object? = self[key] { return self[key] }
        return nil
    }

    public var keys: [String] { objectValue?.map { $0.0 } ?? [] }

    public func has(_ key: String) -> Bool { objectValue?.contains { Py.same($0.0, key) } ?? false }

    /// The object with these keys set (Kotlin's `JsonObject(this + pairs)`).
    public func with(_ pairs: (String, JSON)...) -> JSON { with(pairs) }

    public func with(_ pairs: [(String, JSON)]) -> JSON {
        var out = objectValue ?? []
        for (k, v) in pairs {
            if let i = out.firstIndex(where: { Py.same($0.0, k) }) { out[i].1 = v } else { out.append((k, v)) }
        }
        return .object(out)
    }

    public func without(_ key: String) -> JSON { .object((objectValue ?? []).filter { !Py.same($0.0, key) }) }

    public static let emptyObject: JSON = .object([])

    public var boolValue: Bool? { if case .bool(let b) = self { return b }; return nil }
}

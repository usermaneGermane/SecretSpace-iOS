import Foundation

/// A dict key compared the way Python compares str: by code points (Swift's
/// String equality would call "é" and "e\u{301}" the same key).
struct PyKey: Hashable {
    let s: String
    init(_ s: String) { self.s = s }
    static func == (a: PyKey, b: PyKey) -> Bool { a.s.utf8.elementsEqual(b.s.utf8) }
    func hash(into h: inout Hasher) {
        h.combine(s.utf8.count)
        for b in s.utf8 { h.combine(b) }
    }
}

/// A Python dict as the PC's vault code holds one: insertion-ordered, shared
/// by reference (code that changes a nested entry changes it in the vault),
/// values str, int, float, bool, None, dict or list. `obj["k"] = nil` stores
/// None and keeps the key, as Kotlin's `map["k"] = null` does; `remove` drops it.
public final class Obj: Sequence, ExpressibleByDictionaryLiteral, CustomStringConvertible {
    public private(set) var keys: [String] = []
    private var store: [PyKey: Slot] = [:]
    private struct Slot { var value: Any? }

    public init() {}

    public required init(dictionaryLiteral elements: (String, Any?)...) {
        for (k, v) in elements { self[k] = v }
    }

    public init(_ pairs: [(String, Any?)]) {
        for (k, v) in pairs { self[k] = v }
    }

    public subscript(key: String) -> Any? {
        get { store[PyKey(key)]?.value ?? nil }
        set {
            let k = PyKey(key)
            if store[k] == nil { keys.append(key) }
            store[k] = Slot(value: Py.norm(newValue))
        }
    }

    public func contains(_ key: String) -> Bool { store[PyKey(key)] != nil }
    public var count: Int { keys.count }
    public var isEmpty: Bool { keys.isEmpty }

    @discardableResult
    public func remove(_ key: String) -> Any? {
        let k = PyKey(key)
        guard let slot = store.removeValue(forKey: k) else { return nil }
        keys.removeAll { PyKey($0) == k }
        return slot.value
    }

    public func clear() { keys.removeAll(); store.removeAll() }

    /// `dict.update(other)`.
    public func putAll(_ other: Obj?) {
        guard let other else { return }
        for (k, v) in other { self[k] = v }
    }

    /// `dict(self)`: a shallow copy.
    public func copy() -> Obj {
        let out = Obj()
        out.keys = keys
        out.store = store
        return out
    }

    public var values: [Any?] { keys.map { self[$0] } }

    public func makeIterator() -> AnyIterator<(key: String, value: Any?)> {
        var i = 0
        let snapshot = keys
        return AnyIterator {
            guard i < snapshot.count else { return nil }
            defer { i += 1 }
            return (snapshot[i], self[snapshot[i]])
        }
    }

    public var description: String { Py.dumps(self) }
}

/// A Python list, shared by reference like the dicts it holds.
public final class PyList: Sequence, ExpressibleByArrayLiteral, CustomStringConvertible {
    public var items: [Any?]

    public init() { items = [] }
    public init(_ items: [Any?]) { self.items = items.map { Py.norm($0) } }
    public required init(arrayLiteral elements: Any?...) { items = elements.map { Py.norm($0) } }

    public subscript(i: Int) -> Any? {
        get { items[i] }
        set { items[i] = Py.norm(newValue) }
    }

    public var count: Int { items.count }
    public var isEmpty: Bool { items.isEmpty }
    public func append(_ v: Any?) { items.append(Py.norm(v)) }
    public func append(contentsOf other: [Any?]) { for v in other { append(v) } }
    @discardableResult public func remove(at i: Int) -> Any? { items.remove(at: i) }
    public func makeIterator() -> IndexingIterator<[Any?]> { items.makeIterator() }
    public var description: String { Py.dumps(self) }

    /// The dicts in it (what Kotlin's `as MutableList<Obj>` reads).
    public var objs: [Obj] { items.compactMap { $0 as? Obj } }
}

/// The few Python behaviours the PC's vault code depends on, so the port can
/// be line for line: truthiness, `str()`, comparisons by code point, and
/// `json.dumps` byte for byte (revision ids and signatures are hashes of it).
public enum Py {
    /// A value as it is stored: nested optionals flattened, Swift arrays and
    /// dictionaries made into PyList and Obj.
    static func norm(_ v: Any?) -> Any? {
        guard let v else { return nil }
        if case Optional<Any>.none = v { return nil }
        if let inner = v as? OptionalBox { return norm(inner.unboxed) }
        switch v {
        case is Obj, is PyList, is String, is Bool, is Int, is Double: return v
        case let i as Int64: return Int(i)
        case let i as Int32: return Int(i)
        case let f as Float: return Double(f)
        case let s as Substring: return String(s)
        case let a as [Any?]: return PyList(a)
        case let a as [Any]: return PyList(a.map { Optional($0) })
        case let d as [String: Any?]:
            return Obj(d.keys.sorted { JSON.pythonLess($0, $1) }.map { ($0, d[$0]!) })
        case let d as [String: Any]:
            return Obj(d.keys.sorted { JSON.pythonLess($0, $1) }.map { ($0, d[$0]) })
        default: return v
        }
    }

    public static func asObj(_ v: Any?) -> Obj? { v as? Obj }
    public static func asList(_ v: Any?) -> PyList? { v as? PyList }

    public static func truthy(_ v: Any?) -> Bool {
        switch v {
        case nil: return false
        case let b as Bool: return b
        case let s as String: return !s.isEmpty
        case let i as Int: return i != 0
        case let d as Double: return d != 0
        case let o as Obj: return !o.isEmpty
        case let l as PyList: return !l.isEmpty
        default: return true
        }
    }

    /// `str(value)`.
    public static func str(_ v: Any?) -> String {
        switch v {
        case nil: return "None"
        case let s as String: return s
        case let b as Bool: return b ? "True" : "False"
        case let i as Int: return String(i)
        case let d as Double: return JSON.pythonRepr(d)
        default: return dumps(v)              // a dict or list: never in a field the user typed
        }
    }

    /// `str(d.get(key, "") or "")`: the commonest line in the PC's vault code.
    public static func text(_ map: Obj?, _ key: String) -> String {
        let v = map?[key]
        return truthy(v) ? str(v) : ""
    }

    /// `str(d.get(key, ""))`, without the `or`.
    public static func textNoOr(_ map: Obj, _ key: String) -> String { map.contains(key) ? str(map[key]) : "" }

    /// `s[:n]` (by code points, as Python counts).
    public static func take(_ s: String, _ n: Int) -> String {
        s.unicodeScalars.count <= n ? s : String(String.UnicodeScalarView(s.unicodeScalars.prefix(n)))
    }

    /// `len(s)`.
    public static func len(_ s: String) -> Int { s.unicodeScalars.count }

    // ------------------------------------------------------------------ str by code point
    public static func less(_ a: String, _ b: String) -> Bool { JSON.pythonLess(a, b) }
    public static func same(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }
    public static func same(_ a: [String], _ b: [String]) -> Bool {
        a.count == b.count && zip(a, b).allSatisfy { same($0, $1) }
    }
    /// -1, 0 or 1, as Python orders two str.
    public static func cmp(_ a: String, _ b: String) -> Int { same(a, b) ? 0 : (less(a, b) ? -1 : 1) }
    public static func cmp(_ a: [String], _ b: [String]) -> Int {
        for (x, y) in zip(a, b) { let c = cmp(x, y); if c != 0 { return c } }
        return a.count == b.count ? 0 : (a.count < b.count ? -1 : 1)
    }
    public static func contains(_ list: [String], _ s: String) -> Bool { list.contains { same($0, s) } }

    /// A stable sort, as Python's (and Kotlin's) is.
    public static func sorted<T>(_ items: [T], by less: (T, T) -> Bool) -> [T] {
        items.enumerated().sorted { a, b in
            if less(a.element, b.element) { return true }
            if less(b.element, a.element) { return false }
            return a.offset < b.offset
        }.map { $0.element }
    }

    /// Python's whitespace (str.isspace / str.split / str.strip).
    public static func isSpace(_ c: Unicode.Scalar) -> Bool {
        switch c.value {
        case 0x09...0x0D, 0x1C...0x20, 0x85, 0xA0, 0x1680, 0x2000...0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000:
            return true
        default: return false
        }
    }

    /// `s.strip()`.
    public static func strip(_ s: String) -> String {
        let u = Array(s.unicodeScalars)
        guard let first = u.firstIndex(where: { !isSpace($0) }), let last = u.lastIndex(where: { !isSpace($0) }) else {
            return ""
        }
        return String(String.UnicodeScalarView(u[first...last]))
    }

    /// `s.split()`.
    public static func split(_ s: String) -> [String] {
        var out: [String] = []
        var cur = String.UnicodeScalarView()
        for c in s.unicodeScalars {
            if isSpace(c) {
                if !cur.isEmpty { out.append(String(cur)); cur = String.UnicodeScalarView() }
            } else {
                cur.append(c)
            }
        }
        if !cur.isEmpty { out.append(String(cur)) }
        return out
    }

    // ------------------------------------------------------------------ json.dumps
    /// `json.dumps(value, sort_keys=..., separators=...)` with ensure_ascii, as the PC calls it.
    public static func dumps(_ value: Any?, sortKeys: Bool = false, compact: Bool = false) -> String {
        var out = ""
        write(norm(value), sortKeys, compact ? "," : ", ", compact ? ":" : ": ", &out)
        return out
    }

    private static func write(_ value: Any?, _ sortKeys: Bool, _ item: String, _ key: String, _ out: inout String) {
        switch value {
        case nil: out += "null"
        case let s as String: JSON.writeString(s, to: &out)
        case let b as Bool: out += b ? "true" : "false"
        case let i as Int: out += String(i)
        case let d as Double: out += JSON.pythonRepr(d)
        case let o as Obj:
            out += "{"
            let ks = sortKeys ? o.keys.sorted { JSON.pythonLess($0, $1) } : o.keys
            for (n, k) in ks.enumerated() {
                if n > 0 { out += item }
                JSON.writeString(k, to: &out)
                out += key
                write(o[k], sortKeys, item, key, &out)
            }
            out += "}"
        case let l as PyList:
            out += "["
            for (n, v) in l.items.enumerated() {
                if n > 0 { out += item }
                write(v, sortKeys, item, key, &out)
            }
            out += "]"
        default:
            preconditionFailure("Not JSON: \(String(describing: value))")
        }
    }

    // ------------------------------------------------------------------ to and from JSON
    public static func native(_ j: JSON?) -> Any? {
        switch j {
        case nil, .null?: return nil
        case .bool(let b)?: return b
        case .int(let i)?: return Int(i)
        case .double(let d)?: return d
        case .string(let s)?: return s
        case .array(let a)?: return PyList(a.map { native($0) })
        case .object(let pairs)?: return Obj(pairs.map { ($0.0, native($0.1)) })
        }
    }

    public static func json(_ v: Any?) -> JSON {
        switch norm(v) {
        case nil: return .null
        case let s as String: return .string(s)
        case let b as Bool: return .bool(b)
        case let i as Int: return .int(Int64(i))
        case let d as Double: return .double(d)
        case let o as Obj: return .object(o.map { ($0.key, json($0.value)) })
        case let l as PyList: return .array(l.items.map { json($0) })
        case let other: preconditionFailure("Not JSON: \(String(describing: other))")
        }
    }

    /// `json.loads(text)` as Python values.
    public static func loads(_ text: String) throws -> Any? { native(try JSON.parse(text)) }

    /// A copy all the way down (`copy.deepcopy`).
    public static func deepCopy(_ v: Any?) -> Any? {
        switch v {
        case let o as Obj: return Obj(o.map { ($0.key, deepCopy($0.value)) })
        case let l as PyList: return PyList(l.items.map { deepCopy($0) })
        default: return v
        }
    }

    public static func deepCopyObj(_ o: Obj) -> Obj { deepCopy(o) as! Obj }

    /// `a == b` for JSON-like values: dicts regardless of order, int and
    /// float by value, str by code point; bool only equals bool.
    public static func eq(_ a: Any?, _ b: Any?) -> Bool {
        let a = norm(a), b = norm(b)
        switch (a, b) {
        case (nil, nil): return true
        case (let x as Bool, let y as Bool): return x == y
        case (is Bool, _), (_, is Bool): return false
        case (let x as Int, let y as Int): return x == y
        case (let x as Int, let y as Double): return Double(x) == y
        case (let x as Double, let y as Int): return x == Double(y)
        case (let x as Double, let y as Double): return x == y
        case (let x as String, let y as String): return same(x, y)
        case (let x as PyList, let y as PyList):
            return x.count == y.count && zip(x.items, y.items).allSatisfy { eq($0, $1) }
        case (let x as Obj, let y as Obj):
            return x.count == y.count && x.allSatisfy { y.contains($0.key) && eq($0.value, y[$0.key]) }
        default: return false
        }
    }

    /// Python's `in` for a list: `value in items`.
    public static func isIn(_ value: Any?, _ items: [Any?]) -> Bool { items.contains { eq($0, value) } }
}

/// Lets `norm` see through an Optional hidden inside an Any.
private protocol OptionalBox { var unboxed: Any? { get } }
extension Optional: OptionalBox {
    var unboxed: Any? {
        switch self {
        case .none: return nil
        case .some(let v): return v
        }
    }
}

extension Data {
    public var hex: String { map { String(format: "%02x", $0) }.joined() }
}

extension String {
    /// The bytes of a lower-case hex vault id, or ValueError.
    public func fromHex() throws -> Data {
        let chars = Array(utf8)
        guard chars.count % 2 == 0, chars.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }) else {
            throw ValueError("Not a vault id.")
        }
        var out = Data()
        var i = 0
        while i < chars.count {
            out.append(UInt8(String(decoding: chars[i..<i + 2], as: UTF8.self), radix: 16)!)
            i += 2
        }
        return out
    }
}

// ------------------------------------------------------------------ errors
/// Kotlin's IllegalArgumentException: what was given is wrong (Python's ValueError).
public struct ValueError: Error, CustomStringConvertible, LocalizedError {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// Kotlin's IllegalStateException: this cannot be done now.
public struct StateError: Error, CustomStringConvertible, LocalizedError {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// Kotlin's NoSuchElementException: it is not there.
public struct NotFoundError: Error, CustomStringConvertible, LocalizedError {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// Kotlin's IOException: a file or the network failed.
public struct IOError: Error, CustomStringConvertible, LocalizedError {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// The message of any error, as Kotlin's `e.message`.
public func messageOf(_ e: Error) -> String {
    switch e {
    case let e as CryptoError: return e.message
    case let e as ValueError: return e.message
    case let e as StateError: return e.message
    case let e as NotFoundError: return e.message
    case let e as IOError: return e.message
    case let e as SecretSpaceError: return e.message
    default: return (e as? LocalizedError)?.errorDescription ?? String(describing: e)
    }
}

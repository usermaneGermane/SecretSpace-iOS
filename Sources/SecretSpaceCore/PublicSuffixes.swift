/// The Public Suffix List (https://publicsuffix.org/, MPL-2.0): the names
/// under which anyone can have a site of their own, like co.uk, github.io or
/// herokuapp.com. A snapshot in the app (PublicSuffixList.swift, made by
/// tools/make_public_suffix_list.py); nothing is ever fetched.
///
/// The rules are sorted, so one is found by halving in their bytes, which are
/// part of the program itself: no file to open, no table, and nothing copied
/// into the AutoFill extension's little memory.
enum PublicSuffixes {
    static func hasRule(_ rule: String) -> Bool {
        let start = PublicSuffixList.RULES.utf8Start, size = PublicSuffixList.RULES.utf8CodeUnitCount
        let newline = UInt8(ascii: "\n")
        let wanted = Array(rule.utf8)
        var low = 0, high = size
        while low < high {
            var line = (low + high) / 2
            while line > low && start[line - 1] != newline { line -= 1 }
            var end = line
            while end < size && start[end] != newline { end += 1 }
            var order = 0, i = 0
            while order == 0 && i < wanted.count && line + i < end {
                order = Int(wanted[i]) - Int(start[line + i])
                i += 1
            }
            if order == 0 { order = wanted.count - (end - line) }
            if order == 0 { return true }
            if order < 0 { high = line } else { low = end + 1 }
        }
        return false
    }

    static func count(_ host: String) -> Int { host.utf8.filter { $0 == UInt8(ascii: ".") }.count + 1 }

    /// How many of the last labels of `host` (as Matching.siteOf gives it, no
    /// IP address) are its public suffix: 1 for example.com, 2 for
    /// example.co.uk and example.github.io. By the list's algorithm: an
    /// exception rule (!) goes first, then the longest rule of that very name
    /// or a wildcard one (*.) over it; without one the last label (com,
    /// localhost, router).
    static func labelsOf(_ host: String) -> Int {
        let labels = host.split(separator: ".")
        var most = 1
        for i in 0..<(labels.count - 1) {
            let name = labels[i...].joined(separator: ".")
            if hasRule("!" + name) { return labels.count - i - 1 }
            if hasRule(name) || hasRule("*." + labels[(i + 1)...].joined(separator: ".")) { most = max(most, labels.count - i) }
        }
        return most
    }

    /// Is `host` itself a public suffix?
    static func isSuffix(_ host: String) -> Bool { labelsOf(host) >= count(host) }
}

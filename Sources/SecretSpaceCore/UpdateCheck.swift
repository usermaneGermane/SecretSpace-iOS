import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// "Is there a newer SecretSpace?" -- asked of GitHub only when the user
/// wants (the PC's update_check.py). One HTTPS request for this app's
/// releases; it sends nothing about the user or their vaults. An iPhone
/// installs nothing from a download link, so the answer is the newer
/// version and its release page, which the app opens in the browser.
///
/// As on Android it reads the list of releases, not "latest" (versions
/// before 1.0 are pre-releases, which "latest" leaves out), and GitHub's
/// "prerelease" flag is not read: the highest version number wins.
public enum UpdateCheck {
    public static let REPO = "usermaneGermane/SecretSpace-iOS"
    public static let API_URL = "https://api.github.com/repos/\(REPO)/releases?per_page=30"
    public static let PAGE = "https://github.com/\(REPO)/releases"
    static let STAGES = ["alpha": 0, "beta": 1, "rc": 2]

    public struct Release: Equatable {
        public let version: String
        public let page: String
    }

    static func digits(_ s: Substring) -> Int? {
        guard !s.isEmpty, s.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }) else { return nil }
        return Int(s)
    }

    /// update_check.version_key: a test version comes before its release (4.2.0-rc.1 < 4.2.0).
    public static func versionKey(_ text: String) -> [Int]? {
        var t = Substring(Py.strip(text))
        if t.hasPrefix("v") { t = t.dropFirst() }
        var stage: (Int, Int) = (3, 0)
        if let dash = t.firstIndex(of: "-") {
            let pre = t[t.index(after: dash)...].split(separator: ".", omittingEmptySubsequences: false)
            guard pre.count == 2, let s = STAGES[String(pre[0])], let n = digits(pre[1]) else { return nil }
            stage = (s, n)
            t = t[..<dash]
        }
        let parts = t.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let a = digits(parts[0]), let b = digits(parts[1]), let c = digits(parts[2]) else {
            return nil
        }
        return [a, b, c, stage.0, stage.1]
    }

    static func compare(_ a: [Int], _ b: [Int]) -> Int {
        for (x, y) in zip(a, b) where x != y { return x < y ? -1 : 1 }
        return 0
    }

    public static func isNewer(_ tag: String, _ current: String = AppVersion.VERSION) -> Bool {
        guard let new = versionKey(tag), let have = versionKey(current) else { return false }
        return compare(new, have) > 0
    }

    /// The newest published release in GitHub's answer (drafts left out), or nil.
    public static func newest(_ answer: String) throws -> Release? {
        guard let list = (try? JSON.parse(answer))?.arrayValue else {
            throw IOError("GitHub's answer has no releases in it")
        }
        var best: ([Int], Release)? = nil
        for r in list {
            guard case .object = r, r["draft"]?.boolValue != true, let tag = r.text("tag_name"),
                  let key = versionKey(tag) else { continue }
            let html = r.text("html_url") ?? ""
            let page = html.hasPrefix("https://github.com/") ? html : PAGE
            var version = Substring(Py.strip(tag))
            if version.hasPrefix("v") { version = version.dropFirst() }
            if best == nil || compare(key, best!.0) > 0 { best = (key, Release(version: String(version), page: page)) }
        }
        return best?.1
    }

    /// Ask GitHub; IOError with a readable message when it cannot be asked.
    public static func latest(timeout: TimeInterval = 8) throws -> Release? {
        var request = URLRequest(url: URL(string: API_URL)!, timeoutInterval: timeout)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("SecretSpace-update-check", forHTTPHeaderField: "User-Agent")
        let session = URLSession(configuration: .ephemeral, delegate: Collector(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (data, status, error) = Http.send(request, session: session, limit: 2_000_000)
        if error is Http.TooLarge { throw IOError("GitHub's answer is too large") }
        if let error { throw IOError("could not reach GitHub (\(error.localizedDescription))") }
        if status != 200 { throw IOError("GitHub answered \(status)") }
        return try newest(String(decoding: data, as: UTF8.self))
    }
}

import Foundation
import XCTest
@testable import SecretSpaceCore

/// 2FA codes and the password tools, against the PC's own output (tools/make_vectors.py).
final class ToolsTests: XCTestCase {
    private var v: Obj { Vectors.crypto }
    private func list(_ key: String) -> [Obj] { (v[key] as! PyList).objs }

    private func number(_ x: Any?) -> Double {
        switch x {
        case let i as Int: return Double(i)
        case let d as Double: return d
        default: fatalError("not a number: \(String(describing: x))")
        }
    }

    func testCodesAreThePcs() throws {
        for c in list("totp") {
            let stored = c["stored"] as! String
            let p = try Totp.parse(stored)
            XCTAssertEqual(AccountCrypto.b64(p.key), c["key"] as? String, stored)
            XCTAssertEqual(p.digits, c["digits"] as? Int)
            XCTAssertEqual(p.period, c["period"] as? Int)
            XCTAssertEqual(p.algorithm, c["algorithm"] as? String)
            for row in (c["codes"] as! PyList) {
                let r = (row as! PyList).items
                XCTAssertEqual(Totp.code(p, at: number(r[0])), r[1] as? String, "\(stored) at \(String(describing: r[0]))")
                XCTAssertEqual(Totp.secondsLeft(p, at: number(r[0])), r[2] as? Int)
            }
        }
    }

    func testASecretThatCannotBeUsedIsExplainedAsOnThePc() {
        for c in list("totp_errors") {
            XCTAssertEqual(Totp.check(c["stored"] as? String), c["error"] as? String, c["stored"] as! String)
        }
        for (digits, spaced) in v["spaced"] as! Obj { XCTAssertEqual(Totp.spaced(digits), spaced as? String) }
    }

    /// What the app's QR scanner hands over is an otpauth:// link, read as the PC reads one.
    func testAScannedLinkIsRead() throws {
        let p = try Totp.parse("otpauth://totp/Bank:me%40mail?secret=JBSWY3DPEHPK3PXP&issuer=Bank&period=60&digits=8")
        XCTAssertEqual([p.digits, p.period], [8, 60])
        XCTAssertEqual(p.algorithm, "SHA1")
        XCTAssertEqual(try Totp.parse("  otpauth://totp/x?SECRET=jbswy3dpehpk3pxp&secret=GEZDGNBVGY3TQOJQ  ").key,
                       try Totp.parse("GEZDGNBVGY3TQOJQ").key, "the last of a name wins, as parse_qs")
    }

    func testTheStrengthMeterSaysWhatThePcSays() {
        for row in v["strength"] as! PyList {
            let r = (row as! PyList).items
            let pw = r[0] as! String
            let (label, fraction) = Passwords.strength(pw)
            XCTAssertEqual(label, r[1] as? String, pw)
            XCTAssertEqual(fraction, number(r[2]), accuracy: 1e-9, pw)
        }
    }

    func testGeneratedPasswordsHaveEveryKindAsked() throws {
        for _ in 0..<200 {
            let pw = try Passwords.generate(12)
            XCTAssertEqual(pw.count, 12)
            XCTAssertTrue(pw.contains { $0.isUppercase } && pw.contains { $0.isLowercase } && pw.contains { $0.isNumber }
                          && pw.contains { !$0.isLetter && !$0.isNumber }, pw)
        }
        XCTAssertTrue(try Passwords.generate(8, upper: false, lower: false, symbols: false).allSatisfy { $0.isNumber })
        XCTAssertEqual(try Passwords.generate(6, upper: false, lower: false, digits: false, symbols: false).count, 6)
        assertThrows(ValueError.self) { try Passwords.generate(5) }
        XCTAssertEqual(Set(try (1...100).map { _ in try Passwords.generate(16) }).count, 100)
    }
}

/// AutoFill's suggestions: the entries of the site or app a login form is on.
final class MatchingTests: XCTestCase {
    private func entry(_ site: String, _ url: String = "") -> Obj { ["site": site, "url": url] }

    func testHostsAreReadAsTheBrowserShowsThem() {
        XCTAssertEqual(Matching.siteOf("https://www.Bank.example/login?x=1"), "www.bank.example")
        XCTAssertEqual(Matching.siteOf("bank.example/login"), "bank.example")
        XCTAssertEqual(Matching.siteOf("https://10.10.10.3:59872"), "10.10.10.3")
        XCTAssertEqual(Matching.siteOf("[fe80::1]"), "fe80:0:0:0:0:0:0:1")
        XCTAssertEqual(Matching.siteOf("https://[::ffff:10.0.0.1]/"), "0:0:0:0:0:ffff:a00:1")
        XCTAssertEqual(Matching.siteOf("Bücher.example."), "xn--bcher-kva.example")
        for none in ["", "   ", nil, "https://", "https://a..b", "https://.a", "https://a b", "https://a%2eb", "https://a:x/",
                     "https://" + String(repeating: "a", count: 64) + ".example",
                     "https://" + String(repeating: "ü", count: 64) + ".example",
                     "https://" + String(repeating: "a.", count: 130) + "example"] as [String?] {
            XCTAssertNil(Matching.siteOf(none), none ?? "nil")
        }
    }

    /// The same table is in the Android app; the PC apps have one of the same shape.
    func testTheTableOfSites() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "autofill-matching", withExtension: "json"))
        let table = try XCTUnwrap(try JSON.parse(try Data(contentsOf: url)).arrayValue)
        XCTAssertGreaterThan(table.count, 80)
        var withScheme = 0
        for row in table {
            let saved = try XCTUnwrap(row.text("saved")), page = try XCTUnwrap(row.text("page"))
            let scheme = row["scheme"] == nil ? "https" : row.text("scheme")          // null: not known
            if row["scheme"] != nil { withScheme += 1 }
            XCTAssertEqual(Matching.matches(entry("x", saved), webDomain: page, webScheme: scheme, appId: "com.apple.mobilesafari"),
                           try XCTUnwrap(row["match"]) == .bool(true), "\(saved) on \(scheme ?? "?")://\(page)")
        }
        XCTAssertGreaterThan(withScheme, 30)
    }

    /// The PC's own cases, its file as it is (tests/fixtures/site_match_cases.json
    /// of SecretSpace-Client-Windows): [saved address, page, offered, why]. The
    /// page comes as iOS gives it, one identifier with its address.
    func testThePcsOwnCases() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "pc-site-match-cases", withExtension: "json"))
        let cases = try JSON.parse(try Data(contentsOf: url))
        var http = 0
        for group in ["matches", "pc_only", "subdomains", "suffixes", "idn", "odd_hosts"] {
            for row in try XCTUnwrap(cases[group]?.arrayValue) {
                let c = try XCTUnwrap(row.arrayValue)
                let saved = try XCTUnwrap(c[0].stringValue), given = try XCTUnwrap(c[1].stringValue)
                let address = group == "matches" ? "https://\(given)/" : given
                let page = Matching.pageOf([address])
                if page.scheme == "http" { http += 1 }
                XCTAssertEqual(Matching.matches(entry("x", saved), webDomain: page.domain, webScheme: page.scheme, appId: ""),
                               c[2] == .bool(true), "\(group): \(saved) on \(address): \(c[3])")
            }
        }
        XCTAssertGreaterThanOrEqual(http, 10)
    }

    func testAnUnencryptedPageGetsOnlyEntriesSavedForHttp() {
        func offered(_ url: String, _ domain: String, _ scheme: String?) -> Bool {
            Matching.matches(entry("x", url), webDomain: domain, webScheme: scheme, appId: "")
        }
        XCTAssertFalse(offered("https://bank.example", "bank.example", "http"))
        XCTAssertFalse(offered("bank.example", "bank.example", "http"), "no scheme counts as https")
        XCTAssertTrue(offered("http://router.example", "router.example", "http"))
        XCTAssertTrue(offered("http://router.example", "router.example", "https"))
        XCTAssertTrue(offered("https://bank.example", "bank.example", nil), "only a domain: the host alone decides")
    }

    /// What iOS says about the page: a URL has a scheme, a bare domain has none, and none is never taken for https.
    func testThePageFromTheIdentifiersOfIos() {
        func page(_ ids: String...) -> [String?] { let p = Matching.pageOf(ids); return [p.domain, p.scheme] }
        XCTAssertEqual(page("https://www.Bank.example/login"), ["www.bank.example", "https"])
        XCTAssertEqual(page("HTTP://bank.example:8080/"), ["bank.example", "http"])
        XCTAssertEqual(page("bank.example"), ["bank.example", nil])
        XCTAssertEqual(page("bank.example:8080"), ["bank.example", nil])
        XCTAssertEqual(page("bank.example", "http://bank.example/"), ["bank.example", "http"], "another one says it")
        XCTAssertEqual(page("https://bank.example", "http://bank.example"), ["bank.example", "http"], "http counts first")
        XCTAssertEqual(page("bank.example", "https://other.example"), ["bank.example", nil], "another host says nothing")
        XCTAssertEqual(page(), [nil, nil])
        XCTAssertEqual(page("https://"), [nil, nil])
    }

    func testThePublicSuffixListIsReadWhole() {
        let rules = PublicSuffixList.RULES.description.split(separator: "\n").map(String.init)
        XCTAssertGreaterThan(rules.count, 10_000)
        XCTAssertEqual(rules, rules.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) })
        for rule in rules {
            XCTAssertTrue(PublicSuffixes.hasRule(rule), rule)
            XCTAssertFalse(PublicSuffixes.hasRule(rule + "-"), rule)
            XCTAssertFalse(PublicSuffixes.hasRule(rule.dropLast() + "~"), rule)
        }
        for none in ["", "/", "a", "zzzzzz"] { XCTAssertFalse(PublicSuffixes.hasRule(none), none) }
        for yes in ["com", "localhost", "co.uk", "github.io", "x.ck", "x.kawasaki.jp", "a.compute.herokuapp.com"] {
            XCTAssertTrue(PublicSuffixes.isSuffix(yes), yes)
        }
        for no in ["example.com", "x.github.io", "www.ck", "city.kawasaki.jp", "a.b.ck", "kawasaki.jp"] {
            XCTAssertFalse(PublicSuffixes.isSuffix(no), no)
        }
    }

    /// Both builds of the app carry the list's licence notice, and AutoFill asks the one rule.
    func testTheListsNoticeIsInBothBuilds() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        func text(_ path: String) throws -> String { try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8) }
        XCTAssertTrue(try text("App/Resources/PublicSuffixList-MPL.txt").contains(PublicSuffixList.VERSION))
        XCTAssertTrue(try text("App/Resources/PublicSuffixList-MPL.txt").contains("https://mozilla.org/MPL/2.0/"))
        for build in ["xtool.yml", "xtool-free.yml"] {
            XCTAssertTrue(try text(build).contains("App/Resources/PublicSuffixList-MPL.txt"), build)
        }
        XCTAssertFalse(try text("App/SecretSpaceAutoFill/CredentialProvider.swift").contains(".host"))
        // The page's scheme goes from iOS to the rule.
        let sheet = try text("App/SecretSpaceAutoFill/CredentialProvider.swift")
        XCTAssertTrue(sheet.contains("Matching.pageOf(identifiers.map { $0.identifier })"))
        XCTAssertTrue(sheet.contains("domain: page.domain, scheme: page.scheme"))
        XCTAssertTrue(sheet.contains("autofillEntries(webDomain: domain, webScheme: scheme,"))
    }

    func testASiteMatchesItsOwnEntriesOnly() {
        let bank = entry("Bank", "https://bank.example")
        XCTAssertTrue(Matching.matches(bank, webDomain: "bank.example", webScheme: "https", appId: "com.apple.mobilesafari"))
        XCTAssertTrue(Matching.matches(bank, webDomain: "www.bank.example", webScheme: "https", appId: "com.apple.mobilesafari"))
        XCTAssertTrue(Matching.matches(bank, webDomain: "login.bank.example", webScheme: "https", appId: "com.apple.mobilesafari"))
        XCTAssertFalse(Matching.matches(entry("Bank", "https://login.bank.example"), webDomain: "bank.example", webScheme: "https", appId: ""), "never upwards")
        XCTAssertFalse(Matching.matches(bank, webDomain: "bank.example.evil.test", webScheme: "https", appId: ""), "not a lookalike")
        XCTAssertFalse(Matching.matches(bank, webDomain: "notbank.example", webScheme: "https", appId: ""))
        XCTAssertFalse(Matching.matches(entry("bank.example"), webDomain: "bank.example", webScheme: "https", appId: ""),
                       "a site needs the web address")
    }

    func testAnIpAddressMatchesOnlyItself() {
        let safari = "com.apple.mobilesafari"
        XCTAssertTrue(Matching.matches(entry("Server", "https://10.10.10.3"), webDomain: "10.10.10.3", webScheme: "https", appId: safari))
        XCTAssertTrue(Matching.matches(entry("Server", "10.10.10.3:59872"), webDomain: "10.10.10.3", webScheme: "https", appId: safari))
        XCTAssertFalse(Matching.matches(entry("Server", "https://10.3"), webDomain: "10.10.10.3", webScheme: "https", appId: safari),
                       "an IP address is not a subdomain")
        XCTAssertFalse(Matching.matches(entry("Server", "https://10.10.10.3"), webDomain: "110.10.10.3", webScheme: "https", appId: safari),
                       "another IP address")
        XCTAssertFalse(Matching.matches(entry("Server", "https://10.10.10.3"), webDomain: "10.3", webScheme: "https", appId: safari))
        XCTAssertTrue(Matching.matches(entry("Router", "https://[fe80::1]"), webDomain: "fe80::1", webScheme: "https", appId: safari))
    }

    func testAnSshSftpOrRdpEntryIsNeverOffered() {
        let safari = "com.apple.mobilesafari"
        XCTAssertFalse(Matching.matches(entry("Server", "ssh://192.168.222.133"), webDomain: "192.168.222.133", webScheme: "https", appId: safari),
                       "an ssh address is not a web page, on the same IP neither")
        XCTAssertFalse(Matching.matches(entry("Host", "ssh://user@host.example:2222"), webDomain: "host.example", webScheme: "https", appId: safari))
        XCTAssertFalse(Matching.matches(entry("Server", "SSH://192.168.222.133"), webDomain: "192.168.222.133", webScheme: "https", appId: safari),
                       "the scheme in capitals is still ssh")
        XCTAssertFalse(Matching.matches(entry("Files", "sftp://files.example/home/me"), webDomain: "files.example", webScheme: "https", appId: safari))
        XCTAssertFalse(Matching.matches(entry("Files", "sftp://files.example"), webDomain: "www.files.example", webScheme: "https", appId: safari))
        XCTAssertFalse(Matching.matches(entry("Desktop", "rdp://10.0.0.5"), webDomain: "10.0.0.5", webScheme: "https", appId: safari))
        XCTAssertFalse(Matching.matches(entry("Files", "ftp://files.example"), webDomain: "files.example", webScheme: "https", appId: safari),
                       "only http(s) or no scheme counts")
        XCTAssertFalse(Matching.matches(entry("Termius", "ssh://termius.example"), webDomain: nil, webScheme: nil, appId: "com.termius.ios"),
                       "nor for an app")
        XCTAssertFalse(Matching.matches(entry("Netflix", "rdp://10.0.0.5"), webDomain: nil, webScheme: nil, appId: "com.netflix.Netflix"))
        XCTAssertTrue(Matching.matches(entry("Server", "192.168.222.133"), webDomain: "192.168.222.133", webScheme: "https", appId: safari),
                      "a bare IP is a web address")
        XCTAssertTrue(Matching.isWebAddress("HTTP://bank.example"))
        XCTAssertTrue(Matching.isWebAddress(""))
        XCTAssertFalse(Matching.isWebAddress(" rdp://10.0.0.5"))
    }

    func testAnAppMatchesByTheWordsOfItsId() {
        XCTAssertTrue(Matching.matches(entry("Netflix"), webDomain: nil, webScheme: nil, appId: "com.netflix.mediaclient"))
        XCTAssertTrue(Matching.matches(entry("ProtonMail"), webDomain: nil, webScheme: nil, appId: "ch.protonmail.android"))
        XCTAssertTrue(Matching.matches(entry("Netflix"), webDomain: nil, webScheme: nil, appId: "com.netflix.Netflix"))
        XCTAssertFalse(Matching.matches(entry("Bank"), webDomain: nil, webScheme: nil, appId: "com.netflix.mediaclient"))
        XCTAssertFalse(Matching.matches(entry("Android"), webDomain: nil, webScheme: nil, appId: "com.android.settings"),
                       "common words do not count")
        XCTAssertFalse(Matching.matches(entry("Apple"), webDomain: nil, webScheme: nil, appId: "com.apple.Preferences"))
    }
}

/// Dates as the PC writes them on screen (history_ui.local_time and short_when).
final class TimesTests: XCTestCase {
    private let sofia = TimeZone(identifier: "Europe/Sofia")!

    private func at(_ s: String) -> Date { Date(timeIntervalSince1970: UTC.parse(s)!) }

    func testAChangeIsShownInLocalTime() {
        XCTAssertEqual(Times.long("2026-11-26T20:20:38Z", zone: sofia), "26 Nov 2026, 22:20")
        XCTAssertEqual(Times.long("2026-01-07T00:05:00.123456Z", zone: sofia), "07 Jan 2026, 02:05",
                       "the day has two digits, as %d")
        XCTAssertEqual(Times.long("", zone: sofia), "unknown time")
        XCTAssertEqual(Times.long("yesterday", zone: sofia), "unknown time")
    }

    func testAListRowIsShort() {
        let now = at("2026-11-26T21:00:00Z")
        XCTAssertEqual(Times.short("2026-11-26T20:20:38Z", now: now, zone: sofia), "22:20")
        XCTAssertEqual(Times.short("2026-01-07T10:00:00Z", now: now, zone: sofia), "7 Jan")
        XCTAssertEqual(Times.short("2025-12-31T10:00:00Z", now: now, zone: sofia), "Dec 2025")
        XCTAssertEqual(Times.short("2026-11-26T22:30:00Z", now: at("2026-11-26T12:00:00Z"), zone: sofia), "27 Nov",
                       "past midnight in Sofia is another day")
        XCTAssertEqual(Times.short(nil, now: now, zone: sofia), "")
    }

    func testStampsAreWrittenAsThePcWritesThem() {
        XCTAssertEqual(UTC.stamp(seconds: 0), "1970-01-01T00:00:00Z")
        XCTAssertEqual(UTC.stamp(seconds: Int64(UTC.parse("2026-11-26T20:20:38Z")!)), "2026-11-26T20:20:38Z")
        XCTAssertEqual(UTC.stamp(seconds: 951_782_400, micros: 5), "2000-02-29T00:00:00.000005Z")
        XCTAssertEqual(UTC.parse("2000-02-29T00:00:00Z"), 951_782_400)
        XCTAssertNil(UTC.parse("2001-02-29T00:00:00Z"))
        let history = Entries.realHistoryNow(), next = Entries.realHistoryNow()
        XCTAssertTrue(Py.less(history, next), "always later than the one before")
        XCTAssertEqual(history.count, 27)
    }
}

/// The update check reads versions as the PC's update_check does, from the list of releases.
final class UpdateCheckTests: XCTestCase {
    func testVersionsCompareAsOnThePc() {
        XCTAssertEqual(UpdateCheck.versionKey("v4.2.0"), [4, 2, 0, 3, 0])
        XCTAssertEqual(UpdateCheck.versionKey("4.2.0-rc.1"), [4, 2, 0, 2, 1])
        XCTAssertNil(UpdateCheck.versionKey("4.2"))
        XCTAssertNil(UpdateCheck.versionKey("latest"))
        XCTAssertTrue(UpdateCheck.isNewer("v0.10.0", "0.9.0"), "10 is more than 9, not less as text")
        XCTAssertTrue(UpdateCheck.isNewer("1.0.0", "1.0.0-rc.2"))
        XCTAssertFalse(UpdateCheck.isNewer("0.9.0", "0.9.0"))
        XCTAssertFalse(UpdateCheck.isNewer("nonsense", "0.9.0"))
    }

    func testTheNewestReleaseIsPickedDraftsLeftOut() throws {
        let answer = """
        [
            {"tag_name": "v0.9.0", "draft": false, "prerelease": true, "html_url": "https://github.com/x/y/releases/tag/v0.9.0"},
            {"tag_name": "v0.11.0", "draft": true, "html_url": "https://github.com/x/y/releases/tag/v0.11.0"},
            {"tag_name": "v0.10.0", "draft": false, "prerelease": true, "html_url": "https://evil.example/v0.10.0"},
            {"tag_name": "not-a-version", "draft": false},
            "garbage"
        ]
        """
        let r = try UpdateCheck.newest(answer)!
        XCTAssertEqual(r.version, "0.10.0")
        XCTAssertEqual(r.page, UpdateCheck.PAGE, "only a github.com page is opened")
        XCTAssertNil(try UpdateCheck.newest("[]"))
        assertThrows(IOError.self) { try UpdateCheck.newest(#"{"message": "rate limited"}"#) }
    }

    func testTheFirstStableReleaseFollowsThePreReleases() throws {
        XCTAssertTrue(UpdateCheck.isNewer("v1.0.0", "0.13.3"), "1 is more than 0.13, by number")
        XCTAssertFalse(UpdateCheck.isNewer("v0.13.3", "1.0.0"))
        XCTAssertFalse(UpdateCheck.isNewer("v0.99.99", "1.0.0"))
        let answer = """
        [
            {"tag_name": "v1.0.0", "draft": false, "prerelease": false, "html_url": "https://github.com/x/y/releases/tag/v1.0.0"},
            {"tag_name": "v0.13.3", "draft": false, "prerelease": true, "html_url": "https://github.com/x/y/releases/tag/v0.13.3"}
        ]
        """
        let r = try UpdateCheck.newest(answer)!
        XCTAssertEqual(r.version, "1.0.0", "the normal release counts like the pre-releases")
        XCTAssertEqual(r.page, "https://github.com/x/y/releases/tag/v1.0.0")
        XCTAssertTrue(UpdateCheck.isNewer(r.version, "0.13.3"))
        XCTAssertFalse(UpdateCheck.isNewer(r.version, "1.0.0"))
    }

    func testItAsksThisAppsOwnReleases() {
        XCTAssertEqual(UpdateCheck.API_URL, "https://api.github.com/repos/usermaneGermane/SecretSpace-iOS/releases?per_page=30")
        XCTAssertTrue(UpdateCheck.PAGE.hasPrefix("https://github.com/usermaneGermane/SecretSpace-iOS/"))
    }
}

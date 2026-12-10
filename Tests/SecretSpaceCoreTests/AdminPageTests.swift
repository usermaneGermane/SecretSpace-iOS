import Foundation
import XCTest
@testable import SecretSpaceCore

/// Settings → Sync server → "Open server admin page" (the PC's 5.1
/// account_sync.admin_page_url and tests/test_admin_page.py): the address is
/// always https on the sync address's host, at /admin, on the port the
/// server's /health names ("admin_port", Server 5.1.6; 443 when missing,
/// left out of the address); 0 = the page is off; no "admin-web" = no link.
final class AdminPageTests: XCTestCase {
    private func health(_ features: [String] = ["vaults", "pq-only", "admin-web"], port: JSON? = nil) -> JSON {
        var pairs: [(String, JSON)] = [("ok", .bool(true)), ("features", .array(features.map { .string($0) }))]
        if let port { pairs.append(("admin_port", port)) }
        return .object(pairs)
    }

    // ------------------------------------------------------------------ the address
    func testTheAdminPageIsHttpsOnTheServersHost() {
        let cases: [(String, String)] = [
            ("https://10.10.10.3:59872", "https://10.10.10.3/admin"),
            ("https://10.10.10.3:59872/", "https://10.10.10.3/admin"),
            ("https://vault.example.org:59872/some/path?x=1", "https://vault.example.org/admin"),
            ("http://192.168.1.5:59872", "https://192.168.1.5/admin"),      // always https
            ("HTTPS://Vault.Example.ORG:59872", "https://vault.example.org/admin"),
            ("  https://host.lan:59872  ", "https://host.lan/admin"),
            ("https://[fd00::5]:59872", "https://[fd00::5]/admin"),
            ("https://[FD00::5]", "https://[fd00::5]/admin"),
            ("https://user:pw@host.lan:59872", "https://host.lan/admin"),   // no login
            ("https://host.lan#frag", "https://host.lan/admin"),
        ]
        for (server, page) in cases { XCTAssertEqual(AdminPage.url(server), page, server) }
    }

    func testAHostWithAPortKeepsThePortTheServerNames() {
        XCTAssertEqual(AdminPage.DEFAULT_PORT, 443)
        XCTAssertEqual(AdminPage.url("https://h:59872", port: 443), "https://h/admin")
        XCTAssertEqual(AdminPage.url("https://h:59872", port: 8443), "https://h:8443/admin")
        XCTAssertEqual(AdminPage.url("https://10.10.10.3:59872", port: 59873), "https://10.10.10.3:59873/admin")
    }

    func testAnIpv6HostIsInBrackets() {
        XCTAssertEqual(AdminPage.url("https://[fd00::5]:59872", port: 8443), "https://[fd00::5]:8443/admin")
        XCTAssertEqual(AdminPage.url("https://[::1]:59872"), "https://[::1]/admin")
        XCTAssertNil(AdminPage.url("https://[fd00::5:59872"), "no closing bracket")
        XCTAssertNil(AdminPage.url("https://[nothex]:59872"))
    }

    func testNoHostNoAddress() {
        for server in ["", "   ", "https://", "nohost", "https://:59872", "host.lan:59872", "https://bad host:1",
                       "https://a\"b:1", "https://h_o:1", "https://h<o>:1"] {
            XCTAssertNil(AdminPage.url(server), server)
        }
    }

    func testABadPortGivesNoAddress() {
        for port in [0, -1, 65536] { XCTAssertNil(AdminPage.url("https://h:59872", port: port), "\(port)") }
    }

    // ------------------------------------------------------------------ what /health says
    func testPort443IsLeftOut() {
        XCTAssertEqual(AdminPage.from(serverUrl: "https://10.10.10.3:59872", health: health(port: .int(443))),
                       .link("https://10.10.10.3/admin"))
    }

    func testAnotherPortIsInTheAddress() {
        XCTAssertEqual(AdminPage.from(serverUrl: "https://10.10.10.3:59872", health: health(port: .int(8443))),
                       .link("https://10.10.10.3:8443/admin"))
        XCTAssertEqual(AdminPage.from(serverUrl: "https://[fd00::5]:59872", health: health(port: .int(8443))),
                       .link("https://[fd00::5]:8443/admin"))
    }

    func testPort0MeansThePageIsOff() {
        XCTAssertEqual(AdminPage.from(serverUrl: "https://10.10.10.3:59872", health: health(port: .int(0))), .off)
        XCTAssertEqual(AdminPage.OFF_TEXT, "The server's admin page is off")
    }

    func testAMissingPortMeans443() {
        XCTAssertEqual(AdminPage.port(health()), 443)
        XCTAssertEqual(AdminPage.from(serverUrl: "https://10.10.10.3:59872", health: health()),
                       .link("https://10.10.10.3/admin"))
    }

    func testABadPortFromTheServerShowsNoLink() {
        for bad: JSON in [.int(-1), .int(65536), .string("443"), .null, .double(443.5)] {
            XCTAssertNil(AdminPage.port(health(port: bad)), "\(bad)")
            XCTAssertEqual(AdminPage.from(serverUrl: "https://h:59872", health: health(port: bad)), .hidden, "\(bad)")
        }
    }

    func testOnlyAServerWithAdminWebGetsTheLink() {
        XCTAssertEqual(AdminPage.FEATURE, "admin-web")
        XCTAssertEqual(AdminPage.from(serverUrl: "https://h:59872", health: health(["vaults", "admin", "pq-only"])),
                       .hidden, "a 5.0 server: only the old admin API")
        XCTAssertEqual(AdminPage.from(serverUrl: "https://h:59872", health: health(["vaults"], port: .int(0))), .hidden)
        XCTAssertEqual(AdminPage.from(serverUrl: "https://h:59872", health: .object([])), .hidden)
        XCTAssertEqual(AdminPage.from(serverUrl: "", health: health()), .hidden, "no host")
    }

    // ------------------------------------------------------------------ what is opened
    func testOnlyAnHttpsLinkIsOpened() {
        XCTAssertEqual(AdminPage.openable("https://10.10.10.3/admin"), "https://10.10.10.3/admin")
        XCTAssertEqual(AdminPage.openable("https://[fd00::5]:8443/admin"), "https://[fd00::5]:8443/admin")
        for refused in ["http://10.10.10.3/admin", "javascript:alert(1)", "file:///etc/passwd", "ftp://h/admin",
                        "https:///admin", "https://h/ad min", "https://h/admin\n", "", "10.10.10.3/admin"] {
            XCTAssertNil(AdminPage.openable(refused), refused)
        }
        // whatever the builder makes is openable
        for (server, port) in [("https://h:1", 443), ("http://h:1", 8443), ("https://[::1]:1", 443)] {
            let link = AdminPage.url(server, port: port)!
            XCTAssertEqual(AdminPage.openable(link), link)
        }
    }
}

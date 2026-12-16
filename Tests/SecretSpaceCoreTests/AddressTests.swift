import Foundation
import XCTest
@testable import SecretSpaceCore

/// An entry's Address (5.1.5, the PC's tests/test_web_address.py): a web
/// address, or an ssh://, sftp:// or rdp:// one, kept for copying, never
/// opened.
final class AddressTests: XCTestCase {
    private let copyOnly = ["ssh://192.168.222.133", "ssh://user@host:2222", "sftp://host/path", "rdp://10.0.0.5",
                            "ssh://[fe80::1]:22", "sftp://me@files.example.com:2022/home/me"]

    private func assertClean(_ typed: String, _ stored: String, _ problem: String = "",
                             file: StaticString = #filePath, line: UInt = #line) {
        let (v, p) = Weblink.clean(typed)
        XCTAssertEqual(v, stored, typed, file: file, line: line)
        XCTAssertEqual(p, problem, typed, file: file, line: line)
    }

    func testSshSftpAndRdpAddressesAreStoredAsTyped() {
        for typed in copyOnly {
            assertClean(typed, typed)
            assertClean("  " + typed + "\t", typed)
            XCTAssertEqual(Weblink.storable(typed), typed)
            XCTAssertTrue(Weblink.copyOnly(typed), typed)
        }
    }

    func testTheSchemeOfACopyOnlyAddressIsLowerCase() {
        assertClean("SSH://192.168.222.133", "ssh://192.168.222.133")
        assertClean("Sftp://Host/Path", "sftp://Host/Path")
        assertClean("RDP://10.0.0.5", "rdp://10.0.0.5")
    }

    func testABareHostOrIpIsStillAWebAddress() {
        assertClean("192.168.222.133", "https://192.168.222.133")
        assertClean("192.168.222.133:22", "https://192.168.222.133:22")
        assertClean("github.com/login", "https://github.com/login")
        XCTAssertFalse(Weblink.copyOnly("https://192.168.222.133"))
    }

    func testOtherSchemesAndHostlessAddressesAreStillRefused() {
        for typed in ["ssh://", "sftp://", "rdp://", "ssh:///nohost", "rdp://:3389", "ssh:192.168.222.133",
                      "sftp:host", "rdp:10.0.0.5x", "ssh://two words", "ssh://host:99999", "telnet://10.0.0.5",
                      "vnc://10.0.0.5", "smb://server/share", "ftp://example.com", "sftps://host", "ssh+git://host",
                      "x-ssh://host", "mailto:root@host", "javascript:alert(1)", "file:///etc/passwd"] {
            XCTAssertFalse(Weblink.clean(typed).1.isEmpty, typed)
            XCTAssertEqual(Weblink.storable(typed), "", typed)
            XCTAssertNil(Weblink.openable(typed), typed)
        }
    }

    func testTheRefusalNamesEverySchemeTheFieldTakes() {
        let problem = Weblink.clean("javascript:alert(1)").1
        for scheme in ["http://", "https://", "ssh://", "sftp://", "rdp://"] { XCTAssertTrue(problem.contains(scheme), scheme) }
        XCTAssertEqual(problem, "only http://, https://, ssh://, sftp:// and rdp:// addresses can be saved.")
        XCTAssertEqual(Weblink.clean("ftp://example.com").1, problem)
        XCTAssertEqual(Weblink.clean("two words.com").1, "an address has no spaces.")
        XCTAssertEqual(Weblink.clean("ssh://").1, "the address has no site or host name in it.")
        // Where the PC's urlsplit raises ValueError (before 5.2.1 the PC did not catch it, so these are not
        // in the lab's list of links): a port that is no number or too big, brackets that are not IPv6.
        for typed in ["ssh:192.168.222.133", "ssh://host:99999", "https://example.com:65536", "https://[nothex]/",
                      "https://a[::1]/", "https://[::1/", "https://[::1]x/"] {
            XCTAssertEqual(Weblink.clean(typed).1, "the address cannot be read.", typed)
        }
        XCTAssertEqual(Weblink.clean("https://example.com:65535").1, "")
    }

    func testACopyOnlyAddressIsNeverOpenable() {
        for address in copyOnly + ["SSH://192.168.222.133", " rdp://10.0.0.5 "] {
            XCTAssertNil(Weblink.openable(address), address)
        }
    }

    func testHttpAndHttpsStillOpen() {
        XCTAssertEqual(Weblink.openable("https://192.168.222.133"), "https://192.168.222.133")
        XCTAssertEqual(Weblink.openable("http://router.local"), "http://router.local")
        XCTAssertEqual(Weblink.openable("localhost:8080"), "https://localhost:8080")
    }

    func testIpAddressesAreReadAsPythonReadsThem() {
        for ip in ["10.10.10.3", "0.0.0.0", "255.255.255.255", "::1", "fe80::1", "2001:db8::8:800:200c:417a",
                   "::ffff:10.0.0.1", "1:2:3:4:5:6:7:8", "[::1]"] { XCTAssertTrue(Ip.isIp(ip), ip) }
        for not in ["10.3", "10.10.10", "256.1.1.1", "01.2.3.4", "bank.example", "1:2:3:4:5:6:7:8:9", "1::2::3",
                    ":::", "12345::", "", "10.10.10.3."] { XCTAssertFalse(Ip.isIp(not), not) }
    }
}

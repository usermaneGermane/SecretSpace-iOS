import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// Import and export: what the phone reads from an export, and writes, is what the PC's own code does.
final class ImportTests: XCTestCase {
    /// Exports as browsers and password managers write them, and the awkward cases.
    private let corpus: [(String, String)] = [
        ("chrome.csv", "name,url,username,password,note\r\n" +
            "GitHub,https://github.com/login,alice,\"p,w1\",\"two\nlines\"\r\n" +
            "mail.example.com,https://mail.example.com/,alice@mail,m41l,\r\n"),
        ("bitwarden.csv", "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
            ",,login,Bank,,PIN: 1234,0,https://bank.example,bob,b4nk,JBSWY3DPEHPK3PXP\n" +
            "Work,1,login,Wiki,a note,,0,wiki.example,bob,w1k1,\n"),
        ("lastpass.csv", "url,username,password,totp,extra,name,grouping,fav\n" +
            "https://shop.example/account,carol,sh0p,,Card ending 4242,Shop,Shopping,0\n" +
            "http://sn,,,,,Secure note,Notes,0\n"),
        ("keepass.csv", "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n" +
            "\"Router\",\"admin\",\"r0uter\",\"http://192.168.1.1\",\"\"\n" +
            "\"\u{dc}n\u{ef}c\u{f6}d\u{e9}\",\"\u{fc}ser\",\"p\u{e4}ss\",\"\",\"\u{e7}\"\n"),
        ("firefox.csv", "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\"\n" +
            "\"https://www.example.org\",\"dave\",\"d4ve\",,\"https://www.example.org\",\"{abc}\",\"1700000000000\"\n"),
        ("semicolon.csv", "name;url;username;password\nForum;forum.example;eve;f0rum\nPlain;;;\n"),
        ("tabs.csv", "name\turl\tusername\tpassword\nTabbed\thttps://tab.example\tfred\tt4b\n"),
        ("headerless.csv", "example.com,alice,pw1\ngithub.com,bob,pw2\n\n"),
        ("bom.csv", "\u{FEFF}name,username,password\r\nWith BOM,gina,b0m\r\n"),
        ("blank.csv", "\n\n"),
        ("one-known.csv", "Mail,alice,password\nShop,bob,s3cret\n"),
        ("own.json", #"{"accounts": [{"site": "Own", "username": "hal", "password": "0wn", "notes": "n", "totp": "", "url": "own.example"}]}"#),
        ("list.json", #"[{"title": "Listed", "login": "ivy", "pass": "l1st", "custom_fields": "x", "card_number": ""}, 7]"#),
        ("single.json", #"{"Name": "Single", "Email": "jo@x", "Password": 1234, "OTP": null}"#),
    ]
    private let links = ["", "  github.com/login ", "localhost:8080", "10.0.0.1:443/x", "javascript:alert(1)",
                         "mailto:x@y", "http://", "https://[::1]:443/x", "ftp://a.example", "a b", "1http://x.example",
                         "HTTPS://Example.COM/", "https://user@host.example:8443/p?q#f", "https://:80",
                         String(repeating: "x", count: 2049),
                         // 5.1.5: ssh://, sftp:// and rdp:// are kept, every other scheme still refused.
                         "ssh://192.168.222.133", " SSH://user@host:2222 ", "sftp://me@files.example.com:2022/home/me",
                         "rdp://10.0.0.5", "ssh://[fe80::1]:22", "ssh://", "rdp://:3389", "ssh:192.168.222.133",
                         "sftp:host", "rdp:10.0.0.5x", "ssh://host:99999", "telnet://10.0.0.5", "vnc://10.0.0.5",
                         "sftps://host", "ssh+git://host", "https://[nothex]/", "https://a[::1]/", "https://[::1/",
                         "https://example.com:65535", "https://example.com:65536"]

    private func asLists(_ r: Importers.Result) -> PyList { PyList(r.rows.map { PyList($0.fields) as Any? }) }

    func testWebAddressesAsOnThePc() {
        XCTAssertTrue(Weblink.clean("github.com/login") == ("https://github.com/login", ""))
        XCTAssertEqual(Weblink.clean("javascript:alert(1)").1,
                       "only http://, https://, ssh://, sftp:// and rdp:// addresses can be saved.")
        XCTAssertNil(Weblink.openable("file:///etc/passwd"))
        XCTAssertEqual(Weblink.openable("localhost:8080"), "https://localhost:8080")
    }

    func testCsvAsPythonReadsAndWritesIt() {
        XCTAssertEqual(Csv.read("a,\"b,c\",\"d\"\"e\",\"f\ng\"\r\n,x", Csv.Dialect(",")), [["a", "b,c", "d\"e", "f\ng"], ["", "x"]])
        var out = ""
        Csv.writeRow(["plain", "with,comma", "with\"quote", "two\nlines", ""], &out)
        XCTAssertEqual(out, "plain,\"with,comma\",\"with\"\"quote\",\"two\nlines\",\r\n")
        XCTAssertEqual(Csv.sniff("a;b;c\n1;2;3\n").delimiter, ";")
        XCTAssertEqual(Csv.sniff("a\tb\n1\t2\n").delimiter, "\t")
    }

    // ------------------------------------------------------------------ with the lab server
    func testEveryExportReadsAsOnThePc() throws {
        try Lab.need()
        let reply = Lab.pc("imports", Obj([("files", Obj(corpus.map { ($0.0, $0.1 as Any?) })),
                                           ("links", PyList(links))]))
        let onPc = reply["files"] as! Obj
        for (name, text) in corpus {
            let mine = try Importers.parse(name, text)
            let theirs = onPc[name] as! Obj
            assertPy(asLists(mine), theirs["rows"], name)
            assertPy(PyList(mine.dropped), theirs["dropped"], name)
            assertPy(PyList(Importers.importedFields(mine.rows)), theirs["fields"], name)
        }
        assertPy(PyList(links.map { let (v, p) = Weblink.clean($0); return PyList([v, p]) as Any? }), reply["links"])
    }

    func testAnExportIsTheSameFileAsThePcs() throws {
        try Lab.need()
        let data = Entries.emptyVault()
        Entries.addAccount(data, "Mail", "me", "p,w\"1", notes: "two\nlines", url: "https://mail.example")
        Entries.addAccount(data, "\u{dc}n\u{ef}c\u{f6}d\u{e9} \u{1F511}", "\u{fc}ser", "p\u{e4}ss", totp: "JBSWY3DPEHPK3PXP")
        let old = Entries.addAccount(data, "Old", "me", "0ld")
        Entries.archiveAccount(data, old["id"] as! String)
        Entries.addAccount(data, "", "", "")
        Entries.addAccount(data, "Control", "del\u{7f}char", "tab\there\u{1}")
        let reply = Lab.pc("export", ["data": data])
        let (csv, rows) = try Importers.exportCsv(data)
        let (json, count) = try Importers.exportJson(data)
        XCTAssertEqual(csv, reply["csv"] as? String)
        XCTAssertEqual(rows, reply["csv_rows"] as? Int)
        XCTAssertEqual(json, reply["json"] as? String)
        XCTAssertEqual(count, reply["json_rows"] as? Int)
        XCTAssertTrue(!csv.contains("\"Old\"") && json.contains("\"Old\""), "the CSV leaves the archive out; the JSON keeps it")
    }

    func testImportingAddsWhatIsNewOnce() throws {
        let open = try localAccount().1
        let p = open.account.personalId
        try open.add(p, "GitHub", "alice", "p,w1")
        // A quote inside a password, as Chrome writes it: doubled. (The PC's csv.Sniffer may decide the
        // file has no doubled quotes and read `"a""b"` as `a"b"`; the phone reads it as the format says.)
        let parsed = try Importers.parse("chrome.csv", corpus[0].1 + "GitHub,,alice,\"p,w1\",\r\n" +
                                         "Quote,,q,\"a\"\"b\",\r\njavascript,javascript:alert(1),x,y,\r\n" +
                                         "Server,SSH://192.168.222.133,root,s5h,\r\nFiles,ftp://files.example,f,tp,\r\n")
        let plan = open.planImport(p, parsed)
        XCTAssertEqual(plan.duplicates, 2, "the one already here, and the one twice in the file")
        XCTAssertEqual(plan.rows.map { $0.site }, ["mail.example.com", "Quote", "javascript", "Server", "Files"])
        XCTAssertEqual(try open.importRows(p, plan.rows), 5)
        var byName: [String: Obj] = [:]
        for e in Entries.accountsOf(open.data[p]!) { byName[Py.text(e, "site")] = e }
        XCTAssertEqual(byName["mail.example.com"]!["url"] as? String, "https://mail.example.com/")
        XCTAssertEqual(byName["Quote"]!["password"] as? String, "a\"b")
        XCTAssertEqual(Py.text(byName["javascript"]!, "url"), "", "a non-web address is not kept as a link")
        XCTAssertEqual(Py.text(byName["Server"]!, "url"), "ssh://192.168.222.133", "an ssh address is kept, as on the PC")
        XCTAssertEqual(Py.text(byName["Files"]!, "url"), "", "an ftp address is still dropped")
        XCTAssertEqual(open.planImport(p, parsed).rows.count, 0)
        XCTAssertEqual(Changelog.linesOf(open.data[p]).last!["action"] as? String, "added")
    }
}

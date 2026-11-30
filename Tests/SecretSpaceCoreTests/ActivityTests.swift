import Foundation
import XCTest
@testable import SecretSpaceCore

/// The Activity and Server log screens: every line the phone shows is the
/// sentence the PC's own code writes for it (changelog.describe and
/// sharing_ui.describe_server_line, through the lab server).
final class ActivityTests: XCTestCase {
    func testSentencesAsOnThePc() {
        XCTAssertEqual(Changelog.describe(["action": "added", "title": "Mail"]), "added \u{201C}Mail\u{201D}")
        XCTAssertEqual(Changelog.describe(Obj([("action", "edited"), ("title", "Mail"), ("fields", PyList(["username", "password"]))])),
                       "changed the username and password of \u{201C}Mail\u{201D}")
        XCTAssertEqual(Changelog.describe(Obj([("action", "edited"), ("title", ""),
                                               ("fields", PyList(["site", "totp", "nonsense", "url"]))])),
                       "changed the name, 2FA and web address of \u{201C}an entry\u{201D}")
        XCTAssertEqual(Changelog.describe(["action": "edited", "title": "X"]), "changed the details of \u{201C}X\u{201D}")
        XCTAssertEqual(Changelog.describe(["action": "imported"]), "added 0 entries at once (an import)")
        XCTAssertEqual(Changelog.describe(["action": "danced"]), "changed something")
        XCTAssertEqual(Changelog.describeServerLine(Obj([("event", "member_role"), ("member", "bob"), ("role", "owner")])),
                       "made bob an owner")
        XCTAssertEqual(Changelog.describeServerLine(["event": "member_added"]), "added ? as member")
        XCTAssertEqual(Changelog.describeServerLine(Obj()), "did something")
    }

    func testTheLogsReadAsOnThePc() throws {
        try Lab.need()
        let open = try Lab.signIn("dave", tag: "dave-activity")

        // every kind of change, made on the phone
        let book = try open.createVault("Logbook")
        let mail = try open.add(book, "Mail", "me", "m-1")["id"] as! String
        let shop = try open.add(book, "Shop", "me", "s-1")["id"] as! String
        try open.edit(book, mail, ["username": "me2", "password": "m-2", "url": "https://mail.example"])
        try open.archive(book, shop)
        try open.restore(book, shop)
        let rid = Py.text((open.find(book, mail)!["history"] as! PyList).objs.first!, "rid")
        try open.revert(book, mail, rid)
        try open.clearHistory(book, mail)
        try open.move(book, shop, open.account.personalId)
        let gone = try open.add(book, "Old", "me", "o")["id"] as! String
        try open.archive(book, gone)
        try open.purge(book, gone)

        let rows = try open.activity(book)
        XCTAssertTrue(rows.allSatisfy { $0.by == "dave" && $0.state == Changelog.OK }, "\(rows.map { $0.state })")
        let lines = Changelog.linesOf(open.data[book]).reversed().map { $0 as Any? }
        let onPc = (Lab.pc("describe", Obj([("lines", PyList(Array(lines)))]))["lines"] as! PyList).items.map { $0 as? String }
        XCTAssertEqual(rows.map { $0.what }, onPc)
        XCTAssertGreaterThanOrEqual(rows.count, 10, "\(rows.count) lines")

        // the server's log, after sharing, a role, and a removal with a new key
        try Lab.sync(open)
        try open.share(book, try open.lookUp("bob"), AccountStore.ROLE_EDITOR)
        try open.setRole(book, "bob", AccountStore.ROLE_READER)
        try open.changeKey(book, remove: ["bob"])
        let raw = try AccountSync.sharing(open.account) { try $0.vaultLog(book) }.map { Py.native($0) as! Obj }
        let events = raw.map { Py.text($0, "event") }
        for e in ["vault_created", "upload", "member_added", "member_role", "key_changed"] {
            XCTAssertTrue(events.contains(e), "\(e) in \(events)")
        }
        let synthetic: [Obj] = [["event": "member_added"], Obj([("event", "key_changed"), ("removed", PyList(["x", "y"]))]),
                                ["event": "upload"], ["event": "brand_new"], Obj()]
        let all = raw + synthetic
        let pcServer = (Lab.pc("describe", Obj([("server_lines", PyList(all.map { $0 as Any? }))]))["server_lines"] as! PyList)
            .items.map { $0 as? String }
        XCTAssertEqual(all.map { Changelog.describeServerLine($0) }, pcServer)
        let shown = try open.serverLog(book)
        XCTAssertEqual(shown.count, raw.count)
        XCTAssertTrue(shown.first!.1.hasPrefix("dave changed the vault's key and removed bob"), shown.first!.1)
        XCTAssertTrue(shown.allSatisfy { $0.1.contains("   \u{00B7}   from ") }, "the address each request came from")
    }
}

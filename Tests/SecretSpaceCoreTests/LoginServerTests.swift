import Foundation
import XCTest
@testable import SecretSpaceCore

private typealias ac = AccountCrypto

/// 6.0 against the real server (tools/lab_server.py): a login is good for one
/// server only, a server that says it forgot a login is put to the user, and
/// an account of 5.x moves by itself -- on a store a real 5.4 server wrote.
/// The PC's tests/test_login_signature.py, on the phone.
final class LoginServerTests: XCTestCase {
    private var url: String { Lab.url }
    private var ca: String { Lab.ca }
    private var relay: String { Lab.s("relay_url") }
    private var relayCa: String { Lab.s("relay_ca_file") }

    override func setUpWithError() throws { try Lab.need() }

    private func record(_ who: String, five: Bool = false) -> Obj { Lab.pc("login_record", ["who": who, "five": five])["record"] as! Obj }
    private func forget(_ who: String, five: Bool = false, field: String = "login_public") {
        Lab.pc("forget_login", ["who": who, "five": five, "field": field])
    }
    private func sessions() -> Int { (Lab.pc("sessions")["sessions"] as! PyList).count }
    private func shown(_ file: String) throws -> String {
        ac.sha256(try XCTUnwrap(PinnedTrust.pemCertificates(try URL(fileURLWithPath: file).readString())?.first)).hex
    }
    private func fresh() -> AccountStore { AccountStore(tempDir("phone"), secrets: cheap) }

    private func sync(_ open: OpenAccount, _ server: AccountServer? = nil, again: Bool = false,
                      file: StaticString = #filePath, line: UInt = #line) throws {
        let report = try open.sync(server: server, registerAgain: again) { _, r in
            XCTFail("no conflicts expected: \(r.conflicts)", file: file, line: line)
            return nil
        }
        XCTAssertTrue(report.failed.isEmpty, "\(report.failed)", file: file, line: line)
    }
    private func names(_ open: OpenAccount) -> Set<String> { Set(sites(open.entries(open.account.personalId))) }
    private func opened(_ account: Account) -> OpenAccount {
        let open = OpenAccount(account)
        open.load()
        return open
    }

    /// The server as it is; what goes out is kept as "METHOD path", with the signed bodies as they were made.
    private final class Spy: AccountServer {
        var sent: [String] = []
        var bodies: [String: JSON] = [:]
        var nonce: (String) -> String = { $0 }
        var beforePut: () throws -> Void = {}
        var hideFeature = false, alwaysEnrol = false
        init(_ url: String = Lab.url, _ ca: String = Lab.ca) throws { try super.init(url, caFile: ca) }

        override func challenge() throws -> String { nonce(try super.challenge()) }
        override func putLoginKey(_ username: String, _ keyset: Keyset, _ loginSeed: Data) throws {
            let first = beforePut
            beforePut = {}
            try first()
            try super.putLoginKey(username, keyset, loginSeed)
        }
        override func request(_ method: String, _ path: String, _ body: JSON? = nil, headers: [String: String] = [:],
                              signed: SignedBody? = nil) throws -> JSON {
            sent.append("\(method) \(path)")
            let reply = try super.request(method, path, body, headers: headers, signed: signed.map { make in
                { certificate in
                    let made = try make(certificate)
                    self.bodies[path] = made
                    return made
                }
            })
            if hideFeature && path == "/health" { return try JSON.parse(reply.dumps().replacingOccurrences(of: "login-sig", with: "x")) }
            return alwaysEnrol && path == "/v2/login" ? reply.with(("enrol", .bool(true))) : reply
        }
        func count(_ call: String) -> Int { sent.filter { $0 == call }.count }
    }

    private struct Phone {
        let store: AccountStore, password: String, kit: String, open: OpenAccount
        var account: Account { open.account }
    }

    /// An account made on a PC, signed in on a phone of its own.
    private func phone(_ who: String) throws -> Phone {
        let made = Lab.pc("new_account", ["who": who])
        let store = fresh(), password = made["password"] as! String, kit = made["secret_key_text"] as! String
        return Phone(store: store, password: password, kit: kit,
                     open: opened(try AccountSync.signIn(store, url, ca, who, password, kit).account))
    }

    private func newPhrase(_ p: Phone) throws -> String {
        let new = Recovery.NewPhrase(p.account)
        try new.save()
        return new.recoveryPhrase
    }

    private func said(_ e: SyncError?, _ what: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(e?.message.contains(what) == true, e?.message ?? "nothing", file: file, line: line)
    }

    // ================================================================== the honest way
    func testALoginNamesTheServersCertificateAndTheSeedStaysHere() throws {
        let p = try phone("ls1")
        let spy = try Spy()
        try sync(p.open, spy)
        let body = try XCTUnwrap(spy.bodies["/v2/login"])
        XCTAssertEqual(body.text("certificate"), try shown(ca))
        XCTAssertEqual(body.text("origin"), url)
        XCTAssertEqual(Set(body.objectValue!.map(\.0)), ["username", "login_key", "nonce", "certificate", "origin", "signature"])
        XCTAssertEqual(record("ls1")["login_public"] as? String, try ac.loginPublicOf(p.account.loginSeed!))
        XCTAssertTrue(p.account.loginKnown(url))
        XCTAssertTrue(try p.store.unlock("ls1", p.password).loginKnown(url))
        XCTAssertEqual(spy.count("PUT /v2/me/login-key"), 0)
        for secret in [ac.b64(p.account.loginSeed!), p.account.keyset["ed25519_seed"]!] {
            XCTAssertFalse(spy.bodies.values.contains { $0.dumps().contains(secret) })
            let files = FileManager.default.enumerator(at: p.store.home, includingPropertiesForKeys: nil)!
            for case let f as URL in files {
                guard let raw = try? Data(contentsOf: f) else { continue }
                XCTAssertNil(raw.range(of: Data(secret.utf8)), f.lastPathComponent)
            }
        }
    }

    func testHalfOfALoginIsNotEnough() throws {
        let a = try phone("ls2").account
        for (key, seed) in [(a.loginKey!, ac.randomBytes(32)), (ac.randomBytes(32), a.loginSeed!)] {
            assertThrows(LoginFailed.self) { try AccountServer(url, caFile: ca).login("ls2", key, seed) }
        }
    }

    func testANumberThatWasRefusedIsReplacedOnceAndASecondRefusalIsTheAnswer() throws {
        let p = try phone("ls3")
        let made = ac.b64(Data(count: 56))
        let once = try Spy()
        once.nonce = { once.count("POST /v2/login") == 0 ? made : $0 }
        try AccountSync.loggedIn(p.account, once).logout()
        XCTAssertEqual(once.count("POST /v2/login"), 2)
        let always = try Spy()
        always.nonce = { _ in made }
        said(assertThrows(SignAgain.self) { try AccountSync.loggedIn(p.account, always) }, "one-time number")
        XCTAssertEqual(always.count("POST /v2/login"), 2)
        // a number is good once
        var first = ""
        let good = try Spy()
        good.nonce = { first = $0; return $0 }
        try AccountSync.loggedIn(p.account, good).logout()
        let used = try Spy()
        used.nonce = { used.count("POST /v2/login") == 0 ? first : $0 }
        try AccountSync.loggedIn(p.account, used).logout()
        XCTAssertEqual(used.count("POST /v2/login"), 2)
    }

    func testANewPasswordIsSignedAndTheOldLoginIsOver() throws {
        let p = try phone("ls4")
        let key = p.account.loginKey!, seed = p.account.loginSeed!
        let before = record("ls4")["login_public"] as? String
        try AccountSync.changePassword(p.account, "another")
        XCTAssertEqual(record("ls4")["login_public"] as? String, try ac.loginPublicOf(p.account.loginSeed!))
        XCTAssertNotEqual(record("ls4")["login_public"] as? String, before)
        try sync(p.open)
        try sync(opened(try p.store.unlock("ls4", "another")))
        assertThrows(LoginFailed.self) { try AccountServer(url, caFile: ca).login("ls4", key, seed) }
        // the PC of this account signs in with the new one
        XCTAssertEqual(Lab.pc("pc_sign_in", ["who": "ls4", "password": "another", "secret_key_text": p.kit,
                                             "phrase": try newPhrase(p)])["phrase_opens_it"] as? Bool, true)
    }

    func testAServerWithoutTheFeatureIsTooOldAndGetsNothing() throws {
        let p = try phone("ls5")
        let old = try Spy()
        old.hideFeature = true
        said(assertThrows(SyncError.self) { try AccountSync.loggedIn(p.account, old) }, "needs SecretSpace Server 6.0.0 or newer")
        XCTAssertEqual(old.sent, ["GET /health"])
    }

    // ================================================================== a dishonest server that passes on what it gets
    private func passed() -> [[Any?]] { (Lab.pc("relay_passed")["passed"] as! PyList).map { ($0 as! PyList).items } }
    private func passed(_ path: String) -> [(body: Obj?, status: Int)] {
        passed().filter { $0[1] as? String == path }.map { ($0[2] as? Obj, Int(Py.str($0[3]))!) }
    }

    /// The relay got what it was sent, and the real server let it in nowhere and changed nothing.
    private func gotNothing(_ who: String, _ before: Obj, _ path: String, file: StaticString = #filePath, line: UInt = #line) {
        assertPy(record(who), before, file: file, line: line)
        let tries = passed(path)
        XCTAssertFalse(tries.isEmpty, "nothing reached the relay", file: file, line: line)
        XCTAssertTrue(tries.allSatisfy { [401, 421].contains($0.status) }, "\(path): \(tries.map(\.status))", file: file, line: line)
        XCTAssertFalse(passed("/v2/me").contains { $0.status == 200 }, file: file, line: line)
    }

    func testWhatADishonestServerIsSentOpensNothingAtTheRealOne() throws {
        let p = try phone("ls6")
        let phrase = try newPhrase(p)
        for putRight in [false, true] {
            Lab.pc("relay_start", ["put_right": putRight])
            let before = record("ls6")
            Lab.pc("end_sessions")
            // connecting to it, a sync and a new password with it as the server
            assertThrows(SyncError.self) { try AccountSync.connect(p.account, relay, relayCa, "") }
            XCTAssertEqual(p.account.server?.text("url"), url)
            try p.account.setServer(relay, caFile: relayCa)
            assertThrows(SyncError.self) { try sync(p.open) }
            assertThrows(SyncError.self) { try AccountSync.changePassword(p.account, "another") }
            XCTAssertTrue(p.account.checkPassword(p.password), "the password here stays")
            // a new phone
            let other = fresh()
            assertThrows(SyncError.self) { try AccountSync.signIn(other, relay, relayCa, "ls6", p.password, p.kit) }
            gotNothing("ls6", before, "/v2/login")
            // it did get the Login Key: alone that is worth nothing
            let mine = passed("/v2/login").compactMap(\.body).first { $0["login_key"] as? String == ac.b64(p.account.loginKey!) }
            XCTAssertEqual(mine?["certificate"] as? String, try shown(putRight ? ca : relayCa))
            // a recovery
            let found = try Recovery.openWithPhrase(other, "ls6", phrase, url: relay, caFile: relayCa)
            assertThrows(SyncError.self) { try Recovery.prepare(found, "another", passes: 1, memoryKib: 64, lanes: 1).save(other) }
            gotNothing("ls6", before, "/v2/recovery")
            XCTAssertEqual(sessions(), 0)
            XCTAssertFalse(other.accountExists("ls6"))
            try p.account.setServer(url, caFile: ca)
        }
        try sync(p.open)
    }

    /// Before its first login with 6.0 the real server has no signature to ask
    /// for: a relay gets a session that may do next to nothing, and the phone's
    /// signature for the relay's own certificate does not move the account.
    func testAnAccountOf5xGivesARelayASessionThatCanDoNothing() throws {
        let p = try phone("ls7")
        forget("ls7")
        let before = record("ls7")
        Lab.pc("end_sessions")
        for putRight in [false, true] {
            Lab.pc("relay_start", ["put_right": putRight])
            try p.account.setServer(relay, caFile: relayCa)
            XCTAssertFalse(p.account.loginKnown(relay))
            assertThrows(SyncError.self) { try sync(p.open) }
            assertPy(record("ls7"), before)
            let done = Set(passed().filter { Py.str($0[3]) == "200" }.map { "\(Py.str($0[0])) \(Py.str($0[1]))" })
            XCTAssertTrue(done.isSubset(of: ["GET /health", "GET /v2/challenge", "POST /v2/login", "POST /v2/logout"]), "\(done)")
            XCTAssertFalse(passed("/v2/me/login-key").isEmpty)
            XCTAssertEqual(sessions(), 0, "and it is ended")
        }
    }

    // ================================================================== a server that says it never saw this login
    func testAServerThatWantsTheLoginAgainIsRefusedUntilTheUserSaysSo() throws {
        let p = try phone("ls8")
        forget("ls8")
        Lab.pc("end_sessions")
        let spy = try Spy()
        assertThrows(LoginForgotten.self) { try sync(p.open, spy) }
        XCTAssertEqual(spy.sent, ["GET /health", "GET /v2/challenge", "POST /v2/login", "POST /v2/logout"])
        XCTAssertEqual(sessions(), 0)
        // the same after a new start, at the check after an unlock and at a new password
        let again = opened(try p.store.unlock("ls8", p.password))
        assertThrows(LoginForgotten.self) { try sync(again) }
        assertThrows(LoginForgotten.self) { try again.checkMembership() }
        assertThrows(LoginForgotten.self) { try AccountSync.changePassword(again.account, "another") }
        XCTAssertTrue(again.account.checkPassword(p.password))
        XCTAssertFalse(record("ls8").contains("login_public"))
        // the user: a backup was put back
        try sync(again, again: true)
        XCTAssertEqual(record("ls8")["login_public"] as? String, try ac.loginPublicOf(p.account.loginSeed!))
        try sync(p.open)
    }

    func testAYesCountsForOneLogin() throws {
        let p = try phone("ls9")
        forget("ls9")
        let session = try AccountSync.loggedIn(p.account, registerAgain: true)
        XCTAssertTrue(record("ls9").contains("login_public"))
        forget("ls9")
        Lab.pc("end_sessions")
        assertThrows(LoginForgotten.self) { try session.me() }     // half-way through that sync: logged in again by itself
        XCTAssertFalse(record("ls9").contains("login_public"))
    }

    func testConnectingOrSigningInAgainIsNoWayRound() throws {
        let p = try phone("ls10")
        try p.account.setServer(nil)                               // Settings -> this phone only
        forget("ls10")
        for address in [url, url + "/"] {
            assertThrows(LoginForgotten.self) { try AccountSync.connect(p.account, address, ca, Lab.s("sign_up_code")) }
        }
        XCTAssertNil(p.account.server)
        assertThrows(LoginForgotten.self) { try AccountSync.signIn(p.store, url, ca, "ls10", p.password) }
        XCTAssertFalse(record("ls10").contains("login_public"))
        XCTAssertEqual(try AccountSync.connect(p.account, url, ca, "", registerAgain: true), "joined")
        XCTAssertTrue(record("ls10").contains("login_public"))
        forget("ls10")
        let signed = try AccountSync.signIn(p.store, url, ca, "ls10", p.password, registerAgain: true)
        XCTAssertTrue(record("ls10").contains("login_public"))
        XCTAssertTrue(signed.account.loginKnown(url))
    }

    /// A server that says "enrol" to every login is not believed right after it was given the account.
    func testAServerThatAlwaysAsksIsNotBelieved() throws {
        let p = try phone("ls11")
        let liar = try Spy()
        liar.alwaysEnrol = true
        assertThrows(LoginForgotten.self) { try AccountSync.loggedIn(p.account, liar) }
        XCTAssertEqual(liar.token, "")
        XCTAssertEqual(liar.count("PUT /v2/me/login-key"), 0)
    }

    /// AutoFill writes no account file, so it could not remember the server: it leaves the hand-in to the app.
    func testAutoFillNeverHandsTheLoginIn() throws {
        let p = try phone("ls12")
        forget("ls12")
        Lab.pc("end_sessions")
        let reader = AccountStore(p.store.home, secrets: cheap, readOnly: true)
        let account = try reader.unlock("ls12", p.password)
        let spy = try Spy()
        said(assertThrows(SyncError.self) { try AccountSync.loggedIn(account, spy) }, "Open SecretSpace and sync once")
        XCTAssertEqual(spy.count("PUT /v2/me/login-key"), 0)
        XCTAssertEqual(sessions(), 0)
        XCTAssertFalse(record("ls12").contains("login_public"))
        // once the app did it, AutoFill logs in as before
        try sync(p.open, again: true)
        try AccountSync.loggedIn(account).logout()
    }

    // ================================================================== from 5.x
    private struct Five { let url: String, password: String, kit: String, phrase: String, homes: Obj }

    /// fay on a store a real 5.4 server wrote, on two devices; the server is 6.0 now.
    private func five(updated: Bool = true) -> Five {
        let made = Lab.pc("five_start")
        if updated {
            Lab.pc("five_update")
            XCTAssertFalse(record("fay", five: true).contains("login_public"))
        }
        return Five(url: made["url"] as! String, password: made["password"] as! String, kit: made["secret_key_text"] as! String,
                    phrase: made["phrase"] as! String, homes: made["homes"] as! Obj)
    }

    /// One of the two devices 5.4 left (a PC's folder, which a phone reads as its own with the kit).
    private func device(_ five: Five, _ name: String) throws -> OpenAccount {
        let store = AccountStore(URL(fileURLWithPath: five.homes[name] as! String), secrets: cheap)
        return opened(try store.unlock("fay", five.password, secretKeyText: five.kit))
    }

    private func assertMoved(_ open: OpenAccount, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertEqual(record("fay", five: true)["login_public"] as? String, try ac.loginPublicOf(open.account.loginSeed!),
                       file: file, line: line)
    }

    func testAnAccountMovesByItselfAtItsFirstSyncAndTheSecondDeviceGoesOn() throws {
        let five = five()
        let a = try device(five, "a")
        _ = try a.add(a.account.personalId, "New", "me", "n3w")
        let spy = try Spy(five.url, "")
        try sync(a, spy)
        try assertMoved(a)
        XCTAssertEqual(spy.count("PUT /v2/me/login-key"), 1)
        XCTAssertEqual(spy.bodies["/v2/me/login-key"]?.text("certificate"), "-")
        XCTAssertEqual(spy.bodies["/v2/me/login-key"]?.text("signing_key"), try a.account.signingKey)
        XCTAssertTrue(a.account.loginKnown(five.url))
        let b = try device(five, "b"), second = try Spy(five.url, "")
        try sync(b, second)
        XCTAssertEqual(second.count("PUT /v2/me/login-key"), 0)
        XCTAssertEqual(names(b), ["Mail", "New"])
        XCTAssertTrue(b.account.loginKnown(five.url))
    }

    func testItMovesAtTheCheckAfterAnUnlockToo() throws {
        let a = try device(five(), "a")
        XCTAssertEqual(try a.checkMembership(), [])
        try assertMoved(a)
    }

    func testAnAccountWhoseSigningKeyTheServerNeverGot() throws {
        let a = try device(five(), "a")
        forget("fay", five: true, field: "signing_key")
        try sync(a)
        XCTAssertEqual(record("fay", five: true)["signing_key"] as? String, try a.account.signingKey)
        try assertMoved(a)
    }

    func testTwoDevicesAtTheSameMoment() throws {
        let five = five()
        let a = try device(five, "a"), b = try device(five, "b"), spy = try Spy(five.url, "")
        spy.beforePut = { try self.sync(b) }
        try sync(a, spy)                                           // the same password: the same key, both go on
        try assertMoved(a)
        try assertMoved(b)
    }

    func testThePasswordWasChangedBetweenTheTwo() throws {
        let five = five()
        let a = try device(five, "a"), b = try device(five, "b"), spy = try Spy(five.url, "")
        spy.beforePut = { try AccountSync.changePassword(b.account, "another") }
        said(assertThrows(LoginFailed.self) { try sync(a, spy) }, "changed on another device")   // a must not put the old one back
        try assertMoved(b)
    }

    func testA409LeadsToOneMoreLoginAndNoFurther() throws {
        let five = five()
        let spy = try Spy(five.url, "")
        spy.beforePut = { throw Conflict409("Log in again.") }
        let a = try device(five, "a")
        assertThrows(Conflict409.self) { try AccountSync.loggedIn(a.account, spy) }
        XCTAssertEqual(spy.count("POST /v2/login"), 2)
        XCTAssertEqual(spy.count("POST /v2/logout"), 2)
        XCTAssertFalse(a.account.loginKnown(five.url))
    }

    func testAPasswordChangedOnOneDeviceAsItsFirstLogin() throws {
        for syncedFirst in [true, false] {
            let five = five()
            if syncedFirst { try sync(try device(five, "b")) }
            let a = try device(five, "a")
            try AccountSync.changePassword(a.account, "another")
            try assertMoved(a)
            try sync(a)
            let b = try device(five, "b")
            said(assertThrows(LoginFailed.self) { try sync(b) }, "changed on another device")
            let again = opened(try AccountSync.signIn(b.account.store, five.url, "", "fay", "another", five.kit).account)
            try sync(again)
            XCTAssertEqual(names(again), ["Mail"])
        }
    }

    /// Before any device moved the account, the new one does: it opens the keyset from the cut reply first.
    func testANewPhone() throws {
        for aFirst in [true, false] {
            let five = five()
            if aFirst { try sync(try device(five, "a")) }
            let store = fresh()
            let signed = try AccountSync.signIn(store, five.url, "", "fay", five.password, five.kit)
            XCTAssertEqual(sites(Entries.accountsOf(signed.personal!)), ["Mail"])
            XCTAssertEqual(signed.changes.added, ["Home"])
            let open = opened(signed.account)
            try assertMoved(open)
            XCTAssertTrue(try store.unlock("fay", five.password).loginKnown(five.url))
            XCTAssertFalse(try signed.account.sealedFiles()["recovery"]!.isEmpty, "the whole of the account came, not the cut reply")
            try sync(open)
            try sync(try device(five, "a"))
        }
    }

    func testARecovery() throws {
        for aFirst in [true, false] {
            for here in [true, false] {
                let five = five()
                if aFirst { try sync(try device(five, "a")) }
                let store = here ? try device(five, "a").account.store : fresh()
                let found = try Recovery.openWithPhrase(store, "fay", five.phrase, url: here ? "" : five.url)
                let account = try Recovery.prepare(found, "another", passes: 1, memoryKib: 64, lanes: 1).save(store)
                XCTAssertEqual(sites(Entries.accountsOf(try account.loadVault())), ["Mail"])
                let open = opened(try store.unlock("fay", "another"))
                try assertMoved(open)
                XCTAssertTrue(open.account.loginKnown(five.url))
                try sync(open)
                let b = try device(five, "b")
                assertThrows(LoginFailed.self) { try sync(b) }
            }
        }
    }

    /// A server of 5.x saw the Login Key. Without the account's keys it is no way in, before the account moved or after.
    func testSomeoneWithTheLoginKeyAloneCannotMoveIt() throws {
        let five = five()
        let a = try device(five, "a")
        let thief = try AccountServer(five.url), seed = ac.randomBytes(32)
        XCTAssertTrue(try thief.login("fay", a.account.loginKey!, seed))
        assertThrows(SyncError.self) { try thief.getVault(a.account.personalId) }
        assertThrows(SyncError.self) { try thief.putLoginKey("fay", ac.newKeyset(), seed) }
        XCTAssertFalse(record("fay", five: true).contains("login_public"))
        try sync(a)
        assertThrows(LoginFailed.self) { try thief.login("fay", a.account.loginKey!, seed) }
    }

    func testAnAddressTheServerDoesNotKnowIsToldInItsWords() throws {
        let five = five()
        let a = try device(five, "a")
        Lab.pc("public_urls", ["urls": ["https://pass.example.com:443"] as [Any?]])
        let e = assertThrows(SyncError.self) { try sync(a) }
        said(e, "does not know the address you use")
        XCTAssertFalse(e is LoginFailed)
        Lab.pc("public_urls", ["urls": [five.url] as [Any?]])
        try sync(a)
    }

    /// Only the app was updated, the server not yet.
    func testAReal54ServerIsTooOldAndNothingChanges() throws {
        let old = five(updated: false), needs = "needs SecretSpace Server 6.0.0 or newer", store = fresh()
        said(assertThrows(SyncError.self) { try AccountSync.signIn(store, old.url, "", "fay", old.password, old.kit) }, needs)
        said(assertThrows(SyncError.self) {
            try NewAccount.prepare(store, "gwen", "pw", passes: 1, memoryKib: 64, lanes: 1)
                .createOn(store, old.url, "", Lab.s("sign_up_code"))
        }, needs)
        said(assertThrows(SyncError.self) { try Recovery.openWithPhrase(store, "fay", old.phrase, url: old.url) }, needs)
        XCTAssertTrue(store.listAccounts().isEmpty)
        let a = try device(old, "a")
        said(assertThrows(SyncError.self) { try sync(a) }, needs)
        XCTAssertEqual(names(a), ["Mail"])
    }

    // ================================================================== iPhones before iOS 26
    /// None of it needs ML-DSA, which they do not have: the account moves, the personal vault syncs, the password changes.
    func testAnIphoneBeforeIos26MovesAndSyncsItsPersonalVault() throws {
        let five = five()
        ac.pqHiddenForTests = true
        defer { ac.pqHiddenForTests = false }
        let a = try device(five, "a")
        _ = try a.add(a.account.personalId, "New", "me", "n3w")
        _ = try a.sync { _, _ in nil }
        try assertMoved(a)
        try AccountSync.changePassword(a.account, "another")
        try assertMoved(a)
        let signed = try AccountSync.signIn(fresh(), five.url, "", "fay", "another", five.kit)
        XCTAssertEqual(Set(sites(Entries.accountsOf(signed.personal!))), ["Mail", "New"])
    }
}

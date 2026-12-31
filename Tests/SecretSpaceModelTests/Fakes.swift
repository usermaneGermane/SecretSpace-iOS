import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

// The phone's services as fakes, so the model runs on Linux: threads that
// run at once (or wait to be run, step by step), a clock the test moves, a
// key store that answers as the test says, a clipboard, a camera, GitHub.

/// `inline`: background work runs at once, on the test's thread, so a call
/// returns with everything done. `queued`: background jobs wait in `jobs`
/// until `step()` / `drain()` runs them (to see what runs alongside).
final class TestWorker: Worker {
    var queued: Bool
    private(set) var jobs: [() -> Void] = []

    init(queued: Bool = false) { self.queued = queued }

    func background(_ job: @escaping () -> Void) {
        if queued { jobs.append(job) } else { job() }
    }

    func ui(_ job: () -> Void) { job() }

    /// What waits for its time; nothing of it happens unless the test lets time pass.
    private var timers: [(at: Double, job: () -> Void)] = []
    private var time = 0.0
    var waiting: Int { timers.count }

    func after(_ seconds: Double, _ job: @escaping () -> Void) { timers.append((time + seconds, job)) }

    /// Time goes by: what falls due runs, in order, and so does what comes of it.
    func pass(_ seconds: Double) {
        let until = time + seconds
        while let next = timers.enumerated().filter({ $0.element.at <= until }).min(by: { $0.element.at < $1.element.at }) {
            timers.remove(at: next.offset)
            time = max(time, next.element.at)
            next.element.job()
        }
        time = until
    }

    /// Run the oldest waiting job; false when none waits.
    @discardableResult
    func step() -> Bool {
        if jobs.isEmpty { return false }
        jobs.removeFirst()()
        return true
    }

    func drain() { while step() {} }
}

final class FakeClock: Clock {
    /// Time passes: both clocks go on.
    var now: Double = 1_800_000_000 { didSet { uptime += now - oldValue } }
    var uptime: Double = 5_000

    /// Someone sets the time of day in the phone's Settings; the uptime does not care.
    func setTimeOfDay(_ to: Double) {
        let kept = uptime
        now = to
        uptime = kept
    }
}

final class MemoryStore: KeyValueStore {
    var values: [String: Any] = [:]
    func string(_ key: String) -> String? { values[key] as? String }
    func int(_ key: String) -> Int? { values[key] as? Int }
    func bool(_ key: String) -> Bool? { values[key] as? Bool }
    func set(_ key: String, _ value: Any?) { values[key] = value }
}

/// The phone's key: sealing is a reversible scramble tagged with the key's
/// generation; `answer` decides what the next prompt does.
final class FakeKeyVault: KeyVault {
    enum Answer { case proves, cancels, invalidated, unavailable, fails(String), wrongBytes }

    let kind = "fingerprint"
    let enrolment = "A fingerprint or the screen lock"
    let passcodeAllowed = true
    var unavailableBecause: String? = nil
    var answer = Answer.proves
    var refuseToMake = false
    private(set) var keys: [String: Int] = [:]
    private var generation = 0
    private(set) var prompts: [String] = []

    func whyNot() -> String? { unavailableBecause }

    func makeKey(_ username: String) throws {
        if refuseToMake { throw AppError("no secure hardware") }
        generation += 1
        keys[username] = generation
    }

    func seal(_ username: String, _ secret: Data) throws -> Data {
        guard let g = keys[username] else { throw AppError("no key") }
        return Data([UInt8(g)]) + Data(secret.map { $0 ^ 0x5A })
    }

    func open(_ username: String, _ sealed: Data, reason: String, _ done: @escaping (Result<Data, KeyVaultError>) -> Void) {
        prompts.append(reason)
        switch answer {
        case .cancels: return done(.failure(.cancelled))
        case .invalidated: return done(.failure(.invalidated))
        case .unavailable: return done(.failure(.unavailable))
        case .fails(let why): return done(.failure(.failed(why)))
        case .wrongBytes: return done(.success(Data("not it".utf8)))
        case .proves: break
        }
        guard let g = keys[username], sealed.first == UInt8(g) else { return done(.failure(.unavailable)) }
        done(.success(Data(sealed.dropFirst().map { $0 ^ 0x5A })))
    }

    func deleteKey(_ username: String) { keys[username] = nil }

    /// The kept sealed copies (the iPhone's Keychain items): they outlive a restart, as the fake vault does.
    private(set) var kept: [String: Data] = [:]
    var refuseToKeep = false

    func saveSealed(_ username: String, _ sealed: Data) throws {
        if refuseToKeep { throw AppError("the Keychain refused") }
        kept[username] = sealed
    }

    func loadSealed(_ username: String) -> Data? { kept[username] }
    func deleteSealed(_ username: String) { kept[username] = nil }
}

final class FakePasteboard: SecretSpaceModel.Pasteboard {
    var string: String? = nil
    private(set) var lastSensitive = false
    private(set) var lastExpiry: Double? = nil
    private(set) var clears = 0

    func put(_ text: String, sensitive: Bool, expiresIn: Double?) {
        string = text
        lastSensitive = sensitive
        lastExpiry = expiresIn
    }

    func clear() {
        string = nil
        clears += 1
    }
}

final class FakeCamera: CameraAccess {
    var allowed = true
    func request(_ done: @escaping (Bool) -> Void) { done(allowed) }
}

final class FakeReleases: ReleaseSource {
    var release: UpdateCheck.Release? = nil
    var error: Error? = nil
    private(set) var asked = 0

    func latest() throws -> UpdateCheck.Release? {
        asked += 1
        if let error { throw error }
        return release
    }
}

final class FakeLinks: LinkOpener {
    private(set) var opened: [String] = []
    func open(_ url: String) { opened.append(url) }
}

/// A phone: the model with fakes, in a folder of its own.
final class Phone {
    let root: URL
    let worker: TestWorker
    let clock = FakeClock()
    let settings: MemoryStore
    let keys: FakeKeyVault
    let pasteboard = FakePasteboard()
    let camera = FakeCamera()
    let releases = FakeReleases()
    let links = FakeLinks()
    let model: AppModel

    init(_ tag: String, root: URL? = nil, queued: Bool = false, settings: MemoryStore = MemoryStore(),
         keys: FakeKeyVault = FakeKeyVault(), secrets: SecretStore = cheap, inExtension: Bool = false) {
        self.root = root ?? tempDir(tag)
        self.worker = TestWorker(queued: queued)
        self.settings = settings
        self.keys = keys
        let services = Services(worker: worker, clock: clock, settings: settings, keyVault: keys, pasteboard: pasteboard,
                                files: FoundationFiles(), camera: camera, releases: releases, links: links)
        model = AppModel(root: self.root, services: services, secrets: secrets, cost: cheapCost, inExtension: inExtension)
    }

    /// The same phone's files, the app started again (memory gone).
    func restarted(queued: Bool = false) -> Phone {
        Phone("again", root: root, queued: queued, settings: settings, keys: keys)
    }
}

let cheap = PasswordSecretStore(1, 64, 1)
let cheapCost = Argon2Cost(passes: 1, memoryKib: 64, lanes: 1)

func tempDir(_ tag: String) -> URL {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("ssm-\(tag)-\(UUID().uuidString)")
    try! FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

func file(_ text: String, named name: String) -> URL {
    let url = tempDir("file").appendingPathComponent(name)
    try! Data(text.utf8).write(to: url)
    return url
}

extension AppModel {
    /// The open vault's sites, as the list shows them.
    func listed(_ query: String = "") -> [String] { listing(query: query)?.entries.map { Py.text($0.1, "site") } ?? [] }

    func vault(named name: String) -> OpenAccount.VaultInfo? { open?.vaults().first { $0.name == name } }

    func entry(_ site: String, in vaultId: String? = nil) -> Obj? {
        let id = vaultId ?? open!.account.personalId
        return open?.entries(id).first { Py.text($0, "site") == site }
    }
}

/// A phone with an account on it only, made the way the app makes one:
/// the four steps, the three words typed back. Returns the phrase.
@discardableResult
func makeLocalAccount(_ phone: Phone, _ name: String = "dana", password: String = "pw") -> String {
    let m = phone.model
    m.startCreate(url: nil, certificate: nil, code: "", username: name, password: password)
    let made = m.creating!.made
    XCTAssertNil(m.kitSaved(true))
    let words = made.recoveryPhrase.split(separator: " ").map(String.init)
    XCTAssertNil(m.createChecked(Dictionary(uniqueKeysWithValues: NewAccount.CHECK_WORDS.map { ($0, words[$0 - 1]) }), code: ""))
    XCTAssertNotNil(m.open, m.message ?? "")
    return made.recoveryPhrase
}

/// tools/lab_server.py: a real server the PC's code filled, and the PC's
/// code on call (as the core tests' Lab). Without it the lab tests are skipped,
/// except in CI, which sets SECRETSPACE_LAB_REQUIRED so a lab that did not start fails.
enum Lab {
    static var file: String? {
        let f = ProcessInfo.processInfo.environment["SECRETSPACE_LAB"] ?? ""
        return f.isEmpty ? nil : f
    }

    nonisolated(unsafe) static var cached: JSON? = nil

    static var lab: JSON {
        if cached == nil { cached = try! JSON.parse(try! URL(fileURLWithPath: file!).readString()) }
        return cached!
    }

    static func need(file: StaticString = #filePath, line: UInt = #line) throws {
        if ProcessInfo.processInfo.environment["SECRETSPACE_LAB_REQUIRED"] == "1" && Lab.file == nil {
            XCTFail("SECRETSPACE_LAB is not set: the lab server did not start", file: file, line: line)
        }
        if Lab.file == nil { throw XCTSkip("no lab server (tools/lab_server.py)") }
    }

    static func s(_ key: String) -> String { lab[key]!.stringValue! }
    static func person(_ who: String) -> [String: String] {
        Dictionary(uniqueKeysWithValues: lab[who]!.objectValue!.map { ($0.0, $0.1.stringValue!) })
    }
    static var url: String { s("url") }
    /// The server's certificate, as the file the user picks.
    static var certificate: URL { URL(fileURLWithPath: s("ca_file")) }

    /// One step on a PC, done by the PC's own code.
    @discardableResult
    static func pc(_ action: String, _ body: Obj = Obj(), file: StaticString = #filePath, line: UInt = #line) -> Obj {
        var request = URLRequest(url: URL(string: s("control") + "/" + action)!, timeoutInterval: 180)
        request.httpMethod = "POST"
        request.httpBody = Data(Py.dumps(body).utf8)
        let (data, status, error) = Http.send(request, session: URLSession(configuration: .ephemeral, delegate: Collector(), delegateQueue: nil))
        if let error {
            XCTFail("the PC could not \(action): \(error)", file: file, line: line)
            return Obj()
        }
        let reply = (try? Py.loads(String(decoding: data, as: UTF8.self))) as? Obj ?? Obj()
        if status != 200 {
            XCTFail("the PC could not \(action): \(Py.str(reply["error"]))\n\(Py.str(reply["trace"]))", file: file, line: line)
        }
        return reply
    }

    /// `who` signed in through the app's Sign in screen on a fresh phone.
    static func signIn(_ who: String, _ phone: Phone, file: StaticString = #filePath, line: UInt = #line) {
        let p = person(who)
        phone.model.signIn(url: url, certificate: certificate, username: who, password: p["password"]!,
                           kit: p["secret_key_text"]!)
        phone.worker.drain()
        XCTAssertNotNil(phone.model.open, "signed in: \(phone.model.message ?? "")", file: file, line: line)
    }

    /// The PC's vaults of `who` after its sync: name -> {data, log, role, gone}.
    static func pcVaults(_ who: String) -> Obj { pc("sync", ["who": who])["vaults"] as? Obj ?? Obj() }

    static func sitesIn(_ vault: Any?) -> [String] {
        Entries.accountsOf((vault as? Obj)?["data"] as? Obj ?? Obj()).map { Py.text($0, "site") }
    }
}

extension Account {
    /// The vault under another, newer key here than on the server (which is what a server offering an older one looks
    /// like). Only a higher number would not do: since 5.4 the key itself counts.
    func holdNewerKey(_ id: String, _ generation: Int) throws {
        try rekeyVault(id, try wrapForSelf(AccountCrypto.newVaultKey(), try id.fromHex()), generation)
    }

    /// Back to `key`, as the server has it, as if there had never been another one.
    func holdKeyAgain(_ id: String, _ key: Data, _ record: JSON) throws {
        try setInfo("vault_keys_seen", .emptyObject)
        try rekeyVault(id, try wrapForSelf(key, try id.fromHex()), 1_000)
        try setInfo("vault_keys_seen", .emptyObject)
        try markVault(id, ("key_generation", .int(Int64(record.int("key_generation") ?? 0))),
                      ("wrapped_key", record["wrapped_key"]!))
    }
}

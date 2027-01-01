import Foundation

/// What makes two addresses the same server (the PC's sync_client).
public enum Servers {
    public struct Identity: Equatable {
        public let host: String
        public let port: Int?
        public let path: String
    }

    /// Host, port and path -- not the scheme: one port is one listening
    /// program. Read as Python's urllib.parse.urlsplit reads an address.
    public static func identity(_ url: String?) -> Identity {
        var rest = Substring(Py.strip(url ?? ""))
        var scheme = ""
        if let colon = rest.firstIndex(of: ":"), Weblink.isSchemeName(rest[..<colon]) {
            scheme = rest[..<colon].lowercased()
            rest = rest[rest.index(after: colon)...]
        }
        var netloc: Substring = ""
        if rest.hasPrefix("//") {
            let after = rest.dropFirst(2)
            let end = after.firstIndex { $0 == "/" || $0 == "?" || $0 == "#" } ?? after.endIndex
            netloc = after[..<end]
            rest = after[end...]
        }
        let path = rest.prefix { $0 != "?" && $0 != "#" }
        let hostinfo = netloc.split(separator: "@", omittingEmptySubsequences: false).last ?? ""
        var host: Substring
        var portText: Substring = ""
        if let open = hostinfo.firstIndex(of: "[") {
            let inside = hostinfo[hostinfo.index(after: open)...]
            let close = inside.firstIndex(of: "]") ?? inside.endIndex
            host = inside[..<close]
            let tail = close < inside.endIndex ? inside[inside.index(after: close)...] : ""
            if let c = tail.firstIndex(of: ":") { portText = tail[tail.index(after: c)...] }
        } else if let c = hostinfo.firstIndex(of: ":") {
            host = hostinfo[..<c]
            portText = hostinfo[hostinfo.index(after: c)...]
        } else {
            host = hostinfo
        }
        var port: Int? = nil
        if !portText.isEmpty, portText.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }),
           let p = Int(portText), (0...65535).contains(p) {
            port = p
        }
        if port == nil { port = ["http": 80, "https": 443][scheme] }
        var p = Substring(path)
        while p.hasSuffix("/") { p = p.dropLast() }
        return Identity(host: host.lowercased(), port: port, path: String(p))
    }

    /// A server by `identity`, as "logins_known" lists it: `[host]:port/path` (the PC's accounts._server_name).
    static func name(_ url: String) -> String {
        let there = identity(url)
        return "[\(there.host)]:\(there.port.map(String.init) ?? "None")\(there.path)"
    }

    public static func same(_ a: String?, _ b: String?) -> Bool {
        guard let a, let b, !a.isEmpty, !b.isEmpty else { return false }
        return identity(a) == identity(b)
    }

    /// Is this an unencrypted (http://) address of another machine (the PC's is_plain_remote)? On such a connection
    /// someone on the network can take the login and act as the account on the server. Judged by the host the
    /// request would go to; an address nobody could connect to counts too when it says http.
    public static func isPlainRemote(_ url: String?) -> Bool {
        let text = Py.strip(url ?? "")
        guard text.lowercased().hasPrefix("http:") else { return false }
        guard let host = URL(string: text)?.host?.lowercased() else { return true }
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        if bare == "localhost" || bare == "::1" { return false }
        let parts = bare.split(separator: ".", omittingEmptySubsequences: false)
        let ipv4 = parts.count == 4 && parts.allSatisfy { UInt8($0) != nil && $0.utf8.allSatisfy { (0x30...0x39).contains($0) } }
        return !(ipv4 && parts[0] == "127")
    }

    /// Whether `base` describes the copy now on the server at `url`: agreed
    /// with this same address, and the server not gone back to an earlier
    /// revision. A base with no origin (from before origins) is trusted.
    public static func baseMatches(_ base: Obj?, _ url: String, _ revision: Int) -> Bool {
        guard let origin = base?[Disk.BASE_ORIGIN_KEY] as? Obj, !origin.isEmpty else { return true }
        let there = origin["url"]
        if Py.truthy(there) && !same(Py.str(there), url) { return false }
        let agreed: Int
        switch origin["revision"] ?? 0 {
        case let r as Bool: agreed = r ? 1 : 0
        case let r as Int: agreed = r
        case let r as String:
            guard let n = Int(Py.strip(r)) else { return true }
            agreed = n
        case let r as Double:
            guard r.isFinite else { return true }
            agreed = Int(r)
        default: return true
        }
        return revision >= agreed
    }
}

/// The user changed the vault while a sync was at work on it: nothing was written over the change. Whoever called
/// takes the vault as it is now and starts with it again.
final class ChangedMeanwhile: SyncError, @unchecked Sendable {
    init(vault name: String) {
        super.init("\u{201C}\(name)\u{201D} was changed while the sync was open. Your change is kept: try again.")
    }
}

/// One sync of one vault of an account, in two halves either side of the
/// user (the PC's account_sync.AccountSync): `prepare` pulls and merges,
/// `commit` folds in the user's choices, saves, pushes and records the base.
public final class VaultSync {
    public let account: Account
    public private(set) var server: AccountServer?
    public let file: VaultFile
    public private(set) var revision = 0
    public private(set) var result: Merge.Result? = nil
    public private(set) var firstPush = false
    public private(set) var baseIgnored = false
    /// Set by prepare() when the vault was in step and not downloaded.
    public private(set) var skipped = false
    private var fingerprint: String? = nil
    /// The server's copy, kept for the base of a vault this account may only read.
    private var theirs: Obj? = nil
    private var remoteLog: [Obj] = []
    private var logIn = false
    private var logOut = false
    private var reformat = false
    // Post-quantum seals on the log (DESIGN-PQC.md §13, step 2b).
    private var remoteSeals: [Obj] = []
    private var sealsIn = false
    private var sealsOut = false
    private var sealDue = false

    public init(_ account: Account, _ server: AccountServer? = nil, _ vaultId: String? = nil) throws {
        self.account = account
        self.server = server
        file = try account.vaultFile(vaultId)
    }

    /// A cheap hash of a vault's entries, to notice edits made while a sync was open.
    public static func fingerprint(_ data: Obj?) -> String {
        Entries.sha256Hex(Py.dumps(data?["accounts"] ?? PyList(), sortKeys: true))
    }

    @discardableResult
    public func prepare(_ local: Obj) throws -> Merge.Result {
        // A server handed in is the sync's logged-in session: used as it is
        // (it logs in again by itself if the session expired). Logging in
        // once per vault cost a health check, a login (the server's Argon2)
        // and a session left open on the server for each.
        if server == nil { server = try AccountSync.loggedIn(account) }
        let session = server!
        skipped = false
        if let found = unchanged(local, session) {
            let (agreedRevision, agreed) = found
            // Nothing moved on either side since the last sync: the server
            // holds the base, so the merge runs against the base instead of a
            // download of the same thing. Only when that leaves nothing to do
            // is the download skipped; otherwise it runs as always.
            reformat = false
            let merged = try merge(local, agreedRevision, Py.deepCopyObj(agreed), agreed, session)
            if !hasWork() {
                skipped = true
                return merged
            }
        }
        let stored = try session.getVault(file.hex)
        let blob = stored.blob
        var remote: Obj? = nil
        reformat = false
        if let blob {
            do {
                remote = try file.decrypt(blob)
            } catch let e where e is CryptoError || e is ValueError {
                throw SyncError("The vault on the server cannot be read: \(messageOf(e))")
            }
            reformat = try AccountCrypto.vaultHeader(blob).format < file.fmt.number
        }
        return try merge(local, stored.revision, remote, blob != nil ? file.loadBase() : nil, session)
    }

    /// (revision, base) when this vault need not be downloaded: /v2/me (this
    /// session's) lists it at the revision this phone last agreed with this
    /// same server, under the key generation held here and the member count
    /// known here, and the vault here is exactly that agreed state (the
    /// base). Else nil -- and the vault is downloaded as before. A base whose
    /// origin carries anything but its address and revision (the PC marks a
    /// base its account conversion rewrote) is never trusted for this.
    func unchanged(_ local: Obj, _ session: AccountServer) -> (Int, Obj)? {
        guard let there = session.listed(file.hex), let revision = there.int("revision") else { return nil }
        let generation = there.int("key_generation") ?? 0
        let held: Int
        if file.personal {
            held = generation
        } else {
            let record = account.vaultRecord(file.hex)
            held = record.int("key_generation") ?? 0
            func orOne(_ n: Int?) -> Int { (n ?? 0) == 0 ? 1 : n! }
            if orOne(there.int("members")) != orOne(record.int("members")) { return nil }
        }
        if revision <= 0 || generation != held || generation != file.generation { return nil }
        guard let base = file.loadBase(), let origin = base[Disk.BASE_ORIGIN_KEY] as? Obj,
              Set(origin.keys) == ["url", "revision"], let url = origin["url"] as? String, !url.isEmpty,
              Servers.same(url, session.url), let agreedAt = origin["revision"] as? Int, agreedAt == revision else {
            return nil
        }
        let agreed = VaultFile.agreed(base)
        return VaultFile.same(agreed, local) ? (revision, agreed) : nil
    }

    /// prepare() from the server's copy (`remote`, nil when the server has
    /// none) and the base loaded for it.
    private func merge(_ local: Obj, _ revision: Int, _ remote: Obj?, _ loaded: Obj?,
                       _ session: AccountServer) throws -> Merge.Result {
        let blobThere = remote != nil
        self.revision = revision
        fingerprint = Self.fingerprint(local)
        theirs = file.canWrite ? nil : remote.map { Py.deepCopyObj($0) }
        firstPush = !blobThere
        let remote = remote ?? Entries.emptyVault()
        // The rules for the base: none when the server is empty, and none if
        // it was agreed elsewhere.
        baseIgnored = false
        var base: Obj? = blobThere ? loaded : nil
        if let b = base, !Servers.baseMatches(b, session.url, revision) {
            base = nil
            baseIgnored = true
        }
        let merged = Merge.mergeVaults(base, local, remote)
        result = merged
        remoteLog = Changelog.linesOf(remote)
        let here = Set(Changelog.linesOf(local).map { PyKey($0["id"] as! String) })
        let there = Set(remoteLog.map { PyKey($0["id"] as! String) })
        let union = Set(Changelog.merge(Changelog.linesOf(local), remoteLog).map { PyKey($0["id"] as! String) })
        logIn = union != here
        logOut = union != there && blobThere
        prepareSeals(local, remote, blobThere)
        if Entries.tooNew(remote) || Entries.tooNew(local) {
            // Only taken, as it is. With changes of this phone's own it is left alone.
            sealDue = false
            if merged.needsPush || firstPush || logOut || sealsOut {
                throw NeedsNewerApp("\u{201C}\(file.name)\u{201D} was changed by a newer SecretSpace, and this phone has " +
                                    "changes of its own in it. They stay on this phone: update SecretSpace, then sync again.")
            }
            reformat = false
        }
        return merged
    }

    /// The log's post-quantum seals (DESIGN-PQC.md §13): which side lacks some,
    /// and whether this account owes one. Seals are made HERE, at sync, not at
    /// each save (Changelog.record): one sync is one batch, so an author adds
    /// at most one seal (about 4.4 KB) per sync however many saves came before
    /// it -- and every way lines are written is covered by this one place.
    private func prepareSeals(_ local: Obj, _ remote: Obj, _ onServer: Bool) {
        let log = Changelog.merge(Changelog.linesOf(local), remoteLog)
        remoteSeals = Changelog.sealsOf(remote)
        let localSeals = Changelog.sealsOf(local)
        let united = Changelog.mergeSeals(localSeals, remoteSeals, log: log)
        let found = Set(united.map { Changelog.sealKey($0) })
        sealsIn = !found.subtracting(localSeals.map { Changelog.sealKey($0) }).isEmpty
        sealsOut = onServer && !found.subtracting(remoteSeals.map { Changelog.sealKey($0) }).isEmpty
        sealDue = false
        // pqReady holds only from iOS 26 on: before it, this iPhone never seals.
        if file.canWrite && account.pqReady {
            sealDue = (try? !Changelog.unsealed(account.keyset, file.hex, account.username, log, united).isEmpty)
                ?? false                                // a seal is worth less than the sync
        }
    }

    /// Put the merged seals into `merged`, with this account's new one when it owes one. Returns whether a seal was made.
    private func seal(_ local: Obj, _ merged: Obj, _ log: [Obj]) -> Bool {
        var seals = Changelog.mergeSeals(Changelog.sealsOf(local), remoteSeals, log: log)
        var made: Obj? = nil
        if sealDue && account.pqReady {
            // never stops a sync; the next one tries again
            made = (try? Changelog.makeSeal(account.keyset, file.hex, account.username, log, seals)) ?? nil
            if let made { seals = Changelog.mergeSeals(seals, [made], log: log) }
        }
        if !seals.isEmpty || merged.contains(Changelog.SEALS_KEY) {
            merged[Changelog.SEALS_KEY] = PyList(seals.map { $0 as Any? })
        }
        return made != nil
    }

    public func hasWork() -> Bool {
        guard let r = result else { return false }
        return r.changed || baseIgnored || firstPush || logIn || sealsIn ||
            ((logOut || reformat || sealsOut || sealDue) && file.canWrite)
    }

    /// Puts the merged vault on this phone in place of the one that was merged, or answers false and leaves
    /// everything as it is when that is no longer the vault here (OpenAccount.replace).
    typealias Keep = (_ merged: Obj) throws -> Bool

    @discardableResult
    public func commit(_ local: Obj, _ choices: [String: String]? = nil) throws -> Obj {
        try commit(local, choices) { try self.file.save($0); return true }
    }

    /// ChangedMeanwhile, with nothing written or sent, when `keep` says no.
    @discardableResult
    func commit(_ local: Obj, _ choices: [String: String]? = nil, keep: Keep) throws -> Obj {
        guard let r = result else { throw SyncError("Nothing prepared to commit.") }
        if Self.fingerprint(local) != fingerprint {
            throw SyncError("The vault changed while the sync was open. Press Sync again to merge the newer version.")
        }
        let merged = try Entries.validateVault(Merge.mergedVault(local, Merge.resolve(r, choices), r.extra))
        let log = Changelog.merge(Changelog.linesOf(local), remoteLog)
        if !log.isEmpty || merged.contains(Changelog.CHANGES_KEY) {
            merged[Changelog.CHANGES_KEY] = PyList(log.map { $0 as Any? })
        }
        let sealed = seal(local, merged, log)
        // Saved here first, then pushed: if the network fails in between, this
        // phone holds the merge and the next sync pushes it.
        // The app shows what was saved, and may change the vault again, while the push still runs: the push and the
        // base get a copy of their own. The base is what the server has, so such a change is new to the next sync.
        let shown = Py.deepCopyObj(merged)
        if try !keep(shown) { throw ChangedMeanwhile(vault: file.name) }
        if (r.needsPush || firstPush || logOut || reformat || sealsOut || sealed) && file.canWrite {
            revision = try server!.putVault(file.hex, try file.encryptForServer(merged), revision)
        }
        // What a reader has of their own (from before they were one) never got to the server: the base does not say so.
        let agreed = r.needsPush || logOut ? theirs ?? merged : merged
        try file.saveBase(agreed, baseOrigin(server!.url, revision))
        return shown
    }

    /// After a prepare() that found nothing to do: both sides hold the same, so it is the base. One is missing or
    /// behind when a sync was cut off after its push, and the vault would count as not synced for ever.
    func settleBase(_ local: Obj) throws {
        guard let r = result, !skipped, !hasWork(), !r.needsPush, !logOut, !sealsOut, let server,
              !file.isBase(local, on: server.url) else { return }
        try file.saveBase(local, baseOrigin(server.url, revision))
    }

    public func close() { server?.logout() }
}

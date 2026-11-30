import Foundation

/// An account and its server: signing in, whose vault keys to trust, the
/// account's list of vaults made the same here and there, sharing, keys,
/// passwords (the PC's account_sync.py).
public enum AccountSync {

    // ------------------------------------------------------------------ whose key is this?
    /// What the signature on a wrapped key covers: which vault, which key
    /// generation, for whom, the wrapped key itself, and who vouches.
    public static func keyMessage(_ vaultHex: String, _ generation: Int, _ member: String, _ wrappedKey: String,
                                  _ signer: String) throws -> Data {
        let label = String(decoding: try AccountCrypto.wrapFormat(wrappedKey).label("vault key"), as: UTF8.self)
        let digest = AccountCrypto.sha256(Data(wrappedKey.utf8)).hex
        return Data(Py.dumps(PyList([label, vaultHex, generation, member, digest, signer]), compact: true).utf8)
    }

    public static func signKey(_ account: Account, _ vaultHex: String, _ generation: Int, _ member: String,
                               _ wrappedKey: String) throws -> String {
        try AccountCrypto.sign(account.keyset, try keyMessage(vaultHex, generation, member, wrappedKey, account.username))
    }

    /// Take the vault key the server lists (`there`, one vault of /v2/me)
    /// or raise KeyNotTrusted. Returns who signed it. For a vault this
    /// device does not have yet (`heldFrom` nil) the signer may be anyone,
    /// remembered on first sight; for one it has, the signer must be whoever
    /// signed the key held now, or someone whose fingerprint was compared.
    @discardableResult
    public static func checkKey(_ account: Account, _ server: AccountServer, _ there: JSON, _ name: String,
                                heldFrom: String? = nil) throws -> String {
        let signer = there.text("key_signer") ?? ""
        let sig = there.text("key_sig") ?? ""
        let wrapped = there.text("wrapped_key") ?? ""
        if sig.isEmpty || signer.isEmpty {
            throw KeyNotTrusted("The server's key for the vault \u{201C}\(name)\u{201D} has no signature (it was put there " +
                                "by an older SecretSpace). Sync once from a device that already has this vault, or ask " +
                                "its owner to change the vault's key (Members \u{2192} Change key). Nothing was changed.")
        }
        let key: Data
        if signer == account.username {
            key = try AccountCrypto.signingKeyOf(account.keyset)
        } else {
            let seen = account.contact(signer)
            let newVault = heldFrom == nil
            if let seen, newVault || seen.verified || signer == heldFrom {
                key = seen.signingKey
            } else if seen == nil && newVault {
                let keys = try lookupContact(account, server, signer)
                try trustContact(account, keys, false)
                key = keys.signingKey
            } else {
                throw KeyNotTrusted("The server offers a new key for the vault \u{201C}\(name)\u{201D}, signed by " +
                                    "\u{201C}\(signer)\u{201D}, whose fingerprint was never checked on this phone. Nothing " +
                                    "was changed. If \(signer) is an owner of this vault, compare fingerprints with them " +
                                    "(Vaults \u{2192} Members \u{2192} Check), then sync again.")
            }
        }
        let generation: Int
        switch there["key_generation"] {
        case .int(let g)?: generation = Int(g)
        case .string(let s)?: generation = Int(s) ?? 0
        default: generation = 0
        }
        let message = try keyMessage(there.text("id") ?? "", generation, account.username, wrapped, signer)
        if !AccountCrypto.verify(signingKey: key, message: message, signature: sig) {
            throw KeyNotTrusted("The key the server offers for the vault \u{201C}\(name)\u{201D} is not signed by " +
                                "\u{201C}\(signer)\u{201D} as it claims. Nothing was changed, and nothing of this vault was " +
                                "sent. If this keeps happening, do not trust this server with that vault.")
        }
        return signer
    }

    public struct ContactKeys {
        public let username: String
        public let publicKey: Data
        public let signingKey: Data
        public let fingerprint: String
        /// "new", "known" or "changed".
        public let status: String
        public let verified: Bool
    }

    /// Another account's keys from the server, set against what this device saw before.
    public static func lookupContact(_ account: Account, _ server: AccountServer, _ username: String) throws -> ContactKeys {
        let reply = try server.publicKeys(username)
        let given = reply.text("username") ?? ""
        let name = given.isEmpty ? username : given
        let pub = try? AccountCrypto.unb64(reply.text("public_key"), "key")
        let signing = try? AccountCrypto.unb64(reply.text("signing_key") ?? "", "key")
        guard let pub, let signing, pub.count == 32 else { throw SyncError("The server sent keys this version cannot use.") }
        if signing.count != 32 {
            throw SyncError("\u{201C}\(name)\u{201D} has not used a SecretSpace version that can share vaults yet. Ask " +
                            "them to update and sync once.")
        }
        if name == account.username { throw SyncError("That is your own account.") }
        var status = "new"
        var verified = false
        if let seen = account.contact(name) {
            let same = seen.publicKey == pub && seen.signingKey == signing
            status = same ? "known" : "changed"
            verified = same && seen.verified
        }
        return ContactKeys(username: name, publicKey: pub, signingKey: signing,
                           fingerprint: AccountCrypto.accountFingerprint(publicKey: pub, signingKey: signing),
                           status: status, verified: verified)
    }

    public static func trustContact(_ account: Account, _ keys: ContactKeys, _ verified: Bool) throws {
        try account.rememberContact(keys.username, keys.publicKey, keys.signingKey, verified)
    }

    // ------------------------------------------------------------------ sessions
    public static func serverFor(_ account: Account) throws -> AccountServer {
        guard let found = account.server else {
            throw SyncError("This account is not on a sync server yet. Sign in from a server first.")
        }
        return try AccountServer(found.text("url")!, caFile: found.text("ca_file") ?? "")
    }

    /// A server session for an open account.
    public static func loggedIn(_ account: Account, _ server: AccountServer? = nil) throws -> AccountServer {
        let session = try server ?? serverFor(account)
        guard let login = account.loginKey else { throw SyncError("Lock and unlock the account once, then sync.") }
        try session.checkApi()
        account.serverVersion = session.version
        do {
            try session.login(account.username, login)
        } catch is LoginFailed {
            throw LoginFailed("The server did not accept this account's login. If the master password was changed on " +
                              "another device, sign in from the server again with the new password.")
        }
        return session
    }

    // ------------------------------------------------------------------ an account made here goes on a server
    /// POST /v2/accounts with the server's token as the sign-up code; refusals in words.
    static func signUp(_ server: AccountServer, _ code: String, _ username: String, _ body: JSON) throws {
        defer { server.token = "" }
        do {
            server.token = code
            try server.request("POST", "/v2/accounts", body)
        } catch is Conflict409 {
            throw SyncError("The server already has an account called \u{201C}\(username)\u{201D} with another master " +
                            "password or Secret Key \u{2014} or it is someone else's. Nothing was changed.")
        } catch is LoginFailed {
            throw LoginFailed("The server did not accept that sign-up code.")
        }
    }

    /// The logged-in account's personal vault must be this one, or it is another account of that name.
    static func checkPersonalVault(_ server: AccountServer, _ username: String, _ vaultHex: String) throws {
        if try server.me().text("personal_vault") != vaultHex {
            throw SyncError("The server's account \u{201C}\(username)\u{201D} has a different personal vault: it is " +
                            "another account with the same name. Nothing was changed.")
        }
    }

    /// Put `account` -- one on this phone only -- on the server at `url`
    /// and remember it (the PC's account_sync.connect). If the server has the
    /// account already (put there from another device) the login simply
    /// works; otherwise it is made there with the server's token as the
    /// sign-up code. Returns "created" or "joined". Nothing is remembered
    /// unless it worked; the next Sync puts the vaults there.
    @discardableResult
    public static func connect(_ account: Account, _ url: String, _ caFile: String, _ signUpCode: String) throws -> String {
        guard let login = account.loginKey else { throw SyncError("Lock and unlock the account once, then connect.") }
        let server = try AccountServer(Py.strip(url), caFile: caFile)
        try server.checkApi()
        var outcome = "joined"
        do {
            defer { server.logout() }
            do {
                try server.login(account.username, login)
            } catch is LoginFailed {
                if Py.strip(signUpCode).isEmpty {
                    throw LoginFailed("The server has no such account yet. Enter the server's sign-up code to create it there.")
                }
                let files = try account.sealedFiles()
                try signUp(server, Py.strip(signUpCode), account.username, .object([
                    ("username", .string(account.username)),
                    ("login_key", .string(AccountCrypto.b64(login))),
                    ("keyset", .string(files["keyset"]!)),
                    ("recovery", .string(files["recovery"]!)),
                    ("public_key", .string(AccountCrypto.b64(try AccountCrypto.publicKeyOf(account.keyset)))),
                    ("signing_key", .string(try account.signingKey)),
                    ("recovery_proof", .string(AccountCrypto.b64(try AccountCrypto.recoveryProof(account.keyset)))),
                    ("personal_vault", .string(account.personalId)),
                ]))
                try server.login(account.username, login)
                outcome = "created"
            }
            try checkPersonalVault(server, account.username, account.personalId)
        }
        try account.setServer(server.url, caFile: caFile)
        return outcome
    }

    // ------------------------------------------------------------------ the list of vaults
    public final class VaultChanges {
        public internal(set) var added: [String] = []
        public internal(set) var uploaded: [String] = []
        public internal(set) var gone: [String] = []
        /// Someone else's vaults, no longer this account's: deleted here.
        public internal(set) var removed: [String] = []
        public internal(set) var renamed: [(String, String)] = []
        public internal(set) var rekeyed: [String] = []
        public internal(set) var roles: [(String, String)] = []
        public internal(set) var serverTooOld = false
        public var any: Bool {
            !added.isEmpty || !uploaded.isEmpty || !gone.isEmpty || !removed.isEmpty || !renamed.isEmpty ||
                !rekeyed.isEmpty || !roles.isEmpty || serverTooOld
        }
    }

    static func positive(_ n: Int?) -> Int? { n.flatMap { $0 > 0 ? $0 : nil } }

    /// Make the list of vaults the same on this device and on the server
    /// (`server` logged in); contents are synced afterwards. A vault of
    /// this account's (an owner) gone from the server is kept here, marked:
    /// deleting someone's entries is their decision, not a sync's. Someone
    /// else's vault gone from the list (this account was removed, or the
    /// owner deleted it) is deleted here too.
    @discardableResult
    public static func reconcileVaults(_ account: Account, _ server: AccountServer) throws -> VaultChanges {
        let changes = VaultChanges()
        let extraHere = account.vaultIds().filter { $0 != account.personalId }
        let me = try server.me()
        var listedOrder: [String] = []
        var listed: [String: JSON] = [:]
        for o in me["vaults"]?.arrayValue ?? [] {
            guard case .object = o, let id = o.text("id") else { continue }
            if o.text("kind") != "personal" && id != account.personalId {
                if listed[id] == nil { listedOrder.append(id) }
                listed[id] = o
            }
        }
        if try !server.hasVaults() || !server.hasSignedKeys() {
            changes.serverTooOld = !extraHere.isEmpty
            return changes
        }
        if try server.hasSharing() && (me.text("signing_key") ?? "").isEmpty { try server.putSigningKey(try account.signingKey) }
        if try server.hasRecovery() && !me.flag("can_recover") {
            try server.putRecoveryProof(try AccountCrypto.recoveryProof(account.keyset))
        }
        if let sealed = me.text("recovery"), !sealed.isEmpty, sealed != (try account.sealedFiles())["recovery"] {
            try account.setRecovery(sealed)
        }

        for vaultId in extraHere {
            var record = account.vaultRecord(vaultId)
            var file = try account.vaultFile(vaultId)
            guard let there = listed[vaultId] else {
                if record.flag("on_server") && account.vaultRole(vaultId) != AccountStore.ROLE_OWNER {
                    // Someone else's vault, no longer listed for this account: it was removed from it, or an owner
                    // deleted the vault. Its copy goes from this phone too (owner, 2026-11-28; the PC does the same).
                    // An owner's copy is kept below, so a server that lost a vault cannot take it from everyone.
                    try account.deleteVault(vaultId)
                    changes.removed.append(file.name)
                    continue
                }
                if record.flag("on_server") {
                    if !record.flag("gone_from_server") {
                        try account.markVault(vaultId, ("gone_from_server", .bool(true)))
                        changes.gone.append(file.name)
                    }
                    continue
                }
                let wrapped = record.text("wrapped_key")!
                do {
                    try server.createVault(vaultId, try file.sealedName(), wrapped,
                                           try signKey(account, vaultId, file.generation, account.username, wrapped))
                } catch is Conflict409 {
                    // The server still has this vault, but not for this account: it was removed from it and its
                    // copy was put back (as SecretSpace before 0.13 allowed). A vault deleted on the server frees
                    // its id, so this is no owner's lost vault. It goes, as a removed member's copy does (owner,
                    // 2026-11-29: it blocked every Sync with "already has another vault").
                    try account.deleteVault(vaultId)
                    changes.removed.append(file.name)
                    continue
                }
                try account.markVault(vaultId, ("on_server", .bool(true)), ("gone_from_server", .bool(false)),
                                      ("key_signer", .string(account.username)))
                changes.uploaded.append(file.name)
                continue
            }
            if !record.flag("on_server") || record.flag("gone_from_server") {
                try account.markVault(vaultId, ("on_server", .bool(true)), ("gone_from_server", .bool(false)))
            }
            let generation = there.int("key_generation") ?? 0
            let held = record.int("key_generation") ?? 0
            if generation < held {
                throw KeyNotTrusted("The server offers an older key for the vault \u{201C}\(file.name)\u{201D} than this " +
                                    "phone holds. Nothing was changed, and nothing of this vault was sent.")
            }
            if generation > held {
                let signer = try checkKey(account, server, there, file.name, heldFrom: record.text("key_signer") ?? "")
                do {
                    try account.rekeyVault(vaultId, there.text("wrapped_key") ?? "", generation)
                } catch let e where e is CryptoError || e is ValueError {
                    throw SyncError("The new key of \u{201C}\(file.name)\u{201D} cannot be opened by this account " +
                                    "(\(messageOf(e))). Nothing was changed.")
                }
                try account.markVault(vaultId, ("key_signer", .string(signer)))
                changes.rekeyed.append(file.name)
                file = try account.vaultFile(vaultId)
            } else if (there.text("wrapped_key") ?? "") != (record.text("wrapped_key") ?? "") {
                throw KeyNotTrusted("The server's key for the vault \u{201C}\(file.name)\u{201D} is not the one this phone " +
                                    "holds, though the vault's key was not changed. Nothing was changed, and nothing of " +
                                    "this vault was sent.")
            } else if (there.text("key_sig") ?? "").isEmpty {
                // signed meanwhile: nothing to add
                _ = try? server.putKeySig(vaultId, try signKey(account, vaultId, held, account.username,
                                                               record.text("wrapped_key")!))
                if (record.text("key_signer") ?? "").isEmpty {
                    try account.markVault(vaultId, ("key_signer", .string(account.username)))
                }
            }
            let role = there.text("role").flatMap { AccountStore.ROLES.contains($0) ? $0 : nil } ?? AccountStore.ROLE_OWNER
            if role != account.vaultRole(vaultId) {
                try account.markVault(vaultId, ("role", .string(role)))
                changes.roles.append((file.name, role))
            }
            let count = positive(there.int("members")) ?? 1
            if count != (positive(record.int("members")) ?? 1) {
                try account.markVault(vaultId, ("members", .int(Int64(count))))
            }
            record = account.vaultRecord(vaultId)
            if record.flag("rename_pending") && role != AccountStore.ROLE_OWNER {
                try account.markVault(vaultId, ("rename_pending", .bool(false)))
                record = account.vaultRecord(vaultId)
            }
            if record.flag("rename_pending") {
                try server.renameVault(vaultId, try file.sealedName())
                try account.markVault(vaultId, ("rename_pending", .bool(false)))
                continue
            }
            // an unreadable name changes nothing
            guard let name = try? AccountStore.cleanVaultName(try file.openName(there.text("name") ?? "")) else { continue }
            if name != file.name {
                do {
                    try account.renameVault(vaultId, name, pending: false)
                    changes.renamed.append((file.name, name))
                } catch is ValueError {
                    // taken here: keep this device's name
                }
            }
        }

        for vaultId in listedOrder where !extraHere.contains(vaultId) {
            let there = listed[vaultId]!
            let signer = try checkKey(account, server, there, "(new on the server)")
            let file: VaultFile
            do {
                file = try account.adoptVault(vaultId, there.text("wrapped_key") ?? "", there.text("name") ?? "",
                                              role: there.text("role") ?? AccountStore.ROLE_OWNER,
                                              keyGeneration: there.int("key_generation") ?? 0,
                                              members: there.int("members") ?? 1)
            } catch let e where e is CryptoError || e is ValueError {
                throw SyncError("The server lists a vault this account cannot open (\(messageOf(e))). Nothing was changed.")
            }
            try account.markVault(vaultId, ("key_signer", .string(signer)))
            changes.added.append(file.name)
        }
        return changes
    }

    /// Delete a vault for good (the PC's account_sync.delete_vault). On a
    /// server it goes there first: if the server cannot be reached nothing
    /// is deleted anywhere, so a vault never comes back after being deleted
    /// here. Someone else's vault is left, not deleted: it stays for the others.
    public static func deleteVault(_ account: Account, _ vaultId: String) throws {
        let record = account.vaultRecord(vaultId)
        if account.server != nil && record.flag("on_server") && !record.flag("gone_from_server") {
            let server = try loggedIn(account)
            defer { server.logout() }
            if account.vaultRole(vaultId) == AccountStore.ROLE_OWNER {
                try server.deleteVault(vaultId)
            } else {
                try server.leaveVault(vaultId, account.username)
            }
        }
        try account.deleteVault(vaultId)
    }

    /// A vault deleted on the server and kept here goes onto the server again
    /// with the next sync, as this account's own with a first key (the PC's
    /// put_vault_back).
    public static func putVaultBack(_ account: Account, _ vaultId: String) throws {
        try account.markVault(vaultId, ("on_server", .bool(false)), ("gone_from_server", .bool(false)),
                              ("role", .string(AccountStore.ROLE_OWNER)), ("key_generation", .int(0)),
                              ("members", .int(1)), ("key_signer", .string(account.username)))
        try account.vaultFile(vaultId).basePath.delete()      // agreed with a vault that is gone
    }

    /// A new master password. On a server, the server learns it first: if it
    /// cannot be reached nothing changes anywhere (account_sync.change_password).
    public static func changePassword(_ account: Account, _ newPassword: String) throws {
        if newPassword.isEmpty { throw ValueError("Enter a new master password.") }
        if account.server == nil { return try account.changePassword(newPassword) }
        let server = try loggedIn(account)
        defer { server.logout() }
        try account.changePassword(newPassword) { sealed, login in try server.putKeyset(login, sealed) }
    }

    /// Settings -> Sync when I unlock: on this device, off until turned on (the PC's sync_on_unlock).
    public static func syncOnUnlock(_ account: Account) -> Bool { account.server != nil && account.info.flag("sync_on_unlock") }

    public static func setSyncOnUnlock(_ account: Account, _ on: Bool) throws { try account.setInfo("sync_on_unlock", .bool(on)) }

    /// Right after every unlock, whatever "Sync when I unlock" says (owner,
    /// 2026-11-30; the PC's check_membership): is this account still a member
    /// of each shared vault? A vault of someone else's (this account is an
    /// editor or reader) that the server no longer lists for it -- it was
    /// removed, or the owner deleted the vault -- is deleted here, as the next
    /// sync would. Nothing else is changed and nothing is sent: entries, names
    /// and keys wait for a sync.
    ///
    /// Returns the names of the vaults deleted. A server that cannot be
    /// reached throws (the caller says nothing: the vaults stay as they were
    /// until the server answers).
    @discardableResult
    public static func checkMembership(_ account: Account) throws -> [String] {
        let server = try loggedIn(account)
        let listed: Set<String>
        do {
            defer { server.logout() }
            if try !server.hasVaults() || !server.hasSignedKeys() { return [] }
            listed = Set((try server.me()["vaults"]?.arrayValue ?? []).compactMap { $0.text("id") })
        }
        var removed: [String] = []
        for vaultId in account.vaultIds() {
            if vaultId == account.personalId || listed.contains(vaultId) { continue }
            // made here, or an owner's: the sync decides
            if !account.vaultRecord(vaultId).flag("on_server") || account.vaultRole(vaultId) == AccountStore.ROLE_OWNER {
                continue
            }
            let name = try account.vaultFile(vaultId).name
            try account.deleteVault(vaultId)
            removed.append(name)
        }
        return removed
    }

    // ------------------------------------------------------------------ sharing (the PC's phase 4)
    /// Why a vault cannot be shared right now, or "" when it can (sharing_ui.can_share).
    public static func whyNotShare(_ account: Account, _ vaultId: String) -> String {
        if vaultId == account.personalId { return "The Personal vault is yours alone. Make another vault to share." }
        if account.server == nil { return "Put the account on a server first (Settings \u{2192} Sync server)." }
        let record = account.vaultRecord(vaultId)
        if record.flag("gone_from_server") { return "This vault is no longer on the server." }
        if !record.flag("on_server") { return "Press Sync once, so the vault is on the server." }
        return ""
    }

    /// A server session that can share, for `work`; logged out after.
    public static func sharing<T>(_ account: Account, _ work: (AccountServer) throws -> T) throws -> T {
        let server = try loggedIn(account)
        defer { server.logout() }
        if try !server.hasSharing() || !server.hasSignedKeys() {
            throw SyncError("This server cannot share vaults yet: it needs SecretSpace Server 2.0.0 or newer.")
        }
        return try work(server)
    }

    /// Give the account behind `keys` (looked up, and its fingerprint
    /// confirmed by the user) the vault's key, wrapped so that only it can
    /// open it. The server stores the wrapped copy, never the key itself.
    public static func shareVault(_ account: Account, _ server: AccountServer, _ vaultId: String, _ keys: ContactKeys,
                                  _ role: String) throws {
        if account.vaultRole(vaultId) != AccountStore.ROLE_OWNER { throw SyncError("Only an owner of this vault can share it.") }
        let file = try account.vaultFile(vaultId)
        if file.personal { throw SyncError("The personal vault cannot be shared; make another vault for that.") }
        let wrapped = try AccountCrypto.wrapKey(recipientPublic: keys.publicKey, vaultKey: file.vaultKey, vaultId: file.id,
                                                member: keys.username, fmt: file.fmt)
        try server.putMember(vaultId, keys.username, role, wrappedKey: wrapped,
                             keySig: try signKey(account, vaultId, file.generation, keys.username, wrapped))
        try trustContact(account, keys, true)
        let count = try server.members(vaultId)["members"]?.arrayValue?.count ?? 1
        try account.markVault(vaultId, ("members", .int(Int64(max(1, count)))))
    }

    public struct Member {
        public let username: String
        public let role: String
        public let addedBy: String
        public let addedAt: String
        public let me: Bool
        public let verified: Bool
    }

    /// The vault's members as the server lists them, with "me" and "fingerprint checked on this phone".
    public static func listMembers(_ account: Account, _ server: AccountServer, _ vaultId: String) throws -> [Member] {
        let found = (try server.members(vaultId)["members"]?.arrayValue ?? []).compactMap { m -> Member? in
            guard case .object = m else { return nil }
            let name = m.text("username") ?? ""
            return Member(username: name, role: m.text("role") ?? "", addedBy: m.text("added_by") ?? "",
                          addedAt: m.text("added_at") ?? "", me: name == account.username,
                          verified: account.contact(name)?.verified == true)
        }
        try account.markVault(vaultId, ("members", .int(Int64(max(1, found.count)))))
        return found
    }

    /// Has every member (or every one of `names`) an account in the current format?
    public static func membersConverted(_ listing: JSON, _ names: [String]? = nil) -> Bool {
        let members = (listing["members"]?.arrayValue ?? []).filter {
            guard case .object = $0 else { return false }
            return names == nil || names!.contains($0.text("username") ?? "")
        }
        return !members.isEmpty && members.allSatisfy { AccountCrypto.formatOf($0.int("format")) == AccountCrypto.NOW }
    }

    /// Give a vault a new key, taking `remove` out in the same step (what
    /// Remove does), so a removed member can open nothing written afterwards.
    /// The vault is synced first, so what goes under the new key is what
    /// everybody agrees on; a sync that needs the user's decision stops this
    /// with nothing changed. Returns the vault's data as it now is here
    /// (the PC's account_sync.change_key).
    @discardableResult
    public static func changeKey(_ account: Account, _ server: AccountServer, _ vaultId: String, _ local: Obj,
                                 remove: [String] = []) throws -> Obj {
        if account.vaultRole(vaultId) != AccountStore.ROLE_OWNER { throw SyncError("Only an owner of this vault can do that.") }
        let sync = try VaultSync(account, server, vaultId)
        let result = try sync.prepare(local)
        if !result.conflicts.isEmpty {
            throw SyncError("This vault has changes here and on the server that need your decision. Press Sync first, " +
                            "then try again.")
        }
        let merged = try sync.commit(local)
        if Entries.tooNew(merged) {
            throw SyncError("This vault was changed by a newer SecretSpace. Update SecretSpace, then try again.")
        }
        let file = sync.file
        let listing = try server.members(vaultId)
        if (listing.int("key_generation") ?? 0) != file.generation {
            throw SyncError("This vault's key was changed on another device. Press Sync first, then try again.")
        }
        let names = (listing["members"]?.arrayValue ?? []).compactMap { $0.text("username") }
        let missing = remove.filter { !names.contains($0) }
        if !missing.isEmpty { throw SyncError("Not a member any more: " + missing.joined(separator: ", ") + ".") }
        let staying = names.filter { !remove.contains($0) }
        // The new key in the current format once every member who stays has converted; else the old one.
        let fmt = membersConverted(listing, staying) ? AccountCrypto.NOW : AccountCrypto.OLD
        let newKey = AccountCrypto.newVaultKey()
        let generation = file.generation + 1
        var wrapped: [(String, String)] = []
        for name in staying {
            let pub: Data
            if name == account.username {
                pub = try AccountCrypto.publicKeyOf(account.keyset)
            } else {
                let keys = try lookupContact(account, server, name)
                if keys.status == "changed" {
                    throw KeyChanged("The server now gives different keys for \u{201C}\(name)\u{201D} than this phone has " +
                                     "seen before. Nothing was changed. Check with \(name) (Members \u{2192} Check), or " +
                                     "remove them too.")
                }
                if keys.status == "new" { try trustContact(account, keys, false) }
                pub = keys.publicKey
            }
            wrapped.append((name, try AccountCrypto.wrapKey(recipientPublic: pub, vaultKey: newKey, vaultId: file.id,
                                                            member: name, fmt: fmt)))
        }
        let sigs = try wrapped.map { ($0.0, JSON.string(try signKey(account, vaultId, generation, $0.0, $0.1))) }
        let body: JSON = .object([
            ("generation", .int(Int64(generation))),
            ("remove", .array(remove.map { .string($0) })),
            ("wrapped_keys", .object(wrapped.map { ($0.0, .string($0.1)) })),
            ("key_sigs", .object(sigs)),
            ("name", .string(try AccountCrypto.sealVaultName(vaultKey: newKey, vaultId: file.id, name: file.name, fmt: fmt))),
            ("blob", .string(try AccountCrypto.encryptVault(vaultKey: newKey, vaultId: file.id,
                                                            keyGeneration: UInt32(clamping: generation),
                                                            data: Py.json(try Entries.validateVault(Py.deepCopyObj(merged))),
                                                            fmt: fmt))),
            ("revision", .int(Int64(sync.revision))),
        ])
        let view = try server.rotate(vaultId, body)
        // The server has it; now this phone. (Interrupted here, the next sync takes the key from the server.)
        try account.rekeyVault(vaultId, wrapped.first { $0.0 == account.username }!.1, generation)
        try account.markVault(vaultId, ("key_signer", .string(account.username)))
        try account.vaultFile(vaultId).saveBase(merged, baseOrigin(server.url, view.int("revision") ?? (sync.revision + 1)))
        try account.markVault(vaultId, ("members", .int(Int64(staying.count))))
        return merged
    }

    /// The vaults a sync covers: the personal one, and every other on the server.
    public static func syncableVaults(_ account: Account, _ server: AccountServer) throws -> [String] {
        if try !server.hasVaults() || !server.hasSignedKeys() { return [account.personalId] }
        return account.vaultIds().filter {
            let r = account.vaultRecord($0)
            return $0 == account.personalId || (r.flag("on_server") && !r.flag("gone_from_server"))
        }
    }

    // ------------------------------------------------------------------ signing in
    public struct SignedIn {
        public let account: Account
        /// The personal vault, when it was fetched now.
        public let personal: Obj?
        public let changes: VaultChanges
    }

    /// Bring an account from the server onto this device: a new phone, or
    /// this one after the master password was changed on another device.
    /// `secretKeyText` comes from the Emergency Kit; it may be left out when
    /// this device already keeps the account's Secret Key. An account no
    /// device has converted from SecretSpace 3 yet is refused
    /// (NeedsConversion): the phone leaves that to a PC.
    public static func signIn(_ store: AccountStore, _ url: String, _ caFile: String, _ username: String,
                              _ password: String, _ secretKeyText: String? = nil) throws -> SignedIn {
        let server = try AccountServer(url, caFile: caFile)
        try server.checkApi()
        let pre = try server.prelogin(username)
        let given = pre.text("username") ?? ""
        let name = given.isEmpty ? username : given

        let secret: Data
        if let text = secretKeyText, !Py.strip(text).isEmpty {
            secret = try AccountCrypto.parseSecretKey(text)
        } else if store.accountExists(name) {
            secret = try store.storedSecret(name, password)
        } else {
            throw SecretKeyNeeded(username: name)
        }
        let cannotUse = SyncError("The server sent sign-in details this version cannot use.")
        guard let kdf = pre.obj("kdf") else { throw cannotUse }
        let salt: Data
        let cost: [Int]
        do {
            salt = try AccountCrypto.unb64(kdf.text("salt"), "salt")
            cost = try ["passes", "memory_kib", "lanes"].map { guard let n = kdf.int($0) else { throw cannotUse }; return n }
        } catch {
            throw cannotUse
        }
        let (auk, login) = try AccountCrypto.deriveAccountKeys(password, secretKey: secret, username: name, salt: salt,
                                                               passes: cost[0], memoryKib: cost[1], lanes: cost[2])
        do {
            try server.login(name, login)
        } catch is LoginFailed {
            let oldLogin = try AccountCrypto.deriveAccountKeys(password, secretKey: secret, username: name, salt: salt,
                                                               passes: cost[0], memoryKib: cost[1], lanes: cost[2],
                                                               fmt: AccountCrypto.OLD).login
            do {
                try server.login(name, oldLogin)
            } catch is LoginFailed {
                throw LoginFailed("Wrong username, master password or Secret Key.")
            }
            server.logout()
            throw NeedsConversion(username: name)
        }
        defer { server.logout() }
        let me = try server.me()
        let keyset: Keyset
        do {
            keyset = try AccountCrypto.openKeyset(key: auk, blob: me.text("keyset") ?? "")
        } catch is CryptoError {
            throw SyncError("The server's copy of the account does not open with these details. Nothing was changed.")
        }
        let hadIt = store.accountExists(name)
        var u = Substring(url)
        while u.hasSuffix("/") { u = u.dropLast() }
        let account = try store.adoptFromServer(name, me, keyset, secret, login, password,
                                                .object([("url", .string(String(u))), ("ca_file", .string(caFile))]))
        var data: Obj? = nil
        if !hadIt || !account.hasVaultFile {
            let stored = try server.getVault(me.text("personal_vault")!)
            let file = try account.vaultFile()
            let fetched = try stored.blob.map { try file.decrypt($0) } ?? Entries.emptyVault()
            try file.save(fetched)
            if stored.blob != nil { try file.saveBase(fetched, baseOrigin(server.url, stored.revision)) }
            data = fetched
        }
        // The account's other vaults come with it, so a new phone opens with everything.
        let changes = try reconcileVaults(account, server)
        for vaultId in try syncableVaults(account, server) {
            let file = try account.vaultFile(vaultId)
            if file.personal || file.hasFile { continue }
            let stored = try server.getVault(vaultId)
            let fetched = try stored.blob.map { try file.decrypt($0) } ?? Entries.emptyVault()
            try file.save(fetched)
            if stored.blob != nil { try file.saveBase(fetched, baseOrigin(server.url, stored.revision)) }
        }
        return SignedIn(account: account, personal: data, changes: changes)
    }
}

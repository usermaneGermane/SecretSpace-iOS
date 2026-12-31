import Foundation

/// An account and its server: signing in, whose vault keys to trust, the
/// account's list of vaults made the same here and there, sharing, keys,
/// passwords (the PC's account_sync.py).
public enum AccountSync {
    /// What sharing with an account that has no post-quantum keys says (5.0, DESIGN-PQC.md §14 item 7).
    public static let NO_PQ_KEYS = "\u{201C}{name}\u{201D} has no post-quantum keys yet, and SecretSpace 5.0 shares " +
        "vaults only post-quantum. Ask {name} to update SecretSpace to 5.0 and sync once, then try again."

    public static func noPqKeys(_ name: String) -> String { NO_PQ_KEYS.replacingOccurrences(of: "{name}", with: name) }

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

    /// Does this device add `key_sig_pq` to the keys it signs? Always from
    /// 5.0 (DESIGN-PQC.md §14 item 2): the server (pq-only) refuses a wrapped
    /// key without one. Before iOS 26 never: such an iPhone writes no wrapped
    /// key of a vault other than the personal one (owner decision I).
    public static func signsPq(_ account: Account, _ server: AccountServer) throws -> Bool { account.pqReady }

    /// The ML-DSA-65 signature over the SAME key message as `signKey`, or ""
    /// when this device does not write one (`signsPq`).
    public static func signKeyPq(_ account: Account, _ server: AccountServer, _ vaultHex: String, _ generation: Int,
                                 _ member: String, _ wrappedKey: String) throws -> String {
        if try !signsPq(account, server) { return "" }
        return try AccountCrypto.signPq(account.keyset, try keyMessage(vaultHex, generation, member, wrappedKey,
                                                                       account.username))
    }

    /// The signer's checked ML-DSA key for a `key_sig_pq`, or nil; and the
    /// contact keys to remember once the vault key is taken, or nil.
    static func signerMldsa(_ account: Account, _ server: AccountServer, _ signer: String, _ seen: Account.Contact?,
                            _ looked: ContactKeys?) throws -> (Data?, ContactKeys?) {
        if signer == account.username { return (try AccountCrypto.mldsaPublicOf(account.keyset), nil) }
        if let looked { return (looked.mldsaPublic, nil) }                 // first sight: just looked up
        if let known = seen?.mldsaPublic { return (known, nil) }
        // Known before they turned post-quantum on: their PQ keys now, checked against the signing key this
        // device already has (as in step 1).
        let keys = try lookupContact(account, server, signer)
        guard keys.status == "known", let mldsa = keys.mldsaPublic else { return (nil, nil) }
        return (mldsa, keys)
    }

    /// Take the vault key the server lists (`there`, one vault of /v2/me)
    /// or raise KeyNotTrusted. Returns who signed it. For a vault this
    /// device does not have yet (`heldFrom` nil) the signer may be anyone,
    /// remembered on first sight; for one it has, the signer must be whoever
    /// signed the key held now, or someone whose fingerprint was compared.
    ///
    /// Post-quantum (DESIGN-PQC.md §14 item 3, 5.0): when the signer's PQ keys
    /// are known here, `key_sig_pq` is REQUIRED and must verify with the
    /// signer's checked ML-DSA key, or the key is refused. Known means:
    ///
    /// - this account's own, once this device has seen them on the server
    ///   (`ownPqKnown`; default `Account.pqKeysSeen`, as it was before this
    ///   sync published anything; it never goes back, so a server that hides
    ///   the keys later cannot reopen the window): the device that published
    ///   them back-filled every copy this account signed in that same sync;
    /// - a contact's stored (pinned) PQ keys, or the checked ones just looked
    ///   up for a signer seen for the first time.
    ///
    /// A key without `key_sig_pq` from a signer whose PQ keys are not known
    /// here is taken on Ed25519 alone: the back-fill window, closed by the
    /// signer's next sync (back-fill runs at every sync). A `key_sig_pq` that
    /// is there is always checked, as in step 2a -- and refused on an iPhone
    /// before iOS 26, which cannot check it (a sync there never gets this far
    /// for such a vault: it skips it, owner decision I). `pqAvailable` is
    /// there for the tests.
    @discardableResult
    public static func checkKey(_ account: Account, _ server: AccountServer, _ there: JSON, _ name: String,
                                heldFrom: String? = nil, ownPqKnown: Bool? = nil,
                                pqAvailable: Bool = AccountCrypto.pqAvailable) throws -> String {
        let signer = there.text("key_signer") ?? ""
        let sig = there.text("key_sig") ?? ""
        let wrapped = there.text("wrapped_key") ?? ""
        if sig.isEmpty || signer.isEmpty {
            throw KeyNotTrusted("The server's key for the vault \u{201C}\(name)\u{201D} has no signature (it was put there " +
                                "by an older SecretSpace). Sync once from a device that already has this vault, or ask " +
                                "its owner to change the vault's key (Members \u{2192} Change key). Nothing was changed.")
        }
        let pqSig = there.text("key_sig_pq") ?? ""
        if !pqSig.isEmpty && !pqAvailable {
            throw KeyNotTrusted("The key the server offers for the vault \u{201C}\(name)\u{201D} carries a post-quantum " +
                                "signature by \u{201C}\(signer)\u{201D}, which needs iOS 26 or newer to check. Update " +
                                "this iPhone to iOS 26, then sync again. Nothing was changed, and nothing of this vault " +
                                "was sent.")
        }
        var seen: Account.Contact? = nil
        var looked: ContactKeys? = nil
        let key: Data
        if signer == account.username {
            key = try AccountCrypto.signingKeyOf(account.keyset)
        } else {
            seen = account.contact(signer)
            let newVault = heldFrom == nil
            if let seen, newVault || seen.verified || signer == heldFrom {
                key = seen.signingKey
            } else if seen == nil && newVault {
                // Remembered only once the key checks out (below).
                let keys = try lookupContact(account, server, signer)
                looked = keys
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
        var noted: ContactKeys? = nil
        if pqSig.isEmpty {
            let known = signer == account.username ? (ownPqKnown ?? account.pqKeysSeen)
                : (looked?.mldsaPublic ?? seen?.mldsaPublic) != nil
            if known {
                throw KeyNotTrusted("The key the server offers for the vault \u{201C}\(name)\u{201D} has no post-quantum " +
                                    "signature, though \u{201C}\(signer)\u{201D} has post-quantum keys and SecretSpace 5.0 " +
                                    "requires it. Nothing was changed, and nothing of this vault was sent. \(signer) adds " +
                                    "it with their next sync; sync again after that.")
            }
        } else {
            let (mldsa, toNote) = try signerMldsa(account, server, signer, seen, looked)
            noted = toNote
            guard let mldsa else {
                throw KeyNotTrusted("The key the server offers for the vault \u{201C}\(name)\u{201D} carries a " +
                                    "post-quantum signature by \u{201C}\(signer)\u{201D}, but this phone cannot check " +
                                    "\(signer)'s post-quantum keys. Nothing was changed, and nothing of this vault was sent.")
            }
            if !AccountCrypto.verifyPq(mldsa, message, pqSig) {
                throw KeyNotTrusted("The post-quantum signature on the key the server offers for the vault " +
                                    "\u{201C}\(name)\u{201D} is not by \u{201C}\(signer)\u{201D} as it claims. Nothing " +
                                    "was changed, and nothing of this vault was sent. If this keeps happening, do not " +
                                    "trust this server with that vault.")
            }
        }
        if let looked { try trustContact(account, looked, false) }
        if let noted { try notePqKeys(account, noted) }
        return signer
    }

    /// Back-fill (step 2a; every sync from 5.0): the copies of a vault key
    /// that this account signed with Ed25519 before it had post-quantum keys
    /// get their `key_sig_pq` now, so existing vaults gain it without a new
    /// key.
    ///
    /// - Its own copy (`there`, from /v2/me).
    /// - Other members' copies it signed (an owner who shared or changed the
    ///   key): a server with pq2 hands each such copy back to its signer in
    ///   /members (`signed`), and to nobody else.
    ///
    /// Only what was just recomputed is signed: the key generation must be the
    /// one this device holds, its own copy must be the key it holds, and the
    /// Ed25519 signature on the server must be this account's over exactly the
    /// recomputed key message -- a copy the server changed is never signed.
    /// Returns whether any signature was sent.
    @discardableResult
    public static func backfillKeySigPq(_ account: Account, _ server: AccountServer, _ vaultId: String,
                                        _ there: JSON) throws -> Bool {
        if try !signsPq(account, server) { return false }
        let record = account.vaultRecord(vaultId)
        let held = record.int("key_generation") ?? 0
        var sent = try backfillOne(account, server, vaultId, held, account.username, there,
                                   there.text("key_signer") == account.username &&
                                       (there.text("wrapped_key") ?? "") == record.text("wrapped_key") &&
                                       (there.int("key_generation") ?? 0) == held)
        if (there.int("members") ?? 1) < 2 { return sent }                 // nobody else holds a copy
        let listing = try server.membersOnce(vaultId)
        if (listing.int("key_generation") ?? 0) != held { return sent }    // changed meantime: next sync
        for m in listing["members"]?.arrayValue ?? [] {
            guard case .object = m else { continue }
            let name = m.text("username") ?? ""
            guard !name.isEmpty, name != account.username, let signed = m.obj("signed") else { continue }
            sent = try backfillOne(account, server, vaultId, held, name, signed, true) || sent
        }
        return sent
    }

    /// Sign `member`'s copy (wrapped_key, key_sig, key_sig_pq) when it has no
    /// PQ signature yet and its Ed25519 one is this account's over the key
    /// message recomputed here.
    static func backfillOne(_ account: Account, _ server: AccountServer, _ vaultId: String, _ generation: Int,
                            _ member: String, _ copy: JSON, _ ours: Bool) throws -> Bool {
        let wrapped = copy.text("wrapped_key") ?? ""
        let keySig = copy.text("key_sig") ?? ""
        if !ours || wrapped.isEmpty || keySig.isEmpty || !(copy.text("key_sig_pq") ?? "").isEmpty { return false }
        let message: Data
        do {
            message = try keyMessage(vaultId, generation, member, wrapped, account.username)
        } catch is CryptoError {
            return false                                    // not a wrapped key this version knows
        }
        if !AccountCrypto.verify(signingKey: try AccountCrypto.signingKeyOf(account.keyset), message: message,
                                 signature: keySig) { return false }
        do {
            try server.putKeySigPq(vaultId, member, try AccountCrypto.signPq(account.keyset, message))
        } catch is SyncError {
            return false                                    // another device was first: it is there
        }
        return true
    }

    public struct ContactKeys {
        public let username: String
        public let publicKey: Data
        public let signingKey: Data
        public let fingerprint: String
        /// "new", "known" or "changed".
        public let status: String
        public let verified: Bool
        /// Post-quantum keys, only when both their signatures checked out; else nil.
        public let mlkemPublic: Data?
        public let mldsaPublic: Data?
        /// Said when the server's PQ keys did not check out (they were ignored), else "".
        public let pqWarning: String

        public init(username: String, publicKey: Data, signingKey: Data, fingerprint: String, status: String,
                    verified: Bool, mlkemPublic: Data? = nil, mldsaPublic: Data? = nil, pqWarning: String = "") {
            self.username = username
            self.publicKey = publicKey
            self.signingKey = signingKey
            self.fingerprint = fingerprint
            self.status = status
            self.verified = verified
            self.mlkemPublic = mlkemPublic
            self.mldsaPublic = mldsaPublic
            self.pqWarning = pqWarning
        }

        /// Is `fingerprint` version 2 (5.0: the PQ keys checked out and are in it)?
        public var fingerprintV2: Bool { mlkemPublic != nil && mldsaPublic != nil }
    }

    /// The name in a reply, as the server spells it: it must be the one asked for, in any letter case (as the server
    /// compares names).
    static func sameName(_ asked: String, _ reply: JSON) throws -> String {
        let given = reply.text("username") ?? ""
        if given.isEmpty { return asked }
        if given.lowercased() != asked.lowercased() {
            throw SyncError("The server was asked for \u{201C}\(asked)\u{201D} and answered about " +
                            "\u{201C}\(given.prefix(64))\u{201D}. Nothing was changed. Do not trust this server with " +
                            "shared vaults.")
        }
        return given
    }

    /// Another account's keys from the server, set against what this device
    /// saw before. The reply must be about the name asked for: a server that
    /// answers "bob" with "bob2" and her keys would otherwise get past the keys
    /// remembered for bob. Nothing is remembered here; `trustContact` does that.
    public static func lookupContact(_ account: Account, _ server: AccountServer, _ username: String) throws -> ContactKeys {
        let reply = try server.publicKeys(username)
        let name = try sameName(username, reply)
        let pub = try? AccountCrypto.unb64(reply.text("public_key"), "key")
        let signing = try? AccountCrypto.unb64(reply.text("signing_key") ?? "", "key")
        guard let pub, let signing, pub.count == 32 else { throw SyncError("The server sent keys this version cannot use.") }
        if signing.count != 32 {
            throw SyncError("\u{201C}\(name)\u{201D} has not used a SecretSpace version that can share vaults yet. Ask " +
                            "them to update and sync once.")
        }
        if name.lowercased() == account.username.lowercased() { throw SyncError("That is your own account.") }
        // Post-quantum keys (DESIGN-PQC.md §3): taken only when both signatures hold -- Ed25519 by the signing
        // key above, ML-DSA by the new key itself. A bad signature means no PQ keys, never trusted ones. An
        // iPhone before iOS 26 cannot check them, and so takes none.
        var mlkem: Data? = nil
        var mldsa: Data? = nil
        var pqWarning = ""
        var pqFields: [String: String] = [:]
        for k in PQ_FIELDS { pqFields[k] = reply.text(k) ?? "" }
        if AccountCrypto.pqAvailable && pqFields.values.contains(where: { !$0.isEmpty }) {
            do {
                (mlkem, mldsa) = try AccountCrypto.verifyPqKeys(signing, name, pqFields)
            } catch is CryptoError {
                pqWarning = "The server's post-quantum keys for \u{201C}\(name)\u{201D} do not check out; they were ignored."
            }
        }
        var status = "new"
        var verified = false
        if let seen = account.contact(username) {
            var same = seen.publicKey == pub && seen.signingKey == signing
            // PQ keys are set once: different ones, or none where there were some, is a change like the other
            // keys. (Some where there were none is the account turning post-quantum on.)
            if seen.mlkemPublic != nil && (seen.mlkemPublic != mlkem || seen.mldsaPublic != mldsa) { same = false }
            status = same ? "known" : "changed"
            verified = same && seen.verified
        }
        // Version 2 (5.0) over the PQ keys too when they checked out; an account without them still has the first one.
        return ContactKeys(username: name, publicKey: pub, signingKey: signing,
                           fingerprint: AccountCrypto.accountFingerprint(publicKey: pub, signingKey: signing,
                                                                         mlkemPublic: mlkem, mldsaPublic: mldsa),
                           status: status, verified: verified, mlkemPublic: mlkem, mldsaPublic: mldsa,
                           pqWarning: pqWarning)
    }

    static let PQ_FIELDS = ["mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa"]

    public static func trustContact(_ account: Account, _ keys: ContactKeys, _ verified: Bool) throws {
        try account.rememberContact(keys.username, keys.publicKey, keys.signingKey, verified,
                                    mlkemPublic: keys.mlkemPublic, mldsaPublic: keys.mldsaPublic)
    }

    /// A known contact who has since published checked PQ keys: remember them, keeping whether the fingerprint was compared.
    public static func notePqKeys(_ account: Account, _ keys: ContactKeys) throws {
        guard let seen = account.contact(keys.username) else { return }
        if keys.status == "known" && keys.mlkemPublic != nil && seen.mlkemPublic == nil {
            try trustContact(account, keys, seen.verified)
        }
    }

    // ------------------------------------------------------------------ who may get a vault's key
    // The server keeps the list of a vault's members, so it can add anybody to
    // it. A new key therefore goes only to the members this user gave access to
    // or confirmed FOR THAT VAULT on this phone (Account.confirmedMembers), with
    // the keys seen then. Being a known contact, or a member of another vault,
    // is not enough, and nothing the server says about a member (role, wrap,
    // format) changes that.

    /// The names in a /members reply, each once.
    static func memberNames(_ listing: JSON) -> [String] {
        var names: [String] = []
        for m in listing["members"]?.arrayValue ?? [] {
            if let name = m.text("username"), !name.isEmpty, !names.contains(name) { names.append(name) }
        }
        return names
    }

    /// May the account behind `keys` get this vault's key: confirmed for it, and still with the keys seen then?
    public static func isConfirmed(_ account: Account, _ vaultId: String, _ keys: ContactKeys) -> Bool {
        keys.status == "known" && account.memberConfirmed(vaultId, keys.username)
    }

    /// The user compared the fingerprint of `keys` and says this person belongs in this vault.
    public static func confirmMember(_ account: Account, _ vaultId: String, _ keys: ContactKeys) throws {
        if !keys.fingerprintV2 { throw SyncError(noPqKeys(keys.username)) }
        try trustContact(account, keys, true)
        try account.confirmMember(vaultId, keys.username, keys.fingerprint)
    }

    /// Another member of a vault, for "Check the members of this vault".
    public struct MemberCheck {
        public let username: String
        public let role: String
        public let keys: ContactKeys?
        /// Why there are no `keys`, or "".
        public let problem: String
        public let confirmed: Bool

        public init(username: String, role: String, keys: ContactKeys?, problem: String, confirmed: Bool) {
            self.username = username; self.role = role; self.keys = keys; self.problem = problem; self.confirmed = confirmed
        }
    }

    /// Every other member of a vault as the server lists them, with their keys looked up.
    public static func membersToCheck(_ account: Account, _ server: AccountServer, _ vaultId: String) throws -> [MemberCheck] {
        let listing = try server.members(vaultId)
        return try memberNames(listing).filter { $0 != account.username }.map { name in
            let role = (listing["members"]?.arrayValue ?? []).first { $0.text("username") == name }?.text("role") ?? ""
            do {
                let keys = try lookupContact(account, server, name)
                if !keys.fingerprintV2 {
                    return MemberCheck(username: name, role: role, keys: nil, problem: noPqKeys(name), confirmed: false)
                }
                return MemberCheck(username: name, role: role, keys: keys, problem: "",
                                   confirmed: isConfirmed(account, vaultId, keys))
            } catch let e as SyncError where !e.endsSync {
                return MemberCheck(username: name, role: role, keys: nil, problem: messageOf(e), confirmed: false)
            }
        }
    }

    // ------------------------------------------------------------------ post-quantum (DESIGN-PQC.md §14: always on)
    /// The account's PQ keys onto its server, once: at the first sync of an
    /// account that has none there (5.0: always, no switch). Notes whether the
    /// server holds THIS account's PQ keys (`Account.pqPublished`). Returns
    /// that. An iPhone before iOS 26 does nothing here (it cannot make them).
    @discardableResult
    public static func publishPqKeys(_ account: Account, _ server: AccountServer, me: JSON? = nil) throws -> Bool {
        if try !server.hasPq() || !AccountCrypto.pqAvailable { return false }
        let ours = AccountCrypto.b64(try AccountCrypto.mlkemPublicOf(account.keyset))
        let there = try (me ?? server.me()).text("mlkem_public") ?? ""
        if !there.isEmpty {
            // Set before (by this or another device of the account).
            try account.setPqPublished(there == ours)
            return account.pqPublished
        }
        do {
            try server.putPqKeys(try AccountCrypto.signPqKeys(account.keyset, account.username))
        } catch is Conflict409 {
            // Another device of the account was first: they are the same keys.
            try account.setPqPublished((try server.me().text("mlkem_public") ?? "") == ours)
            return account.pqPublished
        }
        try account.setPqPublished(true)
        return true
    }

    /// `key` wrapped for `name`: from 5.0 always the hybrid wrap
    /// (DESIGN-PQC.md §14 item 2), which exists only in the current format.
    /// A member without checked PQ keys gets nothing (SyncError), never a
    /// classic wrap; nor does anyone from an iPhone before iOS 26.
    static func wrap(_ account: Account, _ key: Data, _ vaultId: Data, _ fmt: Format, _ name: String,
                     _ keys: ContactKeys? = nil) throws -> String {
        if fmt != AccountCrypto.NOW {
            throw SyncError("This vault is still in the format of SecretSpace 3. It moves to the current one by itself " +
                            "at a sync once every member has updated; try again after that.")
        }
        if !AccountCrypto.pqAvailable { throw SyncError(AccountCrypto.PQ_VAULTS_NEED_IOS) }
        if name == account.username { return try account.wrapForSelf(key, vaultId, pq: true, fmt: fmt) }
        guard let them = keys else { throw ValueError("no keys for \(name)") }
        guard let mlkem = them.mlkemPublic, them.mldsaPublic != nil else { throw SyncError(noPqKeys(name)) }
        return try AccountCrypto.wrapKeyPq(recipientPublic: them.publicKey, recipientMlkemPublic: mlkem, vaultKey: key,
                                           vaultId: vaultId, member: name)
    }

    /// A vault made here, about to go onto the server for the first time: its
    /// key wrapped as a 5.0 server takes it (hybrid). The key has never left
    /// this device, so wrapping it again is safe.
    static func ownWrapForServer(_ account: Account, _ vaultId: String, _ record: JSON) throws -> JSON {
        let file = try account.vaultFile(vaultId)
        let wanted = file.fmt == AccountCrypto.NOW && account.pqReady
        if (AccountCrypto.wrapKind(record.text("wrapped_key") ?? "") == "pq") == wanted { return record }
        try account.markVault(vaultId, ("wrapped_key", .string(try account.wrapForSelf(file.vaultKey, file.id, pq: wanted,
                                                                                         fmt: file.fmt))))
        return account.vaultRecord(vaultId)
    }

    static func noteWrapKinds(_ account: Account, _ vaultId: String, _ kinds: [(String, String)], replace: Bool = false) throws {
        var known = replace ? JSON.emptyObject : (account.vaultRecord(vaultId).obj("wrap_kinds") ?? .emptyObject)
        for (member, kind) in kinds { known = known.with((member, .string(kind))) }
        try account.markVault(vaultId, ("wrap_kinds", known))
    }

    /// "pq", "classic", or "" when not known. A server with pq1 says it for
    /// every member in /members ("wrap", from the stored wrapped key's length);
    /// an older one does not, and then only what this account holds itself and
    /// what this device wrapped are known.
    public static func wrapKindOf(_ account: Account, _ vaultId: String, _ member: String, listed: JSON? = nil) -> String {
        if let found = listed?["wrap"] {
            let kind = found.stringValue ?? ""
            return kind == "pq" || kind == "classic" ? kind : ""
        }
        let record = account.vaultRecord(vaultId)
        if member == account.username, let held = record.text("wrapped_key"), !held.isEmpty {
            return AccountCrypto.wrapKind(held)
        }
        return record.obj("wrap_kinds")?.text(member) ?? ""
    }

    /// What `upgradeState` says about a vault: a new key by itself is not needed, or not possible yet; the user has
    /// to check the members first; now.
    public enum UpgradeState { case no, check, now }

    /// Owner decision U (DESIGN-PQC.md §14 item 5): does this vault get a new,
    /// post-quantum key at this sync? It is one this account owns (not the
    /// personal one, whose key lives in the keyset), on the server, whose
    /// copies are not all "pq" as the server lists them ("wrap"), and every
    /// member -- this account included -- has checked PQ keys and an account
    /// in the current format. Never before iOS 26.
    ///
    /// Nobody is asked about a key change that happens by itself, so it needs
    /// every other member to be confirmed for this vault on this phone
    /// (`isConfirmed`), or it does not happen: `.check`.
    public static func upgradeState(_ account: Account, _ server: AccountServer, _ vaultId: String) throws -> UpgradeState {
        let record = account.vaultRecord(vaultId)
        if vaultId == account.personalId || account.vaultRole(vaultId) != AccountStore.ROLE_OWNER ||
            !record.flag("on_server") || record.flag("gone_from_server") || !account.pqReady {
            return .no
        }
        let listing = try server.membersOnce(vaultId)
        let listed = (listing["members"]?.arrayValue ?? []).filter { if case .object = $0 { return true }; return false }
        if listed.isEmpty || !membersConverted(listing) { return .no }
        if listed.allSatisfy({ wrapKindOf(account, vaultId, $0.text("username") ?? "", listed: $0) == "pq" }) { return .no }
        var state = UpgradeState.now
        for name in memberNames(listing) where name != account.username {
            let keys: ContactKeys
            do {
                keys = try lookupContact(account, server, name)
            } catch is SyncError {
                return .no
            }
            if keys.mlkemPublic == nil { return .no }
            if !isConfirmed(account, vaultId, keys) { state = .check }
        }
        return state
    }

    public static func pqUpgradeDue(_ account: Account, _ server: AccountServer, _ vaultId: String) throws -> Bool {
        try upgradeState(account, server, vaultId) == .now
    }

    /// `upgradeState`, and the mark "Check the members of this vault" on the vault while that is what it waits for.
    private static func newKeyByItself(_ account: Account, _ server: AccountServer, _ vaultId: String) throws -> Bool {
        let state = try upgradeState(account, server, vaultId)
        if account.vaultRecord(vaultId).flag("check_members") != (state == .check) {
            try account.markVault(vaultId, ("check_members", .bool(state == .check)))
        }
        return state == .now
    }

    /// Owner decision U: at sync, every vault this account owns whose key is
    /// not yet post-quantum for every member gets a new one by itself, once
    /// every member has PQ keys -- the existing rotate (`changeKey`, nobody
    /// removed), which writes only hybrid wraps. At most once per vault per
    /// sync: the caller runs this once, after the vaults are synced.
    ///
    /// `local` maps vault id to its data here. Returns [(vault id, its data
    /// afterwards)] for the vaults upgraded. A vault that cannot be upgraded
    /// yet (a member without PQ keys, a sync decision pending, a key changed
    /// on another device meanwhile) is left for a later sync; nothing here is
    /// an error the user must act on. One with a member who is not confirmed
    /// here is marked for the user (`check_members`).
    public static func upgradeVaults(_ account: Account, _ server: AccountServer,
                                     _ local: [String: Obj]) throws -> [(String, Obj)] {
        try upgradeVaults(account, server, Array(local.keys)) { try changeKey(account, server, $0, local[$0]!) }
    }

    /// ... with `change` giving one of the vaults `ids` its new key.
    static func upgradeVaults(_ account: Account, _ server: AccountServer, _ ids: [String],
                              _ change: (String) throws -> Obj) throws -> [(String, Obj)] {
        var done: [(String, Obj)] = []
        for vaultId in account.vaultIds() {
            guard vaultId != account.personalId, ids.contains(vaultId) else { continue }
            do {
                if try !newKeyByItself(account, server, vaultId) { continue }
                done.append((vaultId, try change(vaultId)))
            } catch is SyncError {
                continue
            } catch is CryptoError {
                continue
            }
        }
        return done
    }

    // ------------------------------------------------------------------ sessions
    public static func serverFor(_ account: Account) throws -> AccountServer {
        guard let found = account.server else {
            throw SyncError("This account is not on a sync server yet. Sign in from a server first.")
        }
        return try AccountServer(found.text("url")!, caFile: found.text("ca_file") ?? "")
    }

    /// An account from before 6.0, just logged in: hand in the public key of its
    /// login, after which the session is a full one.
    private static func enrol(_ server: AccountServer, _ username: String, _ keyset: Keyset, _ loginKey: Data,
                              _ loginSeed: Data) throws {
        do {
            try server.putLoginKey(username, keyset, loginSeed)
        } catch let e as Conflict409 {
            // Another device was quicker, with the login of another password: then
            // this one fails now, as it should. Else the server is in step.
            server.logout()
            if try server.login(username, loginKey, loginSeed) { throw e }
        }
    }

    /// Log in, and hand in the login's public key where the server has none: an
    /// account from before 6.0, at the first login of its first device. A server
    /// that had it before is refused (LoginForgotten) unless the user said to
    /// `registerAgain`.
    private static func logIn(_ server: AccountServer, _ account: Account, registerAgain: Bool) throws {
        guard let login = account.loginKey, let seed = account.loginSeed else {
            throw SyncError("Lock and unlock the account once, then sync.")
        }
        if try !server.login(account.username, login, seed) { return }
        do {
            // AutoFill writes no account file, so it could not remember that the server has it.
            if account.store.readOnly { throw SyncError("Open SecretSpace and sync once.") }
            if account.loginKnown(server.url) && !registerAgain { throw LoginForgotten() }
            try enrol(server, account.username, account.keyset, login, seed)
        } catch {
            server.logout()                             // a session that can do next to nothing is not left behind
            throw error
        }
    }

    /// A server session for an open account. It logs itself in again, once,
    /// when the session ends half-way (`AccountServer.relogin`), so one sync
    /// is one login however many vaults it covers. `registerAgain`: the user
    /// confirmed what LoginForgotten asks about; it counts for the first login
    /// only.
    public static func loggedIn(_ account: Account, _ server: AccountServer? = nil,
                                registerAgain: Bool = false) throws -> AccountServer {
        try account.requireNames()                     // no known contacts to check anyone's keys against
        let session = try server ?? serverFor(account)
        if account.loginKey == nil || account.loginSeed == nil { throw SyncError("Lock and unlock the account once, then sync.") }
        try session.checkApi()
        account.serverVersion = session.version
        let again: (Bool) throws -> Void = { [unowned session] registerAgain in
            do {
                try logIn(session, account, registerAgain: registerAgain)
            } catch is LoginFailed {
                throw LoginFailed("The server did not accept this account's login. If the master password was changed " +
                                  "on another device, lock SecretSpace, enter the new password and choose " +
                                  "\u{201C}Changed it on another device?\u{201D}.")
            }
            do { try account.noteLoginKnown(session.url) } catch {
                session.logout()
                throw error
            }
        }
        try again(registerAgain)
        session.relogin = { try again(false) }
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
    /// unless it worked; the next Sync puts the vaults there. `registerAgain`: as
    /// for `loggedIn`.
    @discardableResult
    public static func connect(_ account: Account, _ url: String, _ caFile: String, _ signUpCode: String,
                               registerAgain: Bool = false) throws -> String {
        guard let login = account.loginKey, let seed = account.loginSeed else {
            throw SyncError("Lock and unlock the account once, then connect.")
        }
        try account.requireNames()
        let server = try AccountServer(Py.strip(url), caFile: caFile)
        try server.checkApi()
        var outcome = "joined"
        var published = false
        do {
            defer { server.logout() }
            do {
                try logIn(server, account, registerAgain: registerAgain)
            } catch is LoginFailed {
                if Py.strip(signUpCode).isEmpty {
                    throw LoginFailed("The server has no such account yet. Enter the server's sign-up code to create it there.")
                }
                // A 5.0 server takes a new account only with its post-quantum keys (decision I: not before iOS 26).
                if !AccountCrypto.pqAvailable { throw SyncError(AccountCrypto.PQ_SIGN_UP_NEEDS_IOS) }
                let files = try account.sealedFiles()
                try signUp(server, Py.strip(signUpCode), account.username, .object([
                    ("username", .string(account.username)),
                    ("login_key", .string(AccountCrypto.b64(login))),
                    ("login_public", .string(try AccountCrypto.loginPublicOf(seed))),
                    ("keyset", .string(files["keyset"]!)),
                    ("recovery", .string(files["recovery"]!)),
                ] + (files["recovery_sig"]!.isEmpty ? [] : [("recovery_sig", .string(files["recovery_sig"]!))]) + [
                    ("public_key", .string(AccountCrypto.b64(try AccountCrypto.publicKeyOf(account.keyset)))),
                    ("signing_key", .string(try account.signingKey)),
                    ("recovery_proof", .string(AccountCrypto.b64(try AccountCrypto.recoveryProof(account.keyset)))),
                    ("personal_vault", .string(account.personalId)),
                    // The four post-quantum fields: a 5.0 server requires them.
                ] + (try AccountCrypto.signPqKeys(account.keyset, account.username)).sorted { $0.key < $1.key }
                    .map { ($0.key, JSON.string($0.value)) }))
                if try server.login(account.username, login, seed) { throw LoginForgotten() }      // it got it a moment ago
                outcome = "created"
            }
            try checkPersonalVault(server, account.username, account.personalId)
            // Created with its PQ keys; joined: an older account's first 5.0 server gets them now if it has none.
            published = try outcome == "created" || publishPqKeys(account, server)
        }
        try account.setServer(server.url, caFile: caFile)
        try account.setPqPublished(published)              // (after: a new server forgets it)
        try account.noteLoginKnown(server.url)
        return outcome
    }

    // ------------------------------------------------------------------ the list of vaults
    public final class VaultChanges {
        public internal(set) var added: [String] = []
        public internal(set) var uploaded: [String] = []
        /// Not on the server (any more), kept here.
        public internal(set) var gone: [String] = []
        /// Someone else's vaults, no longer this account's: deleted here.
        public internal(set) var removed: [String] = []
        public internal(set) var renamed: [(String, String)] = []
        public internal(set) var rekeyed: [String] = []
        public internal(set) var roles: [(String, String)] = []
        public internal(set) var serverTooOld = false
        /// The vaults this step could not settle, and why (reconcileVaults with keepGoing). Nothing of them may be
        /// sent or given a new key in the same sync: the key the server offers may be the reason.
        public internal(set) var failed: [VaultFailure] = []
        /// Before iOS 26 (owner decision I): this account's vaults other than
        /// the personal one that the sync skipped -- by name, and how many new
        /// ones on the server it left (their names are sealed under keys this
        /// iPhone cannot open yet). Not an error: AccountCrypto.PQ_VAULTS_NEED_IOS says why.
        public internal(set) var needIos26: [String] = []
        public internal(set) var needIos26New = 0
        public var skippedBeforeIos26: Bool { !needIos26.isEmpty || needIos26New > 0 }
        public var any: Bool {
            !added.isEmpty || !uploaded.isEmpty || !gone.isEmpty || !removed.isEmpty || !renamed.isEmpty ||
                !rekeyed.isEmpty || !roles.isEmpty || serverTooOld
        }
    }

    /// One vault a sync left alone because of an error of its own.
    public struct VaultFailure {
        public let id: String
        /// Empty for a new one whose key was refused: its name is sealed. (`id` is empty too for one whose id is none.)
        public let name: String
        public let reason: String
    }

    static func positive(_ n: Int?) -> Int? { n.flatMap { $0 > 0 ? $0 : nil } }

    /// The further vaults in a /v2/me reply, in its order, and how many were
    /// left out for an id that is not written as one. An id names files on this
    /// phone and is compared as text, so "AB..." must never pass for "ab...".
    static func vaultsListed(_ account: Account, _ me: JSON) -> (order: [String], vaults: [String: JSON], bad: Int) {
        var order: [String] = [], vaults: [String: JSON] = [:], bad = 0
        for there in me["vaults"]?.arrayValue ?? [] {
            guard let id = there.text("id"), AccountStore.validVaultId(id) else { bad += 1; continue }
            if id == account.personalId || there.text("kind") == "personal" { continue }
            if vaults[id] == nil { order.append(id) }
            vaults[id] = there
        }
        return (order, vaults, bad)
    }

    /// Is this wrapped key the very vault key this phone holds?
    private static func isKeyHeld(_ account: Account, _ file: VaultFile, _ wrapped: String) -> Bool {
        (try? AccountCrypto.unwrapKey(account.keyset, wrapped: wrapped, vaultId: file.id, member: account.username)) == file.vaultKey
    }

    /// An older key can only come back from a server that lies (or a restored
    /// backup): the people removed since could read again.
    private static func oldKeyOffered(_ name: String) -> KeyNotTrusted {
        KeyNotTrusted("The server offers an older key for the vault \u{201C}\(name)\u{201D} than this phone has seen. " +
                      "Nothing was changed, and nothing of this vault was sent.")
    }

    /// This account's vault is not on its server: it stays on this phone, out
    /// of the sync, until the user deletes it or puts it (back) on the server.
    /// It is theirs now, whatever role the server gave last. `idTaken`: the
    /// server has another vault with its id (putVaultBack).
    private static func keepHere(_ account: Account, _ vaultId: String, idTaken: Bool = false) throws {
        try account.markVault(vaultId, ("on_server", .bool(true)), ("gone_from_server", .bool(true)),
                              ("id_taken", .bool(idTaken)), ("role", .string(AccountStore.ROLE_OWNER)),
                              ("confirmed_members", .emptyObject), ("check_members", .bool(false)))
    }

    /// Make the list of vaults the same on this device and on the server
    /// (`server` logged in); contents are synced afterwards. A vault of this
    /// account's (it is or ever was an owner) that is not on the server any
    /// more, or that the server does not take because it has another one with
    /// that id, is kept here, marked: deleting someone's entries is their
    /// decision, not a sync's. Someone else's vault (this account was only ever
    /// an editor or reader) gone from the list is deleted here too.
    /// `keepGoing` (a sync): an error of one vault goes to `failed` and the
    /// other vaults go on; without it, it is thrown.
    @discardableResult
    public static func reconcileVaults(_ account: Account, _ server: AccountServer,
                                       keepGoing: Bool = false) throws -> VaultChanges {
        let changes = VaultChanges()
        let extraHere = account.vaultIds().filter { $0 != account.personalId }
        let me = try server.me()
        let (listedOrder, listed, badIds) = vaultsListed(account, me)
        if try !server.hasVaults() || !server.hasSignedKeys() {
            changes.serverTooOld = !extraHere.isEmpty
            return changes
        }
        if try server.hasSharing() && (me.text("signing_key") ?? "").isEmpty { try server.putSigningKey(try account.signingKey) }
        if try server.hasRecovery() && !me.flag("can_recover") {
            try server.putRecoveryProof(try AccountCrypto.recoveryProof(account.keyset))
        }
        // Whether this device knew its own PQ keys to be on the server BEFORE this sync (checkKey): an account whose
        // keys are published only now (the first 5.0 sync of an older account, a direct jump) has own keys without
        // key_sig_pq until the back-fill below signs them.
        let ownPqKnown = account.pqKeysSeen
        try publishPqKeys(account, server, me: me)
        // Before iOS 26 (owner decision I) the vaults other than the personal one are left as they are: their keys
        // are post-quantum on a 5.0 server. Said in the summary, not an error.
        let pqHere = AccountCrypto.pqAvailable
        // A new phrase may have been made on another device: this one takes the copy that goes with it.
        try account.takeRecovery(me.text("recovery"), me.text("recovery_sig"))
        for _ in 0..<badIds {
            changes.failed.append(VaultFailure(id: "", name: "", reason: "the server gives it an id that is not a vault's"))
        }

        func settle(_ vaultId: String) throws {
            var record = account.vaultRecord(vaultId)
            var file = try account.vaultFile(vaultId)
            var offered = listed[vaultId]
            if offered == nil {
                if record.flag("on_server") && !account.wasOwner(vaultId) {
                    // Someone else's vault, no longer listed for this account: it was removed from it, or an owner
                    // deleted the vault. Its copy goes from this phone too (owner, 2026-11-28; the PC does the same).
                    // The copy of whoever ever owned it is kept below, whatever role the server says they have now.
                    try account.deleteVault(vaultId)
                    changes.removed.append(file.name)
                    return
                }
                if record.flag("on_server") {
                    if !record.flag("gone_from_server") {
                        try keepHere(account, vaultId)
                        changes.gone.append(file.name)
                    }
                    return
                }
                if !pqHere {
                    changes.needIos26.append(file.name)
                    return
                }
                record = try ownWrapForServer(account, vaultId, record)
                let wrapped = record.text("wrapped_key")!
                do {
                    try server.createVault(vaultId, try file.sealedName(), wrapped,
                                           try signKey(account, vaultId, file.generation, account.username, wrapped),
                                           try signKeyPq(account, server, vaultId, file.generation, account.username,
                                                         wrapped))
                    try account.markVault(vaultId, ("on_server", .bool(true)), ("gone_from_server", .bool(false)),
                                          ("key_signer", .string(account.username)),
                                          ("wrap_kinds", .object([(account.username, .string(AccountCrypto.wrapKind(wrapped)))])))
                    changes.uploaded.append(file.name)
                    return
                } catch is Conflict409 {
                    // The server has a vault with this id. Another device of this account may have put it there a
                    // moment ago: then it is listed by now, and this goes on as with any vault on both sides.
                    offered = vaultsListed(account, try server.me()).vaults[vaultId]
                    if offered == nil {
                        // Not for this account. Only the server says so, so the copy here is kept and the user told;
                        // it does not stop the sync.
                        try keepHere(account, vaultId, idTaken: true)
                        changes.gone.append(file.name)
                        return
                    }
                }
            }
            let there = offered!
            if !pqHere {
                changes.needIos26.append(file.name)
                return
            }
            if !record.flag("on_server") || record.flag("gone_from_server") {
                try account.markVault(vaultId, ("on_server", .bool(true)), ("gone_from_server", .bool(false)),
                                      ("id_taken", .bool(false)))
            }
            let generation = there.int("key_generation") ?? 0
            let held = record.int("key_generation") ?? 0
            let sameKey = isKeyHeld(account, file, there.text("wrapped_key") ?? "")
            if generation < held && !sameKey { throw oldKeyOffered(file.name) }
            if generation != held {
                // (A lower generation with the key held here: the vault was deleted and put on the server again, which
                // starts at 0.)
                let signer = try checkKey(account, server, there, file.name, heldFrom: record.text("key_signer") ?? "",
                                          ownPqKnown: ownPqKnown)
                do {
                    try account.rekeyVault(vaultId, there.text("wrapped_key") ?? "", generation)
                } catch is OldKey {
                    throw oldKeyOffered(file.name)
                } catch let e where e is CryptoError || e is ValueError {
                    throw SyncError("The new key of \u{201C}\(file.name)\u{201D} cannot be opened by this account " +
                                    "(\(messageOf(e))). Nothing was changed.")
                }
                try account.markVault(vaultId, ("key_signer", .string(signer)))
                if !sameKey { changes.rekeyed.append(file.name) }
                file = try account.vaultFile(vaultId)
            } else if sameKey && (there.text("wrapped_key") ?? "") != (record.text("wrapped_key") ?? "") {
                // The same key, wrapped again (another device put the vault on this server, or another member shared
                // it): nothing changes with it.
                try account.markVault(vaultId, ("wrapped_key", .string(there.text("wrapped_key")!)))
            } else if (there.text("wrapped_key") ?? "") != (record.text("wrapped_key") ?? "") {
                throw KeyNotTrusted("The server's key for the vault \u{201C}\(file.name)\u{201D} is not the one this phone " +
                                    "holds, though the vault's key was not changed. Nothing was changed, and nothing of " +
                                    "this vault was sent.")
            } else if (there.text("key_sig") ?? "").isEmpty {
                // signed meanwhile: nothing to add
                let wrappedHeld = record.text("wrapped_key")!
                _ = try? server.putKeySig(vaultId, try signKey(account, vaultId, held, account.username, wrappedHeld),
                                          try signKeyPq(account, server, vaultId, held, account.username, wrappedHeld))
                if (record.text("key_signer") ?? "").isEmpty {
                    try account.markVault(vaultId, ("key_signer", .string(account.username)))
                }
            }
            // A key this account signed before it had PQ keys gets its ML-DSA signature now (every sync; one
            // without key_sig gets none).
            try backfillKeySigPq(account, server, vaultId, there)
            let role = there.text("role").flatMap { AccountStore.ROLES.contains($0) ? $0 : nil } ?? AccountStore.ROLE_OWNER
            if role != account.vaultRole(vaultId) {
                try account.markVault(vaultId, ("role", .string(role)))
                changes.roles.append((file.name, role))
            }
            let count = positive(there.int("members")) ?? 1
            if count != (positive(record.int("members")) ?? 1) {
                try account.markVault(vaultId, ("members", .int(Int64(count))))
            }
            if !account.confirmedMembers(vaultId).isEmpty {
                // Whoever left is asked about again should they come back.
                try account.keepConfirmed(vaultId, count > 1 ? memberNames(try server.membersOnce(vaultId)) : [])
            }
            record = account.vaultRecord(vaultId)
            if record.flag("rename_pending") && role != AccountStore.ROLE_OWNER {
                try account.markVault(vaultId, ("rename_pending", .bool(false)))
                record = account.vaultRecord(vaultId)
            }
            if record.flag("rename_pending") {
                file = try account.vaultFile(vaultId)            // with the name it has by now
                try server.renameVault(vaultId, try file.sealedName())
                try account.renameTold(vaultId, file.name)
                return
            }
            // an unreadable name changes nothing
            guard let name = try? AccountStore.cleanVaultName(try file.openName(there.text("name") ?? "")) else { return }
            if name != file.name {
                do {
                    if try account.takeName(vaultId, name, from: file.name) { changes.renamed.append((file.name, name)) }
                } catch is ValueError {
                    // taken here: keep this device's name
                }
            }
        }

        func adopt(_ vaultId: String) throws {
            let there = listed[vaultId]!
            if !pqHere {
                changes.needIos26New += 1
                return
            }
            let signer = try checkKey(account, server, there, "(new on the server)", ownPqKnown: ownPqKnown)
            let file: VaultFile
            do {
                file = try account.adoptVault(vaultId, there.text("wrapped_key") ?? "", there.text("name") ?? "",
                                              role: there.text("role") ?? AccountStore.ROLE_OWNER,
                                              keyGeneration: there.int("key_generation") ?? 0,
                                              members: there.int("members") ?? 1)
            } catch is OldKey {
                throw oldKeyOffered("(new on the server)")
            } catch let e where e is CryptoError || e is ValueError {
                throw SyncError("The server lists a vault this account cannot open (\(messageOf(e))). Nothing was changed.")
            }
            try account.markVault(vaultId, ("key_signer", .string(signer)))
            try backfillKeySigPq(account, server, vaultId, there)
            changes.added.append(file.name)
        }
        func each(_ ids: [String], _ name: (String) -> String, _ work: (String) throws -> Void) throws {
            for id in ids {
                let called = name(id)                   // before: the vault may be gone after
                do { try work(id) } catch let e as SyncError where keepGoing && !e.endsSync {
                    changes.failed.append(VaultFailure(id: id, name: called, reason: messageOf(e)))
                }
            }
        }
        try each(extraHere, { (try? account.vaultFile($0).name) ?? "?" }, settle)
        try each(listedOrder.filter { !extraHere.contains($0) }, { _ in "" }, adopt)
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

    /// A vault that is not on the server and was kept here goes onto it
    /// (again) with the next sync, as this account's own with a first key (the
    /// PC's put_vault_back). Returns its id: a new one when the server has
    /// another vault under the old one.
    @discardableResult
    public static func putVaultBack(_ account: Account, _ vaultId: String) throws -> String {
        if account.vaultRecord(vaultId).flag("id_taken") { return try account.renewVault(vaultId).hex }
        try account.markVault(vaultId, ("on_server", .bool(false)), ("gone_from_server", .bool(false)),
                              ("role", .string(AccountStore.ROLE_OWNER)), ("key_generation", .int(0)),
                              ("members", .int(1)), ("key_signer", .string(account.username)),
                              ("confirmed_members", .emptyObject), ("check_members", .bool(false)))
        try account.vaultFile(vaultId).basePath.delete()      // agreed with a vault that is gone
        return vaultId
    }

    /// A new master password. On a server, the server learns it first: if it
    /// cannot be reached nothing changes anywhere (account_sync.change_password).
    public static func changePassword(_ account: Account, _ newPassword: String) throws {
        if newPassword.isEmpty { throw ValueError("Enter a new master password.") }
        if account.server == nil { return try account.changePassword(newPassword) }
        let server = try loggedIn(account)
        defer { server.logout() }
        try account.changePassword(newPassword) { sealed, login, seed in
            try server.putKeyset(account.username, account.keyset, login, seed, sealed)
        }
    }

    /// Settings -> Sync when I unlock: on this device, off until turned on (the PC's sync_on_unlock).
    public static func syncOnUnlock(_ account: Account) -> Bool { account.server != nil && account.info.flag("sync_on_unlock") }

    public static func setSyncOnUnlock(_ account: Account, _ on: Bool) throws { try account.setInfo("sync_on_unlock", .bool(on)) }

    /// Settings -> Sync after every change (6.0.1): on this device, on until turned off (the PC's sync_after_change).
    public static func syncAfterChange(_ account: Account) -> Bool {
        account.server != nil && account.info["sync_after_change"]?.boolValue != false
    }

    public static func setSyncAfterChange(_ account: Account, _ on: Bool) throws { try account.setInfo("sync_after_change", .bool(on)) }

    /// Right after every unlock, whatever "Sync when I unlock" says (owner,
    /// 2026-11-30; the PC's check_membership): is this account still a member
    /// of each shared vault? A vault of someone else's (this account was never
    /// its owner) that the server no longer lists for it -- it was
    /// removed, or the owner deleted the vault -- is deleted here, as the next
    /// sync would. Nothing else is changed and nothing is sent: entries, names
    /// and keys wait for a sync.
    ///
    /// Returns the names of the vaults deleted. A server that cannot be
    /// reached throws (the caller says nothing: the vaults stay as they were
    /// until the server answers).
    @discardableResult
    public static func checkMembership(_ account: Account, _ given: AccountServer? = nil) throws -> [String] {
        let server = try loggedIn(account, given)
        let listed: Set<String>
        do {
            defer { server.logout() }
            if try !server.hasVaults() || !server.hasSignedKeys() { return [] }
            listed = Set(vaultsListed(account, try server.me()).order)
        }
        var removed: [String] = []
        for vaultId in account.vaultIds() {
            if vaultId == account.personalId || listed.contains(vaultId) { continue }
            // made here, or an owner's: the sync decides
            if !account.vaultRecord(vaultId).flag("on_server") || account.wasOwner(vaultId) {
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
        // 5.0 shares only post-quantum (DESIGN-PQC.md §14 item 7).
        if keys.mlkemPublic == nil || keys.mldsaPublic == nil { throw SyncError(noPqKeys(keys.username)) }
        let wrapped = try wrap(account, file.vaultKey, file.id, file.fmt, keys.username, keys)
        try server.putMember(vaultId, keys.username, role, wrappedKey: wrapped,
                             keySig: try signKey(account, vaultId, file.generation, keys.username, wrapped),
                             keySigPq: try signKeyPq(account, server, vaultId, file.generation, keys.username, wrapped))
        try confirmMember(account, vaultId, keys)
        try noteWrapKinds(account, vaultId, [(keys.username, AccountCrypto.wrapKind(wrapped))])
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
        /// They may get this vault's next key (Account.confirmedMembers).
        public let confirmed: Bool
        /// How their copy of the vault key is wrapped: "pq", "classic" or "" (not known).
        public let wrap: String

        public init(username: String, role: String, addedBy: String, addedAt: String, me: Bool, verified: Bool,
                    confirmed: Bool = false, wrap: String = "") {
            self.username = username
            self.role = role
            self.addedBy = addedBy
            self.addedAt = addedAt
            self.me = me
            self.verified = verified
            self.confirmed = confirmed
            self.wrap = wrap
        }
    }

    /// The vault's members as the server lists them, with "me" and "fingerprint checked on this phone".
    public static func listMembers(_ account: Account, _ server: AccountServer, _ vaultId: String) throws -> [Member] {
        let found = (try server.members(vaultId)["members"]?.arrayValue ?? []).compactMap { m -> Member? in
            guard case .object = m else { return nil }
            let name = m.text("username") ?? ""
            return Member(username: name, role: m.text("role") ?? "", addedBy: m.text("added_by") ?? "",
                          addedAt: m.text("added_at") ?? "", me: name == account.username,
                          verified: account.contact(name)?.verified == true,
                          confirmed: account.memberConfirmed(vaultId, name),
                          wrap: wrapKindOf(account, vaultId, name, listed: m))
        }
        try account.markVault(vaultId, ("members", .int(Int64(max(1, found.count)))))
        try account.keepConfirmed(vaultId, found.map { $0.username })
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
    ///
    /// The new key goes only to members confirmed for this vault on this phone
    /// (`isConfirmed`); with anyone else staying it is not made at all:
    /// MembersNotConfirmed, or KeyChanged for keys other than the ones seen.
    ///
    /// A change saved here meanwhile stays: `keep` as in VaultSync.commit, and the vault goes under the new key as it
    /// then is on this phone, not as `local` was. What is returned is what the server has.
    @discardableResult
    public static func changeKey(_ account: Account, _ server: AccountServer, _ vaultId: String, _ local: Obj,
                                 remove: [String] = []) throws -> Obj {
        try changeKey(account, server, vaultId, local, remove: remove) { file, merged in
            try file.save(merged)
            return true
        }
    }

    @discardableResult
    static func changeKey(_ account: Account, _ server: AccountServer, _ vaultId: String, _ local: Obj,
                          remove: [String] = [], keep: (VaultFile, Obj) throws -> Bool) throws -> Obj {
        if account.vaultRole(vaultId) != AccountStore.ROLE_OWNER { throw SyncError("Only an owner of this vault can do that.") }
        let sync = try VaultSync(account, server, vaultId)
        let result = try sync.prepare(local)
        if !result.conflicts.isEmpty {
            throw SyncError("This vault has changes here and on the server that need your decision. Press Sync first, " +
                            "then try again.")
        }
        let merged = Py.deepCopyObj(try sync.commit(local) { try keep(sync.file, $0) })
        if Entries.tooNew(merged) {
            throw SyncError("This vault was changed by a newer SecretSpace. Update SecretSpace, then try again.")
        }
        let file = sync.file
        let listing = try server.members(vaultId)
        if (listing.int("key_generation") ?? 0) != file.generation {
            throw SyncError("This vault's key was changed on another device. Press Sync first, then try again.")
        }
        let names = memberNames(listing)
        if !names.contains(account.username) || remove.contains(account.username) {
            throw SyncError("The server does not list this account as a member of the vault. Nothing was changed.")
        }
        let missing = remove.filter { !names.contains($0) }
        if !missing.isEmpty { throw SyncError("Not a member any more: " + missing.joined(separator: ", ") + ".") }
        let staying = names.filter { !remove.contains($0) }
        // From 5.0 a new key is written only post-quantum, which exists only in the current format: every member
        // who stays must have converted their account (an app that has not cannot be on a 5.0 server anyway).
        if !membersConverted(listing, staying) {
            throw SyncError("A member of this vault has not updated SecretSpace yet, so it cannot get a new key now. " +
                            "Nothing was changed.")
        }
        let fmt = AccountCrypto.NOW
        var found: [String: ContactKeys] = [:]
        var unconfirmed: [String] = []
        for name in staying where name != account.username {
            let keys = try lookupContact(account, server, name)
            if keys.status == "changed" {
                throw KeyChanged("The server now gives different keys for \u{201C}\(name)\u{201D} than this phone has " +
                                 "seen before. Nothing was changed. Check with \(name) (Members \u{2192} Check), or " +
                                 "remove them too.")
            }
            if keys.mlkemPublic == nil { throw SyncError(noPqKeys(name)) }
            if !isConfirmed(account, vaultId, keys) { unconfirmed.append(name) }
            found[name] = keys
        }
        if !unconfirmed.isEmpty { throw MembersNotConfirmed(unconfirmed) }
        let newKey = AccountCrypto.newVaultKey()
        let generation = file.generation + 1
        // Only hybrid (5.0).
        let wrapped = try staying.map { ($0, try wrap(account, newKey, file.id, fmt, $0, found[$0])) }
        let sigs = try wrapped.map { ($0.0, JSON.string(try signKey(account, vaultId, generation, $0.0, $0.1))) }
        var fields: [(String, JSON)] = [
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
        ]
        // Required by a 5.0 server for every member who stays.
        fields.append(("key_sigs_pq", .object(try wrapped.map {
            ($0.0, JSON.string(try signKeyPq(account, server, vaultId, generation, $0.0, $0.1)))
        })))
        try checkRotatePqSigs(fields, staying)
        let view = try server.rotate(vaultId, .object(fields))
        // The server has it; now this phone. (Interrupted here, the next sync takes the key from the server.)
        try account.rekeyVault(vaultId, wrapped.first { $0.0 == account.username }!.1, generation)
        try account.markVault(vaultId, ("key_signer", .string(account.username)))
        try noteWrapKinds(account, vaultId, wrapped.map { ($0.0, AccountCrypto.wrapKind($0.1)) }, replace: true)
        try account.vaultFile(vaultId).saveBase(merged, baseOrigin(server.url, view.int("revision") ?? (sync.revision + 1)))
        try account.markVault(vaultId, ("members", .int(Int64(staying.count))), ("check_members", .bool(false)))
        try account.keepConfirmed(vaultId, staying)
        return merged
    }

    /// A new key goes to the server only with an ML-DSA signature
    /// (`key_sigs_pq`) for every member who keeps it: a 5.0 server refuses a
    /// rotate without, and this phone does not send one (DESIGN-PQC.md §14
    /// item 2). Throws before anything is sent.
    static func checkRotatePqSigs(_ body: [(String, JSON)], _ staying: [String]) throws {
        let sigs = body.first { $0.0 == "key_sigs_pq" }?.1.objectValue ?? []
        let signed = Set(sigs.compactMap { pair -> String? in
            guard let s = pair.1.stringValue, !s.isEmpty else { return nil }
            return pair.0
        })
        let missing = staying.filter { !signed.contains($0) }
        if staying.isEmpty || !missing.isEmpty {
            throw SyncError("The new key has no post-quantum signature for " +
                            (missing.isEmpty ? "its members" : missing.joined(separator: ", ")) + ". Nothing was changed.")
        }
    }

    /// The vaults a sync covers: the personal one, and every other on the
    /// server -- before iOS 26 the personal one only (owner decision I).
    public static func syncableVaults(_ account: Account, _ server: AccountServer) throws -> [String] {
        if try !server.hasVaults() || !server.hasSignedKeys() || !AccountCrypto.pqAvailable { return [account.personalId] }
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
    ///
    /// An account from before 6.0 hands in its login's public key here, unless
    /// this phone (or the caller: `loginKnown`) knows that the server has it:
    /// LoginForgotten, until the user says `registerAgain`.
    ///
    /// `vaults` false: only the account; its vaults are for the sync that follows (takeNewPassword).
    public static func signIn(_ store: AccountStore, _ url: String, _ caFile: String, _ username: String,
                              _ password: String, _ secretKeyText: String? = nil, registerAgain: Bool = false,
                              loginKnown: Bool = false, vaults: Bool = true) throws -> SignedIn {
        let server = try AccountServer(url, caFile: caFile)
        try server.checkApi()
        let pre = try server.prelogin(username)
        let name = try sameName(username, pre)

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
        let (auk, login, seed) = try AccountCrypto.deriveAccountKeys(password, secretKey: secret, username: name, salt: salt,
                                                                     passes: cost[0], memoryKib: cost[1], lanes: cost[2])
        let enrolling: Bool
        do {
            enrolling = try server.login(name, login, seed)
        } catch is LoginFailed {
            let oldLogin = try AccountCrypto.deriveAccountKeys(password, secretKey: secret, username: name, salt: salt,
                                                               passes: cost[0], memoryKib: cost[1], lanes: cost[2],
                                                               fmt: AccountCrypto.OLD).login
            do {
                try server.login(name, oldLogin, seed)
            } catch is LoginFailed {
                throw LoginFailed("Wrong username, master password or Secret Key.")
            }
            server.logout()
            throw NeedsConversion(username: name)
        }
        defer { server.logout() }
        var me = try server.me()
        let keyset: Keyset
        do {
            keyset = try AccountCrypto.openKeyset(key: auk, blob: me.text("keyset") ?? "")
        } catch is CryptoError {
            throw SyncError("The server's copy of the account does not open with these details. Nothing was changed.")
        }
        if enrolling {
            if !registerAgain, try loginKnown || store.loginKnownHere(name, keyset, server.url) { throw LoginForgotten() }
            try enrol(server, name, keyset, login, seed)
            // The whole of it: it was cut until now. The keyset stays the one that opened, never one unseen.
            me = try server.me().with(("keyset", me["keyset"]!))
        }
        let hadIt = store.accountExists(name)
        var u = Substring(url)
        while u.hasSuffix("/") { u = u.dropLast() }
        let account = try store.adoptFromServer(name, me, keyset, secret, login, seed, password,
                                                .object([("url", .string(String(u))), ("ca_file", .string(caFile))]))
        try account.noteLoginKnown(server.url)
        var data: Obj? = nil
        if !hadIt || !account.hasVaultFile {
            let stored = try server.getVault(me.text("personal_vault")!)
            let file = try account.vaultFile()
            let fetched = try stored.blob.map { try file.decrypt($0) } ?? Entries.emptyVault()
            try file.save(fetched)
            if stored.blob != nil { try file.saveBase(fetched, baseOrigin(server.url, stored.revision)) }
            data = fetched
        }
        // Its vaults and contacts here are damaged: the user decides about that first (Account.forgetNames).
        if account.namesDamaged || !vaults { return SignedIn(account: account, personal: data, changes: VaultChanges()) }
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

    /// An account that is on this phone, after its master password was changed on another device: the sign-in with the
    /// address, the certificate and the name this phone has. The Secret Key is the one kept here, which the old
    /// password opens (WrongOldPassword), or the one typed in. Nothing on this phone changes unless the server took
    /// the new password; the vaults here stay as they are, with what was not synced yet.
    public static func takeNewPassword(_ store: AccountStore, _ username: String, _ newPassword: String,
                                       oldPassword: String, secretKeyText: String? = nil,
                                       registerAgain: Bool = false) throws -> SignedIn {
        guard let server = store.serverOf(username), let url = server.text("url") else {
            throw SyncError("This account is not on a server.")
        }
        let typed = secretKeyText.map { !Py.strip($0).isEmpty } ?? false
        let secret = typed ? try AccountCrypto.parseSecretKey(secretKeyText!)
            : try store.secretUnder(oldPassword: oldPassword, username)
        do {
            return try signIn(store, url, server.text("ca_file") ?? "", username, newPassword,
                              AccountCrypto.formatSecretKey(secret), registerAgain: registerAgain, vaults: false)
        } catch is LoginFailed {
            throw LoginFailed("Your server does not accept this new master password" + (typed ? " with this Secret Key" : "") +
                              ". Nothing on this phone was changed.")
        }
    }
}

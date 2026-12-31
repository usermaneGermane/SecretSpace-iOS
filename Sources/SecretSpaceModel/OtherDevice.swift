import Foundation
import SecretSpaceCore

// "Changed it on another device?" (6.0.1): the master password was changed
// elsewhere, this phone still opens with the old one, and the new one is
// refused. The dialog fetches the change with what this phone knows already.

extension AppModel {
    public static let otherDeviceButton = "Changed it on another device?"
    public static let otherDeviceTitle = "New master password from another device"
    public static func otherDeviceText(_ server: String) -> String {
        "SecretSpace gets it from your server: \(server). This needs a connection to the server once."
    }
    public static let otherDeviceKeyNote = "Instead of the old master password."
    /// `askNewKey`: a recovery makes a new Secret Key, and this phone has the one from before.
    public static let otherDeviceNewKeyNote = "Only if the account was recovered with its 12 words: it may have a new " +
        "Secret Key since then."

    /// The server to get it from, when the lock screen offers this for `username`: its master password was just
    /// refused, and the account is on one. Nil: not offered.
    public func otherDeviceServer(_ username: String) -> String? {
        guard refusedPassword == username, open == nil, !store.readOnly else { return nil }
        return store.serverOf(username)?.text("url")
    }

    /// The new password proven by the server, the Secret Key by the old one or typed in (`kit`); then the account
    /// opens and syncs, its own changes too. Wrong old password, wrong new one, no server: said, and nothing changed.
    /// `done` once it opened.
    public func takeNewPassword(username: String, new: String, old: String, kit: String, done: @escaping () -> Void = {}) {
        takeNewPassword(username: username, new: new, old: old, kit: kit, registerAgain: false, done: done)
    }

    private func takeNewPassword(username: String, new: String, old: String, kit: String, registerAgain: Bool,
                                 done: @escaping () -> Void) {
        run("Asking your server…", again: {
            self.takeNewPassword(username: username, new: new, old: old, kit: kit, registerAgain: true, done: done)
        }) {
            // The old password opens the Secret Key here: guessing it is held up like guessing at the lock screen.
            let wait = Self.blank(kit) ? self.lockout.remaining(username) : 0
            if wait > 0 { throw AppError("Too many wrong tries. Wait \(wait) seconds, then try again.") }
            let signed: AccountSync.SignedIn
            do {
                signed = try AccountSync.takeNewPassword(self.store, username, new, oldPassword: old,
                                                         secretKeyText: Self.blank(kit) ? nil : kit, registerAgain: registerAgain)
            } catch let e as WrongOldPassword {
                let now = try self.lockout.recordFailure(username)
                throw AppError(e.message + (now > 0 ? " Wait \(now) seconds before the next try." : ""))
            } catch let e as LoginFailed {
                self.ui { self.askNewKey = Self.blank(kit) || self.askNewKey }
                throw e
            } catch is ServerUnreachable {
                throw AppError("Your server cannot be reached. Check that this phone is on the server's network or VPN, " +
                               "then try again. Nothing on this phone was changed.")
            }
            try self.lockout.reset(username)
            let account = OpenAccount(signed.account)
            self.ui { done() }
            try self.opened(account, new)
            if account.account.namesDamaged || AccountSync.syncOnUnlock(account.account) { return }
            self.ui { self.busy = Self.SYNCING }
            self.syncQuietly(account, always: true)
        }
    }

    public static func canTakeNewPassword(new: String, old: String, kit: String) -> Bool {
        !new.isEmpty && (!old.isEmpty || !blank(kit))
    }
}

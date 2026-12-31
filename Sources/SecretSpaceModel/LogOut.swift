import Foundation
import SecretSpaceCore

// "Log out of this device" (6.0.1), for an account on a server: its copy on
// this phone goes, after a sync that shows that nothing is on this phone only.
// Whatever is not known for sure counts as "may be only here".

/// Something is, or may be, on this phone only: why, and what logging out would lose.
public struct LogOutAsk {
    public let why: [String]
    public let lost: [String]
    let account: OpenAccount
}

extension AppModel {
    public static let logOutTitle = "Log out of this device"
    public static let logOutButton = "Log out…"
    public func logOutText() -> String {
        "Removes “\(open?.account.username ?? "")” from this phone. The account stays on your server."
    }
    public static let logOutDialogText = "This removes the account and its vaults from this phone. They stay on your " +
        "server and on your other devices. To come back you sign in with the server address, your master password and " +
        "your Secret Key."
    public static let logOutKitBox = "I have my Secret Key or Emergency Kit"
    public static let logOutAnywayTitle = "Log out anyway?"
    public static let logOutAnywayButton = "Log out anyway"
    static let LOGGING_OUT = "Logging out…"
    static let loggedOut = "Logged out. Your account is still on the server."

    /// The dialog's "Log out": the password, then a sync as if Sync was pressed, questions and all. The account goes
    /// when everything went through; else `logOutAsk` says what would be lost. `right()` once the password was.
    public func logOut(password: String, right: @escaping () -> Void = {}) {
        guard let account = open, account.account.server != nil else { return }
        run(Self.LOGGING_OUT) {
            if !account.account.checkPassword(password) { throw AppError("That is not the master password.") }
            self.ui { right() }
            var why: [String] = []
            do {
                let report = try self.syncAsking(account)
                self.ui { if self.open === account { self.synced(account, report) } }
                why = Self.failedLines(report) + report.leftForLater.map { "“\($0)”: changes on both sides are not decided yet." } +
                    report.tooNew.map { "“\($0)” was changed by a newer SecretSpace, so this phone's changes to it were not sent." } +
                    report.readOnly.map { "“\($0)” is read only here, so this phone's changes to it were not sent." }
            } catch is SyncStopped {
                return
            } catch is ServerUnreachable {
                why = ["Your server can't be reached, so nobody can tell whether it has everything."]
                self.ui { if self.open === account { self.offline = true } }
                self.willTryAgain(account)                      // should the user stay after all
            } catch is LoginForgotten {
                why = [LoginQuestion.notSynced + "."]
            } catch {
                why = ["The sync did not go through: \(errorText(error))"]
            }
            let left = account.unsynced()
            self.ui {
                if self.open !== account { return }             // locked meanwhile
                if why.isEmpty && left.isEmpty { return self.leave(account) }
                self.logOutAsk = LogOutAsk(why: why.isEmpty ? ["Not everything on this phone is on your server."] : why,
                                           lost: left.map(Self.lostLine), account: account)
            }
        }
    }

    /// How many vaults the second dialog names one by one.
    static let NAMED = 8

    /// What logging out loses of one vault (the PC's only_here_line).
    static func lostLine(_ v: OpenAccount.Unsynced) -> String {
        if v.id.isEmpty { return "Your other vaults: their list on this phone is damaged, so there may be changes in them" }
        let entries = v.entries.map { $0 == 1 ? "1 entry" : "\($0) entries" }
        let said: String
        switch v.why {
        case .unknown: said = "could not be compared, so there may be changes in it"
        case .changes, .readOnly: said = (v.entries ?? 0) > 0 ? "\(entries!) changed here" : "changed here"
        case .newVault, .hereOnly: said = "not on the server" + (entries.map { ", \($0)" } ?? "")
        }
        return "“\(v.name)”: \(said)"
    }

    /// Under `why` in that dialog: what would be lost, as far as it is known.
    public static func lostText(_ ask: LogOutAsk) -> String {
        if ask.lost.isEmpty {
            return "This phone knows of nothing that is only here, but it could not check that with your server."
        }
        let more = ask.lost.count - NAMED
        return "If you log out now, this is lost:\n" + ask.lost.prefix(NAMED).map { "•  " + $0 }.joined(separator: "\n") +
            (more > 0 ? "\n•  and \(more) more vaults" : "")
    }

    /// "Cancel": the account stays as it is.
    public func logOutCancel() { logOutAsk = nil }

    /// "Log out anyway", with what would be lost read.
    public func logOutAnyway() {
        guard let ask = logOutAsk else { return }
        logOutAsk = nil
        run(Self.LOGGING_OUT) {
            self.ui { if self.open === ask.account { self.leave(ask.account) } }
        }
    }

    private func leave(_ account: OpenAccount) {
        if forgetHere(account.account.username) { say(Self.loggedOut) }
    }
}

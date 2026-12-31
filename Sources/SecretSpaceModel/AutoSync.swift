import Foundation
import SecretSpaceCore

// "Sync after every change" (6.0.1): a second after the last change the
// changes go to the server by themselves, quietly. Nothing is asked and
// nothing is in the user's way; what needs them waits for a press of Sync.

/// What the account's line says when a sync by itself did not get through.
public enum NotSynced: Equatable {
    /// The server did not answer: tried again by itself.
    case willTryAgain
    /// Something else: it waits for the user, or for the next change.
    case waits
}

/// The state of the syncs that run by themselves. On the main thread.
final class AutoSync {
    /// The timer that counts; an older one that fires does nothing.
    var turn = 0
    /// A change waits for its second (not: a server that was away waits for its five minutes).
    var due = false
    /// One is running.
    var running = false
    /// The server refused the login, and why, in words: no sync by itself until the next unlock, or until a sync the
    /// user asked for gets past the login. Every try would count against the account there.
    var refused: String? = nil
    /// What was said last, so that it is not said again at every change.
    var said: String? = nil

    /// Nothing waits any more. (`running` ends with the run itself.)
    func stopWaiting() {
        turn += 1
        due = false
    }

    /// ... and nothing is remembered.
    func reset() {
        stopWaiting()
        refused = nil
        said = nil
    }
}

extension AppModel {
    static let SYNCING = "Syncing…"
    public static let SAVING = "Saving…"
    /// Seconds after the last change.
    static let AFTER_CHANGE = 1.0
    /// Seconds until a server that did not answer is tried again.
    static let TRY_AGAIN = 5 * 60.0

    public static let syncAfterChangeTitle = "Sync after every change"
    public static let syncAfterChangeNote = "On this phone. Questions wait until you press Sync."

    public var syncAfterChange: Bool { open.map { AccountSync.syncAfterChange($0.account) } ?? false }

    public func setSyncAfterChange(_ on: Bool) {
        guard let account = open?.account else { return }
        do { try AccountSync.setSyncAfterChange(account, on) } catch { say(errorText(error)) }
        auto.stopWaiting()
        notSynced = nil
        if on { syncSoon() }                    // whatever waited until now
        changed()
    }

    /// Something was changed, or may still wait from before: a sync by itself in `seconds`, counted from now. Never in
    /// the AutoFill extension, which leaves all writing to the app.
    func syncSoon(_ seconds: Double = AppModel.AFTER_CHANGE) {
        guard let account = open, !store.readOnly, !account.account.namesDamaged, auto.refused == nil,
              AccountSync.syncAfterChange(account.account) else { return }
        auto.turn += 1
        auto.due = seconds <= Self.AFTER_CHANGE
        let turn = auto.turn
        services.worker.after(seconds) {
            if turn == self.auto.turn && self.open === account && self.auto.refused == nil { self.syncByItself(account) }
        }
    }

    /// Not now: something runs, or the user is in the middle of something.
    private var syncHasToWait: Bool {
        if case .edit = screen { return true }
        return busy != nil || checking || auto.running || away || dialogOpen || question != nil || loginQuestion != nil ||
            serverAway != nil || syncTrouble != nil || !goneVaults.isEmpty || plainHttp != nil || namesNotice || logOutAsk != nil
    }

    private func syncByItself(_ account: OpenAccount) {
        if syncHasToWait { return syncSoon() }          // looked at again in a second
        auto.due = false
        auto.running = true
        services.worker.background {
            self.gate.lock()
            defer { self.gate.unlock() }
            self.syncQuietly(account)
            self.ui {
                self.auto.running = false
                self.changed()
            }
        }
    }

    /// The app leaves the screen: a change that waits for its second goes now, in the time iOS gives to finish.
    func syncBeforeLeaving() {
        guard let account = open, auto.due, !syncHasToWait else { return }
        auto.turn += 1
        syncByItself(account)
    }

    /// The server did not answer: with something to send it is asked again in a while. On the worker thread.
    func willTryAgain(_ account: OpenAccount) {
        let waits = AccountSync.syncAfterChange(account.account) && account.hasUnsynced
        ui {
            if !waits || self.open !== account { return }
            self.notSynced = .willTryAgain
            self.syncSoon(Self.TRY_AGAIN)
        }
    }

    /// One sync that asks nothing and says only what the user has to know, once. `always`: also with nothing to send.
    /// On the worker thread, holding `gate`.
    func syncQuietly(_ account: OpenAccount, always: Bool = false) {
        var here = false
        ui { here = self.open === account }
        if !here { return }
        if !always && !account.hasUnsynced { return ui { if self.open === account { self.notSynced = nil } } }
        do {
            let report = try account.sync { _, _ in nil }
            ui {
                if self.open !== account { return }
                self.noteLogin(nil)
                self.quietlySynced(account, report)
            }
        } catch is SyncStopped {
            // locked: the next unlock goes on with it
        } catch is ServerUnreachable {
            ui { if self.open === account { self.offline = true } }
            willTryAgain(account)
        } catch {
            ui {
                if self.open !== account { return }
                self.noteLogin(error)
                if self.auto.refused != nil { return self.sayRefused() }
                self.notSynced = .waits
                self.sayOnce("Not synced: \(errorText(error))")
            }
        }
    }

    /// How a login ended, with whatever asked for it: nil, it was accepted.
    func noteLogin(_ error: Error?) {
        switch error {
        case nil: auto.refused = nil
        case is LoginForgotten: auto.refused = LoginQuestion.notSynced + ". Press Sync: it says what you can do."
        case let e as LoginFailed: auto.refused = e.message
        default: break
        }
    }

    /// Something waits here and the server refuses the login: said once, and shown in the account's line.
    func sayRefused() {
        guard let why = auto.refused, syncAfterChange else { return }
        notSynced = .waits
        sayOnce(why)
    }

    private func quietlySynced(_ account: OpenAccount, _ report: OpenAccount.SyncReport) {
        let asked = goneVaults
        _ = vaultListLines(report)              // for the vault on screen, which may be gone
        goneVaults = asked                      // the question about it waits; Vaults has it
        // What happens once: it is not in the next sync's report.
        let news = (report.vaultList?.removed ?? []).map { "\($0): no longer shared with you, so removed from this phone" } +
            (report.vaultList?.gone ?? []).map { "\($0): not on the server, kept on this phone only (see Vaults)" } +
            report.toCheck.map { "\($0): check its members (see Vaults)" }
        if !news.isEmpty { say(news.joined(separator: "\n")) }
        var waits = Self.failedLines(report) +
            report.tooNew.map { "“\($0)” was changed by a newer SecretSpace: update this one to sync it." }
        if !report.leftForLater.isEmpty {
            waits.append("Changes on both sides wait in " + report.leftForLater.joined(separator: ", ") + ": press Sync to decide.")
        }
        synced(account, report)
        if !waits.isEmpty {
            notSynced = .waits
            sayOnce(waits.joined(separator: "\n"))
        }
    }

    private func sayOnce(_ text: String) {
        if auto.said == text { return }
        auto.said = text
        say(text)
    }
}

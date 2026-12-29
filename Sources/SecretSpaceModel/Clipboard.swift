import Foundation
import SecretSpaceCore

/// Copying a password: kept on this phone only (no Universal Clipboard to a
/// Mac), and cleared again after CLEAR_SECONDS, as on the PC and Android.
/// The pasteboard's own expiry clears it while the app is away; locking and
/// coming back clear it here too, if it still holds what this app put there.
public final class Clipboard {
    public static let CLEAR_SECONDS = 30.0
    /// Android's Clipboard.CLEAR_MS.
    public static let CLEAR_MS = 30_000

    let board: Pasteboard
    let clock: Clock
    /// What a sensitive copy put there, and when (Clock.uptime).
    private(set) var pending: (text: String, at: Double)?

    public init(_ board: Pasteboard, _ clock: Clock) {
        self.board = board
        self.clock = clock
    }

    public func copy(_ text: String, sensitive: Bool) {
        board.put(text, sensitive: sensitive, expiresIn: sensitive ? Self.CLEAR_SECONDS : nil)
        pending = sensitive ? (text, clock.uptime) : nil
    }

    /// Clear the clipboard if it still holds what this app put there.
    private func clearIf(_ text: String) {
        let now = board.string
        if now == nil || now == text { board.clear() }
    }

    /// At a lock: a sensitive copy goes now.
    public func clearNow() {
        if let p = pending { clearIf(p.text) }
        pending = nil
    }

    /// Back in front: a sensitive copy past its time goes (in case the system's expiry did not run).
    public func expireIfDue() {
        if let p = pending, Uptime.since(p.at, clock.uptime) >= Self.CLEAR_SECONDS {
            clearIf(p.text)
            pending = nil
        }
    }
}

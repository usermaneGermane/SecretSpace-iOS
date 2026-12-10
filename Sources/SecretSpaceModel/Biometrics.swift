import Foundation
import Observation

/// Unlock with Face ID, Touch ID or the phone's passcode -- the phone's
/// Windows Hello (the PC's hello.py, Android's Biometric), with the owner's
/// rules: off until turned on, per account; once on, it opens the account
/// after a lock and also right after the app starts.
///
/// How: a key behind biometry in the phone's key store (KeyVault; on an
/// iPhone a Secure Enclave key in the Keychain) whose private half only works
/// after the user proves themselves to the phone. When it is turned on, and
/// after each unlock with the master password, the password is sealed to the
/// public half. The sealed copy is kept in memory and in this phone's
/// Keychain (KeyVault.saveSealed: this device only, never synced, not in a
/// settings file), so it outlives the app's process; only the Face ID key
/// opens it, and the key never leaves the Secure Enclave. Locking keeps it.
/// It is deleted when the feature is turned off, the account is removed, the
/// key stops working (a new face or finger, a reset passcode), or the copy
/// turns out to hold an old master password (changed on another device);
/// a master password change on this phone replaces it.
@Observable
public final class Biometrics {
    @ObservationIgnored let vault: KeyVault
    @ObservationIgnored let store: KeyValueStore
    /// Sealed master passwords, by username: the Keychain's copies, read once, or made since.
    @ObservationIgnored private var held: [String: Data] = [:]
    @ObservationIgnored private let lock = NSLock()
    /// Changes whenever on / held changes, so views read it again.
    public private(set) var version = 0

    public init(_ vault: KeyVault, _ store: KeyValueStore) {
        self.vault = vault
        self.store = store
    }

    /// "Face ID" on an iPhone ("fingerprint" on Android).
    public var kind: String { vault.kind }
    public var passcodeAllowed: Bool { vault.passcodeAllowed }

    private func key(_ username: String) -> String { "unlock.\(username)" }
    private func hold(_ username: String, _ sealed: Data?) {
        lock.lock()
        held[username] = sealed
        lock.unlock()
        version += 1
    }
    /// The sealed password: the one in memory, else the copy kept on this phone (then held,
    /// without a version change: views call this while they draw).
    private func sealedFor(_ username: String) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        if let sealed = held[username] { return sealed }
        let kept = vault.loadSealed(username)
        if let kept { held[username] = kept }
        return kept
    }

    /// Nil when it can be used, else why not, in words.
    public func whyNot() -> String? { vault.whyNot() }

    public func isOn(_ username: String) -> Bool { store.bool(key(username)) ?? false }

    /// Ready to open `username` without the password: on, and a sealed password in memory or kept on this phone.
    public func canOpen(_ username: String) -> Bool { isOn(username) && sealedFor(username) != nil }

    /// After an unlock with the master password (or a change of it): keep it
    /// sealed, in memory and on this phone, replacing the older copy, if this account has it on.
    public func remember(_ username: String, _ password: String) {
        if !isOn(username) { return }
        let sealed: Data
        do {
            sealed = try vault.seal(username, Data(password.utf8))
        } catch {
            return turnOff(username)   // the key is gone (a new face, a reset passcode)
        }
        hold(username, sealed)
        keep(username, sealed)
    }

    /// Kept on this phone; when the key store refuses, no older copy stays behind (memory still has it).
    private func keep(_ username: String, _ sealed: Data) {
        do { try vault.saveSealed(username, sealed) } catch { vault.deleteSealed(username) }
    }

    /// Drop the sealed password (memory and this phone's copy) but leave it on: it held an old
    /// master password, and the next unlock with the right one seals that. Locking does not call this.
    public func forget(_ username: String) {
        vault.deleteSealed(username)
        hold(username, nil)
    }

    /// Off: the setting, the sealed password (memory and this phone's copy) and the key all go.
    public func turnOff(_ username: String) {
        vault.deleteSealed(username)
        hold(username, nil)
        store.set(key(username), nil)
        vault.deleteKey(username)
    }

    /// Turn it on for an open account, the master password just checked:
    /// make the key, prove once that this phone opens it, keep the password (memory and this phone).
    /// `failed(nil)` = cancelled. The callbacks may come on any thread.
    public func turnOn(_ username: String, _ password: String, done: @escaping () -> Void,
                       failed: @escaping (String?) -> Void) {
        let sealed: Data
        do {
            try vault.makeKey(username)
            sealed = try vault.seal(username, Data(password.utf8))
        } catch {
            turnOff(username)
            return failed("The phone's key store refused: \(errorText(error))")
        }
        vault.open(username, sealed, reason: "Confirm it is you, to turn this on for \u{201C}\(username)\u{201D}") { result in
            switch result {
            case .success(let opened) where String(decoding: opened, as: UTF8.self) == password:
                do {
                    try self.vault.saveSealed(username, sealed)
                } catch {
                    self.turnOff(username)
                    return failed("The phone's key store refused: \(errorText(error))")
                }
                self.store.set(self.key(username), true)
                self.hold(username, sealed)
                done()
            case .success:
                self.turnOff(username)
                failed("The phone's key did not work.")
            case .failure(.cancelled):
                self.turnOff(username)
                failed(nil)
            case .failure(.failed(let why)):
                self.turnOff(username)
                failed(why)
            case .failure:
                self.turnOff(username)
                failed("The phone's key did not work.")
            }
        }
    }

    /// The master password back, after Face ID (from memory, else this phone's copy, so right
    /// after the app starts too); `failed(nil)` = cancelled.
    public func unlock(_ username: String, done: @escaping (String) -> Void, failed: @escaping (String?) -> Void) {
        guard let sealed = sealedFor(username) else { return failed("Enter the master password.") }
        vault.open(username, sealed, reason: "Unlock SecretSpace") { result in
            switch result {
            case .success(let opened):
                done(String(decoding: opened, as: UTF8.self))
            case .failure(.cancelled):
                failed(nil)
            case .failure(.invalidated):
                self.turnOff(username)
                failed("\(self.vault.enrolment) changed on this phone, so unlocking with it was turned off. Enter " +
                       "the master password, then turn it on again in Settings.")
            case .failure(.unavailable):
                self.turnOff(username)
                failed("Unlocking with \(self.vault.kind) is not available any more. Enter the master password.")
            case .failure(.failed(let why)):
                failed(why)
            }
        }
    }
}

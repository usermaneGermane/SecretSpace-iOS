import Foundation
import Observation

/// Unlock again with Face ID, Touch ID or the phone's passcode -- the
/// phone's Windows Hello (the PC's hello.py, Android's Biometric), with the
/// owner's rules: off until turned on, per account; the master password once
/// each time the app starts; nothing written to disk that it could open.
///
/// How: a key behind biometry in the phone's key store (KeyVault; on an
/// iPhone a Secure Enclave key in the Keychain) whose private half only works
/// after the user proves themselves to the phone. After an unlock with the
/// master password, the password is sealed to the public half and kept in
/// this process's memory only; Face ID later opens it again. When the app's
/// process ends the sealed copy is gone, so the next start asks for the
/// master password. Enrolling a new face or finger makes the key useless,
/// and the password is asked for again.
@Observable
public final class Biometrics {
    @ObservationIgnored let vault: KeyVault
    @ObservationIgnored let store: KeyValueStore
    /// Sealed master passwords, by username: memory only.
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
    private func sealedFor(_ username: String) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return held[username]
    }

    /// Nil when it can be used, else why not, in words.
    public func whyNot() -> String? { vault.whyNot() }

    public func isOn(_ username: String) -> Bool { store.bool(key(username)) ?? false }

    /// Ready to open `username` without the password: on, and the password held since the last unlock.
    public func canOpen(_ username: String) -> Bool { isOn(username) && sealedFor(username) != nil }

    /// After an unlock with the master password: keep it sealed, if this account has it on.
    public func remember(_ username: String, _ password: String) {
        if !isOn(username) { return }
        do {
            hold(username, try vault.seal(username, Data(password.utf8)))
        } catch {
            turnOff(username)          // the key is gone (a new face, a reset passcode)
        }
    }

    public func forget(_ username: String) { hold(username, nil) }

    public func turnOff(_ username: String) {
        hold(username, nil)
        store.set(key(username), nil)
        vault.deleteKey(username)
    }

    /// Turn it on for an open account, the master password just checked:
    /// make the key, prove once that this phone opens it, keep the password.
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

    /// The master password back, after Face ID; `failed(nil)` = cancelled.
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

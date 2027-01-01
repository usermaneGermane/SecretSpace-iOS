import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import SecretSpaceCore

// The phone's own services, as protocols: the app target implements them
// with iOS (Face ID and the Keychain, UIPasteboard, the camera, the document
// picker); the tests with fakes. What Foundation does alike on Linux and on
// an iPhone (the clock, threads, UserDefaults, files, GitHub) is here too.

// ---------------------------------------------------------------------- threads
/// Where work runs. `background`: off the main thread (Argon2, the server).
/// `ui`: on the main thread, waiting for it -- every change to the model's
/// state from a background job goes through it, so SwiftUI sees the model
/// change on the main thread only (Kotlin's withContext(Dispatchers.Main)).
/// `after`: on the main thread too, once `seconds` have passed.
public protocol Worker: AnyObject {
    func background(_ job: @escaping () -> Void)
    func ui(_ job: () -> Void)
    func after(_ seconds: Double, _ job: @escaping () -> Void)
}

/// The app's: Grand Central Dispatch.
public final class DispatchWorker: Worker {
    public init() {}

    public func background(_ job: @escaping () -> Void) {
        DispatchQueue.global(qos: .userInitiated).async(execute: job)
    }

    public func ui(_ job: () -> Void) {
        if Thread.isMainThread { job() } else { DispatchQueue.main.sync(execute: job) }
    }

    public func after(_ seconds: Double, _ job: @escaping () -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: job)
    }
}

// ---------------------------------------------------------------------- time
public protocol Clock: AnyObject {
    /// Seconds since 1970: for what is shown and stored. Anyone holding the phone can set it.
    var now: Double { get }
    /// Seconds since the phone started. Nobody can set it back, and it goes on while the phone sleeps: for every
    /// delay and time limit.
    var uptime: Double { get }
}

public final class SystemClock: Clock {
    public init() {}
    public var now: Double { Date().timeIntervalSince1970 }
    public var uptime: Double { Uptime.seconds }
}

// ---------------------------------------------------------------------- settings
/// This phone's settings store (Android's SharedPreferences): not secrets.
public protocol KeyValueStore: AnyObject {
    func string(_ key: String) -> String?
    func int(_ key: String) -> Int?
    func bool(_ key: String) -> Bool?
    func set(_ key: String, _ value: Any?)
}

/// UserDefaults, which Foundation has on Linux too.
public final class DefaultsStore: KeyValueStore {
    let defaults: UserDefaults

    /// `suite`: an App Group's name, so the AutoFill extension reads the same settings.
    public init(suite: String? = nil) {
        defaults = suite.flatMap { UserDefaults(suiteName: $0) } ?? .standard
    }

    public func string(_ key: String) -> String? { defaults.string(forKey: key) }
    public func int(_ key: String) -> Int? { defaults.object(forKey: key) == nil ? nil : defaults.integer(forKey: key) }
    public func bool(_ key: String) -> Bool? { defaults.object(forKey: key) == nil ? nil : defaults.bool(forKey: key) }
    public func set(_ key: String, _ value: Any?) {
        if let value { defaults.set(value, forKey: key) } else { defaults.removeObject(forKey: key) }
    }
}

// ---------------------------------------------------------------------- the biometric key
/// What can go wrong when the phone's key is asked to open a sealed password.
public enum KeyVaultError: Error, Equatable {
    /// The user cancelled the prompt, or chose the master password.
    case cancelled
    /// Face ID / Touch ID or the passcode changed: the key no longer opens anything.
    case invalidated
    /// No key, or the key store refused: unlocking this way is not possible any more.
    case unavailable
    /// The prompt failed, in the phone's words.
    case failed(String)
}

/// The phone's key behind Face ID / Touch ID / the passcode (Android's
/// Keystore key pair): sealing needs no proof, opening does. On an iPhone a
/// Secure Enclave key in the Keychain; see App/SecretSpace/KeychainKeyVault.swift.
public protocol KeyVault: AnyObject {
    /// What proves the user, in words for buttons: "Face ID", "Touch ID" (Android: "fingerprint").
    var kind: String { get }
    /// What changing makes the key useless, for the message: "Face ID or the passcode".
    var enrolment: String { get }
    /// True when the phone's passcode may open it too.
    var passcodeAllowed: Bool { get }
    /// Nil when it can be used, else why not, in words.
    func whyNot() -> String?
    func makeKey(_ username: String) throws
    /// Seal `secret` to the account's key; no prompt.
    func seal(_ username: String, _ secret: Data) throws -> Data
    /// Open what `seal` made, after the prompt (`reason` shown in it). `done` may come on any thread.
    func open(_ username: String, _ sealed: Data, reason: String, _ done: @escaping (Result<Data, KeyVaultError>) -> Void)
    func deleteKey(_ username: String)

    /// Keep what `seal` made, so Face ID opens it after the app starts again
    /// (replacing any older copy): on an iPhone a Keychain item for this
    /// device only, never synced, never in a settings file. Only the key's
    /// private half (behind Face ID) opens it.
    func saveSealed(_ username: String, _ sealed: Data) throws
    /// The kept copy, nil when there is none; no prompt.
    func loadSealed(_ username: String) -> Data?
    func deleteSealed(_ username: String)
}

// ---------------------------------------------------------------------- the clipboard
/// The system clipboard (UIPasteboard).
public protocol Pasteboard: AnyObject {
    var string: String? { get }
    /// `sensitive`: kept on this device only and out of previews; `expiresIn`: gone after that many seconds.
    func put(_ text: String, sensitive: Bool, expiresIn: Double?)
    func clear()
}

// ---------------------------------------------------------------------- files
/// Files the user picked (the document picker hands over a URL that must be
/// opened as a security-scoped resource on an iPhone).
public protocol Files: AnyObject {
    /// The file's name and at most `limit` + 1 bytes of it.
    func read(_ url: URL, limit: Int) throws -> (name: String, data: Data)
    func write(_ url: URL, _ data: Data) throws
}

public final class FoundationFiles: Files {
    public init() {}

    public func read(_ url: URL, limit: Int) throws -> (name: String, data: Data) {
        #if os(iOS) || os(macOS)
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        #endif
        guard let handle = try? FileHandle(forReadingFrom: url) else { throw IOError("That file cannot be read.") }
        defer { try? handle.close() }
        let data = handle.readData(ofLength: limit + 1)
        return (url.lastPathComponent, data)
    }

    public func write(_ url: URL, _ data: Data) throws {
        #if os(iOS) || os(macOS)
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        #endif
        do { try data.write(to: url, options: .atomic) } catch { throw IOError("That file cannot be written.") }
    }
}

// ---------------------------------------------------------------------- the camera
/// Whether the app may use the camera (the QR scanner); asks once.
public protocol CameraAccess: AnyObject {
    func request(_ done: @escaping (Bool) -> Void)
}

// ---------------------------------------------------------------------- updates
/// "Is there a newer version" (GitHub's list of this app's releases).
public protocol ReleaseSource: AnyObject {
    func latest() throws -> UpdateCheck.Release?
}

public final class GitHubReleases: ReleaseSource {
    public init() {}
    public func latest() throws -> UpdateCheck.Release? { try UpdateCheck.latest() }
}

// ---------------------------------------------------------------------- links
/// Opening a web page in the browser (UIApplication.open).
public protocol LinkOpener: AnyObject {
    func open(_ url: String)
}

/// Everything the model needs from the phone, in one place.
public struct Services {
    public var worker: Worker
    public var clock: Clock
    public var settings: KeyValueStore
    public var keyVault: KeyVault
    public var pasteboard: Pasteboard
    public var files: Files
    public var camera: CameraAccess
    public var releases: ReleaseSource
    public var links: LinkOpener

    public init(worker: Worker, clock: Clock, settings: KeyValueStore, keyVault: KeyVault, pasteboard: Pasteboard,
                files: Files, camera: CameraAccess, releases: ReleaseSource, links: LinkOpener) {
        self.worker = worker; self.clock = clock; self.settings = settings; self.keyVault = keyVault
        self.pasteboard = pasteboard; self.files = files; self.camera = camera; self.releases = releases; self.links = links
    }
}

/// Argon2 settings for a new account's keys and a recovery's: the PC's by
/// default; the tests' cheaper ones keep them fast.
public struct Argon2Cost {
    public let passes: Int, memoryKib: Int, lanes: Int
    public init(passes: Int, memoryKib: Int, lanes: Int) { self.passes = passes; self.memoryKib = memoryKib; self.lanes = lanes }
    public static let standard = Argon2Cost(passes: AccountCrypto.ARGON2_PASSES, memoryKib: AccountCrypto.ARGON2_MEMORY_KIB,
                                            lanes: AccountCrypto.ARGON2_LANES)
}

/// An error with the message the user sees (Kotlin's IllegalStateException / IllegalArgumentException).
public struct AppError: Error, CustomStringConvertible, LocalizedError {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// Kotlin's `e.message`, with AppError known too.
func errorText(_ e: Error) -> String { (e as? AppError)?.message ?? messageOf(e) }

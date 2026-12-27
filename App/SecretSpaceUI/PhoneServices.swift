#if os(iOS)
import AVFoundation
import Foundation
import LocalAuthentication
import Security
import UIKit
import UniformTypeIdentifiers
import SecretSpaceCore
import SecretSpaceModel

// The iPhone's side of SecretSpaceModel's service protocols.

/// The App Group the app and its AutoFill extension share: the accounts'
/// folder and the settings live there, so "Passwords" in iOS settings reads
/// the same vaults (entitlement com.apple.security.application-groups).
///
/// The build for a free Apple ID (xtool-free.yml) has no App Group and no
/// AutoFill extension: then the accounts and the settings stay in the app's
/// own container (Application Support, UserDefaults.standard).
public enum AppGroup {
    public static let id = "group.io.github.usermanegermane.secretspace"

    /// The group's folder, or nil when the app was signed without the entitlement.
    static var container: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id)
    }

    /// Whether this app has the App Group (the full build, signed by a paid account).
    public static var available: Bool { container != nil }

    /// The settings' UserDefaults suite: the group's when there is one, else the app's own.
    public static var suite: String? { available ? id : nil }

    /// Whether this build carries the AutoFill extension (PlugIns/SecretSpaceAutoFill.appex).
    public static var autofillBuiltIn: Bool {
        guard let plugins = Bundle.main.builtInPlugInsURL else { return false }
        return FileManager.default.fileExists(atPath: plugins.appendingPathComponent("SecretSpaceAutoFill.appex").path)
    }

    /// The app's own folder: in the App Group when the entitlement is there, else Application Support.
    public static var root: URL {
        if let shared = container {
            return shared.appendingPathComponent("SecretSpace", isDirectory: true)
        }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return support.appendingPathComponent("SecretSpace", isDirectory: true)
    }

    /// The model with the iPhone's services. `links`: the browser (the app); the AutoFill extension has none.
    /// `inExtension`: the AutoFill extension opens accounts and never writes account.json. `worker`: the app's own
    /// asks iOS for time to finish (BackgroundTimeWorker), which an extension cannot.
    public static func makeModel(links: LinkOpener, worker: Worker = DispatchWorker(), inExtension: Bool = false) -> AppModel {
        let root = Self.root
        try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        AccountServer.appRoot = root
        let services = Services(worker: worker, clock: SystemClock(), settings: DefaultsStore(suite: suite),
                                keyVault: SecureEnclaveKeyVault(), pasteboard: SystemPasteboard(), files: FoundationFiles(),
                                camera: SystemCamera(), releases: GitHubReleases(), links: links)
        return AppModel(root: root, services: services,
                        secrets: DeviceSecretStore(KeychainDeviceKeys(), upgrades: !inExtension), inExtension: inExtension)
    }
}

/// Each account's device key (DeviceSecretStore): a generic password item of
/// its own service, readable only while the phone is unlocked, this device
/// only (not restored to another phone), never synced to iCloud.
///
/// With the App Group (the full build) the item is in the group's Keychain
/// access group, which iOS gives to every app and extension that has the App
/// Group entitlement, so the AutoFill extension reads it: it opens the same
/// account.json. Without the App Group (the free build) there is no extension
/// and the item is in the app's own access group.
public final class KeychainDeviceKeys: DeviceKeys {
    static let SERVICE = "io.github.usermanegermane.secretspace.device-key"
    private let accessGroup: String? = AppGroup.available ? AppGroup.id : nil

    public init() {}

    private func query(_ username: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.SERVICE,
            kSecAttrAccount as String: username,
            kSecAttrSynchronizable as String: false,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        return query
    }

    private func failure(_ status: OSStatus) -> AppError {
        AppError((SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error \(status)")
    }

    public func read(_ username: String) throws -> Data? {
        var query = query(username)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }     // the only answer that means "no key"
        guard status == errSecSuccess, let key = item as? Data else { throw failure(status) }
        return key
    }

    /// SecItemAdd never replaces: an item already there is errSecDuplicateItem.
    public func add(_ username: String, _ key: Data) throws {
        var item = query(username)
        item[kSecValueData as String] = key
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        if status != errSecSuccess { throw failure(status) }
    }

    public func delete(_ username: String) {
        SecItemDelete(query(username) as CFDictionary)
    }
}

/// Face ID / Touch ID / the passcode, with a Secure Enclave key in the
/// Keychain (Android's Keystore key pair): the master password is sealed to
/// the key's public half (ECIES, no prompt) and opened by its private half,
/// which works only after the user proves themselves. The key never leaves
/// the Secure Enclave. A new face or finger makes it useless: the
/// enrolment's fingerprint (evaluatedPolicyDomainState) is kept with the key
/// and compared before each use, as Android invalidates its key.
public final class SecureEnclaveKeyVault: KeyVault {
    static let ALGORITHM = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM
    let settings = DefaultsStore(suite: AppGroup.suite)

    public init() {}

    private func tag(_ username: String) -> Data { Data("io.github.usermanegermane.secretspace.unlock.\(username)".utf8) }
    private func stateKey(_ username: String) -> String { "unlock-state.\(username)" }

    public var kind: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return "the passcode"
        }
    }

    public var enrolment: String { kind == "the passcode" ? "The passcode" : "\(kind) or the passcode" }
    public var passcodeAllowed: Bool { true }

    public func whyNot() -> String? {
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) { return nil }
        if (error as? LAError)?.code == .passcodeNotSet {
            return "Set up a passcode (and Face ID or Touch ID) in the iPhone's settings first."
        }
        return "This iPhone cannot do it now."
    }

    private func domainState() -> Data? {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.evaluatedPolicyDomainState
    }

    public func makeKey(_ username: String) throws {
        deleteKey(username)
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                           [.privateKeyUsage, .biometryAny, .or, .devicePasscode],
                                                           &error) else {
            throw AppError(error.map { "\($0.takeRetainedValue())" } ?? "no access control")
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag(username),
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ]
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &error) != nil else {
            throw AppError(error.map { "\($0.takeRetainedValue())" } ?? "the Secure Enclave made no key")
        }
        settings.set(stateKey(username), domainState()?.base64EncodedString())
    }

    /// The private key's reference; using it asks for Face ID unless `context` was proven already.
    private func privateKey(_ username: String, _ context: LAContext?) -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag(username),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        if let context { query[kSecUseAuthenticationContext as String] = context }
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let item else { return nil }
        return (item as! SecKey)
    }

    public func seal(_ username: String, _ secret: Data) throws -> Data {
        guard let key = privateKey(username, nil), let pub = SecKeyCopyPublicKey(key) else { throw AppError("no key") }
        var error: Unmanaged<CFError>?
        guard let sealed = SecKeyCreateEncryptedData(pub, Self.ALGORITHM, secret as CFData, &error) else {
            throw AppError(error.map { "\($0.takeRetainedValue())" } ?? "sealing failed")
        }
        return sealed as Data
    }

    public func open(_ username: String, _ sealed: Data, reason: String,
                     _ done: @escaping (Result<Data, KeyVaultError>) -> Void) {
        // A face or finger added or removed since the key was made: as Android's KeyPermanentlyInvalidatedException.
        if let kept = settings.string(stateKey(username)), let now = domainState()?.base64EncodedString(), kept != now {
            deleteKey(username)
            return done(.failure(.invalidated))
        }
        guard privateKey(username, nil) != nil else { return done(.failure(.unavailable)) }
        let context = LAContext()
        context.localizedCancelTitle = "Use the master password"
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, error in
            if !ok {
                switch (error as? LAError)?.code {
                case .userCancel?, .appCancel?, .systemCancel?, .userFallback?:
                    return done(.failure(.cancelled))
                default:
                    return done(.failure(.failed(error?.localizedDescription ?? "The phone did not unlock the key.")))
                }
            }
            guard let key = self.privateKey(username, context) else { return done(.failure(.unavailable)) }
            var cfError: Unmanaged<CFError>?
            guard let opened = SecKeyCreateDecryptedData(key, Self.ALGORITHM, sealed as CFData, &cfError) else {
                return done(.failure(.unavailable))
            }
            done(.success(opened as Data))
        }
    }

    public func deleteKey(_ username: String) {
        let query: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag(username)]
        SecItemDelete(query as CFDictionary)
        settings.set(stateKey(username), nil)
    }

    // The sealed master password, kept so Face ID opens the account right after the app starts:
    // a generic password item in this app's Keychain, readable only while the phone is unlocked,
    // this device only (not restored to another phone), never synced to iCloud. It is ciphertext
    // that only the Secure Enclave key above opens, after Face ID or the passcode.
    static let SEALED_SERVICE = "io.github.usermanegermane.secretspace.unlock"

    private func sealedQuery(_ username: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.SEALED_SERVICE,
            kSecAttrAccount as String: username,
            kSecAttrSynchronizable as String: false,
        ]
    }

    public func saveSealed(_ username: String, _ sealed: Data) throws {
        deleteSealed(username)
        var item = sealedQuery(username)
        item[kSecValueData as String] = sealed
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        if status != errSecSuccess {
            throw AppError((SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error \(status)")
        }
    }

    public func loadSealed(_ username: String) -> Data? {
        var query = sealedQuery(username)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }

    public func deleteSealed(_ username: String) {
        SecItemDelete(sealedQuery(username) as CFDictionary)
    }
}

/// UIPasteboard: a copy stays on this phone (no Universal Clipboard) and
/// expires by itself. Whether the clipboard still holds this app's copy is
/// told by its change count, never by reading it (reading what another app
/// copied would show iOS's paste banner).
public final class SystemPasteboard: Pasteboard {
    private var ours: (text: String, count: Int)?

    public init() {}

    public var string: String? {
        guard let ours else { return UIPasteboard.general.hasStrings ? "\u{0}other" : nil }
        return UIPasteboard.general.changeCount == ours.count ? ours.text : "\u{0}other"
    }

    public func put(_ text: String, sensitive: Bool, expiresIn: Double?) {
        var options: [UIPasteboard.OptionsKey: Any] = [:]
        if sensitive { options[.localOnly] = true }
        if let expiresIn { options[.expirationDate] = Date().addingTimeInterval(expiresIn) }
        UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]], options: options)
        ours = (text, UIPasteboard.general.changeCount)
    }

    public func clear() {
        UIPasteboard.general.items = []
        ours = nil
    }
}

/// The camera permission (NSCameraUsageDescription in Info.plist).
public final class SystemCamera: CameraAccess {
    public init() {}
    public func request(_ done: @escaping (Bool) -> Void) {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: done(true)
        case .notDetermined: AVCaptureDevice.requestAccess(for: .video) { granted in DispatchQueue.main.async { done(granted) } }
        default: done(false)
        }
    }
}

#endif

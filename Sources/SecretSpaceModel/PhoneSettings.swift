import Foundation
import Observation

/// This phone's own settings (the PC's appconfig, Android's Prefs): light or
/// dark, the list's order, when the app locks in the background, and the
/// update check. Not secrets, and not part of any account.
@Observable
public final class PhoneSettings {
    public static let APPEARANCES = [("system", "As the phone is set"), ("light", "Light"), ("dark", "Dark")]
    /// The PC's SORT_LABELS.
    public static let SORT_ORDERS = [("modified_desc", "Recently modified"), ("modified_asc", "Oldest modified"),
                                     ("name_asc", "Name A \u{2192} Z"), ("name_desc", "Name Z \u{2192} A")]
    /// Minutes in the background before the app locks (0: as soon as it leaves the screen).
    public static let LOCK_CHOICES = [0, 1, 5, 10, 30, 60]
    public static let DEFAULT_LOCK_MINUTES = 1

    public private(set) var appearance = "system"
    public private(set) var sortOrder = "modified_desc"
    public private(set) var lockMinutes = DEFAULT_LOCK_MINUTES
    public private(set) var checkUpdates = false
    /// Before iOS 26: the "Some vaults need iOS 26" dialog was shown and dismissed (owner decision I: once).
    public private(set) var ios26NoticeSeen = false
    /// The "Secret Key locked to this iPhone" dialog (5.1.7): "due" after the first upgrade, "seen" once dismissed.
    public private(set) var deviceKeyNotice = ""

    @ObservationIgnored let store: KeyValueStore

    public init(_ store: KeyValueStore) {
        self.store = store
        load()
    }

    public func load() {
        appearance = store.string("appearance").flatMap { v in Self.APPEARANCES.contains { $0.0 == v } ? v : nil } ?? "system"
        sortOrder = store.string("sort_order").flatMap { v in Self.SORT_ORDERS.contains { $0.0 == v } ? v : nil }
            ?? "modified_desc"
        lockMinutes = store.int("lock_minutes").flatMap { Self.LOCK_CHOICES.contains($0) ? $0 : nil } ?? Self.DEFAULT_LOCK_MINUTES
        checkUpdates = store.bool("check_updates") ?? false
        ios26NoticeSeen = store.bool("ios26_notice_seen") ?? false
        deviceKeyNotice = store.string("device_key_notice") ?? ""
    }

    public func setAppearance(_ value: String) {
        appearance = value
        store.set("appearance", value)
    }

    public func setSortOrder(_ value: String) {
        sortOrder = value
        store.set("sort_order", value)
    }

    public func setLockMinutes(_ value: Int) {
        lockMinutes = value
        store.set("lock_minutes", value)
    }

    public func setCheckUpdates(_ on: Bool) {
        checkUpdates = on
        store.set("check_updates", on)
    }

    public func setIos26NoticeSeen() {
        ios26NoticeSeen = true
        store.set("ios26_notice_seen", true)
    }

    /// Due once on this phone: not again after it was dismissed.
    public func setDeviceKeyNoticeDue() {
        if deviceKeyNotice.isEmpty { setDeviceKeyNotice("due") }
    }

    public func setDeviceKeyNoticeSeen() { setDeviceKeyNotice("seen") }

    private func setDeviceKeyNotice(_ value: String) {
        deviceKeyNotice = value
        store.set("device_key_notice", value)
    }

    /// Dark or not, for the chosen appearance and what the phone is set to.
    public func isDark(system: Bool) -> Bool {
        switch appearance {
        case "light": return false
        case "dark": return true
        default: return system
        }
    }

    /// When `username`'s vaults were last brought in step with the server, on this phone.
    public func lastSynced(_ username: String) -> String? { store.string("synced:" + username) }
    public func setLastSynced(_ username: String, _ stamp: String?) { store.set("synced:" + username, stamp) }

    public var sortLabel: String { Self.SORT_ORDERS.first { $0.0 == sortOrder }?.1 ?? "" }

    public static func lockLabel(_ minutes: Int) -> String {
        switch minutes {
        case 0: return "As soon as I leave the app"
        case 1: return "After 1 minute away"
        default: return "After \(minutes) minutes away"
        }
    }
}

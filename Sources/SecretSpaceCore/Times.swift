import Foundation

/// Stored UTC timestamps as the PC shows them (history_ui.local_time and short_when).
public enum Times {
    static let MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    struct Local { let year: Int, month: Int, day: Int, hour: Int, minute: Int }

    static func local(_ epoch: Double, _ zone: TimeZone) -> Local {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = zone
        let c = cal.dateComponents([.year, .month, .day, .hour, .minute], from: Date(timeIntervalSince1970: epoch))
        return Local(year: c.year!, month: c.month!, day: c.day!, hour: c.hour!, minute: c.minute!)
    }

    private static func two(_ n: Int) -> String { n < 10 ? "0\(n)" : "\(n)" }

    /// "2026-11-26T20:20:38Z" (or with a fraction) in `zone`; nil when it is not one.
    static func parse(_ stamp: String?, _ zone: TimeZone) -> Local? {
        guard let epoch = UTC.parse(Py.strip(stamp ?? "")) else { return nil }
        return local(epoch, zone)
    }

    /// "26 Nov 2026, 21:20": an entry's last change, a version's date.
    public static func long(_ stamp: String?, zone: TimeZone = .current) -> String {
        guard let t = parse(stamp, zone) else { return "unknown time" }
        return "\(two(t.day)) \(MONTHS[t.month - 1]) \(t.year), \(two(t.hour)):\(two(t.minute))"
    }

    /// The account's line (the PC's synced_text): "Synced 07:31" today, "Synced 12 Dec" before. While the
    /// server cannot be reached, "Offline" comes first. Without a time (none was kept before 5.1.10): "On your server".
    public static func synced(_ stamp: String?, offline: Bool, now: Date = Date(), zone: TimeZone = .current) -> String {
        let when = short(stamp, now: now, zone: zone)
        if offline { return when.isEmpty ? "Offline" : "Offline \u{00B7} synced \(when)" }
        return when.isEmpty ? "On your server" : "Synced \(when)"
    }

    /// Short enough for a list row: the time for today, the day and month this year, else the month and year.
    public static func short(_ stamp: String?, now: Date = Date(), zone: TimeZone = .current) -> String {
        guard let t = parse(stamp, zone) else { return "" }
        let today = local(now.timeIntervalSince1970, zone)
        if t.year == today.year && t.month == today.month && t.day == today.day { return "\(two(t.hour)):\(two(t.minute))" }
        if t.year == today.year { return "\(t.day) \(MONTHS[t.month - 1])" }
        return "\(MONTHS[t.month - 1]) \(t.year)"
    }
}

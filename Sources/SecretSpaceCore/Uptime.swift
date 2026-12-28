import Foundation
#if canImport(Glibc)
import Glibc
#endif

/// Seconds since the phone started: the clock for delays and time limits.
/// Unlike the time of day it cannot be set back in Settings, and it goes on
/// while the phone sleeps. It is the same for the app and its AutoFill
/// extension, and starts again at 0 when the phone restarts.
public enum Uptime {
    public static var seconds: Double {
        #if canImport(Darwin)
        // Darwin's CLOCK_MONOTONIC_RAW counts during sleep (CLOCK_UPTIME_RAW does not).
        return Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9
        #else
        var t = timespec()
        clock_gettime(CLOCK_BOOTTIME, &t)
        return Double(t.tv_sec) + Double(t.tv_nsec) / 1e9
        #endif
    }

    /// How long ago `then` was. A value that cannot be (later than now, not a
    /// number) counts as for ever ago: the time limit is over.
    public static func since(_ then: Double, _ now: Double) -> Double {
        let gone = now - then
        return gone.isFinite && gone >= 0 ? gone : .infinity
    }
}

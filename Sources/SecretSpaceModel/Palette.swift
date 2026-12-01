import Foundation

/// A (light, dark) pair of 0xRRGGBB colours.
public struct Pair2: Equatable {
    public let light: UInt32, dark: UInt32
    public init(_ light: UInt32, _ dark: UInt32) { self.light = light; self.dark = dark }
    public func pick(_ dark: Bool) -> UInt32 { dark ? self.dark : light }
}

/// The PC app's colours (theme.py, DESIGN-LOOK.md "direction C"; Android's
/// ui/Palette.kt), the same values, so the phone and the desktop look like
/// one product. The screens take them from the app's Look only, never typing
/// one of their own. PaletteTests checks the contrast the PC's test_look.py checks.
public enum Palette {
    public static let BG = Pair2(0xEDF0F4, 0x15161A)              // the window itself
    public static let HEADER_BG = Pair2(0xE6EAEF, 0x1A1C21)       // bars
    public static let CARD = Pair2(0xFFFFFF, 0x1F2127)            // cards and panels on top of BG
    public static let CARD_HOVER = Pair2(0xE9EDF2, 0x2A2D36)      // a card being pressed
    public static let SELECTED = Pair2(0xDDF1E6, 0x1F3128)        // the chosen account, row or vault
    public static let INPUT_BG = Pair2(0xF4F6F9, 0x191B20)        // fields, panels inside a card
    public static let BORDER = Pair2(0xDCE1E8, 0x2E313A)
    public static let TEXT = Pair2(0x16181D, 0xF0F1F4)
    public static let MUTED = Pair2(0x586170, 0xA2A8B3)
    public static let GREEN = Pair2(0x0D7644, 0x56E39F)           // the one main action of a screen, and what is chosen
    public static let GREEN_HOVER = Pair2(0x0B6239, 0x3FCB87)
    public static let CHOICE = Pair2(0xB6E3C9, 0x24603F)
    public static let DANGER = Pair2(0xBC342E, 0xF2766E)
    public static let DANGER_HOVER = Pair2(0x9E2A24, 0xFF938A)
    public static let ON_ACCENT = Pair2(0xFFFFFF, 0x05230F)
    public static let ON_DANGER = Pair2(0xFFFFFF, 0x2A0603)
    public static let WARN = Pair2(0x8A5300, 0xF2B955)
    public static let GOOD = Pair2(0x1F8A55, 0x67C090)            // a "Good" password, between Fair and Strong

    /// Per-site tiles: (tile, letter, header band), as theme.TILE_PALETTE.
    public struct Tile: Equatable {
        public let tile: UInt32, letter: UInt32, band: Pair2
    }

    public static let TILES = [
        Tile(tile: 0xD5F2DD, letter: 0x0E4023, band: Pair2(0xE2F6E8, 0x1D3527)),
        Tile(tile: 0xFFE0C2, letter: 0x5C2E05, band: Pair2(0xFFEBD8, 0x3D2C1B)),
        Tile(tile: 0xE7DBFF, letter: 0x35206B, band: Pair2(0xEFE7FF, 0x2B2547)),
        Tile(tile: 0xFFD9E0, letter: 0x641328, band: Pair2(0xFFE6EA, 0x3F2228)),
        Tile(tile: 0xCFE3FF, letter: 0x12305E, band: Pair2(0xDCE9FF, 0x22324D)),
        Tile(tile: 0xD6EEF2, letter: 0x0C3F49, band: Pair2(0xE3F4F7, 0x1C3338)),
    ]

    /// theme.tile_colors: the sum of the name's code points picks the tile, so a site has the same one everywhere.
    public static func tileOf(_ name: String) -> Tile {
        name.isEmpty ? TILES[0] : TILES[Int(name.unicodeScalars.reduce(UInt64(0)) { $0 + UInt64($1.value) } % UInt64(TILES.count))]
    }

    /// The strength meter's colour for a strength's name (theme.STRENGTH).
    public static func strength(_ label: String) -> Pair2 {
        switch label {
        case "Weak": return DANGER
        case "Fair": return WARN
        case "Good": return GOOD
        case "Strong": return GREEN
        default: return MUTED
        }
    }

    /// WCAG contrast of two colours, 1 to 21.
    public static func contrast(_ a: UInt32, _ b: UInt32) -> Double {
        func channel(_ c: UInt32, _ shift: UInt32) -> Double {
            let v = Double((c >> shift) & 0xFF) / 255.0
            return v <= 0.03928 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4)
        }
        func luminance(_ c: UInt32) -> Double { 0.2126 * channel(c, 16) + 0.7152 * channel(c, 8) + 0.0722 * channel(c, 0) }
        let l = [luminance(a), luminance(b)].sorted(by: >)
        return (l[0] + 0.05) / (l[1] + 0.05)
    }

    /// The first letter of a name for its tile, or "?".
    public static func initial(_ name: String) -> String { name.isEmpty ? "?" : String(name.prefix(1)).uppercased() }
    /// A person's initials for their round tile.
    public static func initials(_ name: String) -> String { name.isEmpty ? "?" : String(name.prefix(2)).uppercased() }
}

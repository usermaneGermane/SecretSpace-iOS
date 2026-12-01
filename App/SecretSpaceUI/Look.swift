#if os(iOS)
import CoreText
import SwiftUI
import SecretSpaceModel

/// The colours of the mode in use, from Palette (the PC's theme.py): a
/// screen writes `look.muted`, never a colour of its own (PaletteTests
/// checks). The only file that turns 0xRRGGBB into a Color.
public struct Look {
    public let dark: Bool

    public init(dark: Bool) { self.dark = dark }

    static func color(_ rgb: UInt32) -> Color {
        Color(.sRGB, red: Double((rgb >> 16) & 0xFF) / 255, green: Double((rgb >> 8) & 0xFF) / 255,
              blue: Double(rgb & 0xFF) / 255, opacity: 1)
    }

    private func c(_ pair: Pair2) -> Color { Self.color(pair.pick(dark)) }

    public var bg: Color { c(Palette.BG) }
    public var header: Color { c(Palette.HEADER_BG) }
    public var card: Color { c(Palette.CARD) }
    public var pressed: Color { c(Palette.CARD_HOVER) }
    public var selected: Color { c(Palette.SELECTED) }
    public var input: Color { c(Palette.INPUT_BG) }
    public var border: Color { c(Palette.BORDER) }
    public var text: Color { c(Palette.TEXT) }
    public var muted: Color { c(Palette.MUTED) }
    public var green: Color { c(Palette.GREEN) }
    public var greenPressed: Color { c(Palette.GREEN_HOVER) }
    public var choice: Color { c(Palette.CHOICE) }
    public var danger: Color { c(Palette.DANGER) }
    public var dangerPressed: Color { c(Palette.DANGER_HOVER) }
    public var onAccent: Color { c(Palette.ON_ACCENT) }
    public var onDanger: Color { c(Palette.ON_DANGER) }
    public var warn: Color { c(Palette.WARN) }
    public var good: Color { c(Palette.GOOD) }
    /// Behind a dialog.
    public var scrim: Color { Color.black.opacity(0.6) }

    /// A site's tile and its letter: the colour fixed by the name.
    public func tile(_ name: String) -> (Color, Color) {
        let t = Palette.tileOf(name)
        return (Self.color(t.tile), Self.color(t.letter))
    }

    /// The header band of an open entry, in the tile's colour.
    public func band(_ name: String) -> Color { c(Palette.tileOf(name).band) }

    /// A password's strength, by the name Passwords.strength gives it (theme.STRENGTH).
    public func strength(_ label: String) -> Color { c(Palette.strength(label)) }
}

private struct LookKey: EnvironmentKey {
    static let defaultValue = Look(dark: false)
}

extension EnvironmentValues {
    public var look: Look {
        get { self[LookKey.self] }
        set { self[LookKey.self] = newValue }
    }
}

/// The app's one typeface, Manrope (SIL Open Font License, Manrope-OFL.txt), as on the PC.
public enum Manrope {
    public static let regular = "Manrope-Regular"
    public static let bold = "Manrope-Bold"

    /// The fonts are files in the app's (or the extension's) bundle (xtool.yml: resources); registered once.
    public static func register() {
        for name in ["Manrope-Regular", "Manrope-Bold"] {
            guard let url = Bundle.main.url(forResource: name, withExtension: "ttf") else { continue }
            CTFontManagerRegisterFontsForURL(url as CFURL, .process, nil)
        }
    }
}

/// Type by role (theme.T), a step up from the PC's for a phone held in the
/// hand: a screen says `Typo.body`, never a size of its own.
public enum Typo {
    static func s(_ size: CGFloat, bold: Bool = false) -> Font {
        Font.custom(bold ? Manrope.bold : Manrope.regular, size: size)
    }

    public static let title = s(26, bold: true)      // a screen's one title: Welcome back, an open entry's name
    public static let heading = s(20, bold: true)    // a bar's title, a card's heading
    public static let lead = s(16)                    // what is typed in a field, a value to read
    public static let leadBold = s(16, bold: true)
    public static let body = s(15)                    // text to read
    public static let bodyBold = s(15, bold: true)   // a row's name
    public static let label = s(14, bold: true)      // buttons
    public static let small = s(13)                   // a row's second line, notes
    public static let smallBold = s(13, bold: true)  // field captions, section labels
    public static let caption = s(12)                 // times, counts, the small print
    public static let code = Font.system(size: 22, weight: .bold, design: .monospaced)   // a 2FA code, a Secret Key
    public static let mono = Font.system(size: 16, weight: .bold, design: .monospaced)   // the recovery words, a shown password
}

/// Space in steps of 4 (theme.SP).
public enum Sp {
    public static let xs: CGFloat = 4
    public static let s: CGFloat = 8
    public static let m: CGFloat = 12
    public static let l: CGFloat = 16
    public static let xl: CGFloat = 20
    public static let xxl: CGFloat = 24
}

/// Corner radii by what is rounded (theme.R).
public enum Radius {
    public static let button: CGFloat = 10
    public static let inner: CGFloat = 12       // fields, tiles, panels inside a card
    public static let row: CGFloat = 14         // a list row
    public static let card: CGFloat = 16
    public static let panel: CGFloat = 20       // an open entry's header
    public static let dialog: CGFloat = 24      // the unlock card
}
#endif

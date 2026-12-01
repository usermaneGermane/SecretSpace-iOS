import Foundation
import XCTest
@testable import SecretSpaceModel

/// The PC's look rules (its tests/test_look.py; Android's PaletteTest), for
/// the iPhone's copy of the palette, and no screen typing a colour of its own.
final class PaletteTests: XCTestCase {
    private let inks = [("TEXT", Palette.TEXT), ("MUTED", Palette.MUTED), ("GREEN", Palette.GREEN),
                        ("DANGER", Palette.DANGER), ("WARN", Palette.WARN)]
    private var surfaces: [(String, Pair2)] {
        [("BG", Palette.BG), ("HEADER_BG", Palette.HEADER_BG), ("CARD", Palette.CARD), ("CARD_HOVER", Palette.CARD_HOVER),
         ("SELECTED", Palette.SELECTED), ("INPUT_BG", Palette.INPUT_BG)] +
            Palette.TILES.enumerated().map { ("band\($0.offset)", $0.element.band) }
    }

    private func hex(_ c: UInt32) -> String { String(format: "#%06X", c) }

    func testTextIsReadableOnEverySurfaceInBothModes() {
        var bad: [String] = []
        for (ink, i) in inks {
            for (ground, g) in surfaces {
                for dark in [false, true] {
                    let ratio = Palette.contrast(i.pick(dark), g.pick(dark))
                    if ratio < 4.5 { bad.append("\(ink) on \(ground) (\(dark ? "dark" : "light")): \(ratio)") }
                }
            }
        }
        XCTAssertEqual(bad, [], "WCAG AA is 4.5 to 1")
    }

    func testTextIsReadableOnItsFill() {
        let fills = [(Palette.ON_ACCENT, Palette.GREEN), (Palette.ON_ACCENT, Palette.GREEN_HOVER),
                     (Palette.ON_DANGER, Palette.DANGER), (Palette.ON_DANGER, Palette.DANGER_HOVER), (Palette.TEXT, Palette.CHOICE)]
        for (ink, fill) in fills {
            for dark in [false, true] {
                XCTAssertGreaterThanOrEqual(Palette.contrast(ink.pick(dark), fill.pick(dark)), 4.5,
                                            "\(hex(ink.pick(dark))) on \(hex(fill.pick(dark)))")
            }
        }
    }

    func testStrengthColoursShowOnACard() {
        for label in ["Weak", "Fair", "Good", "Strong"] {
            for dark in [false, true] {
                XCTAssertGreaterThanOrEqual(Palette.contrast(Palette.strength(label).pick(dark), Palette.CARD.pick(dark)), 3.0)
            }
        }
        XCTAssertEqual(Palette.strength(""), Palette.MUTED)
    }

    func testTileLettersAreReadableAndTheTileIsTheSameAsOnThePc() {
        for t in Palette.TILES { XCTAssertGreaterThanOrEqual(Palette.contrast(t.tile, t.letter), 4.5) }
        // theme.tile_colors: "GitHub" sums to 579 (579 % 6 = 3, pink), "Bank" to 380 (lavender), as the PC's screenshot
        XCTAssertEqual(Palette.tileOf("GitHub"), Palette.TILES[3])
        XCTAssertEqual(Palette.tileOf("Bank"), Palette.TILES[2])
        XCTAssertEqual(Palette.tileOf(""), Palette.TILES[0])
        XCTAssertEqual(Palette.tileOf("é"), Palette.TILES[0xE9 % 6])
        XCTAssertEqual(Palette.initial("bank"), "B")
        XCTAssertEqual(Palette.initials("dana"), "DA")
        XCTAssertEqual(Palette.initial(""), "?")
    }

    func testPairsPickTheirMode() {
        let p = Pair2(0x111111, 0xEEEEEE)
        XCTAssertEqual(p.pick(false), 0x111111)
        XCTAssertEqual(p.pick(true), 0xEEEEEE)
    }

    /// As the PC's test_no_colour_is_typed_outside_theme: a screen takes its colours from Look (the palette).
    func testNoScreenTypesAColourOfItsOwn() throws {
        let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let typed = try NSRegularExpression(pattern:
            #"Color\((red|white|hue|\.sRGB|\.displayP3|uiColor|cgColor)\b|\bColor\.(red|green|blue|black|white|gray|cyan|mint|teal|indigo|purple|pink|orange|yellow|brown)\b|\.foregroundStyle\(\.(red|green|blue|black|white|gray|orange|yellow)\)|UIColor\.system"#)
        var found: [String] = []
        var files = 0
        for folder in ["App/SecretSpace", "App/SecretSpaceUI", "App/SecretSpaceAutoFill"] {
            let dir = repo.appendingPathComponent(folder)
            for name in try FileManager.default.contentsOfDirectory(atPath: dir.path) where name.hasSuffix(".swift") {
                files += 1
                if name == "Look.swift" { continue }
                let lines = try String(contentsOf: dir.appendingPathComponent(name), encoding: .utf8).components(separatedBy: "\n")
                for (n, line) in lines.enumerated() {
                    let range = NSRange(line.startIndex..., in: line)
                    if typed.firstMatch(in: line, range: range) != nil { found.append("\(name):\(n + 1): \(line)") }
                }
            }
        }
        XCTAssertGreaterThan(files, 5, "the app's screens were read")
        XCTAssertEqual(found, [])
        let probe = "x.foregroundStyle(.white) Color(red: 1, green: 0, blue: 0)"
        XCTAssertNotNil(typed.firstMatch(in: probe, range: NSRange(probe.startIndex..., in: probe)))
        let fine = "Color.clear Color(look.text)"
        XCTAssertNil(typed.firstMatch(in: fine, range: NSRange(fine.startIndex..., in: fine)))
    }
}

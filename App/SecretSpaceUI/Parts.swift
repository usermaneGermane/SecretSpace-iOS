#if os(iOS)
import SwiftUI
import UIKit
import SecretSpaceModel

// The building blocks of every screen (Android's ui/Parts.kt): the bar, a
// card, the buttons, tiles, fields, the strength meter, choices, dialogs.
// Every colour comes from `look`.

// ---------------------------------------------------------------------- a screen
/// A screen: its bar (title, back, actions) on the window colour, then what it holds.
public struct Page<Actions: View, Content: View>: View {
    @Environment(\.look) private var look
    let title: String
    let back: (() -> Void)?
    let actions: Actions
    let content: Content

    public init(_ title: String, back: (() -> Void)?, @ViewBuilder actions: () -> Actions = { EmptyView() },
                @ViewBuilder content: () -> Content) {
        self.title = title
        self.back = back
        self.actions = actions()
        self.content = content()
    }

    public var body: some View {
        VStack(spacing: 0) {
            Bar(title: title, back: back) { actions }
            content
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .background(look.bg)
        // A swipe from the left edge goes back, as the phone's own screens do (Android's BackHandler).
        .simultaneousGesture(DragGesture(minimumDistance: 20).onEnded { drag in
            if drag.startLocation.x < 24 && drag.translation.width > 80 && abs(drag.translation.height) < 60 { back?() }
        })
    }
}

public struct Bar<Actions: View>: View {
    @Environment(\.look) private var look
    let title: String
    let back: (() -> Void)?
    let actions: Actions

    public init(title: String, back: (() -> Void)?, @ViewBuilder actions: () -> Actions) {
        self.title = title
        self.back = back
        self.actions = actions()
    }

    public var body: some View {
        HStack(spacing: Sp.xs) {
            if let back {
                Button(action: back) {
                    Image(systemName: "chevron.backward").font(.system(size: 20, weight: .semibold))
                        .foregroundStyle(look.text).frame(width: 44, height: 44)
                }
                .accessibilityLabel("Back")
            } else {
                Color.clear.frame(width: Sp.m, height: 1)
            }
            Text(title).font(Typo.heading).foregroundStyle(look.text).lineLimit(1).truncationMode(.tail)
                .minimumScaleFactor(0.8)
                .frame(maxWidth: .infinity, alignment: .leading)
            actions
        }
        .padding(.horizontal, Sp.xs)
        .frame(height: 56)
        .background(look.bg)
    }
}

/// A scrolling body with the page's side margins.
public struct PageBody<Content: View>: View {
    let content: Content
    public init(@ViewBuilder content: () -> Content) { self.content = content() }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) { content }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Sp.l)
                .padding(.bottom, Sp.xxl)
        }
        .scrollDismissesKeyboard(.interactively)
    }
}

// ---------------------------------------------------------------------- surfaces
/// A card on the window colour: no border (DESIGN-LOOK: a line only inside a card).
public struct Card<Content: View>: View {
    @Environment(\.look) private var look
    let padding: CGFloat
    let color: Color?
    let content: Content

    public init(padding: CGFloat = Sp.l, color: Color? = nil, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.color = color
        self.content = content()
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(padding)
            .background(color ?? look.card, in: RoundedRectangle(cornerRadius: Radius.card, style: .continuous))
    }
}

/// A card's or a section's small heading: "Notes", "Sync server".
public struct SectionLabel: View {
    @Environment(\.look) private var look
    let text: String
    public init(_ text: String) { self.text = text }
    public var body: some View {
        Text(text).font(Typo.smallBold).foregroundStyle(look.muted).padding(.bottom, Sp.s)
    }
}

public struct Muted: View {
    @Environment(\.look) private var look
    let text: String
    let font: Font
    public init(_ text: String, _ font: Font = Typo.small) { self.text = text; self.font = font }
    public var body: some View {
        Text(text).font(font).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
    }
}

/// Text in the danger colour (an error under a field).
public struct ErrorText: View {
    @Environment(\.look) private var look
    let text: String
    public init(_ text: String) { self.text = text }
    public var body: some View { Text(text).font(Typo.small).foregroundStyle(look.danger) }
}

public struct Gap: View {
    let height: CGFloat
    public init(_ height: CGFloat = Sp.m) { self.height = height }
    public var body: some View { Color.clear.frame(height: height) }
}

/// A thin line between rows inside a card.
public struct Rule: View {
    @Environment(\.look) private var look
    public init() {}
    public var body: some View { look.border.frame(height: 1).padding(.vertical, Sp.s) }
}

// ---------------------------------------------------------------------- buttons
private struct Filled: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    let fill: Color, pressed: Color, ink: Color, wide: Bool

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(Typo.label).lineLimit(1)
            .padding(.horizontal, Sp.xl)
            .frame(minHeight: 48)
            .frame(maxWidth: wide ? .infinity : nil)
            .foregroundStyle(ink.opacity(enabled ? 1 : 0.7))
            .background((configuration.isPressed ? pressed : fill).opacity(enabled ? 1 : 0.35),
                        in: RoundedRectangle(cornerRadius: Radius.button, style: .continuous))
    }
}

private struct Outlined: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    let ink: Color, line: Color, pressed: Color, wide: Bool

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(Typo.label).lineLimit(1)
            .padding(.horizontal, Sp.l)
            .frame(minHeight: 40)
            .frame(maxWidth: wide ? .infinity : nil)
            .foregroundStyle(ink.opacity(enabled ? 1 : 0.4))
            .background(configuration.isPressed ? pressed : Color.clear,
                        in: RoundedRectangle(cornerRadius: Radius.button, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Radius.button, style: .continuous).stroke(line, lineWidth: 1))
    }
}

/// The one green button of a screen: its main action.
public struct MainButton: View {
    @Environment(\.look) private var look
    let text: String, action: () -> Void, wide: Bool
    public init(_ text: String, wide: Bool = false, action: @escaping () -> Void) {
        self.text = text; self.wide = wide; self.action = action
    }
    public var body: some View {
        Button(text, action: action)
            .buttonStyle(Filled(fill: look.green, pressed: look.greenPressed, ink: look.onAccent, wide: wide))
    }
}

/// Every other button: a thin line around plain text. `danger` writes it in the danger colour.
public struct QuietButton: View {
    @Environment(\.look) private var look
    let text: String, danger: Bool, wide: Bool, action: () -> Void
    public init(_ text: String, danger: Bool = false, wide: Bool = false, action: @escaping () -> Void) {
        self.text = text; self.danger = danger; self.wide = wide; self.action = action
    }
    public var body: some View {
        Button(text, action: action)
            .buttonStyle(Outlined(ink: danger ? look.danger : look.text, line: look.border, pressed: look.pressed, wide: wide))
    }
}

/// A red button, for what cannot be undone (in a dialog that asks first).
public struct DangerButton: View {
    @Environment(\.look) private var look
    let text: String, wide: Bool, action: () -> Void
    public init(_ text: String, wide: Bool = false, action: @escaping () -> Void) {
        self.text = text; self.wide = wide; self.action = action
    }
    public var body: some View {
        Button(text, action: action)
            .buttonStyle(Filled(fill: look.danger, pressed: look.dangerPressed, ink: look.onDanger, wide: wide))
    }
}

/// A link in green text, for a way elsewhere ("Create an account").
public struct LinkButton: View {
    @Environment(\.look) private var look
    let text: String, muted: Bool, action: () -> Void
    public init(_ text: String, muted: Bool = false, action: @escaping () -> Void) {
        self.text = text; self.muted = muted; self.action = action
    }
    public var body: some View {
        Button(action: action) {
            Text(text).font(Typo.label).foregroundStyle(muted ? look.muted : look.green)
                .padding(.horizontal, Sp.s).frame(minHeight: 40)
        }
        .buttonStyle(.plain)
    }
}

/// A round icon button in the bar (Sync, Lock, More).
public struct IconButton: View {
    @Environment(\.look) private var look
    let symbol: String, label: String, action: () -> Void
    public init(_ symbol: String, label: String, action: @escaping () -> Void) {
        self.symbol = symbol; self.label = label; self.action = action
    }
    public var body: some View {
        Button(action: action) {
            Image(systemName: symbol).font(.system(size: 18, weight: .semibold)).foregroundStyle(look.text)
                .frame(width: 44, height: 44)
        }
        .accessibilityLabel(label)
    }
}

// ---------------------------------------------------------------------- tiles
/// A site's or a vault's letter on its pastel tile (widgets.py): the colour fixed by the name.
public struct Tile: View {
    @Environment(\.look) private var look
    let name: String, size: CGFloat
    public init(_ name: String, size: CGFloat = 42) { self.name = name; self.size = size }
    public var body: some View {
        let (bg, ink) = look.tile(name)
        Text(Palette.initial(name))
            .font(Font.custom(Manrope.bold, size: size * 0.4))
            .foregroundStyle(ink)
            .frame(width: size, height: size)
            .background(bg, in: RoundedRectangle(cornerRadius: size >= 60 ? 16 : 12, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// A person: their initials on a round tile.
public struct Avatar: View {
    @Environment(\.look) private var look
    let name: String, size: CGFloat
    public init(_ name: String, size: CGFloat = 40) { self.name = name; self.size = size }
    public var body: some View {
        let (bg, ink) = look.tile(name)
        Text(Palette.initials(name))
            .font(Font.custom(Manrope.bold, size: size * 0.36))
            .foregroundStyle(ink)
            .frame(width: size, height: size)
            .background(bg, in: Circle())
            .accessibilityHidden(true)
    }
}

/// A list row (widgets.entry_row): a card of its own with the tile, the name in bold, one quiet line, a time.
public struct RowCard: View {
    @Environment(\.look) private var look
    let name: String, line: String, side: String, action: () -> Void
    public init(_ name: String, line: String, side: String = "", action: @escaping () -> Void) {
        self.name = name; self.line = line; self.side = side; self.action = action
    }
    public var body: some View {
        Button(action: action) {
            HStack(spacing: Sp.m) {
                Tile(name)
                VStack(alignment: .leading, spacing: 2) {
                    Text(name.isEmpty ? "(no name)" : name).font(Typo.bodyBold).foregroundStyle(look.text).lineLimit(1)
                    if !line.isEmpty { Text(line).font(Typo.small).foregroundStyle(look.muted).lineLimit(1) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if !side.isEmpty { Text(side).font(Typo.caption).foregroundStyle(look.muted) }
            }
            .padding(Sp.m)
            .frame(minHeight: 68)
            .background(look.card, in: RoundedRectangle(cornerRadius: Radius.row, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// ---------------------------------------------------------------------- fields
/// A text field as on the PC: its caption above, the field filled with the
/// input colour, a green line while typing in it, a note below.
/// A secret one has Show / Hide; `revealed` and `toggle` let the caller decide
/// (the 2FA secret: a saved one asks for the master password first).
/// No field corrects, suggests, learns or rewrites what is typed: whatever goes
/// into this app stays out of the keyboard's dictionary and of Writing Tools.
public struct Field: View {
    @Environment(\.look) private var look
    let label: String
    @Binding var text: String
    let secret: Bool, multiline: Bool, keyboard: UIKeyboardType, supporting: String?, error: Bool, showLabel: Bool
    let mono: Bool, placeholder: String?, uppercase: Bool
    let revealed: Bool?, toggle: (() -> Void)?
    @State private var ownShown = false
    @FocusState private var focused: Bool

    private var shown: Bool { revealed ?? ownShown }

    public init(_ label: String, text: Binding<String>, secret: Bool = false, multiline: Bool = false,
                keyboard: UIKeyboardType = .default, supporting: String? = nil, error: Bool = false, showLabel: Bool = true,
                mono: Bool = false, placeholder: String? = nil, uppercase: Bool = false,
                revealed: Bool? = nil, toggle: (() -> Void)? = nil) {
        self.label = label
        _text = text
        self.secret = secret; self.multiline = multiline; self.keyboard = keyboard; self.supporting = supporting
        self.error = error; self.showLabel = showLabel; self.mono = mono; self.placeholder = placeholder
        self.uppercase = uppercase; self.revealed = revealed; self.toggle = toggle
    }

    private var hint: Text {
        Text(placeholder ?? (showLabel ? "" : label)).font(Typo.lead).foregroundStyle(look.muted)
    }

    @ViewBuilder private var input: some View {
        if secret && !shown {
            SecureField("", text: $text, prompt: hint)
        } else if multiline {
            TextField("", text: $text, prompt: hint, axis: .vertical).lineLimit(3...10)
        } else {
            TextField("", text: $text, prompt: hint)
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if showLabel { Text(label).font(Typo.smallBold).foregroundStyle(look.muted) }
            HStack(spacing: Sp.s) {
                input
                    .focused($focused)
                    .font(mono ? Typo.mono : Typo.lead)
                    .foregroundStyle(look.text)
                    .tint(look.green)
                    .keyboardType(secret ? .default : keyboard)
                    .textInputAutocapitalization(uppercase ? .characters : .never)
                    .autocorrectionDisabled()
                    .modifier(NoWritingTools())
                    .accessibilityLabel(label)
                if secret {
                    Button(shown ? "Hide" : "Show") { if let toggle { toggle() } else { ownShown.toggle() } }
                        .font(Typo.label).foregroundStyle(look.muted)
                }
            }
            .padding(.horizontal, Sp.m)
            .frame(minHeight: 52)
            .background(look.input, in: RoundedRectangle(cornerRadius: Radius.inner, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Radius.inner, style: .continuous)
                .stroke(error ? look.danger : focused ? look.green : look.border, lineWidth: focused ? 2 : 1))
            if let supporting {
                Text(supporting).font(Typo.caption).foregroundStyle(error ? look.danger : look.muted)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, Sp.s - 2)
        .onChange(of: text) { _, new in
            if uppercase && new != new.uppercased() { text = new.uppercased() }
        }
    }
}

/// iOS 18's Writing Tools send text away to be rewritten: never offered for what is typed here.
private struct NoWritingTools: ViewModifier {
    func body(content: Content) -> some View {
        if #available(iOS 18.0, *) { content.writingToolsBehavior(.disabled) } else { content }
    }
}

/// Where the recovery words are typed: a secure text field, so iOS uses its
/// own keyboard (never one from another maker) and learns, suggests and
/// dictates nothing. It shows dots; the words stand below to be checked,
/// unless hidden. `single`: one word of the phrase, not all twelve.
public struct WordsField: View {
    @Environment(\.look) private var look
    let label: String, single: Bool, supporting: String?
    @Binding var text: String
    @State private var shown = true
    @State private var focused = false

    public init(_ label: String, text: Binding<String>, single: Bool = false, supporting: String? = nil) {
        self.label = label
        _text = text
        self.single = single
        self.supporting = supporting
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(Typo.smallBold).foregroundStyle(look.muted)
            HStack(spacing: Sp.s) {
                SecureInput(text: $text, focused: $focused, label: label, ink: UIColor(look.text), tint: UIColor(look.green))
                    .frame(maxWidth: .infinity, minHeight: 52)
                Button(shown ? "Hide" : "Show") { shown.toggle() }.font(Typo.label).foregroundStyle(look.muted)
            }
            .padding(.horizontal, Sp.m)
            .frame(minHeight: 52)
            .background(look.input, in: RoundedRectangle(cornerRadius: Radius.inner, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Radius.inner, style: .continuous)
                .stroke(focused ? look.green : look.border, lineWidth: focused ? 2 : 1))
            if let supporting { Muted(supporting, Typo.caption) }
            if shown && !text.isEmpty {
                if single {
                    Text(text).font(Typo.mono).foregroundStyle(look.text)
                } else {
                    WordGrid(text, color: look.input)
                }
            }
        }
        .padding(.vertical, Sp.s - 2)
    }
}

/// UITextField with secure entry. SwiftUI's SecureField empties itself when
/// typing goes on after a pause elsewhere, which would lose the words typed so far.
private struct SecureInput: UIViewRepresentable {
    @Binding var text: String
    @Binding var focused: Bool
    let label: String, ink: UIColor, tint: UIColor

    final class Input: UITextField {
        override func becomeFirstResponder() -> Bool {
            let ok = super.becomeFirstResponder()
            if ok, let kept = text, !kept.isEmpty {
                text = ""
                insertText(kept)
            }
            return ok
        }
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var parent: SecureInput
        init(_ parent: SecureInput) { self.parent = parent }

        @objc func changed(_ field: UITextField) {
            let typed = (field.text ?? "").lowercased()
            if parent.text != typed { parent.text = typed }
        }
        func textFieldDidBeginEditing(_ field: UITextField) { parent.focused = true }
        func textFieldDidEndEditing(_ field: UITextField) { parent.focused = false }
        func textFieldShouldReturn(_ field: UITextField) -> Bool {
            field.resignFirstResponder()
            return true
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> Input {
        let field = Input()
        field.isSecureTextEntry = true
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.autocapitalizationType = .none
        field.inlinePredictionType = .no
        field.textContentType = .oneTimeCode      // else iOS takes it for a password and offers to save the words
        field.returnKeyType = .done
        field.delegate = context.coordinator
        field.addTarget(context.coordinator, action: #selector(Coordinator.changed), for: .editingChanged)
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateUIView(_ field: Input, context: Context) {
        context.coordinator.parent = self
        if (field.text ?? "").lowercased() != text { field.text = text }
        field.textColor = ink
        field.tintColor = tint
        field.accessibilityLabel = label
    }
}

/// How strong a password is: five segments and the word, in the strength's colour (gui.py's meter).
public struct Meter: View {
    @Environment(\.look) private var look
    let label: String, fraction: Double
    public init(_ strength: (String, Double)) { label = strength.0; fraction = strength.1 }
    public var body: some View {
        if !label.isEmpty {
            let ink = look.strength(label)
            let filled = min(5, max(1, Int((fraction * 5).rounded(.up))))
            HStack(spacing: Sp.m) {
                Text("Strength").font(Typo.smallBold).foregroundStyle(look.muted)
                HStack(spacing: Sp.xs) {
                    ForEach(0..<5, id: \.self) { i in
                        RoundedRectangle(cornerRadius: 3).fill(i < filled ? ink : look.border).frame(height: 6)
                    }
                }
                Text(label).font(Typo.smallBold).foregroundStyle(ink)
            }
            .padding(.vertical, Sp.xs)
        }
    }
}

// ---------------------------------------------------------------------- choices
/// A tick box with its label: the whole row is the box.
public struct CheckRow: View {
    @Environment(\.look) private var look
    let label: String
    @Binding var checked: Bool
    public init(_ label: String, checked: Binding<Bool>) { self.label = label; _checked = checked }
    public var body: some View {
        Button { checked.toggle() } label: {
            HStack(spacing: Sp.m) {
                Image(systemName: checked ? "checkmark.square.fill" : "square").font(.system(size: 22))
                    .foregroundStyle(checked ? look.green : look.muted)
                Text(label).font(Typo.body).foregroundStyle(look.text).frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.vertical, Sp.s)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(checked ? .isSelected : [])
    }
}

/// One of several choices, as a card: the chosen one has the selected colour and a green edge.
public struct ChoiceCard: View {
    @Environment(\.look) private var look
    let selected: Bool, label: String, detail: String, action: () -> Void
    public init(_ label: String, detail: String, selected: Bool, action: @escaping () -> Void) {
        self.label = label; self.detail = detail; self.selected = selected; self.action = action
    }
    public var body: some View {
        Button(action: action) {
            HStack(alignment: .top, spacing: Sp.m) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle").font(.system(size: 20))
                    .foregroundStyle(selected ? look.green : look.muted)
                VStack(alignment: .leading, spacing: 2) {
                    Text(label).font(Typo.bodyBold).foregroundStyle(look.text)
                    Text(detail).font(Typo.small).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(Sp.m)
            .background(selected ? look.selected : look.card, in: RoundedRectangle(cornerRadius: Radius.row, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Radius.row, style: .continuous)
                .stroke(selected ? look.green : Color.clear, lineWidth: 1.5))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.vertical, Sp.xs)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// A radio line inside a card.
public struct RadioRow: View {
    @Environment(\.look) private var look
    let label: String, selected: Bool, action: () -> Void
    public init(_ label: String, selected: Bool, action: @escaping () -> Void) {
        self.label = label; self.selected = selected; self.action = action
    }
    public var body: some View {
        Button(action: action) {
            HStack(spacing: Sp.m) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle").font(.system(size: 20))
                    .foregroundStyle(selected ? look.green : look.muted)
                Text(label).font(Typo.body).foregroundStyle(look.text).frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.vertical, Sp.s)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// A setting: its name, what it does in a quiet line, and a switch.
public struct SwitchRow: View {
    @Environment(\.look) private var look
    let title: String, detail: String, enabled: Bool
    @Binding var on: Bool
    public init(_ title: String, detail: String, on: Binding<Bool>, enabled: Bool = true) {
        self.title = title; self.detail = detail; _on = on; self.enabled = enabled
    }
    public var body: some View {
        Toggle(isOn: $on) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(Typo.bodyBold).foregroundStyle(look.text)
                Text(detail).font(Typo.small).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
            }
        }
        .tint(look.green)
        .disabled(!enabled)
        .padding(.vertical, Sp.s)
    }
}

/// The 12 words in two columns, 1-6 down the left and 7-12 down the right: no word is ever cut in two.
public struct WordGrid: View {
    @Environment(\.look) private var look
    let words: [String]
    let color: Color?
    public init(_ phrase: String, color: Color? = nil) {
        words = phrase.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        self.color = color
    }
    public var body: some View {
        HStack(alignment: .top, spacing: 0) {
            ForEach([0, 6], id: \.self) { start in
                VStack(alignment: .leading, spacing: Sp.s) {
                    // the right column takes whatever is typed beyond twelve
                    ForEach(min(start, words.count)..<(start == 0 ? min(6, words.count) : words.count), id: \.self) { i in
                        HStack(spacing: Sp.s) {
                            Text("\(i + 1)").font(Typo.caption).foregroundStyle(look.muted).frame(width: 22, alignment: .trailing)
                            Text(words[i]).font(Typo.mono).foregroundStyle(look.text).lineLimit(1).fixedSize()
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(Sp.l)
        .background(color ?? look.card, in: RoundedRectangle(cornerRadius: Radius.card, style: .continuous))
    }
}

/// Text that may break only where a person would: after a dash of a Secret Key, between groups.
public func breakAtDashes(_ text: String) -> String { text.replacingOccurrences(of: "-", with: "-\u{200B}") }

/// A dialog's title, never cut off: on one line, a little smaller when that is
/// what it takes; a longer one (a vault's name in it) goes on over more lines.
/// (With the keyboard up a plain Text gave its second line away for "…".)
struct DialogTitle: View {
    @Environment(\.look) private var look
    let title: String

    init(_ title: String) { self.title = title }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            Text(title).font(Typo.heading).lineLimit(1)
            Text(title).font(Typo.s(18, bold: true)).lineLimit(1)
            Text(title).font(Typo.s(17, bold: true)).lineLimit(1)
            Text(title).font(Typo.heading).fixedSize(horizontal: false, vertical: true)
        }
        .foregroundStyle(look.text)
        .layoutPriority(1)
    }
}

// ---------------------------------------------------------------------- dialogs
/// A dialog in the desktop's look (Android's AlertDialog with the card colour
/// and the dialog radius): a title, what it holds, its buttons; over a scrim.
public struct DialogBox<Content: View, Buttons: View>: View {
    @Environment(\.look) private var look
    let title: String
    let dismiss: (() -> Void)?
    let content: Content
    let buttons: Buttons

    public init(_ title: String, dismiss: (() -> Void)?, @ViewBuilder content: () -> Content,
                @ViewBuilder buttons: () -> Buttons) {
        self.title = title
        self.dismiss = dismiss
        self.content = content()
        self.buttons = buttons()
    }

    public var body: some View {
        ZStack {
            look.scrim.ignoresSafeArea().onTapGesture { dismiss?() }
            VStack(alignment: .leading, spacing: Sp.m) {
                DialogTitle(title)
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) { content }.frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 520)
                .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: Sp.s) {
                    Spacer(minLength: 0)
                    buttons
                }
            }
            .padding(Sp.xxl)
            .background(look.card, in: RoundedRectangle(cornerRadius: Radius.dialog, style: .continuous))
            .padding(Sp.l)
        }
    }
}

/// A dialog asked for anywhere on a screen, drawn by the root over the whole
/// screen. An `.overlay` on a card or a section is only as big as that card,
/// and the screen's later buttons are drawn over it (seen on the phone: the
/// 2FA dialog under Earlier versions / Move / Archive).
public struct DialogSlot {
    let view: AnyView
}

public struct DialogKey: PreferenceKey {
    public static let defaultValue: DialogSlot? = nil
    public static func reduce(value: inout DialogSlot?, nextValue: () -> DialogSlot?) {
        if let next = nextValue() { value = next }
    }
}

extension View {
    /// Shows `content` (a DialogBox or one built on it) over the whole screen while `shown`.
    public func dialog<D: View>(_ shown: Bool, @ViewBuilder _ content: () -> D) -> some View {
        let view = shown ? AnyView(content()) : nil
        // transform, not set: a dialog asked for further in (a section) still shows
        return transformPreference(DialogKey.self) { value in
            if let view { value = DialogSlot(view: view) }
        }
    }

    /// Where the dialogs of `.dialog` are drawn: once, at the root. `shown`: told whether one is up.
    public func dialogHost(shown: @escaping (Bool) -> Void = { _ in }) -> some View {
        overlayPreferenceValue(DialogKey.self) { slot in
            ZStack {
                Color.clear.frame(width: 0, height: 0).allowsHitTesting(false)
                    .onChange(of: slot != nil, initial: true) { _, up in shown(up) }
                if let slot { slot.view }
            }
        }
    }
}

/// A yes-or-no dialog: the text, Cancel, and the action (red when it cannot be undone).
public struct ConfirmDialog: View {
    @Environment(\.look) private var look
    let title: String, text: String, action: String, danger: Bool, dismiss: () -> Void, yes: () -> Void
    public init(_ title: String, text: String, action: String, danger: Bool, dismiss: @escaping () -> Void,
                yes: @escaping () -> Void) {
        self.title = title; self.text = text; self.action = action; self.danger = danger; self.dismiss = dismiss; self.yes = yes
    }
    public var body: some View {
        DialogBox(title, dismiss: dismiss) {
            Text(text).font(Typo.body).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            if danger { DangerButton(action, action: yes) } else { MainButton(action, action: yes) }
        }
    }
}

/// Asks for the master password before something that shows or writes a secret of the whole account.
/// The caller closes it once the password was right.
public struct PasswordDialog: View {
    @Environment(\.look) private var look
    let title: String, text: String, action: String, busy: Bool, dismiss: () -> Void, go: (String) -> Void
    @State private var password = ""
    public init(_ title: String, text: String, action: String, busy: Bool, dismiss: @escaping () -> Void,
                go: @escaping (String) -> Void) {
        self.title = title; self.text = text; self.action = action; self.busy = busy; self.dismiss = dismiss; self.go = go
    }
    public var body: some View {
        DialogBox(title, dismiss: dismiss) {
            Text(text).font(Typo.body).foregroundStyle(look.muted).fixedSize(horizontal: false, vertical: true)
            Gap(Sp.s)
            Field("Master password", text: $password, secret: true)
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            MainButton(action) {
                let typed = password
                password = ""
                go(typed)
            }
            .disabled(busy || password.isEmpty)
        }
    }
}

/// The app's logo (the PC's), from the bundle.
public struct Logo: View {
    let size: CGFloat
    public init(size: CGFloat = 48) { self.size = size }
    public var body: some View {
        if let image = UIImage(named: "Logo") {
            Image(uiImage: image).resizable().interpolation(.high).frame(width: size, height: size)
                .accessibilityLabel("SecretSpace")
        }
    }
}
#endif

#if os(iOS)
import AVFoundation
import SwiftUI
import UIKit
import SecretSpaceCore
import SecretSpaceModel
import SecretSpaceUI

/// A new entry or a changed one (Android's EditScreen): the fields, the
/// strength, the generator, the 2FA secret typed or scanned, Save.
struct EditScreen: View {
    let model: AppModel
    @State private var form: EntryForm
    @State private var generating = false
    @State private var scanning = false
    @State private var askingSecret = false
    @State private var masterPassword = ""
    @Environment(\.look) private var look

    init(model: AppModel, vaultId: String, entryId: String?) {
        self.model = model
        _form = State(initialValue: EntryForm(model, vaultId: vaultId, entryId: entryId))
    }

    var body: some View {
        @Bindable var form = form
        let choices = form.choices(model)
        Page(form.title, back: { model.screen = form.back }) {
            PageBody {
                if choices.count > 1 {
                    Card {
                        SectionLabel("Vault")
                        ForEach(choices, id: \.id) { v in RadioRow(v.name, selected: form.target == v.id) { form.target = v.id } }
                    }
                    Gap(Sp.m)
                }
                Card {
                    Field("Name", text: $form.site)
                    Field("Username", text: $form.username)
                    Field("Password", text: $form.password, secret: true)
                    Meter(form.strength)
                    QuietButton("Generate a password…") { generating = true }
                    Gap(Sp.s)
                    Field("Address", text: $form.url, keyboard: .URL, supporting: form.urlNote, error: !form.urlProblem.isEmpty,
                          placeholder: EntryForm.urlPlaceholder)
                }
                Gap(Sp.m)
                Card {
                    // hidden like the password; a saved one shows only after the master password (the PC's 5.3.0)
                    Field("2FA secret", text: $form.totp, secret: true, supporting: form.totpNote, error: !form.totpProblem.isEmpty,
                          placeholder: EntryForm.totpPlaceholder, revealed: form.totpShown) {
                        if form.totpShown { form.hideTotp() } else if form.tapShowTotp() { masterPassword = ""; askingSecret = true }
                    }
                    QuietButton("Scan the QR code") { model.startScan { scanning = true } }
                    Gap(Sp.s)
                    Field("Notes", text: $form.notes, multiline: true)
                }
                Gap(Sp.l)
                MainButton("Save", wide: true) { form.save(model) }.disabled(!form.canSave(model))
            }
        }
        .dialog(generating) { if generating { GeneratorDialog(dismiss: { generating = false }) { form.password = $0; generating = false } } }
        .dialog(askingSecret) {
            if askingSecret {
                // the 2FA code's dialog (EntryScreens' TotpCard): asked every time, Face ID does not count
                DialogBox("Show 2FA secret", dismiss: { askingSecret = false }) {
                    Text("Enter your master password to see the 2FA secret of “\(String(form.site.prefix(40)))”. " +
                         "SecretSpace asks every time.").font(Typo.body).foregroundStyle(look.muted)
                        .fixedSize(horizontal: false, vertical: true)
                    Gap(Sp.s)
                    Field("Master password", text: $masterPassword, secret: true)
                } buttons: {
                    QuietButton("Cancel") { askingSecret = false }
                    MainButton("Show secret") {
                        let typed = masterPassword
                        masterPassword = ""
                        askingSecret = false
                        form.showTotp(model, password: typed)
                    }
                    .disabled(masterPassword.isEmpty)
                }
            }
        }
        .fullScreenCover(isPresented: $scanning) {
            ScanView(found: { text in
                scanning = false
                form.scanned(text, model)
            }, failed: { why in
                scanning = false
                model.scanFailed(why)
            }, cancel: { scanning = false })
            .onAppear { model.away = true }
            .onDisappear { model.away = false }
        }
    }
}

/// The password generator (Android's GeneratorDialog).
private struct GeneratorDialog: View {
    let dismiss: () -> Void
    let use: (String) -> Void
    @State private var generator = Generator()
    @Environment(\.look) private var look

    var body: some View {
        @Bindable var g = generator
        DialogBox("Generate a password", dismiss: dismiss) {
            Text(g.made).font(Typo.mono).foregroundStyle(look.text).frame(maxWidth: .infinity, alignment: .leading)
                .padding(Sp.m).background(look.input, in: RoundedRectangle(cornerRadius: Radius.inner, style: .continuous))
                .textSelection(.enabled)
            Meter(g.strength)
            Gap(Sp.s)
            Text(g.lengthLabel).font(Typo.smallBold).foregroundStyle(look.muted)
            Slider(value: Binding(get: { Double(g.length) }, set: { g.length = Int($0.rounded()) }),
                   in: Double(Generator.LENGTHS.lowerBound)...Double(Generator.LENGTHS.upperBound), step: 1)
                .tint(look.green)
            CheckRow(Generator.OPTIONS[0], checked: $g.upper)
            CheckRow(Generator.OPTIONS[1], checked: $g.lower)
            CheckRow(Generator.OPTIONS[2], checked: $g.digits)
            CheckRow(Generator.OPTIONS[3], checked: $g.symbols)
        } buttons: {
            QuietButton("Cancel", action: dismiss)
            QuietButton("Again") { g.again() }
            MainButton("Use it") { use(g.made) }
        }
    }
}

/// The camera, until it sees a QR code (Android's ScanDialog). Mobile only, as the owner asked.
private struct ScanView: View {
    let found: (String) -> Void
    let failed: (String?) -> Void
    let cancel: () -> Void

    var body: some View {
        ZStack(alignment: .bottom) {
            QRCamera(found: found, failed: failed).ignoresSafeArea()
            MainButton("Cancel", action: cancel).padding(Sp.xxl)
        }
    }
}

/// AVFoundation's camera with a QR code reader: the first code seen ends it.
private struct QRCamera: UIViewControllerRepresentable {
    let found: (String) -> Void
    let failed: (String?) -> Void

    func makeUIViewController(context: Context) -> QRCameraController {
        let controller = QRCameraController()
        controller.found = found
        controller.failed = failed
        return controller
    }

    func updateUIViewController(_ controller: QRCameraController, context: Context) {}
}

final class QRCameraController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var found: ((String) -> Void)?
    var failed: ((String?) -> Void)?
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private var done = false

    override func viewDidLoad() {
        super.viewDidLoad()
        // the back camera, else the front one (an iPad may have only that)
        guard let camera = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
            ?? AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front) else {
            DispatchQueue.main.async { self.failed?(nil) }
            return
        }
        do {
            let input = try AVCaptureDeviceInput(device: camera)
            let output = AVCaptureMetadataOutput()
            guard session.canAddInput(input), session.canAddOutput(output) else {
                throw NSError(domain: "SecretSpace", code: 1, userInfo: [NSLocalizedDescriptionKey: "the camera is busy"])
            }
            session.addInput(input)
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]
        } catch {
            let why = error.localizedDescription
            DispatchQueue.main.async { self.failed?(why) }
            return
        }
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer
        DispatchQueue.global(qos: .userInitiated).async { self.session.startRunning() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        if session.isRunning { DispatchQueue.global(qos: .userInitiated).async { self.session.stopRunning() } }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !done, let code = objects.compactMap({ $0 as? AVMetadataMachineReadableCodeObject }).first?.stringValue else { return }
        done = true
        DispatchQueue.global(qos: .userInitiated).async { self.session.stopRunning() }
        found?(code)
    }
}
#endif

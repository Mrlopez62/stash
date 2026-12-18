// Scanning a card's front on the Mac, to fill in a new card: with a camera
// (the Mac's own, or an iPhone nearby through Continuity Camera), or from a
// pasted or dropped photo.
//
// The camera runs only while the scan sheet is open. Pictures and photos are
// read here by Vision, stay in memory, and are dropped once read; only their
// text goes on, to the backend's `scan_card`, which picks out the card
// details and remembers nothing. From the camera, the number is used once
// three pictures agree on it (CardScanTracker, shared with the iPhone app);
// a photo is read once.

import AppKit
import AVFoundation
import SwiftUI
import Vision

enum CardPhoto {
    /// The lines of text in a picture, top to bottom.
    static func lines(in image: CGImage) -> [String] {
        recognize(VNImageRequestHandler(cgImage: image))
    }

    static func lines(in picture: CVPixelBuffer) -> [String] {
        recognize(VNImageRequestHandler(cvPixelBuffer: picture))
    }

    private static func recognize(_ handler: VNImageRequestHandler) -> [String] {
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        // Card numbers and names aren't words to correct.
        request.usesLanguageCorrection = false
        try? handler.perform([request])
        return CardText.lines((request.results ?? []).compactMap { o in
            o.topCandidates(1).first.map { TextPiece(text: $0.string, box: o.boundingBox) }
        })
    }

    /// A photo on the clipboard.
    static func fromPasteboard() -> CGImage? {
        NSImage(pasteboard: .general)?.cgImage(forProposedRect: nil, context: nil, hints: nil)
    }

    /// A photo dropped from Finder, or straight from another app.
    static func fromDrop(_ providers: [NSItemProvider]) async -> CGImage? {
        guard let provider = providers.first else { return nil }
        if provider.canLoadObject(ofClass: URL.self) {
            let url: URL? = await withCheckedContinuation { done in
                _ = provider.loadObject(ofClass: URL.self) { url, _ in done.resume(returning: url) }
            }
            return url.flatMap { NSImage(contentsOf: $0)?.cgImage(forProposedRect: nil, context: nil, hints: nil) }
        }
        let data: Data? = await withCheckedContinuation { done in
            _ = provider.loadDataRepresentation(for: .image) { data, _ in done.resume(returning: data) }
        }
        return data.flatMap { NSImage(data: $0)?.cgImage(forProposedRect: nil, context: nil, hints: nil) }
    }

    /// Read a photo once: the card, if the core found its number in it.
    @MainActor
    static func read(_ image: CGImage, with model: AppModel) async throws -> ScannedCard {
        let lines = await Task.detached { CardPhoto.lines(in: image) }.value
        guard let card = await model.scanCard(lines), card.number != nil else { throw CardPhotoError.noNumber }
        return card
    }
}

enum CardPhotoError: LocalizedError {
    case noNumber
    case unreadable

    var errorDescription: String? {
        switch self {
        case .noNumber: "No card number found. Try a sharper photo of the card's front, or type the details."
        case .unreadable: "That isn't a picture stash can read."
        }
    }
}

/// The scan sheet: a live camera, with a menu to pick which one, and paste
/// or drop for a photo. Hands back the card read, to fill in the form.
struct CardScanSheet: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let found: (ScannedCard) -> Void

    @ViewState private var access = CameraAccess.current
    @ViewState private var cameras: [AVCaptureDevice] = CameraAccess.cameras
    @ViewState private var cameraID: String? = AVCaptureDevice.systemPreferredCamera?.uniqueID
    @ViewState private var tracker = CardScanTracker()
    @ViewState private var done = false
    /// A picture is with Vision or the backend; pictures meanwhile are skipped.
    @ViewState private var reading = false
    @ViewState private var problem: String?
    @ViewState private var dropTargeted = false

    var body: some View {
        VStack(spacing: 14) {
            HStack {
                Text("Scan Card").font(.plex(17, weight: .semibold)).foregroundStyle(Color.ink)
                Spacer()
                if access == .allowed, cameras.count > 1 {
                    Picker("Camera", selection: $cameraID) {
                        ForEach(cameras, id: \.uniqueID) { Text($0.localizedName).tag(Optional($0.uniqueID)) }
                    }
                    .labelsHidden()
                    .fixedSize()
                    .help("Choose a camera. A nearby iPhone works as one, through Continuity Camera.")
                }
            }
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous).fill(Color.black)
                switch access {
                case .allowed:
                    if let camera = cameras.first(where: { $0.uniqueID == cameraID }) ?? cameras.first {
                        CardCameraView(camera: camera) { lines in Task { @MainActor in await read(lines) } }
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .stroke(Color.keyholeAmber, lineWidth: 3)
                            .aspectRatio(85.6 / 53.98, contentMode: .fit)
                            .padding(36)
                    } else {
                        unavailable("No camera found.")
                    }
                case .unknown:
                    ProgressView()
                case .denied:
                    unavailable("Camera access is off. Allow stash in System Settings → Privacy & Security → Camera.", settings: true)
                case .noCamera:
                    unavailable("No camera found.")
                }
            }
            .frame(width: 520, height: 330)
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.keyholeAmber, style: StrokeStyle(lineWidth: 2, dash: [6, 4]))
                    .opacity(dropTargeted ? 1 : 0))
            .onDrop(of: [.image, .fileURL], isTargeted: $dropTargeted) { providers in
                Task { @MainActor in
                    if let image = await CardPhoto.fromDrop(providers) {
                        await readPhoto(image)
                    } else {
                        problem = CardPhotoError.unreadable.localizedDescription
                    }
                }
                return true
            }
            Group {
                if let problem {
                    Label(problem, systemImage: "exclamationmark.circle").foregroundStyle(Color.danger)
                } else if tracker.number != nil {
                    Text("Got the number. Hold still for the expiry and name.").foregroundStyle(Color.inkSecondary)
                } else {
                    Text(access == .allowed
                         ? "Hold the front of the card up to the camera, or paste or drop a photo of it."
                         : "Paste or drop a photo of the card's front.")
                        .foregroundStyle(Color.inkSecondary)
                }
            }
            .font(.plex(12.5))
            .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button {
                    Task {
                        if let image = CardPhoto.fromPasteboard() {
                            await readPhoto(image)
                        } else {
                            problem = "There's no picture on the clipboard."
                        }
                    }
                } label: {
                    Label("Paste Photo", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(SecondaryButtonStyle())
                .keyboardShortcut("v", modifiers: .command)
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .background(Color.canvas)
        .task {
            guard access == .unknown else { return }
            access = await CameraAccess.request()
            cameras = CameraAccess.cameras
        }
        // The expiry and name get a moment once the number is trusted, even
        // if pictures stop coming.
        .task(id: tracker.number) {
            guard tracker.number != nil else { return }
            while !done, !Task.isCancelled {
                if let card = tracker.card(at: .now) { finish(card) }
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
    }

    private func unavailable(_ text: String, settings: Bool = false) -> some View {
        VStack(spacing: 12) {
            Text(text).font(.plex(13.5)).foregroundStyle(.white.opacity(0.85)).multilineTextAlignment(.center)
            if settings {
                Button("Open Camera Settings") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera") {
                        NSWorkspace.shared.open(url)
                    }
                }
                .buttonStyle(SecondaryButtonStyle())
            }
        }
        .padding(28)
    }

    /// One camera picture's text: through the backend, then the tracker.
    private func read(_ lines: [String]) async {
        guard !done, !reading else { return }
        reading = true
        defer { reading = false }
        guard let result = await model.scanCard(lines), !done else { return }
        if let card = tracker.add(result, at: .now) { finish(card) }
    }

    private func readPhoto(_ image: CGImage) async {
        problem = nil
        do {
            finish(try await CardPhoto.read(image, with: model))
        } catch {
            problem = error.localizedDescription
        }
    }

    private func finish(_ card: ScannedCard) {
        guard !done else { return }
        done = true
        found(card)
        dismiss()
    }
}

enum CameraAccess {
    case unknown, allowed, denied, noCamera

    /// Every camera that can be used now: built in, plugged in, or an iPhone
    /// nearby (Continuity Camera).
    static var cameras: [AVCaptureDevice] {
        AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .continuityCamera, .external],
            mediaType: .video, position: .unspecified
        ).devices
    }

    static var current: CameraAccess {
        guard !cameras.isEmpty else { return .noCamera }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .allowed
        case .notDetermined: return .unknown
        default: return .denied
        }
    }

    /// Asks, the first time; the answer sticks.
    static func request() async -> CameraAccess {
        await AVCaptureDevice.requestAccess(for: .video) ? .allowed : .denied
    }
}

/// A live camera, reporting the text it sees in each picture.
private struct CardCameraView: NSViewRepresentable {
    let camera: AVCaptureDevice
    let onLines: @Sendable ([String]) -> Void

    func makeNSView(context: Context) -> CardCameraNSView {
        CardCameraNSView(camera: camera, onLines: onLines)
    }

    func updateNSView(_ view: CardCameraNSView, context: Context) {
        view.use(camera)
    }

    static func dismantleNSView(_ view: CardCameraNSView, coordinator: ()) {
        view.stop()
    }
}

private final class CardCameraNSView: NSView {
    private let feed: CardCameraFeed
    private let preview: AVCaptureVideoPreviewLayer

    init(camera: AVCaptureDevice, onLines: @escaping @Sendable ([String]) -> Void) {
        feed = CardCameraFeed(onLines: onLines)
        preview = AVCaptureVideoPreviewLayer(session: feed.session)
        super.init(frame: .zero)
        wantsLayer = true
        preview.videoGravity = .resizeAspectFill
        layer?.addSublayer(preview)
        feed.start(with: camera)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("not used") }

    override func layout() {
        super.layout()
        preview.frame = bounds
    }

    func use(_ camera: AVCaptureDevice) { feed.start(with: camera) }
    func stop() { feed.stop() }

    deinit { feed.stop() }
}

/// The capture session and its pictures, read one at a time on `queue`;
/// any that arrive meanwhile are dropped.
private final class CardCameraFeed: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "stash.card-camera")
    private let onLines: @Sendable ([String]) -> Void
    private var cameraID: String?

    init(onLines: @escaping @Sendable ([String]) -> Void) {
        self.onLines = onLines
        super.init()
        let output = AVCaptureVideoDataOutput()
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(self, queue: queue)
        if session.canAddOutput(output) { session.addOutput(output) }
    }

    /// Run with this camera, switching to it if another is in use.
    func start(with camera: AVCaptureDevice) {
        queue.async { [self] in
            if cameraID != camera.uniqueID {
                session.beginConfiguration()
                session.inputs.forEach(session.removeInput)
                if let input = try? AVCaptureDeviceInput(device: camera), session.canAddInput(input) {
                    session.addInput(input)
                    cameraID = camera.uniqueID
                }
                // Small embossed digits read better in a sharper picture.
                if session.canSetSessionPreset(.hd1920x1080) { session.sessionPreset = .hd1920x1080 }
                session.commitConfiguration()
            }
            if !session.isRunning { session.startRunning() }
        }
    }

    func stop() {
        let session = session
        queue.async { session.stopRunning() }
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        guard let picture = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        onLines(CardPhoto.lines(in: picture))
    }
}

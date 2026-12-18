// Scanning a card's front with the camera, to fill in a new card. The
// camera runs only while this screen is open. Each picture is read on the
// phone by Vision, stays in memory, and is dropped once read; only its text
// goes on, to the vault's core, which picks out the card details and
// remembers nothing. The number is used once three pictures in a row agree
// on it (CardScanTracker, shared with the Mac app).

import AVFoundation
import SwiftUI

struct CardScannerView: View {
    /// The card read: its number, and the expiry and name if they were.
    let found: (ScannedCard) -> Void

    @State private var tracker = CardScanTracker()
    @State private var done = false

    var body: some View {
        ScannerScreen(.card, simulated: Self.simulated) {
            Group {
                if Self.simulated {
                    Color.black
                } else {
                    CardCamera { lines in read(lines) }
                }
            }
            .ignoresSafeArea()
            guide
        }
        // The expiry and name get a moment once the number is trusted, even
        // if pictures stop coming (a call, Control Center).
        .task(id: tracker.number) {
            guard tracker.number != nil else { return }
            while !done, !Task.isCancelled {
                if let card = tracker.card(at: .now) { finish(card) }
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
        #if DEBUG
        // Simulator checks only: read these lines as each picture's text.
        .task {
            guard let lines = SimHooks.cardScan else { return }
            while !done, !Task.isCancelled {
                read(lines)
                try? await Task.sleep(for: .milliseconds(200))
            }
        }
        #endif
    }

    /// Simulator checks only (never in release builds): it has no camera.
    private static var simulated: Bool {
        #if DEBUG
        SimHooks.cardScan != nil
        #else
        false
        #endif
    }

    /// A card-shaped frame to hold the card in, and what to do next.
    private var guide: some View {
        VStack(spacing: 22) {
            Spacer()
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(Color.keyholeAmber, lineWidth: 4)
                .aspectRatio(CardScanScreen.aspectRatio, contentMode: .fit)
                .padding(.horizontal, 28)
            ScannerHint(text: tracker.number == nil
                ? "Hold the front of the card inside the frame."
                : CardScanScreen.gotTheNumber)
            Spacer()
        }
    }

    /// One picture's text: through the core, then the tracker.
    private func read(_ lines: [String]) {
        guard !done, let reading = try? VaultCore.scanCard(lines: lines) else { return }
        if let card = tracker.add(reading, at: .now) { finish(card) }
    }

    private func finish(_ card: ScannedCard) {
        guard !done else { return }
        done = true
        found(card)
    }
}

/// The live camera, reporting the text it sees in each picture it reads,
/// line by line.
private struct CardCamera: UIViewControllerRepresentable {
    let onLines: @MainActor @Sendable ([String]) -> Void

    func makeUIViewController(context: Context) -> CardCameraController {
        CardCameraController(onLines: onLines)
    }

    func updateUIViewController(_ controller: CardCameraController, context: Context) {}
}

private final class CardCameraController: UIViewController, AVCaptureVideoDataOutputSampleBufferDelegate {
    nonisolated let onLines: @MainActor @Sendable ([String]) -> Void
    private let session = AVCaptureSession()
    /// Pictures are read here, one at a time: until the screen has taken a
    /// picture's text, any that arrive are dropped unread.
    private nonisolated let queue = DispatchQueue(label: "stash.card-camera")
    /// Used on `queue` only.
    private nonisolated(unsafe) var busy = false
    private var preview: AVCaptureVideoPreviewLayer?

    init(onLines: @escaping @MainActor @Sendable ([String]) -> Void) {
        self.onLines = onLines
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("not used") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let camera = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: camera),
              session.canAddInput(input) else { return }
        // Small embossed digits read better in a sharper picture.
        if session.canSetSessionPreset(.hd1920x1080) { session.sessionPreset = .hd1920x1080 }
        session.addInput(input)
        // A card is held close.
        if (try? camera.lockForConfiguration()) != nil {
            if camera.isAutoFocusRangeRestrictionSupported { camera.autoFocusRangeRestriction = .near }
            camera.unlockForConfiguration()
        }
        let output = AVCaptureVideoDataOutput()
        output.alwaysDiscardsLateVideoFrames = true
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setSampleBufferDelegate(self, queue: queue)
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        let session = session
        queue.async { session.startRunning() }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let session = session
        queue.async { session.stopRunning() }
    }

    nonisolated func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        guard !busy, let frame = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        busy = true
        // The phone is held upright; the camera's pictures are sideways.
        let lines = CardTextReader.lines(inFrame: frame, orientation: .right)
        let onLines = onLines, queue = queue
        Task { @MainActor in
            onLines(lines)
            queue.async { self.busy = false }
        }
    }
}

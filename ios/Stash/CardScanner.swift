// Scanning a card's front with the camera, to fill in a new card. The
// camera runs only while this screen is open. Each picture is read on the
// phone by Vision, stays in memory, and is dropped once read; only its text
// goes on, to the vault's core, which picks out the card details and
// remembers nothing. The number is used once three pictures in a row agree
// on it (CardScanTracker, shared with the Mac app).

import AVFoundation
import SwiftUI
import Vision

struct CardScannerView: View {
    /// The card read: its number, and the expiry and name if they were.
    let found: (ScannedCard) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var access = CardScannerView.currentAccess
    @State private var tracker = CardScanTracker()
    @State private var done = false

    private static var currentAccess: CameraAccess {
        #if DEBUG
        // Simulator checks only (never in release builds): it has no camera.
        if SimHooks.cardScan != nil { return .allowed }
        #endif
        return CameraAccess.current
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                switch access {
                case .allowed:
                    camera.ignoresSafeArea()
                    guide
                case .unknown:
                    ProgressView().tint(.white)
                case .denied, .noCamera:
                    CameraUnavailable(access: access, purpose: "to scan cards", fallback: "type the card's details")
                }
            }
            .navigationTitle("Scan Card")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.tint(.white)
                }
            }
        }
        .task {
            guard access == .unknown else { return }
            access = await CameraAccess.request()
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

    @ViewBuilder private var camera: some View {
        #if DEBUG
        if SimHooks.cardScan != nil {
            Color.black
        } else {
            CardCamera { lines in Task { @MainActor in read(lines) } }
        }
        #else
        CardCamera { lines in Task { @MainActor in read(lines) } }
        #endif
    }

    /// A card-shaped frame to hold the card in, and what to do next.
    private var guide: some View {
        VStack(spacing: 22) {
            Spacer()
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(Color.keyholeAmber, lineWidth: 4)
                .aspectRatio(85.6 / 53.98, contentMode: .fit)
                .padding(.horizontal, 28)
            ScannerHint(text: tracker.number == nil
                ? "Hold the front of the card inside the frame."
                : "Got the number. Hold still for the expiry and name.")
            Spacer()
        }
    }

    /// One picture's text: through the core, then the tracker.
    private func read(_ lines: [String]) {
        guard !done, let reading = try? VaultCore.scanCard(lines: lines) else { return }
        if let card = tracker.add(reading, at: .now) {
            done = true
            found(card)
        }
    }
}

/// The live camera, reporting the text it sees in each picture, line by line.
private struct CardCamera: UIViewControllerRepresentable {
    let onLines: @Sendable ([String]) -> Void

    func makeUIViewController(context: Context) -> CardCameraController {
        CardCameraController(onLines: onLines)
    }

    func updateUIViewController(_ controller: CardCameraController, context: Context) {}
}

private final class CardCameraController: UIViewController, AVCaptureVideoDataOutputSampleBufferDelegate {
    nonisolated let onLines: @Sendable ([String]) -> Void
    private let session = AVCaptureSession()
    /// Pictures are read here, one at a time; any that arrive meanwhile are
    /// dropped.
    private let queue = DispatchQueue(label: "stash.card-camera")
    private var preview: AVCaptureVideoPreviewLayer?

    init(onLines: @escaping @Sendable ([String]) -> Void) {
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
        guard let picture = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        // Card numbers and names aren't words to correct.
        request.usesLanguageCorrection = false
        // The phone is held upright; the camera's pictures are sideways.
        try? VNImageRequestHandler(cvPixelBuffer: picture, orientation: .right).perform([request])
        onLines(Self.lines(request.results ?? []))
    }

    /// Recognized text as lines, top to bottom: pieces side by side (a
    /// "VALID THRU" label and its date) joined left to right.
    nonisolated static func lines(_ found: [VNRecognizedTextObservation]) -> [String] {
        let pieces = found.compactMap { o in o.topCandidates(1).first.map { (box: o.boundingBox, text: $0.string) } }
            .sorted { $0.box.midY > $1.box.midY }
        var rows: [[(box: CGRect, text: String)]] = []
        for piece in pieces {
            if let last = rows.last?.last, abs(last.box.midY - piece.box.midY) < min(last.box.height, piece.box.height) / 2 {
                rows[rows.count - 1].append(piece)
            } else {
                rows.append([piece])
            }
        }
        return rows.map { row in row.sorted { $0.box.minX < $1.box.minX }.map(\.text).joined(separator: " ") }
    }
}

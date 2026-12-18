// The Mac's card scan sheet: a live camera (the Mac's own, a plugged-in
// one, or an iPhone nearby through Continuity Camera), and paste or drop
// for a photo. It fills in a new card.
//
// The camera runs only while the sheet is open. Its pictures stay in memory
// and are read one at a time by Vision (CardPhoto.swift); any that arrive
// meanwhile are dropped. Only their text goes on, to the backend's
// `scan_card`, which remembers nothing. The number is used once three
// pictures agree on it (CardScanTracker, shared with the iPhone app).

import AppKit
import AVFoundation
import SwiftUI

struct CardScanSheet: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let onScanned: (ScannedCard) -> Void

    @ViewState private var feed = CardCameraFeed()
    // Filled in by `refresh()`, which also runs when a camera comes or goes.
    @ViewState private var access = CameraAccess.unknown
    @ViewState private var cameras: [AVCaptureDevice] = []
    @ViewState private var cameraID: String?
    @ViewState private var tracker = CardScanTracker()
    @ViewState private var done = false
    @ViewState private var problem: CardScanProblem?
    @ViewState private var dropTargeted = false

    private var camera: AVCaptureDevice? { cameras.first { $0.uniqueID == cameraID } }

    var body: some View {
        VStack(spacing: 14) {
            HStack {
                Text("Scan Card").font(.plex(17, weight: .semibold)).foregroundStyle(Color.ink)
                Spacer()
                if access == .allowed, cameras.count > 1 {
                    Picker("Camera", selection: Binding(get: { cameraID }, set: { cameraID = $0; problem = nil })) {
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
                    if let camera {
                        CardCameraView(feed: feed, camera: camera)
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .stroke(Color.keyholeAmber, lineWidth: 3)
                            .aspectRatio(CardScanScreen.aspectRatio, contentMode: .fit)
                            .padding(36)
                    } else {
                        unavailable("No camera available.")
                    }
                case .unknown:
                    ProgressView()
                case .denied:
                    unavailable("Camera access is off. Allow stash in System Settings → Privacy & Security → Camera.", settings: true)
                case .noCamera:
                    unavailable("No camera available.")
                }
            }
            .frame(width: 520, height: 330)
            .dropOutline(dropTargeted, cornerRadius: 12)
            .onDrop(of: [.image, .fileURL], isTargeted: $dropTargeted) { providers in
                Task { await readPhoto { try await model.scanCard(dropped: providers) } }
                return true
            }
            Group {
                if let problem {
                    Label(problem.localizedDescription, systemImage: "exclamationmark.circle").foregroundStyle(Color.danger)
                } else if tracker.number != nil {
                    Text(CardScanScreen.gotTheNumber).foregroundStyle(Color.inkSecondary)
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
                    Task { await readPhoto { try await model.scanCardFromPasteboard() } }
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
        .task { await refresh() }
        .task {
            for await event in feed.events {
                switch event {
                case let .lines(lines, from):
                    await read(lines, from: from)
                    feed.readNext()
                case let .cameraFailed(stillUsing):
                    // Back to the camera that's still on, saying why.
                    cameraID = stillUsing
                    problem = .cameraFailed
                }
            }
        }
        // An iPhone can turn up as a camera a moment after the sheet opens.
        .onReceive(NotificationCenter.default.publisher(for: AVCaptureDevice.wasConnectedNotification)) { _ in
            Task { await refresh() }
        }
        .onReceive(NotificationCenter.default.publisher(for: AVCaptureDevice.wasDisconnectedNotification)) { _ in
            Task { await refresh() }
        }
        // Pictures from one camera don't count toward another.
        .onChange(of: cameraID) { tracker = CardScanTracker() }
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

    /// The cameras there are now, and whether stash may use them. Asks the
    /// first time. Keeps the chosen camera while it's still there.
    private func refresh() async {
        var access = CameraAccess.current
        if access == .unknown { access = await CameraAccess.request() }
        self.access = access
        cameras = CardCameras.available
        if camera == nil {
            let preferred = AVCaptureDevice.systemPreferredCamera?.uniqueID
            cameraID = cameras.contains { $0.uniqueID == preferred } ? preferred : cameras.first?.uniqueID
        }
    }

    /// One picture's text from `camera`: through the backend, then the
    /// tracker, if that's still the camera in use. A picture the backend
    /// can't read is skipped: the next one comes a moment later.
    private func read(_ lines: [String], from camera: String) async {
        guard !done, camera == cameraID, let result = try? await model.scanCard(lines),
              !done, camera == cameraID else { return }
        if let card = tracker.add(result, at: .now) { finish(card) }
    }

    private func readPhoto(_ scan: () async throws -> ScannedCard) async {
        problem = nil
        switch await CardScanProblem.reading(scan) {
        case .success(let card): finish(card)
        case .failure(let why): problem = why
        }
    }

    private func finish(_ card: ScannedCard) {
        guard !done else { return }
        done = true
        onScanned(card)
        dismiss()
    }
}

enum CardCameras {
    /// Every camera that can be used now: built in, plugged in, or an iPhone
    /// nearby (Continuity Camera).
    static var available: [AVCaptureDevice] {
        AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .continuityCamera, .external],
            mediaType: .video, position: .unspecified
        ).devices
    }
}

/// Shows the feed's camera. The camera is on from when this appears until
/// the sheet closes.
private struct CardCameraView: NSViewRepresentable {
    let feed: CardCameraFeed
    let camera: AVCaptureDevice

    func makeNSView(context: Context) -> CardCameraNSView {
        CardCameraNSView(feed: feed)
    }

    func updateNSView(_ view: CardCameraNSView, context: Context) {
        feed.start(with: camera)
    }

    /// The one place the camera is turned off.
    static func dismantleNSView(_ view: CardCameraNSView, coordinator: ()) {
        view.feed.stop()
    }
}

private final class CardCameraNSView: NSView {
    let feed: CardCameraFeed
    private let preview: AVCaptureVideoPreviewLayer

    init(feed: CardCameraFeed) {
        self.feed = feed
        preview = AVCaptureVideoPreviewLayer(session: feed.session)
        super.init(frame: .zero)
        wantsLayer = true
        preview.videoGravity = .resizeAspectFill
        layer?.addSublayer(preview)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("not used") }

    override func layout() {
        super.layout()
        preview.frame = bounds
    }
}

/// The capture session, and the text of its pictures as `events`. The
/// session is worked on `queue` only. One picture is read at a time: until
/// the sheet calls `readNext()`, any that arrive are dropped unread, so the
/// stream never holds more than that picture and a failure.
final class CardCameraFeed: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate, @unchecked Sendable {
    enum Event: Sendable {
        /// A picture's text, and the camera (its unique ID) that took it.
        case lines([String], from: String)
        /// A camera couldn't be opened; this one, if any, is still on.
        case cameraFailed(stillUsing: String?)
    }

    let session = AVCaptureSession()
    let events: AsyncStream<Event>
    private let send: AsyncStream<Event>.Continuation
    private let queue = DispatchQueue(label: "stash.card-camera")
    /// The camera whose pictures come in, and the last one asked for.
    private var cameraID: String?
    private var requestedID: String?
    private var busy = false

    override init() {
        // Unbounded: dropping an event could drop the picture the sheet
        // must answer with readNext(), and no picture would be read again.
        (events, send) = AsyncStream.makeStream()
        super.init()
        let output = AVCaptureVideoDataOutput()
        output.alwaysDiscardsLateVideoFrames = true
        output.setSampleBufferDelegate(self, queue: queue)
        if session.canAddOutput(output) { session.addOutput(output) }
    }

    /// Run with this camera, switching to it if another is in use. If it
    /// can't be opened, the one in use stays on and the sheet is told.
    func start(with camera: AVCaptureDevice) {
        queue.async { [self] in
            if requestedID != camera.uniqueID {
                requestedID = camera.uniqueID
                session.beginConfiguration()
                let old = session.inputs
                old.forEach(session.removeInput)
                if let input = try? AVCaptureDeviceInput(device: camera), session.canAddInput(input) {
                    session.addInput(input)
                    cameraID = camera.uniqueID
                } else {
                    old.filter(session.canAddInput).forEach(session.addInput)
                    requestedID = cameraID
                    send.yield(.cameraFailed(stillUsing: cameraID))
                }
                // Small embossed digits read better in a sharper picture.
                if session.canSetSessionPreset(.hd1920x1080) { session.sessionPreset = .hd1920x1080 }
                session.commitConfiguration()
            }
            if !session.isRunning { session.startRunning() }
        }
    }

    func stop() {
        queue.async { [self] in session.stopRunning() }
    }

    /// The sheet is done with the last picture's text.
    func readNext() {
        queue.async { [self] in busy = false }
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
        guard !busy, let camera = cameraID, let frame = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        busy = true
        send.yield(.lines(CardTextReader.lines(inFrame: frame), from: camera))
    }
}

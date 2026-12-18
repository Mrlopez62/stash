// The screen both of stash's scanners (2FA QR codes, cards) are drawn in:
// the camera once it may be used, or else why it can't be, and a way back.

import AVFoundation
import SwiftUI

enum CameraAccess {
    case unknown, allowed, denied, noCamera

    static var current: CameraAccess {
        guard AVCaptureDevice.default(for: .video) != nil else { return .noCamera }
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

/// Which scanner a screen is, and what it says when the camera can't be used.
enum ScannerKind {
    case qrCode, card

    var title: String {
        switch self {
        case .qrCode: "Scan QR Code"
        case .card: "Scan Card"
        }
    }

    /// When camera access is off.
    var accessOff: String {
        switch self {
        case .qrCode: "Turn it on in Settings to scan QR codes, or go back and paste the setup key."
        case .card: "Turn it on in Settings to scan cards, or go back and type the card's details."
        }
    }

    /// When there's no camera.
    var noCamera: String {
        switch self {
        case .qrCode: "Go back and paste the setup key instead."
        case .card: "Go back and type the card's details instead."
        }
    }
}

/// A scanner's screen: `camera` (the live camera and what's drawn over it)
/// once access is allowed, or else a wait, or why it can't be used. Asks
/// for access the first time it's needed.
struct ScannerScreen<Camera: View>: View {
    let kind: ScannerKind
    @ViewBuilder let camera: () -> Camera

    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var access: CameraAccess

    /// `simulated` shows the screen as if the camera were allowed, for the
    /// simulator, which has none.
    init(_ kind: ScannerKind, simulated: Bool = false, @ViewBuilder camera: @escaping () -> Camera) {
        self.kind = kind
        self.camera = camera
        _access = State(initialValue: simulated ? .allowed : CameraAccess.current)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                switch access {
                case .allowed:
                    camera()
                case .unknown:
                    ProgressView().tint(.white)
                case .denied:
                    problem("Camera access is off", kind.accessOff) {
                        Button("Open Settings") {
                            if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.keyholeAmber)
                        .foregroundStyle(Color.vaultInk)
                    }
                case .noCamera:
                    problem("No camera available", kind.noCamera) { EmptyView() }
                }
            }
            .navigationTitle(kind.title)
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
    }

    private func problem(_ title: String, _ detail: String, @ViewBuilder action: () -> some View) -> some View {
        VStack(spacing: 12) {
            Text(title).font(.plex(18, weight: .semibold)).foregroundStyle(.white)
            Text(detail).font(.plex(15)).foregroundStyle(.white.opacity(0.75)).multilineTextAlignment(.center)
            action().padding(.top, 8)
        }
        .padding(32)
    }
}

/// A scanner's one line of guidance, over the camera.
struct ScannerHint: View {
    let text: String
    var isProblem = false

    var body: some View {
        Group {
            if isProblem {
                Label(text, systemImage: "exclamationmark.circle.fill")
            } else {
                Text(text)
            }
        }
        .font(.plex(15, weight: .medium))
        .foregroundStyle(.white)
        .multilineTextAlignment(.center)
        .padding(.horizontal, 16).padding(.vertical, 10)
        .background(.black.opacity(0.6), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .padding(.horizontal, 28)
    }
}

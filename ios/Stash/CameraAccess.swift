// Camera access for stash's scanners (2FA QR codes, cards): whether the
// camera can be used, and what a scanner shows when it can't.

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

/// What a scanner shows in place of the camera when it's off or missing:
/// for `purpose` ("to scan QR codes"), with `fallback` ("paste the setup
/// key") as the other way.
struct CameraUnavailable: View {
    let access: CameraAccess
    let purpose: String
    let fallback: String

    @Environment(\.openURL) private var openURL

    var body: some View {
        VStack(spacing: 12) {
            switch access {
            case .denied:
                title("Camera access is off")
                detail("Turn it on in Settings \(purpose), or go back and \(fallback).")
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                }
                .buttonStyle(.borderedProminent)
                .tint(.keyholeAmber)
                .foregroundStyle(Color.vaultInk)
                .padding(.top, 8)
            case .noCamera:
                title("No camera available")
                detail("Go back and \(fallback) instead.")
            case .unknown, .allowed:
                EmptyView()
            }
        }
        .padding(32)
    }

    private func title(_ text: String) -> some View {
        Text(text).font(.plex(18, weight: .semibold)).foregroundStyle(.white)
    }

    private func detail(_ text: String) -> some View {
        Text(text).font(.plex(15)).foregroundStyle(.white.opacity(0.75)).multilineTextAlignment(.center)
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

// Whether stash may use a camera. Shared with the iPhone app (ios/project.yml).

import AVFoundation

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

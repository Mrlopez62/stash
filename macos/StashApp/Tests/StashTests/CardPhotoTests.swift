import AppKit
import Foundation
import Testing
@testable import Stash

/// Reading a photo of a card on the Mac: Vision's text, in order, for the core.
struct CardPhotoTests {
    /// A plain picture of a card's front: white text on dark, line by line.
    func picture(_ lines: [String]) -> CGImage {
        let size = NSSize(width: 856, height: 540)
        let image = NSImage(size: size, flipped: true) { rect in
            NSColor(white: 0.12, alpha: 1).setFill()
            rect.fill()
            let font = NSFont.monospacedSystemFont(ofSize: 40, weight: .semibold)
            for (i, line) in lines.enumerated() {
                (line as NSString).draw(at: NSPoint(x: 60, y: 60 + CGFloat(i) * 100),
                                        withAttributes: [.font: font, .foregroundColor: NSColor.white])
            }
            return true
        }
        return image.cgImage(forProposedRect: nil, context: nil, hints: nil)!
    }

    @Test func readsAPhotosTextTopToBottom() {
        let lines = CardPhoto.lines(in: picture(["VISA", "4242 4242 4242 4242", "VALID THRU 08/29", "SAMUS ARAN"]))
        #expect(lines.map { $0.replacingOccurrences(of: " ", with: "") }
                == ["VISA", "4242424242424242", "VALIDTHRU08/29", "SAMUSARAN"], "\(lines)")
    }

    @Test func findsNoTextInABlankPicture() {
        #expect(CardPhoto.lines(in: picture([])).isEmpty)
    }

    @Test func aPhotoWithoutANumberIsRefused() async {
        let model = await AppModel(backend: MockBackend(locked: false))
        // A card's number in the photo, or not, as the core judges it (here
        // the sample backend's stand-in).
        await #expect(throws: CardPhotoError.noNumber) {
            try await CardPhoto.read(picture(["SAMUS ARAN"]), with: model)
        }
        let card = try? await CardPhoto.read(picture(["4242 4242 4242 4242"]), with: model)
        #expect(card?.number == "4242424242424242")
    }
}

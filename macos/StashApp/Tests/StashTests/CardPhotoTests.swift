import AppKit
import Foundation
import Testing
@testable import Stash

/// Reading a photo of a card on the Mac: Vision's text, in order, for the core.
struct CardPhotoTests {
    /// Vision's text reading never returns on GitHub's Mac runners (virtual
    /// machines without a GPU), and the stuck reads starve every other test
    /// of threads, so the tests that read text run on real Macs only.
    static let visionReads = ProcessInfo.processInfo.environment["CI"] == nil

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

    func png(_ image: CGImage) -> Data {
        NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:])!
    }

    @Test(.enabled(if: visionReads, "Vision can't read text on a CI runner"))
    func readsAPhotosTextTopToBottom() {
        let lines = CardTextReader.lines(in: picture(["VISA", "4242 4242 4242 4242", "VALID THRU 08/29", "SAMUS ARAN"]))
        #expect(lines.map { $0.replacingOccurrences(of: " ", with: "") }
                == ["VISA", "4242424242424242", "VALIDTHRU08/29", "SAMUSARAN"], "\(lines)")
    }

    @Test(.enabled(if: visionReads, "Vision can't read text on a CI runner"))
    func findsNoTextInABlankPicture() {
        #expect(CardTextReader.lines(in: picture([])).isEmpty)
    }

    @Test(.enabled(if: visionReads, "Vision can't read text on a CI runner"))
    func aPhotoWithoutANumberIsRefused() async {
        // Whether the number is there is the core's call: here the sample
        // backend's stand-in.
        let model = await AppModel(backend: MockBackend(locked: false))
        await #expect(throws: CardScanProblem.noNumber) {
            try await model.scanCard(in: picture(["SAMUS ARAN"]))
        }
        let card = try? await model.scanCard(in: picture(["4242 4242 4242 4242"]))
        #expect(card?.number == "4242424242424242")
    }

    @Test func aDroppedPhotoIsReadFromAFileOrItsData() async throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("stash-card-\(UUID()).png")
        try png(picture(["4242"])).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        #expect(await ImageInput.fromDrop([NSItemProvider(contentsOf: file)!]) != nil)

        let data = NSItemProvider()
        let bytes = png(picture(["4242"]))
        data.registerDataRepresentation(for: .png) { done in done(bytes, nil); return nil }
        #expect(await ImageInput.fromDrop([data]) != nil)
    }

    /// An image dragged out of a browser may carry only its web address:
    /// that's never fetched.
    @Test func aWebAddressIsNeverFetched() async {
        let web = URL(string: "https://example.com/card.png")!
        #expect(await ImageInput.fromDrop([NSItemProvider(object: web as NSURL)]) == nil)
        #expect(ImageInput.image(at: web) == nil)
    }

    /// A copied picture is read from its data or its file; a copied web
    /// address (Copy Image Address) is never fetched.
    @Test func thePasteboardGivesOnlyLocalPictures() throws {
        let pasteboard = NSPasteboard(name: .init("stash-test-\(UUID())"))
        defer { pasteboard.releaseGlobally() }

        pasteboard.clearContents()
        pasteboard.writeObjects([URL(string: "https://example.com/card.png")! as NSURL])
        pasteboard.setString("https://example.com/card.png", forType: .string)
        #expect(ImageInput.fromPasteboard(pasteboard) == nil)

        pasteboard.clearContents()
        pasteboard.setData(png(picture(["4242"])), forType: .png)
        #expect(ImageInput.fromPasteboard(pasteboard) != nil)

        let file = FileManager.default.temporaryDirectory.appendingPathComponent("stash-card-\(UUID()).png")
        try png(picture(["4242"])).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        pasteboard.clearContents()
        pasteboard.writeObjects([file as NSURL])
        #expect(ImageInput.fromPasteboard(pasteboard) != nil)
    }

    @Test func scanProblemsKeepTheirReason() {
        #expect(CardScanProblem(ImageInputError.nothingOnClipboard) == .picture(.nothingOnClipboard))
        #expect(CardScanProblem(CardScanProblem.noNumber) == .noNumber)
        #expect(CardScanProblem(CocoaError(.fileReadUnknown)) == .couldNotRead)
    }
}

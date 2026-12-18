// Pictures handed to stash to read: a file, the clipboard, or a drop. Used
// by the 2FA QR scanner and the card scanner.
//
// Only local pictures are read. A drop that carries a web address (an image
// dragged out of a browser) is read from the picture data it carries, never
// fetched, so reading a picture never touches the network.

import AppKit
import UniformTypeIdentifiers

enum ImageInputError: LocalizedError, Equatable {
    case unreadable
    case nothingOnClipboard

    var errorDescription: String? {
        switch self {
        case .unreadable: "That isn't a picture stash can read."
        case .nothingOnClipboard: "There's no picture on the clipboard."
        }
    }
}

enum ImageInput {
    /// A picture file on this Mac; nil for anything else, web addresses included.
    static func image(at url: URL) -> CGImage? {
        guard url.isFileURL else { return nil }
        return NSImage(contentsOf: url).flatMap(cgImage)
    }

    /// A picture on the clipboard (e.g. a ⌃⇧⌘4 screenshot): its picture
    /// data, or a picture file on this Mac. Not `NSImage(pasteboard:)`,
    /// which would also load a copied web address.
    static func fromPasteboard(_ pasteboard: NSPasteboard = .general) -> CGImage? {
        let types = NSImage.imageTypes.map { NSPasteboard.PasteboardType(rawValue: $0) }
        if let type = pasteboard.availableType(from: types), let data = pasteboard.data(forType: type) {
            return NSImage(data: data).flatMap(cgImage)
        }
        let files = pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL]
        return files?.first.flatMap(image(at:))
    }

    /// A picture dropped from Finder (a file), or straight from another app
    /// (its picture data).
    static func fromDrop(_ providers: [NSItemProvider]) async -> CGImage? {
        guard let provider = providers.first else { return nil }
        if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
            let url: URL? = await withCheckedContinuation { done in
                _ = provider.loadObject(ofClass: URL.self) { url, _ in done.resume(returning: url) }
            }
            if let image = url.flatMap(image(at:)) { return image }
        }
        guard provider.hasItemConformingToTypeIdentifier(UTType.image.identifier) else { return nil }
        let data: Data? = await withCheckedContinuation { done in
            _ = provider.loadDataRepresentation(for: .image) { data, _ in done.resume(returning: data) }
        }
        return data.flatMap(NSImage.init(data:)).flatMap(cgImage)
    }

    private static func cgImage(_ image: NSImage) -> CGImage? {
        image.cgImage(forProposedRect: nil, context: nil, hints: nil)
    }
}

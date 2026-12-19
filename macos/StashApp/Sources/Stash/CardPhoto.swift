// Reading a card from a picture on the Mac: Vision finds the text, here on
// this Mac (CardTextReader, shared with the iPhone), and the backend's
// `scan_card` picks out the card details. A
// photo is read once; camera pictures are counted by CardScanTracker
// (CardScanner.swift).

import AppKit

/// Why a scan didn't fill in the card.
enum CardScanProblem: LocalizedError, Equatable {
    case noNumber
    case picture(ImageInputError)
    case cameraFailed
    case couldNotRead

    /// Any error from a scan, as one of these.
    init(_ error: Error) {
        switch error {
        case let problem as CardScanProblem: self = problem
        case let picture as ImageInputError: self = .picture(picture)
        default: self = .couldNotRead
        }
    }

    var errorDescription: String? {
        switch self {
        case .noNumber: "No card number found. Try a sharper photo of the card's front, or type the details."
        case .picture(let problem): problem.errorDescription
        case .cameraFailed: "That camera couldn't be started. Choose another, or paste a photo of the card."
        case .couldNotRead: "stash couldn't read the card just now. Try again, or type the details."
        }
    }
}

extension CardScanProblem {
    /// A photo read once: the card, or why it wasn't filled in.
    static func reading(_ scan: () async throws -> ScannedCard) async -> Result<ScannedCard, CardScanProblem> {
        do {
            return .success(try await scan())
        } catch {
            return .failure(CardScanProblem(error))
        }
    }
}

extension AppModel {
    /// Read a photo once: the card, if its number was found.
    func scanCard(in image: CGImage) async throws -> ScannedCard {
        let lines = await Task.detached { CardTextReader.lines(in: image) }.value
        let card: ScannedCard
        do {
            card = try await scanCard(lines)
        } catch {
            throw CardScanProblem.couldNotRead
        }
        guard card.number != nil else { throw CardScanProblem.noNumber }
        return card
    }

    /// Read a dropped photo once.
    func scanCard(dropped providers: [NSItemProvider]) async throws -> ScannedCard {
        guard let image = await ImageInput.fromDrop(providers) else { throw CardScanProblem.picture(.unreadable) }
        return try await scanCard(in: image)
    }

    /// Read the photo on the clipboard once.
    func scanCardFromPasteboard() async throws -> ScannedCard {
        guard let image = ImageInput.fromPasteboard() else { throw CardScanProblem.picture(.nothingOnClipboard) }
        return try await scanCard(in: image)
    }
}

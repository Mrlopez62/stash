// Scanning a card's front with a camera, the part both apps share: what the
// core read in one picture, and when a live camera has read enough to fill
// in a new card. Shared with the iPhone app (ios/project.yml).
//
// The picture's text goes to stash's core (`stash_scan_card` on the iPhone,
// `scan_card` on the Mac), which finds the card details in it and remembers
// nothing. This decides, across pictures, when to trust them.

import CoreGraphics
import Foundation
import Vision

/// What both apps' scan screens show.
enum CardScanScreen {
    /// A card's width over its height (ISO/IEC 7810 ID-1), for the frame to
    /// hold it in.
    static let aspectRatio: CGFloat = 85.6 / 53.98
    static let gotTheNumber = "Got the number. Hold still for the expiry and name."
}

/// The lines of text in a picture, top to bottom, read on this device by
/// Vision.
enum CardTextReader {
    static func lines(in image: CGImage) -> [String] {
        recognize(VNImageRequestHandler(cgImage: image))
    }

    /// One camera picture. A phone held upright takes it sideways (`.right`).
    static func lines(inFrame frame: CVPixelBuffer, orientation: CGImagePropertyOrientation = .up) -> [String] {
        recognize(VNImageRequestHandler(cvPixelBuffer: frame, orientation: orientation))
    }

    private static func recognize(_ handler: VNImageRequestHandler) -> [String] {
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        // Card numbers and names aren't words to correct.
        request.usesLanguageCorrection = false
        try? handler.perform([request])
        return CardText.lines((request.results ?? []).compactMap { observation in
            observation.topCandidates(1).first.map { TextPiece(text: $0.string, box: observation.boundingBox) }
        })
    }
}

/// What the core read in one picture of a card's front. Each part is nil
/// when it wasn't found, or wasn't clear enough to fill in.
struct ScannedCard: Decodable, Equatable {
    var number: String?
    var expiry: String?
    var cardholder: String?
}

/// Printed, it shows only the number's last four digits, as the core does.
extension ScannedCard: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        let shown = number.map { "•••• \($0.suffix(4))" } ?? "nil"
        return "ScannedCard(number: \(shown), expiry: \(expiry ?? "nil"), cardholder: \(cardholder ?? "nil"))"
    }

    var debugDescription: String { description }
}

extension ItemDraft {
    /// Fill in a new card from a scan: the number, expiry, and name it read,
    /// and blank where it read nothing, so nothing typed for another card is
    /// left beside them. The security code, PIN, and ZIP are never scanned
    /// and are left as they are. Nothing is saved until Save.
    mutating func fill(from card: ScannedCard) {
        number.text = card.number.map(CardNumberDisplay.typed) ?? ""
        expiry = card.expiry ?? ""
        cardholder = card.cardholder ?? ""
    }
}

/// A piece of text found in a picture: what it says, and where, with x and
/// y from 0 to 1 and y counting up from the bottom (as Vision gives it).
struct TextPiece {
    var text: String
    var box: CGRect
}

enum CardText {
    /// Pieces of text as lines, top to bottom, for the core: pieces side by
    /// side (a "VALID THRU" label and its date) joined left to right.
    static func lines(_ pieces: [TextPiece]) -> [String] {
        var rows: [[TextPiece]] = []
        for piece in pieces.sorted(by: { $0.box.midY > $1.box.midY }) {
            if let last = rows.last?.last,
               abs(last.box.midY - piece.box.midY) < min(last.box.height, piece.box.height) / 2 {
                rows[rows.count - 1].append(piece)
            } else {
                rows.append([piece])
            }
        }
        return rows.map { row in row.sorted { $0.box.minX < $1.box.minX }.map(\.text).joined(separator: " ") }
    }
}

/// When a live camera has read a card: the same number in
/// `CardScanTracker.agreeing` pictures with no other number between them
/// (pictures where no number was read don't count either way), then
/// `grace` seconds more for the expiry and name. A one-off misread digit
/// rarely repeats, so the agreement catches what the checksum misses.
struct CardScanTracker {
    /// Pictures that must read the same number.
    static let agreeing = 3
    /// How long to keep looking for the expiry and name once the number is
    /// trusted.
    static let grace: TimeInterval = 1.5

    /// The trusted number, once there is one.
    private(set) var number: String?
    private var trustedAt: Date?
    /// The number being checked, and how many pictures in a row read it.
    private var candidate: String?
    private var candidateCount = 0
    /// Each expiry and name read, with how often, in the order first seen.
    private var expiries = Tally()
    private var names = Tally()

    /// Add what the core read in one picture, taken at `time`. Returns the
    /// card once it's read: the trusted number, and the expiry and name read
    /// most often, if any.
    mutating func add(_ reading: ScannedCard, at time: Date) -> ScannedCard? {
        if number == nil, let read = reading.number {
            if read == candidate {
                candidateCount += 1
            } else {
                candidate = read
                candidateCount = 1
            }
            if candidateCount >= Self.agreeing {
                number = read
                trustedAt = time
            }
        }
        if let expiry = reading.expiry { expiries.add(expiry) }
        if let name = reading.cardholder { names.add(name) }
        return card(at: time)
    }

    /// The card, once the number is trusted and the grace period is over.
    /// Ask on a timer too: if pictures stop coming, the time still passes.
    func card(at time: Date) -> ScannedCard? {
        guard let number, let trustedAt, time.timeIntervalSince(trustedAt) >= Self.grace else { return nil }
        return ScannedCard(number: number, expiry: expiries.mostSeen, cardholder: names.mostSeen)
    }

    private struct Tally {
        private var counts: [(value: String, count: Int)] = []

        mutating func add(_ value: String) {
            if let i = counts.firstIndex(where: { $0.value == value }) {
                counts[i].count += 1
            } else {
                counts.append((value, 1))
            }
        }

        /// The value seen most often; the first seen of those tied.
        var mostSeen: String? {
            counts.reduce(nil as (value: String, count: Int)?) { best, next in
                guard let best else { return next }
                return next.count > best.count ? next : best
            }?.value
        }
    }
}

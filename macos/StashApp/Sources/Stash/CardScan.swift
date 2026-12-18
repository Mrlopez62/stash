// Scanning a card's front with a camera, the part both apps share: what the
// core read in one picture, and when a live camera has read enough to fill
// in a new card. Shared with the iPhone app (ios/project.yml).
//
// The picture's text goes to stash's core (`stash_scan_card` on the iPhone,
// `scan_card` on the Mac), which finds the card details in it and remembers
// nothing. This decides, across pictures, when to trust them.

import Foundation

/// What the core read in one picture of a card's front. Each part is nil
/// when it wasn't found, or wasn't clear enough to fill in.
struct ScannedCard: Decodable, Equatable {
    var number: String?
    var expiry: String?
    var cardholder: String?
}

/// When a live camera has read a card: the same number in
/// `CardScanTracker.agreeing` pictures in a row, then `grace` seconds more
/// for the expiry and name. A one-off misread digit rarely repeats, so the
/// agreement catches what the checksum misses.
struct CardScanTracker {
    /// Pictures in a row that must read the same number.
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

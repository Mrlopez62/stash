import Foundation
import Testing
@testable import Stash

/// When a live camera trusts what it read on a card.
struct CardScanTests {
    let start = Date(timeIntervalSinceReferenceDate: 0)
    let visa = "4242424242424242"

    func at(_ seconds: TimeInterval) -> Date { start.addingTimeInterval(seconds) }

    @Test func decodesWhatTheCoreRead() throws {
        let json = #"{"number":"4242424242424242","expiry":"08/29"}"#
        let card = try JSONDecoder().decode(ScannedCard.self, from: Data(json.utf8))
        #expect(card == ScannedCard(number: visa, expiry: "08/29", cardholder: nil))
        #expect(try JSONDecoder().decode(ScannedCard.self, from: Data("{}".utf8)) == ScannedCard())
    }

    @Test func trustsANumberReadThreeTimesInARow() {
        var tracker = CardScanTracker()
        #expect(tracker.add(ScannedCard(number: visa), at: at(0)) == nil)
        #expect(tracker.add(ScannedCard(number: visa), at: at(0.1)) == nil)
        #expect(tracker.number == nil, "two pictures aren't enough")
        #expect(tracker.add(ScannedCard(number: visa), at: at(0.2)) == nil, "still looking for the rest")
        #expect(tracker.number == visa)
    }

    @Test func startsCountingAgainWhenTheNumberChanges() {
        var tracker = CardScanTracker()
        let misread = "4242424242424267"
        for (i, number) in [visa, visa, misread, visa, visa].enumerated() {
            _ = tracker.add(ScannedCard(number: number), at: at(Double(i) / 10))
        }
        #expect(tracker.number == nil)
        _ = tracker.add(ScannedCard(number: visa), at: at(0.5))
        #expect(tracker.number == visa)
    }

    @Test func picturesWithNoNumberDontBreakTheRun() {
        var tracker = CardScanTracker()
        for (i, number) in [visa, nil, visa, nil, visa].enumerated() {
            _ = tracker.add(ScannedCard(number: number), at: at(Double(i) / 10))
        }
        #expect(tracker.number == visa)
    }

    @Test func keepsLookingForTheExpiryAndNameForAMoment() {
        var tracker = CardScanTracker()
        for i in 0..<3 { _ = tracker.add(ScannedCard(number: visa), at: at(Double(i) / 10)) }
        #expect(tracker.add(ScannedCard(expiry: "08/29"), at: at(1.0)) == nil)
        #expect(tracker.add(ScannedCard(cardholder: "SAMUS ARAN"), at: at(1.5)) == nil)
        let card = tracker.add(ScannedCard(), at: at(1.7))
        #expect(card == ScannedCard(number: visa, expiry: "08/29", cardholder: "SAMUS ARAN"))
    }

    @Test func fillsOnlyTheNumberWhenNothingElseIsRead() {
        var tracker = CardScanTracker()
        for i in 0..<3 { _ = tracker.add(ScannedCard(number: visa), at: at(Double(i) / 10)) }
        #expect(tracker.card(at: at(1.6)) == nil, "the grace period isn't over")
        #expect(tracker.card(at: at(1.7)) == ScannedCard(number: visa))
    }

    @Test func takesTheExpiryAndNameReadMostOften() {
        var tracker = CardScanTracker()
        let readings = [
            ScannedCard(number: visa, expiry: "08/28", cardholder: "SAMUS ARAN"),
            ScannedCard(number: visa, expiry: "08/29", cardholder: "SAMUS ARAM"),
            ScannedCard(number: visa, expiry: "08/29", cardholder: "SAMUS ARAN"),
        ]
        for (i, reading) in readings.enumerated() { _ = tracker.add(reading, at: at(Double(i) / 10)) }
        let card = tracker.card(at: at(5))
        #expect(card?.expiry == "08/29")
        #expect(card?.cardholder == "SAMUS ARAN")

        var tied = CardScanTracker()
        let ties = [ScannedCard(number: visa, expiry: "01/30"), ScannedCard(number: visa, expiry: "02/30"), ScannedCard(number: visa)]
        for (i, reading) in ties.enumerated() { _ = tied.add(reading, at: at(Double(i) / 10)) }
        #expect(tied.card(at: at(5))?.expiry == "01/30", "a tie goes to the first seen")
    }
}

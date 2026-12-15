import Foundation
import Testing
@testable import Stash

/// The app server sends each hidden number's last four by field label; the
/// detail view shows them on that field's row, never another's.
struct ItemDetailDecodingTests {
    @Test func decodesEachNumbersLastFourByLabel() throws {
        let json = """
        {"name": "banks/chase", "kind": "bank", "subtitle": "Chase · Checking •••• 6789",
         "card": null, "last4": {"account number": "6789", "iban": "5432"},
         "fields": [], "has_notes": false, "binary": false, "created": 0, "updated": 0}
        """
        let detail = try JSONDecoder.stash.decode(ItemDetail.self, from: Data(json.utf8))
        #expect(detail.last4 == ["account number": "6789", "iban": "5432"])
    }

    @Test func olderServersWithoutLastFoursStillDecode() throws {
        let json = """
        {"name": "banks/chase", "kind": "bank", "subtitle": null, "card": null,
         "fields": [], "has_notes": false, "binary": false, "created": 0, "updated": 0}
        """
        let detail = try JSONDecoder.stash.decode(ItemDetail.self, from: Data(json.utf8))
        #expect(detail.last4 == nil)
    }
}

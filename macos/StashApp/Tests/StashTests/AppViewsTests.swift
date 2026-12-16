import Foundation
import Testing
@testable import Stash

/// The list rows and item views the core sends both apps, pinned by a Rust
/// test in `crates/stash-core/tests/data/app-views.json`. If the core's JSON
/// changes, this decodes the new file, so the Swift types can't fall behind.
struct AppViewsTests {
    struct Fixture: Decodable {
        var list: [ItemSummary]
        var items: [ItemDetail]
    }

    static func fixture() throws -> Fixture {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // StashTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // StashApp
            .deletingLastPathComponent() // macos
            .deletingLastPathComponent()
        let url = root.appendingPathComponent("crates/stash-core/tests/data/app-views.json")
        return try JSONDecoder.stash.decode(Fixture.self, from: Data(contentsOf: url))
    }

    @Test func everyKindDecodes() throws {
        let fixture = try Self.fixture()
        #expect(Set(fixture.list.map(\.kind)) == Set(ItemKind.allCases))
        #expect(fixture.items.map(\.name) == fixture.list.map(\.name))
    }

    @Test func aListRowShowsTheSummaryOrTheUsername() throws {
        let list = try Self.fixture().list
        let row = { (name: String) in list.first { $0.name == name }! }
        #expect(row("cards/visa").listLine == "Visa •••• 4242 · 08/27")
        #expect(row("logins/github").listLine == "samus@example.com")
        #expect(row("logins/github").hasOtp)
    }

    @Test func hiddenNumbersCarryTheirLastFour() throws {
        let items = try Self.fixture().items
        let bank = items.first { $0.name == "banks/chase" }!
        let number = bank.fields.first { $0.label == "account number" }!
        #expect(number.value == nil && number.last4 == "6789")
        #expect(bank.fields.first { $0.label == "routing number" }?.last4 == nil)
    }

    @Test func aCardsColorIsAFieldButNotListed() throws {
        let card = try Self.fixture().items.first { $0.name == "cards/visa" }!
        #expect(card.card?.brand == "Visa" && card.card?.last4 == "4242")
        #expect(CardFinish.from(card.fields) == .plum)
        #expect(!card.listedFields.contains { $0.label == CardFinish.fieldLabel })
        let draft = ItemDraft(editing: card)
        #expect(draft.cardColor == .plum)
    }

    @Test func aBinarySecretIsMarked() throws {
        let items = try Self.fixture().items
        #expect(items.first { $0.name == "api/blob" }?.binary == true)
        #expect(items.first { $0.name == "api/token" }?.binary == false)
    }
}

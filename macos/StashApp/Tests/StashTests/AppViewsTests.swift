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

    @Test func anUnfinishedRotationIsMarkedAndItsFieldsKeptApart() throws {
        let fixture = try Self.fixture()
        #expect(fixture.list.filter { $0.unfinishedRotation != nil }.map(\.name) == ["api/rotating"])
        let item = fixture.items.first { $0.name == "api/rotating" }!
        #expect(item.rotation?.state == .unfinished)
        #expect(item.rotation?.replacedOn == "2023-11-14")
        #expect(item.rotation?.keyPageURL?.absoluteString == "https://example.com/keys")
        #expect(item.listedFields.map(\.label) == ["value", "key page"])
        #expect(item.oldKeyFields.map(\.label) == ["value before rotation"])
        #expect(ItemDetail.oldKeyTitle("value before rotation") == "Old value")
        #expect(KeyReplacement(item) == nil)
        // Only what can be replaced says so.
        let replaceable = fixture.items.filter { KeyReplacement($0) != nil }.map(\.name)
        #expect(replaceable == ["api/token"])
    }

    @Test func editingLeavesOutWhatARotationKeeps() throws {
        let item = try Self.fixture().items.first { $0.name == "api/rotating" }!
        var draft = ItemDraft(editing: item)
        #expect(draft.custom.map(\.label) == ["key page"])
        draft.secret.text = "typo-fixed"
        guard case .edit(let request) = draft.request else { Issue.record("not an edit"); return }
        #expect(request.changes == [.set(label: "value", kind: .concealed, value: "typo-fixed")])
    }

    @Test func aBinarySecretIsMarked() throws {
        let items = try Self.fixture().items
        #expect(items.first { $0.name == "api/blob" }?.binary == true)
        #expect(items.first { $0.name == "api/token" }?.binary == false)
    }
}

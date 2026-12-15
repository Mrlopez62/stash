import Foundation
import Testing
@testable import Stash

/// The draft both apps' forms draw: what it starts from, what stops a save,
/// and what a save sends.
struct ItemDraftTests {
    let july2026 = DateComponents(calendar: .current, year: 2026, month: 7, day: 15).date!

    let visa = ItemDetail(
        name: "cards/visa", kind: .card, subtitle: nil, card: CardFace(brand: "Visa", last4: "4242"),
        fields: [
            .init(label: "cardholder", kind: .text, value: "Samus Aran"),
            .init(label: "number", kind: .concealed, value: nil),
            .init(label: "expiry", kind: .text, value: "08/27"),
            .init(label: "cvv", kind: .concealed, value: nil),
            .init(label: "pin", kind: .concealed, value: nil),
            .init(label: "card color", kind: .text, value: "plum"),
        ],
        hasNotes: false, binary: false, created: 0, updated: 0)

    let github = ItemDetail(
        name: "github", kind: .login, subtitle: nil, card: nil,
        fields: [
            .init(label: "username", kind: .text, value: "octocat"),
            .init(label: "password", kind: .concealed, value: nil),
            .init(label: "one-time password", kind: .otp, value: nil),
            .init(label: "recovery codes", kind: .concealed, value: nil),
            .init(label: "Team", kind: .text, value: "core"),
            .init(label: "api token", kind: .concealed, value: nil),
        ],
        hasNotes: true, binary: false, created: 0, updated: 0)

    func edit(_ draft: ItemDraft) -> EditRequest? {
        if case .edit(let request) = draft.request { request } else { nil }
    }

    func new(_ draft: ItemDraft) -> SaveRequest? {
        if case .new(let request) = draft.request { request } else { nil }
    }

    func issues(_ draft: ItemDraft) -> [DraftField] { draft.issues(now: july2026).map(\.field) }

    func newCard(number: String = "4242 4242 4242 4242", expiry: String = "") -> ItemDraft {
        var draft = ItemDraft(new: .card)
        draft.name = "cards/visa"
        draft.number.text = number
        draft.expiry = expiry
        return draft
    }

    // MARK: Loading an item

    @Test func anEditStartsFromTheStoredItem() {
        let draft = ItemDraft(editing: github)
        #expect(draft.name == "github")
        #expect(draft.username == "octocat")
        #expect(draft.secret.stored && draft.secret.text.isEmpty)
        #expect(draft.otp.stored && draft.recoveryCodes.stored && draft.notes.stored)
        #expect(draft.custom.map(\.label) == ["Team"])
        #expect(draft.keptHidden.map(\.label) == ["api token"])
    }

    @Test func anUntouchedEditSendsNothing() {
        #expect(edit(ItemDraft(editing: github))?.isEmpty == true)
        #expect(edit(ItemDraft(editing: visa))?.isEmpty == true)
    }

    @Test func loadedValuesLeftAsTheyAreSendNothing() {
        var draft = ItemDraft(editing: visa)
        draft.loadHidden { ["number": "4242424242424242", "cvv": "123", "pin": "0000"][$0] }
        #expect(draft.number.text == "4242 4242 4242 4242")
        #expect(edit(draft)?.isEmpty == true)
    }

    @Test func theTwoFactorSecretAndNotesAreNeverLoaded() {
        var draft = ItemDraft(editing: github)
        var asked: [String] = []
        draft.loadHidden { asked.append($0); return "x" }
        #expect(asked == ["password", "recovery codes"])
        #expect(draft.otp.text.isEmpty && draft.notes.text.isEmpty)
    }

    // MARK: Hidden fields: untouched, replaced, or removed

    @Test func anEmptyBoxKeepsAHiddenValue() {
        let draft = ItemDraft(editing: visa)
        #expect(draft.cvv.change == .untouched)
        #expect(draft.fields.contains(SaveField(label: "cvv", kind: .concealed, value: nil)))
    }

    @Test func typingReplacesAHiddenValue() {
        var draft = ItemDraft(editing: visa)
        draft.cvv.text = "999"
        #expect(edit(draft)?.changes == [.set(label: "cvv", kind: .concealed, value: "999")])
    }

    @Test func removingIsExplicit() {
        var draft = ItemDraft(editing: visa)
        draft.pin.remove()
        #expect(edit(draft)?.changes == [.remove(label: "pin")])
        draft.pin.undoRemove()
        #expect(edit(draft)?.isEmpty == true)
    }

    @Test func typingUndoesARemoval() {
        var draft = ItemDraft(editing: visa)
        draft.pin.remove()
        draft.pin.text = "1234"
        #expect(edit(draft)?.changes == [.set(label: "pin", kind: .concealed, value: "1234")])
    }

    @Test func clearingALoadedValueRemovesIt() {
        var draft = ItemDraft(editing: visa)
        draft.loadHidden { ["number": "4242424242424242", "cvv": "123", "pin": "0000"][$0] }
        draft.pin.text = ""
        #expect(edit(draft)?.changes == [.remove(label: "pin")])
    }

    @Test func removingTwoFactorAndCodes() {
        var draft = ItemDraft(editing: github)
        draft.otp.remove()
        draft.recoveryCodes.remove()
        #expect(edit(draft)?.changes == [.remove(label: "one-time password"), .remove(label: "recovery codes")])
    }

    @Test func recoveryCodesWithoutACodeAreNotSaved() {
        var draft = ItemDraft(editing: github)
        draft.recoveryCodes.load("1234-5678")
        draft.recoveryCodes.text = " \n "
        #expect(edit(draft)?.changes == [.remove(label: "recovery codes")])
        var login = ItemDraft(new: .login)
        login.recoveryCodes.text = "\n"
        #expect(!login.fields.contains { $0.label == "recovery codes" })
    }

    @Test func notes() {
        var draft = ItemDraft(editing: github)
        #expect(edit(draft)?.notes == nil)
        draft.notes.load("ask Sam")
        #expect(edit(draft)?.notes == nil)
        draft.notes.text = ""
        #expect(edit(draft)?.notes == "")
        draft.notes.text = "ask Alex"
        #expect(edit(draft)?.notes == "ask Alex")
    }

    // MARK: What stops a save

    @Test func aNameIsNeededWithoutSpaces() {
        var draft = newCard()
        draft.name = " "
        #expect(issues(draft) == [.name])
        draft.name = "my visa"
        #expect(issues(draft) == [.name])
    }

    @Test func aCardThatExpiredIn2020CanBeKept() throws {
        let draft = newCard(expiry: "08/20")
        #expect(issues(draft).isEmpty)
        let status = try #require(PaymentHints.expiryStatus("08/20", now: july2026, complete: true))
        #expect(!status.ok && !status.blocks)
        // While typing, "20" is likely the start of 2029: no verdict yet.
        #expect(PaymentHints.expiryStatus("08/20", now: july2026) == nil)
    }

    @Test func anUnfinishedOrImpossibleExpiryCantBeSaved() {
        #expect(issues(newCard(expiry: "08/202")) == [.expiry])
        #expect(issues(newCard(expiry: "13/27")) == [.expiry])
        #expect(issues(newCard(expiry: "08/89")) == [.expiry])
        #expect(issues(newCard(expiry: "08/46")).isEmpty)
    }

    @Test func theSlashGoesInByItself() {
        var draft = ItemDraft(new: .card)
        draft.expiry = "0827"
        #expect(draft.expiry == "08/27")
        draft.expiry = "8/27"
        #expect(draft.expiry == "8/27")
    }

    @Test func aCardNeedsAGoodNumber() {
        #expect(issues(newCard(number: "")) == [.cardNumber])
        #expect(issues(newCard(number: "4242 4242 4242 4241")) == [.cardNumber])
        var draft = ItemDraft(editing: visa)
        #expect(issues(draft).isEmpty)
        draft.loadHidden { $0 == "number" ? "4242424242424242" : nil }
        draft.number.text = ""
        #expect(issues(draft) == [.cardNumber])
    }

    @Test func theSecurityCodeFollowsTheStoredNetwork() {
        var draft = ItemDraft(editing: visa)
        draft.cvv.text = "12"
        #expect(draft.issues(now: july2026).first?.message == "The security code is the 3 digits on the back of the card.")
        draft.cvv.text = "123"
        #expect(issues(draft).isEmpty)
    }

    @Test func aBankAccountNeedsANumberOrAnIBAN() {
        var draft = ItemDraft(new: .bank)
        draft.name = "banks/chase"
        draft.routing = "021000021"
        #expect(issues(draft) == [.accountNumber])
        draft.iban.text = "GB82 WEST 1234 5698 7654 31"
        #expect(issues(draft) == [.iban])
        draft.iban.text = "GB82 WEST 1234 5698 7654 32"
        #expect(issues(draft).isEmpty)
        draft.routing = "021000022"
        #expect(issues(draft) == [.routing])
    }

    @Test func aStoredAccountNumberIsEnough() {
        let chase = ItemDetail(
            name: "banks/chase", kind: .bank, subtitle: nil, card: nil,
            fields: [.init(label: "account number", kind: .concealed, value: nil)],
            hasNotes: false, binary: false, created: 0, updated: 0)
        var draft = ItemDraft(editing: chase)
        #expect(issues(draft).isEmpty)
        draft.accountNumber.remove()
        #expect(issues(draft) == [.accountNumber])
    }

    @Test func passwords() {
        var login = ItemDraft(new: .login)
        login.name = "github"
        #expect(issues(login) == [.secret])
        // An edit keeps the stored one, or can remove it.
        var draft = ItemDraft(editing: github)
        draft.secret.remove()
        #expect(issues(draft).isEmpty)
        #expect(edit(draft)?.changes == [.remove(label: "password")])
    }

    @Test func extraFieldsNeedTheirOwnLabels() {
        var draft = ItemDraft(editing: github)
        draft.custom.append(CustomField(label: "", value: "x"))
        #expect(issues(draft) == [.customLabels])
        draft.custom[1].label = "team"
        #expect(issues(draft) == [.customLabels])
        draft.custom[1].label = "Website"
        #expect(issues(draft) == [.customLabels])
        draft.custom[1].label = "Region"
        #expect(issues(draft).isEmpty)
    }

    // MARK: What a save sends

    @Test func aNewCard() {
        var draft = newCard(expiry: "0827")
        draft.cardholder = "  Samus Aran \n"
        draft.cvv.text = "123"
        draft.cardColor = .plum
        #expect(new(draft)?.fields == [
            SaveField(label: "cardholder", kind: .text, value: "Samus Aran"),
            SaveField(label: "number", kind: .concealed, value: "4242 4242 4242 4242"),
            SaveField(label: "expiry", kind: .text, value: "08/27"),
            SaveField(label: "cvv", kind: .concealed, value: "123"),
            SaveField(label: "card color", kind: .text, value: "plum"),
        ])
    }

    @Test func aUsernameWithAnAtIsAnEmail() {
        var draft = ItemDraft(new: .login)
        draft.username = "samus@example.com "
        draft.secret.text = " pass word "
        #expect(draft.fields.prefix(2) == [
            SaveField(label: "username", kind: .email, value: "samus@example.com"),
            // Spaces can be part of a password.
            SaveField(label: "password", kind: .concealed, value: " pass word "),
        ])
    }

    @Test func aCardsColorIsKeptUnlessChanged() {
        var draft = ItemDraft(editing: visa)
        #expect(draft.cardColor == .plum)
        draft.cardColor = nil
        #expect(edit(draft)?.changes == [.remove(label: "card color")])
    }

    @Test func clearingAVisibleFieldRemovesIt() {
        var draft = ItemDraft(editing: visa)
        draft.cardholder = " "
        draft.name = "cards/old-visa"
        let request = edit(draft)
        #expect(request?.changes == [.remove(label: "cardholder")])
        #expect(request?.rename == "cards/old-visa")
    }

    @Test func everyBankAccountType() {
        #expect(ItemDraft.accountTypes == ["checking", "savings", "business", "other"])
    }
}

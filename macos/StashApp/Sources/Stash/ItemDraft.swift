// An item being written in a form, new or an edit in progress: what it
// starts from, what stops it being saved, and the request a save sends.
// Shared with the iPhone app, so both apps' forms follow one set of rules;
// the views only draw it. The vault re-checks everything on save.

import Foundation

/// A hidden value in a draft (a password, a card's number, the notes).
/// Unless it's loaded to edit, the app never sees what's stored: an empty
/// box keeps it. Removing it is explicit, or clearing a loaded value.
struct HiddenField: Equatable {
    /// The field's label (for notes, unused).
    let label: String
    let kind: FieldKind
    /// The item already has it.
    let stored: Bool
    /// The stored value, once loaded to edit.
    private(set) var loaded: String?
    /// What's in the box. Typing undoes a removal.
    var text = "" { didSet { if !text.isEmpty { removed = false } } }
    private(set) var removed = false

    init(label: String, kind: FieldKind = .concealed, stored: Bool = false) {
        self.label = label
        self.kind = kind
        self.stored = stored
    }

    enum Change: Equatable { case untouched, replaced(String), removed }

    var change: Change {
        guard stored else { return text.isEmpty ? .untouched : .replaced(text) }
        if removed { return .removed }
        if let loaded {
            if text == loaded { return .untouched }
            return text.isEmpty ? .removed : .replaced(text)
        }
        return text.isEmpty ? .untouched : .replaced(text)
    }

    /// It will have a value once saved.
    var willHaveValue: Bool {
        switch change {
        case .untouched: stored || !text.isEmpty
        case .replaced: true
        case .removed: false
        }
    }

    mutating func load(_ value: String) {
        loaded = value
        text = value
    }

    mutating func remove() {
        text = ""
        removed = true
    }

    mutating func undoRemove() {
        removed = false
        if let loaded { text = loaded }
    }

    /// The field as a save sends it: nil value keeps the stored one, and a
    /// removed (or never stored, still empty) field is left out.
    var saveField: SaveField? {
        switch change {
        case .removed: nil
        case .untouched: stored ? SaveField(label: label, kind: kind, value: nil) : nil
        case .replaced(let value): SaveField(label: label, kind: kind, value: value)
        }
    }
}

/// A visible field the form doesn't have a box of its own for.
struct CustomField: Identifiable, Equatable {
    let id = UUID()
    var label = ""
    var value = ""
    var kind: FieldKind = .text
}

/// The parts of a draft that can stop a save.
enum DraftField: Hashable {
    case name, secret, notes, cardNumber, expiry, cvv, routing, accountNumber, iban, customLabels
}

struct DraftIssue: Equatable {
    let field: DraftField
    let message: String
}

/// What saving a draft sends.
enum DraftRequest {
    case new(SaveRequest)
    case edit(EditRequest)
}

struct ItemDraft {
    let kind: ItemKind
    /// The item's name before this edit; nil for a new one.
    let originalName: String?
    /// The item's fields as loaded (hidden ones without values).
    let originalFields: [FieldInfo]
    /// The stored card's network, when its number isn't retyped.
    let storedBrand: String?

    var name = ""

    // Logins and secrets.
    var username = ""
    var website = ""
    /// A login's password, or a secret's value.
    var secret: HiddenField
    /// The 2FA secret: never loaded, only replaced or removed.
    var otp: HiddenField
    var recoveryCodes: HiddenField
    var notes: HiddenField

    // Cards.
    var cardholder = ""
    /// "08/27" as it's typed; the slash goes in by itself.
    var expiry = "" {
        didSet {
            let formatted = PaymentHints.formatExpiry(expiry)
            if !expiry.contains("/") && formatted != expiry { expiry = formatted }
        }
    }
    var billingZip = ""
    /// nil lets the card's network pick.
    var cardColor: CardFinish?
    var number: HiddenField
    var cvv: HiddenField
    /// A card's or a bank account's PIN.
    var pin: HiddenField

    // Bank accounts.
    var bank = ""
    var holder = ""
    var accountType = "checking"
    var routing = ""
    var swift = ""
    var accountNumber: HiddenField
    var iban: HiddenField

    /// Visible fields of the item's own (editable), and hidden ones (kept).
    var custom: [CustomField] = []
    private(set) var keptHidden: [FieldInfo] = []

    static let accountTypes = ["checking", "savings", "business", "other"]

    var isNew: Bool { originalName == nil }

    /// A new item of this kind.
    init(new kind: ItemKind) {
        self.kind = kind
        originalName = nil
        originalFields = []
        storedBrand = nil
        secret = HiddenField(label: kind == .login ? "password" : "value")
        otp = HiddenField(label: "one-time password", kind: .otp)
        recoveryCodes = HiddenField(label: ItemText.recoveryCodes)
        notes = HiddenField(label: "notes")
        number = HiddenField(label: "number")
        cvv = HiddenField(label: "cvv")
        pin = HiddenField(label: "pin")
        accountNumber = HiddenField(label: "account number")
        iban = HiddenField(label: "iban")
    }

    /// An edit of a stored item. Hidden values aren't loaded: each starts
    /// untouched, and `loadHidden` fills them in where an app shows them.
    init(editing name: String, kind: ItemKind, fields: [FieldInfo], hasNotes: Bool, cardBrand: String? = nil) {
        self.kind = kind
        originalName = name
        originalFields = fields
        storedBrand = cardBrand
        self.name = name
        func stored(_ label: String) -> Bool { fields.contains { $0.label == label } }
        let otpField = kind == .login ? fields.first { $0.kind == .otp } : nil
        let recoveryField = kind == .login
            ? fields.first { ItemText.isRecoveryCodes($0.label) && $0.kind != .otp } : nil
        let secretLabel = kind == .secret ? fields.first?.label ?? "value" : "password"
        secret = HiddenField(label: secretLabel, stored: stored(secretLabel))
        otp = HiddenField(label: otpField?.label ?? "one-time password", kind: .otp, stored: otpField != nil)
        recoveryCodes = HiddenField(label: recoveryField?.label ?? ItemText.recoveryCodes, stored: recoveryField != nil)
        notes = HiddenField(label: "notes", stored: hasNotes)
        let payment = kind.isPayment
        number = HiddenField(label: "number", stored: kind == .card && stored("number"))
        cvv = HiddenField(label: "cvv", stored: kind == .card && stored("cvv"))
        pin = HiddenField(label: "pin", stored: payment && stored("pin"))
        accountNumber = HiddenField(label: "account number", stored: kind == .bank && stored("account number"))
        iban = HiddenField(label: "iban", stored: kind == .bank && stored("iban"))

        let standard = ["username", "password", "website", "one-time password"]
        for f in fields {
            let value = f.value ?? ""
            switch (kind, f.label) {
            case (.login, "username"): username = value
            case (.login, "website"): website = value
            case (.login, "password"): break
            case (.login, _) where f.label == otpField?.label || f.label == recoveryField?.label: break
            case (.secret, secretLabel): break
            case (.card, "cardholder"): cardholder = value
            case (.card, "expiry"): expiry = value
            case (.card, "billing zip"): billingZip = value
            case (.card, CardFinish.fieldLabel): cardColor = CardFinish(rawValue: value)
            case (.card, "number"), (.card, "cvv"), (.card, "pin"),
                 (.bank, "account number"), (.bank, "iban"), (.bank, "pin"):
                break
            case (.bank, "bank"): bank = value
            case (.bank, "account holder"): holder = value
            case (.bank, "account type"): accountType = f.value ?? "checking"
            case (.bank, "routing number"): routing = value
            case (.bank, "swift"): swift = value
            // The key can't be edited; it's kept as is.
            case (.ssh, _): keptHidden.append(f)
            default:
                if f.kind.isSensitive {
                    keptHidden.append(f)
                } else if !standard.contains(f.label) || kind != .login {
                    custom.append(CustomField(label: f.label, value: value, kind: f.kind))
                }
            }
        }
    }

    init(editing detail: ItemDetail) {
        self.init(editing: detail.name, kind: detail.kind, fields: detail.editableFields,
                  hasNotes: detail.hasNotes, cardBrand: detail.card?.brand)
    }

    /// Fill in every stored hidden value this form has a box for, except the
    /// 2FA secret and the notes. `reveal` gives a label's value, or nil.
    mutating func loadHidden(_ reveal: (String) -> String?) {
        for path in [\ItemDraft.secret, \.recoveryCodes, \.number, \.cvv, \.pin, \.accountNumber, \.iban]
        where self[keyPath: path].stored {
            guard let value = reveal(self[keyPath: path].label) else { continue }
            // Grouped as the box shows it, so an untouched number stays untouched.
            self[keyPath: path].load(path == \ItemDraft.number ? CardNumberDisplay.typed(value) : value)
        }
    }

    /// The card's network: from the number typed, or the stored one.
    var brand: String? {
        PaymentHints.brand(number.text) ?? (number.text.isEmpty ? storedBrand : nil)
    }

    // MARK: What stops a save

    var issues: [DraftIssue] { issues(now: .now) }

    /// Everything that stops a save, in the order the fields appear.
    func issues(now: Date) -> [DraftIssue] {
        var found: [DraftIssue] = []
        func add(_ field: DraftField, _ message: String) { found.append(DraftIssue(field: field, message: message)) }

        let trimmed = name.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { add(.name, "Give it a name.") }
        else if trimmed.contains(" ") { add(.name, "Names can't contain spaces (try github or work/aws).") }
        if (kind == .login && isNew || kind == .secret) && !secret.willHaveValue {
            add(.secret, kind == .login ? "Enter or generate a password." : "Enter the secret's value.")
        }
        if kind == .note && !notes.willHaveValue { add(.notes, "Write the note.") }
        if kind == .card {
            if !number.willHaveValue { add(.cardNumber, "Enter the card number.") }
            else if let message = PaymentHints.cardNumberProblem(number.text) { add(.cardNumber, message) }
            if !expiry.isEmpty && expiry.range(of: #"^\d{1,2}/(\d{2}|\d{4})$"#, options: .regularExpression) == nil {
                add(.expiry, "Use MM/YY for the expiry date.")
            } else if let status = PaymentHints.expiryStatus(expiry, now: now, complete: true), status.blocks {
                add(.expiry, status.text)
            }
            if let message = PaymentHints.cvvProblem(cvv.text, brand: brand) { add(.cvv, message) }
        }
        if kind == .bank {
            if !routing.isEmpty && !PaymentHints.routingOK(routing) { add(.routing, "Check the routing number for a typo.") }
            if !accountNumber.willHaveValue && !iban.willHaveValue { add(.accountNumber, "Enter an account number or an IBAN.") }
            if !iban.text.isEmpty && !PaymentHints.ibanOK(iban.text) { add(.iban, "That IBAN doesn't check out; look for a typo.") }
        }
        if custom.contains(where: { $0.label.trimmingCharacters(in: .whitespaces).isEmpty }) {
            add(.customLabels, "Every field needs a label.")
        } else if kind != .note && kind != .ssh {
            // Labels that differ only in case, spaces, - or _ are one field.
            // Ones saved before that rule are left as they are.
            let saved = Set(originalFields.map(\.label))
            var taken = Set((formLabels + keptHidden.map(\.label) + custom.map(\.label).filter(saved.contains))
                .map(EditRequest.normalize))
            let added = custom.map { $0.label.trimmingCharacters(in: .whitespaces) }.filter { !saved.contains($0) }
            if added.contains(where: { !taken.insert(EditRequest.normalize($0)).inserted }) {
                add(.customLabels, "Each field needs its own label.")
            }
        }
        return found
    }

    /// The labels this kind's form fills in itself.
    private var formLabels: [String] {
        switch kind {
        case .login: ["username", "password", "website", otp.label, recoveryCodes.label]
        case .secret: [secret.label]
        case .card: ["cardholder", "number", "expiry", "cvv", "pin", "billing zip", CardFinish.fieldLabel]
        case .bank: ["bank", "account holder", "account type", "routing number", "account number", "iban", "swift", "pin"]
        case .note, .ssh: []
        }
    }

    // MARK: Saving

    /// The item's fields as a save sends them.
    var fields: [SaveField] {
        var fields: [SaveField] = []
        func text(_ label: String, _ value: String, kind: FieldKind = .text) {
            let v = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if !v.isEmpty { fields.append(.init(label: label, kind: kind, value: v)) }
        }
        func hidden(_ field: HiddenField) { if let f = field.saveField { fields.append(f) } }
        switch kind {
        case .login:
            let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
            text("username", user, kind: user.contains("@") ? .email : .text)
            hidden(secret)
            text("website", website, kind: .url)
            hidden(otp)
            // Codes are kept only if there are some.
            let noCodes = if case .replaced(let codes) = recoveryCodes.change { ItemText.codes(in: codes).isEmpty } else { false }
            if !noCodes { hidden(recoveryCodes) }
        case .secret:
            hidden(secret)
        case .card:
            text("cardholder", cardholder)
            hidden(number)
            text("expiry", expiry)
            hidden(cvv)
            hidden(pin)
            text("billing zip", billingZip)
            // Left out for "Automatic", which removes a saved color.
            if let cardColor { text(CardFinish.fieldLabel, cardColor.rawValue) }
        case .bank:
            text("bank", bank)
            text("account holder", holder)
            text("account type", accountType)
            text("routing number", routing)
            hidden(accountNumber)
            hidden(iban)
            text("swift", swift)
            hidden(pin)
        case .note, .ssh:
            break
        }
        // An SSH key's other fields aren't shown, so they're kept.
        if kind != .ssh {
            fields += custom.map {
                .init(label: $0.label.trimmingCharacters(in: .whitespaces), kind: $0.kind,
                      value: $0.value.trimmingCharacters(in: .whitespacesAndNewlines))
            }
        }
        fields += keptHidden.map { .init(label: $0.label, kind: $0.kind, value: nil) }
        return fields
    }

    /// What saving sends: a new item, or only what changed in this one.
    var request: DraftRequest {
        let trimmedName = name.trimmingCharacters(in: .whitespaces)
        guard let originalName else {
            return .new(SaveRequest(name: trimmedName, kind: kind, fields: fields, notes: notes.text))
        }
        let notesChange: String? = switch notes.change {
        case .untouched: nil
        case .removed: ""
        case .replaced(let text): text
        }
        return .edit(EditRequest(
            name: originalName,
            rename: trimmedName == originalName ? nil : trimmedName,
            notes: notesChange,
            changes: EditRequest.changes(from: originalFields, to: fields)))
    }
}

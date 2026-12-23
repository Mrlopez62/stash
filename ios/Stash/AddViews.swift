import SwiftUI

// Making a vault on this iPhone, and adding to it. Every field here turns off
// autocorrect, so numbers and names stay out of the keyboard's memory.

// MARK: - New vault

struct CreateVaultView: View {
    @EnvironmentObject var model: PhoneModel
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var confirm = ""

    private static let minimumLength = VaultCore.minPasswordLength

    private var problem: String? {
        if !password.isEmpty, password.count < Self.minimumLength {
            return "Use at least \(Self.minimumLength) characters."
        }
        if !confirm.isEmpty, confirm != password { return "The passwords don't match." }
        return nil
    }

    private var ready: Bool {
        password.count >= Self.minimumLength && confirm == password && !model.busy
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledField("Password") { label in
                        SecureField(label, text: $password, prompt: fieldHint("At least \(Self.minimumLength) characters"))
                            .textContentType(.newPassword)
                    }
                    LabeledField("Confirm password") { label in
                        SecureField(label, text: $confirm, prompt: fieldHint("Type it again"))
                            .textContentType(.newPassword)
                    }
                } header: {
                    Text("Choose a password")
                } footer: {
                    if let problem {
                        Text(problem).foregroundStyle(Color.danger)
                    } else {
                        Text("You'll need it whenever Face ID is off. Nobody can reset it for you.")
                    }
                }
                .listRowBackground(Color.surface)

                Section {
                    Button {
                        Task { await model.createVault(password: password) }
                    } label: {
                        HStack {
                            if model.busy { ProgressView().tint(Color.vaultInk) }
                            Text("Create Vault")
                                .font(.plex(16, weight: .semibold))
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.keyholeAmber)
                    .foregroundStyle(Color.vaultInk)
                    .disabled(!ready)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                } footer: {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("This vault lives only on this iPhone. It isn't in iCloud or any backup, so a lost phone, or a lost password once Face ID stops working, means starting over.")
                        if let error = model.error {
                            Text(error).foregroundStyle(Color.danger)
                        }
                    }
                    .padding(.top, 10)
                }
            }
            .font(.plex(16))
            .tint(.keyholeAmber) // the cursor
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .scrollContentBackground(.hidden)
            .background(Color.canvas)
            .navigationTitle("New Vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .tint(.inkSecondary)
                        .disabled(model.busy)
                }
            }
            .interactiveDismissDisabled(model.busy)
        }
    }
}

// MARK: - New card or bank account

/// What the + menu adds.
enum AddKind: Identifiable {
    case login, card, bank
    var id: Self { self }
}

/// The two kinds the payment form covers.
enum PaymentKind {
    case card, bank
}

struct AddPaymentView: View {
    @EnvironmentObject var model: PhoneModel
    @Environment(\.dismiss) private var dismiss
    let kind: PaymentKind
    /// The item being changed; nil adds a new one.
    var editing: ItemSummary?
    /// After saving, with the item's name.
    var onSaved: (String) -> Void = { _ in }
    @State private var loaded = false

    @State private var nickname = ""
    @State private var error: String?
    @State private var draft: ItemDraft
    /// Set once Save is pressed with something to fix: each problem shows
    /// under its field from then on.
    @State private var showErrors = false
    /// Each press of Save with something to fix scrolls to the first one.
    @State private var tries = 0
    /// The card turns over to its back while the security code is typed.
    @FocusState private var cvvFocused: Bool
    /// Follows `cvvFocused` inside an animation: a focus change alone
    /// doesn't animate the turn on iOS.
    @State private var showBack = false
    /// The card scanner is open (new cards only).
    @State private var scanning = false
    /// Counts scans that filled the form, for a tap of feedback.
    @State private var scanFills = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(kind: PaymentKind, editing: ItemSummary? = nil, onSaved: @escaping (String) -> Void = { _ in }) {
        self.kind = kind
        self.editing = editing
        self.onSaved = onSaved
        _draft = State(initialValue: ItemDraft(new: kind == .card ? .card : .bank))
    }

    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
            Form {
                if kind == .card {
                    Section {
                        PremiumCard(
                            content: CardContent(
                                brand: draft.brand,
                                number: CardNumberDisplay.preview(draft.number.text, reveal: false),
                                cardholder: draft.cardholder.isEmpty ? nil : draft.cardholder,
                                expiry: draft.expiry.isEmpty ? nil : draft.expiry,
                                cvv: draft.cvv.text.isEmpty ? nil : String(repeating: "•", count: min(draft.cvv.text.count, 4)),
                                finish: draft.cardColor),
                            flipped: showBack,
                            interactive: false, sheenOnAppear: false)
                            .frame(maxWidth: .infinity)
                            .listRowBackground(Color.clear)
                            .listRowInsets(EdgeInsets())
                            .accessibilityHidden(true)
                    }
                }
                switch kind {
                case .card: cardFields
                case .bank: bankFields
                }
                // Below the card's details, so the card's back and the security
                // code field are both in sight above the keyboard. When editing,
                // the color is set from the card's own screen.
                if kind == .card, editing == nil {
                    Section("Card Color") {
                        CardColorPicker(selection: $draft.cardColor)
                            .listRowBackground(Color.surface)
                    }
                }
                Section {
                    TextField("Nickname", text: $nickname, prompt: fieldHint(suggestedName))
                        .accessibilityLabel("Nickname")
                } header: {
                    Text("Nickname")
                }
                .listRowBackground(Color.surface)
            }
            .onChange(of: tries) {
                if let first = issues.first { withAnimation { proxy.scrollTo(first.field, anchor: .center) } }
            }
            }
            .font(.plex(16))
            .tint(.keyholeAmber) // the cursor
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .scrollContentBackground(.hidden)
            .background(Color.canvas)
            .onChange(of: cvvFocused) { _, focused in
                withAnimation(PremiumCard.flip(reduceMotion: reduceMotion)) { showBack = focused }
            }
            #if DEBUG
            // Simulator checks only (never in release builds).
            .onAppear {
                if let typed = SimHooks.cardNumber { draft.number.text = typed }
                if let typed = SimHooks.expiry { draft.expiry = typed }
                if let color = SimHooks.color { draft.cardColor = CardFinish(rawValue: color) }
                if kind == .card, editing == nil, SimHooks.cardScan != nil { scanning = true }
                if SimHooks.focus == "cvv" {
                    Task { @MainActor in
                        try? await Task.sleep(for: .seconds(1))
                        cvvFocused = true
                    }
                }
            }
            #endif
            .onAppear(perform: fill)
            .fullScreenCover(isPresented: $scanning) {
                CardScannerView(found: applyScan)
                    .sheetGuarded()
            }
            .sensoryFeedback(.success, trigger: scanFills)
            // Not in the form: it could be scrolled out of sight.
            .alert("Couldn't Save", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(error ?? "")
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.tint(.inkSecondary)
                }
                ToolbarItem(placement: .confirmationAction) {
                    // Not disabled when something's missing: pressing it
                    // shows what to fix.
                    Button("Save", action: save)
                        .fontWeight(.semibold)
                        .tint(.amberText)
                }
            }
        }
    }

    private var cardFields: some View {
        Group {
            Section {
                // Scanning fills in a new card only: an edit keeps the card's
                // own number.
                if editing == nil {
                    Button {
                        scanning = true
                    } label: {
                        // On the label: the form's own tint would still color the icon.
                        Label("Scan Card", systemImage: "camera.viewfinder")
                            .foregroundStyle(Color.amberText)
                    }
                }
                LabeledField("Card number") { label in
                    TextField(label, text: $draft.number.text, prompt: fieldHint("1234 5678 9012 3456"))
                        .keyboardType(.numberPad)
                        .font(.mono(16))
                        .onChange(of: draft.number.text) { _, new in
                            let grouped = CardNumberDisplay.typed(new)
                            if grouped != new { draft.number.text = grouped }
                        }
                }
                .id(DraftField.cardNumber)
                LabeledField("Name on card") { label in
                    TextField(label, text: $draft.cardholder, prompt: fieldHint("As printed"))
                        .textInputAutocapitalization(.words)
                }
                // One row, as on the card itself and in the Mac app: it keeps
                // the card's back, where the code shows, in sight while it's typed.
                HStack(spacing: 12) {
                    LabeledField("Expiry") { label in
                        TextField(label, text: $draft.expiry, prompt: fieldHint("MM/YY"))
                            .keyboardType(.numberPad)
                            .font(.mono(16))
                    }
                    Divider()
                    LabeledField("Security code") { label in
                        SecureField(label, text: $draft.cvv.text, prompt: fieldHint("CVV"))
                            .keyboardType(.numberPad)
                            .focused($cvvFocused)
                    }
                }
                .id(DraftField.expiry)
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    if let message = error(.cardNumber) {
                        Text(message).foregroundStyle(Color.danger)
                    } else if let status = PaymentHints.cardStatus(draft.number.text) {
                        CardStatusLine(ok: status.ok, brand: status.brand, text: status.text, note: status.note)
                            .foregroundStyle(Color.inkSecondary)
                    }
                    if let message = error(.expiry) {
                        Text(message).foregroundStyle(Color.danger)
                    } else if let status = PaymentHints.expiryStatus(draft.expiry) {
                        HStack(spacing: 6) {
                            Text("Expiry").foregroundStyle(Color.inkSecondary)
                            CheckLine(ok: status.ok, text: status.text)
                        }
                    }
                    if let message = error(.cvv) { Text(message).foregroundStyle(Color.danger) }
                }
            }
            .listRowBackground(Color.surface)
            Section {
                LabeledField("PIN") { label in
                    SecureField(label, text: $draft.pin.text, prompt: fieldHint("Optional"))
                        .keyboardType(.numberPad)
                }
                LabeledField("Billing ZIP") { label in
                    TextField(label, text: $draft.billingZip, prompt: fieldHint("Optional"))
                        .keyboardType(.numbersAndPunctuation)
                }
            }
            .listRowBackground(Color.surface)
        }
    }

    private func applyScan(_ card: ScannedCard) {
        draft.fill(from: card)
        scanning = false
        scanFills += 1
    }

    private var bankFields: some View {
        Group {
            Section {
                LabeledField("Bank") { label in
                    TextField(label, text: $draft.bank, prompt: fieldHint("Chase"))
                        .textInputAutocapitalization(.words)
                }
                LabeledField("Account holder") { label in
                    TextField(label, text: $draft.holder, prompt: fieldHint("Name on the account"))
                        .textInputAutocapitalization(.words)
                }
                Picker("Account type", selection: $draft.accountType) {
                    ForEach(ItemDraft.accountTypes, id: \.self) { Text($0.capitalized).tag($0) }
                }
                .tint(.inkSecondary)
            }
            .listRowBackground(Color.surface)
            Section {
                LabeledField("Routing number") { label in
                    TextField(label, text: $draft.routing, prompt: fieldHint("9 digits (US)"))
                        .keyboardType(.numberPad)
                        .font(.mono(16))
                }
                .id(DraftField.routing)
                LabeledField("Account number") { label in
                    SecureField(label, text: $draft.accountNumber.text, prompt: fieldHint("Up to 17 digits (US)"))
                        .keyboardType(.numberPad)
                }
                .id(DraftField.accountNumber)
            } footer: {
                if let message = error(.routing) ?? error(.accountNumber) {
                    Text(message).foregroundStyle(Color.danger)
                } else if PaymentHints.digits(draft.routing).count >= 9, !PaymentHints.routingOK(draft.routing) {
                    Text("Check the routing number for a typo.").foregroundStyle(Color.danger)
                }
            }
            .listRowBackground(Color.surface)
            Section {
                LabeledField("IBAN") { label in
                    TextField(label, text: $draft.iban.text, prompt: fieldHint("Optional, outside the US"))
                        .textInputAutocapitalization(.characters)
                        .font(.mono(16))
                }
                .id(DraftField.iban)
                LabeledField("SWIFT") { label in
                    TextField(label, text: $draft.swift, prompt: fieldHint("Optional"))
                        .textInputAutocapitalization(.characters)
                        .font(.mono(16))
                }
            } header: {
                Text("International")
            } footer: {
                if let message = error(.iban) { Text(message).foregroundStyle(Color.danger) }
            }
            .listRowBackground(Color.surface)
            Section {
                LabeledField("PIN") { label in
                    SecureField(label, text: $draft.pin.text, prompt: fieldHint("Optional"))
                        .keyboardType(.numberPad)
                }
            }
            .listRowBackground(Color.surface)
        }
    }

    private var title: String {
        switch (kind, editing) {
        case (.card, nil): "New Card"
        case (.bank, nil): "New Bank Account"
        case (.card, _): "Edit Card"
        case (.bank, _): "Edit Bank Account"
        }
    }

    /// Start from what's saved when editing. Values are fetched only now.
    private func fill() {
        guard let editing, !loaded else { return }
        loaded = true
        nickname = editing.title
        if let saved = model.draft(editing: editing) { draft = saved }
    }

    /// "visa 4242", "chase 6789": what names it without a nickname.
    private var hint: String {
        switch kind {
        case .card:
            let last4 = String(PaymentHints.digits(draft.number.text).suffix(4))
            return "\(draft.brand ?? "card") \(last4)"
        case .bank:
            let last4 = String((draft.accountNumber.text.isEmpty ? draft.iban.text : draft.accountNumber.text).suffix(4))
            return "\(draft.bank.isEmpty ? "bank" : draft.bank) \(last4)"
        }
    }

    /// "visa-4242": what it's called without a nickname.
    private var suggestedName: String {
        let name = model.itemName(kind == .card ? .card : .bank, nickname: "", hint: hint, editing: nil)
        return String(name.split(separator: "/").last ?? "")
    }

    /// The draft under the name it will be saved as.
    private var named: ItemDraft {
        var named = draft
        named.name = model.itemName(kind == .card ? .card : .bank, nickname: nickname, hint: hint, editing: editing)
        return named
    }

    private var issues: [DraftIssue] { named.issues }

    private func error(_ field: DraftField) -> String? {
        showErrors ? issues.first { $0.field == field }?.message : nil
    }

    private func save() {
        guard issues.isEmpty else {
            showErrors = true
            tries += 1
            return
        }
        do {
            onSaved(try model.save(named))
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

// MARK: - Card color

struct CardColorPicker: View {
    @Binding var selection: CardFinish?

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 14) {
                swatch(nil, top: Color(hex: 0x3A4250), bottom: .vaultInk, title: "Automatic")
                // Lit from the glow, so colors this dark can be told apart.
                ForEach(CardFinish.allCases) { swatch($0, top: $0.glow, bottom: $0.bottom, title: $0.title) }
            }
            .padding(.vertical, 6)
            .padding(.horizontal, 3)
        }
    }

    private func swatch(_ finish: CardFinish?, top: Color, bottom: Color, title: String) -> some View {
        Button {
            selection = finish
        } label: {
            VStack(spacing: 6) {
                Circle()
                    .fill(LinearGradient(colors: [top, bottom], startPoint: .topLeading, endPoint: .bottomTrailing))
                    .overlay(Circle().strokeBorder(Color.white.opacity(0.18), lineWidth: 0.5))
                    .frame(width: 34, height: 34)
                    .padding(3)
                    .overlay(Circle().strokeBorder(selection == finish ? Color.keyholeAmber : .clear, lineWidth: 2))
                Text(title)
                    .font(.plex(11, weight: selection == finish ? .semibold : .regular))
                    .foregroundStyle(selection == finish ? Color.ink : Color.inkSecondary)
                    .fixedSize()
            }
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityAddTraits(selection == finish ? .isSelected : [])
    }
}

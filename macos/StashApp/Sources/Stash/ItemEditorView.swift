import SwiftUI
import UniformTypeIdentifiers

enum EditorTarget: Identifiable {
    /// Pick what kind of item to create first (this one preselected).
    case choose(ItemKind)
    case new(ItemKind)
    case edit(ItemDetail)

    var id: String {
        switch self {
        case .choose: "choose"
        case .new(let kind): "new-\(kind.rawValue)"
        case .edit(let detail): "edit-\(detail.name)"
        }
    }
}

/// Create or edit an item: draws an `ItemDraft`, which holds the form's
/// rules. An edit sends only what changed, so secret fields you don't touch
/// are never loaded into the app, and a field another app changed meanwhile
/// is kept.
struct ItemEditorView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let target: EditorTarget
    /// Back to the "New Item" picker, when this form was opened from it.
    var onBack: (() -> Void)? = nil

    @ViewState private var draft = ItemDraft(new: .login)
    @ViewState private var showGenerator = false
    @ViewState private var showSecret = false
    @ViewState private var showCardNumber = false
    @FocusState private var cvvFocused: Bool

    // Making or importing an SSH key isn't a draft: it's done here.
    @ViewState private var sshComment = ""
    @ViewState private var sshImporting = false
    @ViewState private var sshFile: URL?
    @ViewState private var sshPassphrase = ""
    @ViewState private var sshNeedsPassphrase = false
    /// The result of the last QR scan, shown under the 2FA field.
    @ViewState private var qrStatus: QRStatus?
    @ViewState private var dropTargeted = false
    /// The card scan sheet is open (new cards only).
    @ViewState private var scanningCard = false
    /// A photo dropped on the card that had no number to read.
    @ViewState private var cardPhotoProblem: String?
    @ViewState private var cardDropTargeted = false
    /// Set once Create/Save is pressed with something missing: from then on
    /// each field with a problem shows it in red, until it's fixed.
    @ViewState private var showErrors = false

    private var kind: ItemKind { draft.kind }
    private var isNew: Bool { if case .edit = target { false } else { true } }
    private var original: ItemDetail? { if case .edit(let d) = target { d } else { nil } }

    var body: some View {
        ScrollViewReader { proxy in
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                ItemIcon(kind: kind, size: 34)
                Text(isNew ? "New \(kind.title)" : "Edit \(original?.name ?? "")")
                    .font(.plex(17, weight: .semibold))
                    .foregroundStyle(Color.ink)
                Spacer()
            }
            .padding(.horizontal, 24)
            .padding(.top, 22)
            .padding(.bottom, 16)

            ScrollView {
                VStack(spacing: 16) {
                    Card(padding: 16, fill: true) {
                        VStack(alignment: .leading, spacing: 14) {
                            LabeledInput("Name", hint: "Use a slash for folders, like work/aws", error: error(.name)) {
                                FieldBox {
                                    TextField("", text: $draft.name, prompt: Text(namePlaceholder).foregroundStyle(Color.inkTertiary))
                                }
                            }
                            .id(EditorField.draft(.name))
                            if kind == .login {
                                LabeledInput("Username") {
                                    FieldBox(mono: false) {
                                        TextField("", text: $draft.username, prompt: Text("you@example.com").foregroundStyle(Color.inkTertiary))
                                    }
                                }
                            }
                            switch kind {
                            case .login, .secret: secretInput
                            case .card: cardInputs
                            case .bank: bankInputs
                            case .ssh: sshInputs
                            case .note: EmptyView()
                            }
                            if kind == .login {
                                LabeledInput("Website") {
                                    FieldBox(mono: false) {
                                        TextField("", text: $draft.website, prompt: Text("https://").foregroundStyle(Color.inkTertiary))
                                    }
                                }
                                otpInput
                                recoveryInput
                            }
                        }
                    }

                    Card(padding: 16, fill: true) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Notes").font(.plex(11.5, weight: .medium))
                                .foregroundStyle(error(.notes) == nil ? Color.inkTertiary : Color.danger)
                            if draft.notes.stored && draft.notes.loaded == nil && !draft.notes.removed {
                                Button {
                                    Task {
                                        guard let notes = await model.reveal("notes") else { return }
                                        draft.notes.load(notes)
                                    }
                                } label: {
                                    Label("Edit notes", systemImage: "eye")
                                }
                                .buttonStyle(SecondaryButtonStyle())
                            } else {
                                TextEditor(text: $draft.notes.text)
                                    .font(.plex(13.5))
                                    .scrollContentBackground(.hidden)
                                    .padding(8)
                                    .frame(minHeight: kind == .note ? 180 : 72)
                                    .background(Color.surfaceRaised, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .strokeBorder(error(.notes) == nil ? Color.line : Color.danger))
                            }
                            if let message = error(.notes) { FieldError(message) }
                        }
                    }
                    .id(EditorField.draft(.notes))

                    if kind != .note && kind != .ssh {
                        Card(padding: 16, fill: true) {
                            VStack(alignment: .leading, spacing: 10) {
                                Text("More fields").font(.plex(11.5, weight: .medium)).foregroundStyle(Color.inkTertiary)
                                ForEach($draft.custom) { $field in
                                    HStack(spacing: 8) {
                                        FieldBox(mono: false) {
                                            TextField("", text: $field.label, prompt: Text("Label").foregroundStyle(Color.inkTertiary))
                                        }
                                        .environment(\.fieldInvalid, showErrors && field.label.trimmingCharacters(in: .whitespaces).isEmpty)
                                        .frame(width: 150)
                                        FieldBox {
                                            TextField("", text: $field.value, prompt: Text("Value").foregroundStyle(Color.inkTertiary))
                                        } trailing: {
                                            IconButton("trash", help: "Remove field") {
                                                draft.custom.removeAll { $0.id == field.id }
                                            }
                                        }
                                    }
                                }
                                ForEach(draft.keptHidden) { f in
                                    HStack {
                                        Text(displayLabel(f.label)).font(.plex(13)).foregroundStyle(Color.ink)
                                        Spacer()
                                        Text("Hidden, kept as is").font(.plex(12)).foregroundStyle(Color.inkTertiary)
                                    }
                                }
                                if let message = error(.customLabels) { FieldError(message) }
                                Button { draft.custom.append(CustomField()) } label: {
                                    Label("Add field", systemImage: "plus")
                                }
                                .buttonStyle(SecondaryButtonStyle())
                                Text("For visible details like a recovery email. Keep secrets in their own item.")
                                    .font(.plex(11.5))
                                    .foregroundStyle(Color.inkTertiary)
                            }
                        }
                        .id(EditorField.draft(.customLabels))
                    }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 20)
            }

            VStack(spacing: 0) {
                // A hint that the form scrolls under the footer.
                LinearGradient(colors: [Color.canvas.opacity(0), Color.canvas], startPoint: .top, endPoint: .bottom)
                    .frame(height: 14)
                    .offset(y: -14)
                    .padding(.bottom, -14)
                    .allowsHitTesting(false)
                Rectangle().fill(Color.line).frame(height: 1)
                HStack(spacing: 10) {
                    if let error = model.error {
                        Label(error, systemImage: "exclamationmark.circle")
                            .font(.plex(12))
                            .foregroundStyle(Color.danger)
                            .lineLimit(2)
                    } else if showErrors, let problem {
                        Label(issues.count > 1 ? "Fix the \(issues.count) fields marked in red." : problem,
                              systemImage: "exclamationmark.circle.fill")
                            .font(.plex(12, weight: .medium))
                            .foregroundStyle(Color.danger)
                            .lineLimit(2)
                    } else if let problem {
                        Text(problem).font(.plex(12)).foregroundStyle(Color.inkTertiary)
                    }
                    Spacer()
                    if let onBack {
                        Button {
                            model.error = nil
                            showErrors = false
                            onBack()
                        } label: {
                            Label("Back", systemImage: "chevron.left")
                        }
                        .buttonStyle(SecondaryButtonStyle())
                    }
                    Button("Cancel") { dismiss() }
                        .buttonStyle(SecondaryButtonStyle())
                        .keyboardShortcut(.cancelAction)
                    // Not disabled when something's missing: pressing it shows
                    // what to fix instead of leaving the user guessing.
                    Button(isNew ? "Create" : "Save") { attemptSave(proxy) }
                        .buttonStyle(PrimaryButtonStyle())
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.busy)
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 14)
            }
            .background(Color.surface)
        }
        }
        .frame(width: 540)
        .frame(minHeight: 420, idealHeight: kind == .login ? 760 : 560, maxHeight: 820)
        .background(Color.canvas)
        .onAppear(perform: load)
    }

    private var namePlaceholder: String {
        switch kind {
        case .login: "github"
        case .secret: "openai/api-key"
        case .note: "notes/wifi"
        case .card: "cards/visa"
        case .bank: "banks/chase-checking"
        case .ssh: "ssh/github"
        }
    }

    /// "Unchanged" for a stored hidden value, "Will be removed" once removed.
    private func keepPrompt(_ field: HiddenField, _ empty: String = "") -> Text {
        let text = !field.stored ? empty : field.removed ? "Will be removed" : "Unchanged"
        return Text(text).foregroundStyle(Color.inkTertiary)
    }

    /// Remove a stored hidden value, or undo that.
    @ViewBuilder private func removeButton(_ path: WritableKeyPath<ItemDraft, HiddenField>, _ what: String) -> some View {
        if draft[keyPath: path].stored {
            if draft[keyPath: path].removed {
                IconButton("arrow.uturn.backward", help: "Keep the \(what)") { draft[keyPath: path].undoRemove() }
            } else {
                IconButton("trash", help: "Remove the \(what)") { draft[keyPath: path].remove() }
            }
        }
    }

    /// The live card above the form: it fills in as you type, and turns over
    /// while you enter the security code.
    private var cardPreview: some View {
        let editingFace: CardFace? = if case .edit(let d) = target { d.card } else { nil }
        let typed = draft.number.text
        let number = typed.isEmpty && editingFace != nil
            ? CardNumberDisplay.preview("000000000000" + editingFace!.last4, reveal: false)
            : CardNumberDisplay.preview(typed, reveal: showCardNumber)
        let code = String(repeating: "•", count: min(draft.cvv.text.count, 4))
        return PremiumCard(
            content: CardContent(
                brand: draft.brand,
                number: number,
                cardholder: draft.cardholder.isEmpty ? nil : draft.cardholder,
                expiry: draft.expiry.isEmpty ? nil : draft.expiry,
                cvv: code.isEmpty ? nil : code,
                finish: draft.cardColor),
            flipped: cvvFocused,
            interactive: false,
            sheenOnAppear: true,
            maxWidth: 300)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
            .accessibilityHidden(true)
            // A new card can be filled in from a photo of one dropped here.
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(Color.keyholeAmber, style: StrokeStyle(lineWidth: 2, dash: [6, 4]))
                    .frame(maxWidth: 312)
                    .opacity(cardDropTargeted ? 1 : 0))
            .onDrop(of: [.image, .fileURL], isTargeted: isNew ? $cardDropTargeted : .constant(false)) { providers in
                guard isNew else { return false }
                Task { @MainActor in
                    cardPhotoProblem = nil
                    do {
                        guard let image = await CardPhoto.fromDrop(providers) else { throw CardPhotoError.unreadable }
                        draft.fill(from: try await CardPhoto.read(image, with: model))
                    } catch {
                        cardPhotoProblem = error.localizedDescription
                    }
                }
                return true
            }
    }

    @ViewBuilder private var cardInputs: some View {
        cardPreview
        if let cardPhotoProblem { FieldError(cardPhotoProblem) }
        LabeledInput("Card color") {
            CardFinishPicker(selection: $draft.cardColor)
        }
        LabeledInput("Cardholder") {
            FieldBox(mono: false) {
                TextField("", text: $draft.cardholder, prompt: Text("Name on the card").foregroundStyle(Color.inkTertiary))
            }
        }
        LabeledInput("Card number", error: error(.cardNumber)) {
            VStack(alignment: .leading, spacing: 6) {
                FieldBox {
                    Group {
                        if showCardNumber {
                            TextField("", text: $draft.number.text, prompt: keepPrompt(draft.number, "1234 5678 9012 3456"))
                        } else {
                            SecureField("", text: $draft.number.text, prompt: keepPrompt(draft.number, "1234 5678 9012 3456"))
                        }
                    }
                } trailing: {
                    IconButton(showCardNumber ? "eye.slash" : "eye", help: showCardNumber ? "Hide" : "Show") {
                        showCardNumber.toggle()
                    }
                    // Scanning fills in a new card only: an edit keeps the
                    // card's own number.
                    if isNew {
                        IconButton("camera.viewfinder", help: "Scan the card with a camera, or from a photo") {
                            cardPhotoProblem = nil
                            scanningCard = true
                        }
                        .accessibilityLabel("Scan Card")
                    }
                }
                .sheet(isPresented: $scanningCard) {
                    CardScanSheet { card in draft.fill(from: card) }
                        .environmentObject(model)
                }
                // In groups as it's typed, like the card itself: 4242 4242 4242 4242.
                .onChange(of: draft.number.text) { _, new in
                    let grouped = CardNumberDisplay.typed(new)
                    if grouped != new { draft.number.text = grouped }
                }
                if error(.cardNumber) == nil, let status = PaymentHints.cardStatus(draft.number.text) {
                    CardStatusLine(ok: status.ok, brand: status.brand, text: status.text, note: status.note)
                        .font(.plex(11.5, weight: .medium))
                        .foregroundStyle(Color.inkSecondary)
                }
            }
        }
        .id(EditorField.draft(.cardNumber))
        HStack(alignment: .top, spacing: 12) {
            LabeledInput("Expires", invalid: error(.expiry) != nil) {
                FieldBox {
                    TextField("", text: $draft.expiry, prompt: Text("MM/YY").foregroundStyle(Color.inkTertiary))
                        .help("MM/YY or MM/YYYY")
                }
            }
            LabeledInput("Security code", invalid: error(.cvv) != nil) {
                FieldBox {
                    SecureField("", text: $draft.cvv.text, prompt: keepPrompt(draft.cvv, "CVV")).focused($cvvFocused)
                } trailing: {
                    removeButton(\.cvv, "security code")
                }
            }
            .id(EditorField.draft(.cvv))
            LabeledInput("PIN") {
                FieldBox {
                    SecureField("", text: $draft.pin.text, prompt: keepPrompt(draft.pin, "Optional"))
                } trailing: {
                    removeButton(\.pin, "PIN")
                }
            }
        }
        .id(EditorField.draft(.expiry))
        // The row's columns are too narrow for a message, so expiry and
        // security code problems are spelled out under the whole row.
        if let message = error(.expiry) {
            FieldError(message)
        } else if let status = PaymentHints.expiryStatus(draft.expiry) {
            CheckLine(ok: status.ok, text: status.text)
                .font(.plex(11.5, weight: .medium))
        }
        if let message = error(.cvv) { FieldError(message) }
        LabeledInput("Billing ZIP or postal code") {
            FieldBox { TextField("", text: $draft.billingZip, prompt: Text("Optional").foregroundStyle(Color.inkTertiary)) }
        }
    }

    @ViewBuilder private var bankInputs: some View {
        HStack(alignment: .top, spacing: 12) {
            LabeledInput("Bank") {
                FieldBox(mono: false) {
                    TextField("", text: $draft.bank, prompt: Text("Chase").foregroundStyle(Color.inkTertiary))
                }
            }
            LabeledInput("Account type") {
                Picker("", selection: $draft.accountType) {
                    ForEach(ItemDraft.accountTypes, id: \.self) { Text($0.capitalized).tag($0) }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .frame(width: 140)
            }
        }
        LabeledInput("Account holder") {
            FieldBox(mono: false) {
                TextField("", text: $draft.holder, prompt: Text("Name on the account").foregroundStyle(Color.inkTertiary))
            }
        }
        LabeledInput("Routing number", hint: routingHint, error: error(.routing)) {
            FieldBox { TextField("", text: $draft.routing, prompt: Text("9 digits (US)").foregroundStyle(Color.inkTertiary)) }
        }
        .id(EditorField.draft(.routing))
        LabeledInput("Account number", error: error(.accountNumber)) {
            FieldBox {
                SecureField("", text: $draft.accountNumber.text, prompt: keepPrompt(draft.accountNumber))
            } trailing: {
                removeButton(\.accountNumber, "account number")
            }
        }
        .id(EditorField.draft(.accountNumber))
        HStack(alignment: .top, spacing: 12) {
            LabeledInput("IBAN", error: error(.iban)) {
                FieldBox {
                    SecureField("", text: $draft.iban.text, prompt: keepPrompt(draft.iban, "Optional, outside the US"))
                } trailing: {
                    removeButton(\.iban, "IBAN")
                }
            }
            .id(EditorField.draft(.iban))
            LabeledInput("SWIFT/BIC") {
                FieldBox { TextField("", text: $draft.swift, prompt: Text("Optional").foregroundStyle(Color.inkTertiary)) }
            }
            .frame(width: 150)
        }
    }

    private var routingHint: String? {
        let d = PaymentHints.digits(draft.routing)
        guard d.count >= 9 else { return nil }
        return PaymentHints.routingOK(d) ? "Routing number checks out" : "That routing number doesn't check out; look for a typo"
    }

    private var secretInput: some View {
        LabeledInput(kind == .login ? "Password" : "Value", error: error(.secret)) {
            FieldBox {
                Group {
                    if showSecret {
                        TextField("", text: $draft.secret.text, prompt: keepPrompt(draft.secret))
                    } else {
                        SecureField("", text: $draft.secret.text, prompt: keepPrompt(draft.secret))
                    }
                }
            } trailing: {
                IconButton(showSecret ? "eye.slash" : "eye", help: showSecret ? "Hide" : "Show") { showSecret.toggle() }
                if kind == .login {
                    IconButton("dice", help: "Generate a password") { showGenerator = true }
                        .popover(isPresented: $showGenerator, arrowEdge: .trailing) {
                            GeneratorView { draft.secret.text = $0; showSecret = true; showGenerator = false }
                        }
                    // A secret's value is what it is: it can't be removed.
                    removeButton(\.secret, "password")
                }
            }
        }
        .id(EditorField.draft(.secret))
    }

    private var otpInput: some View {
        let kept = draft.otp.stored && !draft.otp.removed
        return LabeledInput(
            kept ? "Two-factor" : "Two-factor (optional)",
            hint: qrStatus == nil ? "Scan the site's 2FA QR code, drop a screenshot of it here, or paste its setup key" : nil
        ) {
            VStack(alignment: .leading, spacing: 6) {
                FieldBox {
                    SecureField("", text: $draft.otp.text, prompt: keepPrompt(draft.otp, "otpauth://… or setup key"))
                } trailing: {
                    Menu {
                        Button { Task { await scan { try await QRScanner.scanScreen() } } } label: {
                            Label("Scan QR Code on Screen", systemImage: "qrcode.viewfinder")
                        }
                        Button { Task { await scan { try QRScanner.fromPasteboard() } } } label: {
                            Label("Paste QR Code Image", systemImage: "doc.on.clipboard")
                        }
                        Button { Task { await scan { try QRScanner.chooseFile() } } } label: {
                            Label("Choose Image…", systemImage: "photo")
                        }
                    } label: {
                        Label("Scan QR", systemImage: "qrcode.viewfinder")
                            .font(.plex(12, weight: .medium))
                            .padding(.horizontal, 8)
                            .frame(height: 26)
                            .background(Color.surface, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).strokeBorder(Color.line))
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .tint(Color.inkSecondary)
                    .foregroundStyle(Color.inkSecondary)
                    .help("Set up 2FA from the site's QR code")
                    removeButton(\.otp, "two-factor")
                }
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(Color.keyholeAmber, style: StrokeStyle(lineWidth: 1.5, dash: [5, 3]))
                        .opacity(dropTargeted ? 1 : 0))
                .onDrop(of: [.image, .fileURL], isTargeted: $dropTargeted, perform: dropped)
                .onChange(of: draft.otp.removed) { _, removed in if removed { qrStatus = nil } }
                if let qrStatus {
                    Label(qrStatus.text, systemImage: qrStatus.ok ? "checkmark.circle.fill" : "exclamationmark.circle")
                        .font(.plex(11.5, weight: qrStatus.ok ? .medium : .regular))
                        .foregroundStyle(qrStatus.ok ? Color.success : Color.danger)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private var recoveryInput: some View {
        let codes = draft.recoveryCodes
        let kept = codes.stored && !codes.removed
        return LabeledInput(
            kept ? "Recovery codes" : "Recovery codes (optional)",
            hint: kept && codes.loaded == nil ? nil : "The backup codes a site gives you with 2FA, one per line"
        ) {
            if kept && codes.loaded == nil {
                HStack(spacing: 8) {
                    Button {
                        Task {
                            // Left as they are if they can't be read.
                            guard let value = await model.reveal(codes.label) else { return }
                            draft.recoveryCodes.load(value)
                        }
                    } label: {
                        Label("Edit recovery codes", systemImage: "eye")
                    }
                    .buttonStyle(SecondaryButtonStyle())
                    IconButton("trash", help: "Remove recovery codes") { draft.recoveryCodes.remove() }
                }
            } else {
                TextEditor(text: $draft.recoveryCodes.text)
                    .font(.mono(13.5))
                    .autocorrectionDisabled()
                    .scrollContentBackground(.hidden)
                    .padding(8)
                    .frame(height: 84)
                    .background(Color.surfaceRaised, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.line))
                    .accessibilityLabel("Recovery codes")
            }
        }
    }

    /// Run a QR source and apply what it finds: the secret, plus a name and
    /// username for new items that don't have them yet.
    private func scan(_ source: () async throws -> OTPSetup?) async {
        do {
            guard let setup = try await source() else { return }
            await apply(setup)
        } catch {
            qrStatus = QRStatus(ok: false, text: error.localizedDescription)
        }
    }

    private func apply(_ setup: OTPSetup) async {
        draft.otp.text = setup.uri
        if isNew && draft.name.trimmingCharacters(in: .whitespaces).isEmpty, let issuer = setup.issuer,
           let suggested = await model.suggestName(NameRequest(kind: kind, text: issuer)),
           draft.name.trimmingCharacters(in: .whitespaces).isEmpty {
            draft.name = suggested
        }
        if kind == .login && draft.username.isEmpty, let account = setup.account {
            draft.username = account
        }
        let who = [setup.issuer, setup.account].compactMap { $0 }.joined(separator: " · ")
        qrStatus = QRStatus(ok: true, text: who.isEmpty ? "Found a 2FA setup code" : "Found 2FA for \(who)")
    }

    private func dropped(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first else { return false }
        if provider.canLoadObject(ofClass: URL.self) {
            _ = provider.loadObject(ofClass: URL.self) { url, _ in
                guard let url else { return }
                Task { @MainActor in await scan { try QRScanner.fromFile(url) } }
            }
            return true
        }
        _ = provider.loadDataRepresentation(for: .image) { data, _ in
            guard let data, let image = NSImage(data: data)?.cgImage(forProposedRect: nil, context: nil, hints: nil)
            else { return }
            Task { @MainActor in await scan { try QRScanner.setup(in: image) } }
        }
        return true
    }

    /// Everything that stops a save, in the order the fields appear: the
    /// draft's, and choosing an SSH key file to import.
    private var issues: [EditorIssue] {
        var found = draft.issues.map { EditorIssue(field: .draft($0.field), message: $0.message) }
        if kind == .ssh && isNew && sshImporting {
            let at = found.first?.field == .draft(.name) ? 1 : 0
            if sshFile == nil {
                found.insert(EditorIssue(field: .sshFile, message: "Choose the private key file to import."), at: at)
            } else if sshNeedsPassphrase && sshPassphrase.isEmpty {
                found.insert(EditorIssue(field: .sshPassphrase, message: "Enter the key file's passphrase."), at: at)
            }
        }
        return found
    }

    /// The first thing to fix, shown as a quiet hint before Create is pressed.
    private var problem: String? { issues.first?.message }

    /// The red message under a field, once Create has been pressed.
    private func error(_ field: DraftField) -> String? { error(.draft(field)) }

    private func error(_ field: EditorField) -> String? {
        guard showErrors else { return nil }
        return issues.first { $0.field == field }?.message
    }

    /// Save, or point out what's missing: every field with a problem turns
    /// red, and the form scrolls to the first one.
    private func attemptSave(_ proxy: ScrollViewProxy) {
        if let first = issues.first {
            showErrors = true
            withAnimation(.easeInOut(duration: 0.25)) { proxy.scrollTo(first.field, anchor: .center) }
            return
        }
        Task { await save() }
    }

    private func load() {
        model.error = nil
        switch target {
        case .choose(let k), .new(let k): draft = ItemDraft(new: k)
        case .edit(let d): draft = ItemDraft(editing: d)
        }
    }

    private func save() async {
        if kind == .ssh && isNew {
            await saveNewSSHKey()
            return
        }
        let saved = switch draft.request {
        case .new(let request): await model.save(request)
        case .edit(let request): await model.edit(request)
        }
        if saved {
            // Don't keep secrets around once they're saved.
            for path in [\ItemDraft.secret, \.otp, \.recoveryCodes, \.number, \.cvv, \.pin, \.accountNumber, \.iban] {
                draft[keyPath: path].text = ""
            }
            dismiss()
        }
    }

    @ViewBuilder private var sshInputs: some View {
        if isNew {
            Picker("", selection: $sshImporting) {
                Text("Generate a new key").tag(false)
                Text("Import a key file").tag(true)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            if sshImporting {
                LabeledInput("Private key file", hint: "Usually ~/.ssh/id_ed25519. Ed25519 keys in OpenSSH format.", error: error(.sshFile)) {
                    HStack(spacing: 10) {
                        Button {
                            chooseSSHFile()
                        } label: {
                            Label(sshFile == nil ? "Choose File…" : "Choose Another…", systemImage: "folder")
                        }
                        .buttonStyle(SecondaryButtonStyle())
                        if let sshFile {
                            Text(sshFile.path.replacingOccurrences(of: NSHomeDirectory(), with: "~"))
                                .font(.mono(12))
                                .foregroundStyle(Color.inkSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                }
                .id(EditorField.sshFile)
                if sshNeedsPassphrase {
                    LabeledInput("Passphrase", hint: "Only used to read the file. In stash, the vault protects the key.", error: error(.sshPassphrase)) {
                        FieldBox { SecureField("", text: $sshPassphrase, prompt: Text("The key file's passphrase").foregroundStyle(Color.inkTertiary)) }
                    }
                    .id(EditorField.sshPassphrase)
                }
            } else {
                LabeledInput("Comment", hint: "Shown at the end of the public key, like you@laptop.") {
                    FieldBox(mono: false) {
                        TextField("", text: $sshComment, prompt: Text(draft.name.isEmpty ? "you@laptop" : draft.name).foregroundStyle(Color.inkTertiary))
                    }
                }
                Label("A new Ed25519 key, made on this Mac. Only its public half ever leaves stash.", systemImage: "lock.shield")
                    .font(.plex(12))
                    .foregroundStyle(Color.inkSecondary)
            }
        } else {
            Label("The key itself can't be changed. To replace it, make or import a new one.", systemImage: "lock")
                .font(.plex(12))
                .foregroundStyle(Color.inkSecondary)
        }
    }

    private func chooseSSHFile() {
        let panel = NSOpenPanel()
        panel.message = "Choose an SSH private key (the file without .pub)"
        panel.showsHiddenFiles = true
        panel.directoryURL = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(".ssh")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        sshFile = url
        sshNeedsPassphrase = false
        sshPassphrase = ""
        model.error = nil
    }

    private func saveNewSSHKey() async {
        let trimmed = draft.name.trimmingCharacters(in: .whitespaces)
        let result: (ok: Bool, needsPassphrase: Bool)
        if sshImporting, let sshFile {
            guard let text = try? String(contentsOf: sshFile, encoding: .utf8) else {
                model.error = "Couldn't read \(sshFile.lastPathComponent)."
                return
            }
            let passphrase = sshPassphrase.isEmpty ? nil : sshPassphrase
            result = await model.importSSHKey(name: trimmed, key: text, passphrase: passphrase)
        } else {
            let comment = sshComment.trimmingCharacters(in: .whitespaces)
            result = (await model.generateSSHKey(name: trimmed, comment: comment.isEmpty ? nil : comment), false)
        }
        if result.needsPassphrase {
            // Ask for it rather than showing an error.
            if !sshNeedsPassphrase { model.error = nil }
            sshNeedsPassphrase = true
        }
        if result.ok {
            sshPassphrase = ""
            dismiss()
        }
    }
}

struct QRStatus: Equatable {
    var ok: Bool
    var text: String
}

struct GeneratorView: View {
    @EnvironmentObject var model: AppModel
    let use: (String) -> Void
    @ViewState private var length = 24.0
    @ViewState private var symbols = true
    @ViewState private var password = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Password generator").font(.plex(13, weight: .semibold)).foregroundStyle(Color.ink)
            Text(password.isEmpty ? " " : password)
                .font(.mono(14, weight: .medium))
                .foregroundStyle(Color.ink)
                .textSelection(.enabled)
                .frame(width: 300, alignment: .leading)
                .padding(10)
                .background(Color.surfaceRaised, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.line))
            HStack {
                Text("Length").font(.plex(12)).foregroundStyle(Color.inkSecondary)
                Slider(value: $length, in: 12...64, step: 1)
                Text("\(Int(length))").font(.mono(12)).foregroundStyle(Color.ink).frame(width: 24, alignment: .trailing)
            }
            Toggle("Include symbols", isOn: $symbols).font(.plex(12.5))
            HStack {
                Button { Task { await regenerate() } } label: { Label("Regenerate", systemImage: "arrow.clockwise") }
                    .buttonStyle(SecondaryButtonStyle())
                Spacer()
                Button("Use Password") { use(password) }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(password.isEmpty)
            }
        }
        .padding(16)
        .background(Color.surface)
        .task(id: "\(Int(length))-\(symbols)") { await regenerate() }
    }

    private func regenerate() async {
        password = await model.generate(length: Int(length), symbols: symbols) ?? ""
    }
}

/// The colors a card can be, as swatches: "Automatic" lets the card's
/// network pick. The same choices as on the iPhone.
struct CardFinishPicker: View {
    @Binding var selection: CardFinish?

    var body: some View {
        HStack(spacing: 10) {
            swatch(nil, top: Color(hex: 0x3A4250), bottom: .vaultInk, title: "Automatic")
            // Lit from the glow, so colors this dark can be told apart.
            ForEach(CardFinish.allCases) { swatch($0, top: $0.glow, bottom: $0.bottom, title: $0.title) }
        }
    }

    private func swatch(_ finish: CardFinish?, top: Color, bottom: Color, title: String) -> some View {
        let selected = selection == finish
        return Button {
            selection = finish
        } label: {
            Circle()
                .fill(LinearGradient(colors: [top, bottom], startPoint: .topLeading, endPoint: .bottomTrailing))
                .overlay(Circle().strokeBorder(Color.white.opacity(0.18), lineWidth: 0.5))
                .frame(width: 26, height: 26)
                .padding(3)
                .overlay(Circle().strokeBorder(selected ? Color.keyholeAmber : .clear, lineWidth: 2))
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .help(title)
        .accessibilityLabel("\(title) card color")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// A label above an input, with an optional hint below. With an error, the
/// label and the input's border turn red and the error replaces the hint.
struct LabeledInput<Content: View>: View {
    let label: String
    var hint: String?
    var error: String?
    /// Red without a message of its own, for a field whose message is shown
    /// elsewhere (like the expiry date, under its row).
    var invalid = false
    @ViewBuilder var content: Content

    init(_ label: String, hint: String? = nil, error: String? = nil, invalid: Bool = false, @ViewBuilder content: () -> Content) {
        self.label = label
        self.hint = hint
        self.error = error
        self.invalid = invalid
        self.content = content()
    }

    private var isInvalid: Bool { invalid || error != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(.plex(11.5, weight: .medium)).foregroundStyle(isInvalid ? Color.danger : Color.inkTertiary)
            content
                .environment(\.fieldInvalid, isInvalid)
            if let error {
                FieldError(error)
            } else if let hint {
                Text(hint).font(.plex(11)).foregroundStyle(Color.inkTertiary)
            }
        }
        .animation(.easeOut(duration: 0.15), value: error)
    }
}

/// A red line under a field saying what to fix.
struct FieldError: View {
    let message: String
    init(_ message: String) { self.message = message }

    var body: some View {
        Label(message, systemImage: "exclamationmark.circle.fill")
            .font(.plex(11.5, weight: .medium))
            .foregroundStyle(Color.danger)
            .fixedSize(horizontal: false, vertical: true)
            .transition(.opacity)
            .accessibilityLabel("Error: \(message)")
    }
}

/// The places the editor can point at when something stops a save.
enum EditorField: Hashable {
    case draft(DraftField)
    case sshFile, sshPassphrase
}

struct EditorIssue: Equatable {
    let field: EditorField
    let message: String
}

import SwiftUI

// MARK: - Login

struct LoginFormView: View {
    @EnvironmentObject var model: PhoneModel
    @Environment(\.dismiss) private var dismiss
    /// The login being changed; nil adds a new one.
    var editing: ItemSummary?
    /// After saving, with the item's name.
    var onSaved: (String) -> Void = { _ in }

    @State private var loaded = false
    @State private var draft = ItemDraft(new: .login)
    @State private var showPassword = false
    /// The generator's settings, shown once you've used it.
    @State private var generated = false
    @State private var length = 24
    @State private var symbols = true
    @State private var scanning = false
    @State private var scannedKey = false
    /// Saved recovery codes show only their count until you edit them.
    @State private var editingRecovery = false
    @State private var nickname = ""
    @State private var error: String?
    /// Set once Save is pressed with something to fix: each problem shows
    /// under its field from then on.
    @State private var showErrors = false
    /// Each press of Save with something to fix scrolls to the first one.
    @State private var tries = 0

    /// It has 2FA already, and keeps it. The secret isn't read back.
    private var keepsOTP: Bool { draft.otp.stored && !draft.otp.removed }
    private var hasRecovery: Bool { draft.recoveryCodes.stored && !draft.recoveryCodes.removed }

    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
            Form {
                Section {
                    LabeledField("Website") { label in
                        TextField(label, text: $draft.website, prompt: fieldHint("github.com"))
                            .keyboardType(.URL)
                    }
                    LabeledField("Username or email") { label in
                        TextField(label, text: $draft.username, prompt: fieldHint("you@example.com"))
                            .keyboardType(.emailAddress)
                    }
                }
                .listRowBackground(Color.surface)

                Section {
                    HStack {
                        LabeledField("Password") { label in
                            Group {
                                if showPassword {
                                    TextField(label, text: $draft.secret.text, prompt: fieldHint("Type or generate one"))
                                } else {
                                    SecureField(label, text: $draft.secret.text, prompt: fieldHint("Type or generate one"))
                                }
                            }
                            .font(.mono(16))
                        }
                        Button {
                            showPassword.toggle()
                        } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye")
                        }
                        .buttonStyle(.borderless)
                        .tint(.inkSecondary)
                        .accessibilityLabel(showPassword ? "Hide password" : "Show password")
                    }
                    Button(action: generate) {
                        Label(generated ? "Generate Another" : "Generate a Strong Password", systemImage: "wand.and.stars")
                            .foregroundStyle(Color.ink)
                    }
                    if generated {
                        Stepper("Length: \(length)", value: $length, in: 8...64)
                            .onChange(of: length) { generate() }
                        Toggle("Symbols", isOn: $symbols)
                            .onChange(of: symbols) { generate() }
                    }
                } footer: {
                    if let message = error(.secret) {
                        Text(message).foregroundStyle(Color.danger)
                    } else if generated {
                        Text("Letters and numbers\(symbols ? ", plus symbols like ! ? = ( ) ; : and -" : ""). If a site refuses it, try fewer characters or turn off symbols.")
                    }
                }
                .listRowBackground(Color.surface)
                .id(DraftField.secret)

                Section {
                    if keepsOTP {
                        LabeledContent("2FA", value: "On")
                        Button("Remove 2FA", role: .destructive) { draft.otp.remove() }
                    } else if scannedKey {
                        CheckLine(ok: true, text: "QR code scanned. Save to turn on 2FA.")
                        Button("Clear", role: .destructive) {
                            draft.otp.text = ""
                            scannedKey = false
                        }
                    } else {
                        Button {
                            scanning = true
                        } label: {
                            Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                                .foregroundStyle(Color.ink)
                        }
                        LabeledField("Setup key") { label in
                            SecureField(label, text: $draft.otp.text, prompt: fieldHint("Or paste it here"))
                        }
                    }
                } header: {
                    Text("Two-Factor Code")
                } footer: {
                    if !keepsOTP && !scannedKey {
                        Text("Optional. Turn on 2FA with an authenticator app on the site, then scan the QR code it shows. stash then shows the codes.")
                    }
                }
                .listRowBackground(Color.surface)

                Section {
                    if hasRecovery && !editingRecovery {
                        LabeledContent("Saved", value: ItemText.codeCount(draft.recoveryCodes.text))
                        Button("Edit Codes") { editingRecovery = true }
                            .foregroundStyle(Color.ink)
                        Button("Remove Codes", role: .destructive) {
                            draft.recoveryCodes.remove()
                            editingRecovery = true
                        }
                    } else {
                        TextField("Recovery codes", text: $draft.recoveryCodes.text, prompt: fieldHint("One code per line"), axis: .vertical)
                            .accessibilityLabel("Recovery codes")
                            .font(.mono(16))
                            .lineLimit(2...10)
                            .keyboardType(.asciiCapable)
                        // The system's button: no "Allow Paste" question.
                        PasteButton(payloadType: String.self) { pasted in
                            Task { @MainActor in addCodes(pasted) }
                        }
                        // Its label is always white, so dark in both modes.
                        .tint(Color(hex: 0x3A4250))
                    }
                } header: {
                    Text("Recovery Codes")
                } footer: {
                    if !hasRecovery || editingRecovery {
                        Text("Optional. The backup codes a site gives you when you turn on 2FA, for getting in without it.")
                    }
                }
                .listRowBackground(Color.surface)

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
            .onAppear(perform: fill)
            // Not in the form: it could be scrolled out of sight.
            .alert("Couldn't Save", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(error ?? "")
            }
            #if DEBUG
            .onAppear {
                // Simulator checks only (never in release builds).
                if SimHooks.generate { generate() }
                if SimHooks.scan != nil { scanning = true }
                if let code = SimHooks.scannedCode { scanned(code) }
            }
            #endif
            .fullScreenCover(isPresented: $scanning) {
                QRScannerView { code in
                    scanned(code)
                    scanning = false
                }
                .sheetGuarded()
            }
            .sensoryFeedback(.success, trigger: scannedKey) { _, new in new }
            .navigationTitle(editing == nil ? "New Login" : "Edit Login")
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

    /// "https://accounts.github.com/login" → "github.com".
    private var suggestedName: String {
        let name = model.itemName(.login, nickname: "", website: draft.website, editing: nil)
        return String(name.split(separator: "/").last ?? "")
    }

    /// The draft under the name it will be saved as.
    private var named: ItemDraft {
        var named = draft
        named.name = model.itemName(.login, nickname: nickname, website: draft.website, editing: editing)
        return named
    }

    private var issues: [DraftIssue] { named.issues }

    private func error(_ field: DraftField) -> String? {
        showErrors ? issues.first { $0.field == field }?.message : nil
    }

    private func fill() {
        guard let editing, !loaded else { return }
        loaded = true
        nickname = editing.title
        if let saved = model.draft(editing: editing) { draft = saved }
    }

    /// Keep a checked code. Its label can name the site and account, so fill
    /// those in if they're still empty, as suggestions you can change.
    private func scanned(_ code: String) {
        draft.otp.text = code
        scannedKey = true
        let label = ItemText.otpLabel(code)
        if nickname.isEmpty, let issuer = label.issuer { nickname = issuer }
        if draft.username.isEmpty, let account = label.account { draft.username = account }
    }

    /// Pasted codes go after any already there.
    private func addCodes(_ pasted: [String]) {
        let codes = ([draft.recoveryCodes.text] + pasted).flatMap(ItemText.codes(in:))
        draft.recoveryCodes.text = codes.joined(separator: "\n")
    }

    private func generate() {
        do {
            draft.secret.text = try VaultCore.generatePassword(length: length, symbols: symbols)
            showPassword = true
            generated = true
        } catch {
            self.error = error.localizedDescription
        }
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

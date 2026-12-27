// The master password prompt: an Approval for one request to a card, bank
// account, or SSH key, or to change a secret's key, where Touch ID isn't set up or can't be used. The
// call path in AppModel opens it and resends the request with what's typed.

import SwiftUI

/// The prompt's form, in a main-window sheet or inline in Quick Access.
struct PasswordPromptForm: View {
    @EnvironmentObject var model: AppModel
    let prompt: AppModel.PasswordPrompt
    @ViewState private var password = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label {
                Text(prompt.purpose)
                    .font(.plex(13.5, weight: .semibold))
                    .foregroundStyle(Color.ink)
                    // It says what's lost, so it's never cut short.
                    .fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: "lock")
                    .foregroundStyle(Color.inkSecondary)
            }
            Text("This needs your master password each time Touch ID can't be used.")
                .font(.plex(12))
                .foregroundStyle(Color.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
            FieldBox(icon: "lock", mono: false) {
                SecureField("", text: $password,
                            prompt: Text("Master password").font(.plex(13.5)).foregroundStyle(Color.inkTertiary))
                    .focused($focused)
                    .onSubmit(submit)
                    .onKeyPress(.escape) { cancel(); return .handled }
                    .accessibilityLabel("Master password")
            }
            if prompt.wrong {
                Label("Wrong password. Try again.", systemImage: "exclamationmark.circle")
                    .font(.plex(12.5))
                    .foregroundStyle(Color.danger)
            }
            HStack {
                Spacer()
                Button("Cancel", action: cancel)
                    .buttonStyle(SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("Continue", action: submit)
                    .buttonStyle(PrimaryButtonStyle())
                    .keyboardShortcut(.defaultAction)
                    .disabled(password.isEmpty)
            }
        }
        .onAppear { focused = true }
        // A wrong password: clear it for another go.
        .onChange(of: prompt.wrong) { password = ""; focused = true }
    }

    private func submit() {
        guard !password.isEmpty else { return }
        let typed = password
        // Kept for this one request only: nothing here holds on to it.
        password = ""
        model.answerPassword(typed)
    }

    private func cancel() {
        password = ""
        model.answerPassword(nil)
    }
}

extension View {
    /// Show the main window's password prompt as a sheet over this view,
    /// when this view is the one in front.
    func passwordPromptSheet(_ model: AppModel, inFront: Bool = true) -> some View {
        sheet(item: Binding(
            get: { inFront && model.passwordPrompt?.place == .window ? model.passwordPrompt : nil },
            // Only Cancel or Continue close it: both answer the prompt.
            set: { _ in })
        ) { prompt in
            PasswordPromptForm(prompt: prompt)
                .environmentObject(model)
                .padding(22)
                .frame(width: 400)
                .background(Color.surface)
        }
    }
}

/// A failure in the main window that nothing else shows.
struct ErrorBanner: View {
    let text: String
    let dismiss: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.circle.fill")
                .foregroundStyle(Color.danger)
            Text(text)
                .font(.plex(13, weight: .medium))
                .foregroundStyle(Color.ink)
                .fixedSize(horizontal: false, vertical: true)
            IconButton("xmark", help: "Dismiss") { dismiss() }
        }
        .padding(.leading, 14)
        .padding(.trailing, 6)
        .padding(.vertical, 6)
        .background(Color.surfaceRaised, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.danger.opacity(0.5)))
        .shadow(color: .black.opacity(0.18), radius: 14, y: 6)
        .frame(maxWidth: 560)
        .accessibilityElement(children: .combine)
    }
}

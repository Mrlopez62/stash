// Replacing a leaked key, step by step: the sheet, and what the inspector
// shows while the old key is kept. See docs/design/rotation.md.
//
// stash can't check that a key is revoked, so nothing here says a key is
// "rotated", or safe, before the user says the old one is revoked.

import AppKit
import SwiftUI

/// A new key being entered for a secret: what it starts from, and the
/// request that replaces the key.
struct KeyReplacement: Identifiable {
    /// A visible field that may belong to the key, as its ID does.
    struct Field: Identifiable {
        let label: String
        let current: String
        /// Empty keeps the current value.
        var text = ""
        var id: String { label }
    }

    let name: String
    /// What the secret's first field, its key, is called.
    let valueLabel: String
    let keyPage: URL?
    var value = ""
    var fields: [Field]
    /// The new key is saved: what's left is outside stash.
    var replaced = false
    var id: String { name }

    /// Nil if the item's key can't be replaced now: it isn't a secret, it's
    /// binary, or it still keeps its last old key.
    init?(_ detail: ItemDetail) {
        guard let rotation = detail.rotation, rotation.canReplace else { return nil }
        name = detail.name
        valueLabel = detail.fields.first?.label ?? "value"
        keyPage = rotation.keyPageURL
        fields = rotation.asks.map { Field(label: $0, current: detail.value($0) ?? "") }
    }

    var hasValue: Bool { !Self.trimmed(value).isEmpty }

    var request: EditRequest {
        let changed = fields.compactMap { field -> EditChange.NewValue? in
            let text = Self.trimmed(field.text)
            return text.isEmpty || text == field.current ? nil : .init(label: field.label, value: text)
        }
        return EditRequest(name: name, changes: [.rotate(value: Self.trimmed(value), fields: changed)])
    }

    /// Finds references to the secret under the folder it's run in.
    var searchCommand: String { "grep -rnF 'stash://\(name)' ." }

    /// Keys are often copied with a line break after them.
    private static func trimmed(_ text: String) -> String { text.trimmingCharacters(in: .whitespacesAndNewlines) }
}

/// Where a key was used, as far as the audit log knows.
struct KeyUses: Decodable, Equatable {
    struct Use: Decodable, Equatable {
        /// "2026-12-21", in UTC.
        var day: String
        var client: String
        /// The command, or the agent's tool.
        var what: String
        var cwd: String?
    }

    var uses: [Use]
    /// How many others there are.
    var more: Int
}

// MARK: - The sheet

struct ReplaceKeyView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @ViewState private var draft: KeyReplacement
    @ViewState private var uses: KeyUses?
    /// Only a few uses at first, so the new key's field stays in view.
    @ViewState private var showAllUses = false
    @ViewState private var showValue = false
    /// Set once Replace Key is pressed without a value.
    @ViewState private var showErrors = false

    init(_ draft: KeyReplacement) {
        _draft = ViewState(wrappedValue: draft)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                ItemIcon(kind: .secret, size: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text(draft.replaced ? "Now Revoke the Old Key" : "Replace Key")
                        .font(.plex(17, weight: .semibold))
                        .foregroundStyle(Color.ink)
                    Text(draft.name)
                        .font(.mono(12))
                        .foregroundStyle(Color.inkTertiary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
            }
            .padding(.horizontal, 24)
            .padding(.top, 22)
            .padding(.bottom, 16)

            ScrollView {
                VStack(spacing: 16) {
                    if draft.replaced {
                        afterwards
                    } else {
                        revokeFirst
                        whereUsed
                        newKey
                    }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 20)
            }

            VStack(spacing: 0) {
                Rectangle().fill(Color.line).frame(height: 1)
                HStack(spacing: 10) {
                    if let error = model.error { FieldError(error).lineLimit(3) }
                    Spacer()
                    if draft.replaced { finishButtons } else { replaceButtons }
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 14)
            }
            .background(Color.surface)
        }
        .frame(width: 540)
        .frame(minHeight: 420, idealHeight: 800, maxHeight: 820)
        .background(Color.canvas)
        .task {
            model.error = nil
            uses = await model.keyUses(draft.name)
        }
        // Once the new key is saved, there's nothing to lose by locking.
        .task(id: draft.replaced) { await model.keepUnlocked(for: draft.name, times: draft.replaced ? 0 : 30) }
    }

    // MARK: Steps

    private var revokeFirst: some View {
        Card(padding: 16, fill: true) {
            VStack(alignment: .leading, spacing: 10) {
                Label("If this key leaked, revoke it now", systemImage: "exclamationmark.triangle.fill")
                    .font(.plex(14, weight: .semibold))
                    .foregroundStyle(Color.danger)
                prose("Don't wait for the steps below. You revoke a key where you made it: stash can't do that for you.")
                HStack(spacing: 8) {
                    if let page = draft.keyPage {
                        Button("Open Key Page") { NSWorkspace.shared.open(page) }
                            .buttonStyle(SecondaryButtonStyle())
                    }
                    Button("Copy Old Key") { Task { await model.copySecret(draft.valueLabel, label: "old key") } }
                        .buttonStyle(SecondaryButtonStyle())
                        .help("To find it at the provider")
                }
                if let page = draft.keyPage {
                    KeyPageAddress(url: page)
                } else {
                    note("To open its page from here next time, edit the secret and add a field called “key page” with the web address.")
                }
            }
        }
    }

    private var whereUsed: some View {
        Card(padding: 16, fill: true) {
            VStack(alignment: .leading, spacing: 10) {
                heading("Where it was used")
                if let uses {
                    if uses.uses.isEmpty {
                        prose("The audit log has no uses of it.")
                    }
                    ForEach(Array(uses.uses.prefix(showAllUses ? uses.uses.count : 3).enumerated()), id: \.offset) { _, use in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(use.what)
                                .font(.mono(12))
                                .foregroundStyle(Color.ink)
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .textSelection(.enabled)
                            note([use.client, use.cwd.map { "in \($0)" }, longDay(use.day)].compactMap { $0 }.joined(separator: " · "))
                        }
                    }
                    if !showAllUses && uses.uses.count > 3 {
                        Button("Show \(uses.uses.count - 3) More") { showAllUses = true }
                            .buttonStyle(SecondaryButtonStyle())
                    } else if uses.more > 0 { note("And \(uses.more) more, in stash audit.") }
                }
                prose("Not every use is listed: stash doesn't log what you run yourself. To find references, run this in a project folder:")
                HStack {
                    Text(draft.searchCommand)
                        .font(.mono(12))
                        .foregroundStyle(Color.inkSecondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    IconButton("doc.on.doc", help: "Copy command") {
                        model.copyPlain(draft.searchCommand, label: "command")
                    }
                }
                .padding(.leading, 12)
                .padding(.trailing, 2)
                .padding(.vertical, 2)
                .background(Color.surfaceRaised, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.line))
            }
        }
    }

    private var newKey: some View {
        Card(padding: 16, fill: true) {
            VStack(alignment: .leading, spacing: 14) {
                heading("The new key")
                LabeledInput("New value", error: showErrors && !draft.hasValue ? "Paste the new key." : nil) {
                    FieldBox {
                        Group {
                            if showValue {
                                TextField("", text: $draft.value)
                            } else {
                                SecureField("", text: $draft.value)
                            }
                        }
                        .accessibilityLabel("New value")
                    } trailing: {
                        IconButton(showValue ? "eye.slash" : "eye", help: showValue ? "Hide" : "Show") { showValue.toggle() }
                    }
                }
                ForEach($draft.fields) { $field in
                    LabeledInput("New \(field.label)", hint: "Leave empty to keep \(field.current)") {
                        FieldBox {
                            TextField("", text: $field.text)
                                .accessibilityLabel("New \(field.label)")
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private var afterwards: some View {
        Card(padding: 16, fill: true) {
            VStack(alignment: .leading, spacing: 10) {
                heading("The new key is saved")
                prose("Your commands get it from their next run. Some things still have the old one:")
                bullet("Restart anything already running with it.")
                bullet("Run stash inject again for files it wrote.")
                bullet("Update copies outside stash, such as CI and hosting.")
            }
        }
        Card(padding: 16, fill: true) {
            VStack(alignment: .leading, spacing: 10) {
                heading("The old key may still work")
                prose("Revoke it where you made it, then come back and say so. Until then, stash keeps it and marks this secret. Once you do, stash deletes it in 3 days, and you can't put it back into use.")
                if let page = draft.keyPage {
                    Button("Open Key Page") { NSWorkspace.shared.open(page) }
                        .buttonStyle(SecondaryButtonStyle())
                    KeyPageAddress(url: page)
                }
            }
        }
    }

    // MARK: Buttons

    @ViewBuilder private var replaceButtons: some View {
        Button("Cancel") { dismiss() }
            .buttonStyle(SecondaryButtonStyle())
            .keyboardShortcut(.cancelAction)
        // Not disabled without a value: pressing it says what's missing.
        Button("Replace Key") {
            guard draft.hasValue else { showErrors = true; return }
            Task {
                guard await model.replaceKey(draft) else { return }
                draft.value = ""
                draft.replaced = true
            }
        }
        .buttonStyle(PrimaryButtonStyle())
        .keyboardShortcut(.defaultAction)
        .disabled(model.busy)
    }

    @ViewBuilder private var finishButtons: some View {
        Button("Not Yet") { dismiss() }
            .buttonStyle(SecondaryButtonStyle())
            .keyboardShortcut(.cancelAction)
        // Not the default button: Return here would confirm unread.
        Button("It's Revoked") {
            Task { if await model.confirmRevoked(draft.name) { dismiss() } }
        }
        .buttonStyle(PrimaryButtonStyle())
        .disabled(model.busy)
    }

    // MARK: Text

    private func heading(_ text: String) -> some View {
        Text(text).font(.plex(14, weight: .semibold)).foregroundStyle(Color.ink)
    }

    private func prose(_ text: String) -> some View {
        Text(text)
            .font(.plex(13))
            .foregroundStyle(Color.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.plex(11.5))
            .foregroundStyle(Color.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func bullet(_ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text("•").font(.plex(13)).foregroundStyle(Color.inkTertiary)
            prose(text)
        }
    }
}

/// A key page's whole address, never cut: someone else may have written the
/// item, so it's there to check before opening it.
struct KeyPageAddress: View {
    let url: URL

    var body: some View {
        Text(url.absoluteString)
            .font(.mono(11.5))
            .foregroundStyle(Color.inkTertiary)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
    }
}

// MARK: - In the inspector

/// The old key: a banner to finish an unfinished rotation, or the day a
/// revoked one is deleted.
struct OldKeyPanel: View {
    @EnvironmentObject var model: AppModel
    let detail: ItemDetail
    let rotation: RotationInfo
    @ViewState private var confirmRevoked = false
    @ViewState private var confirmUndo = false

    private var unfinished: Bool { rotation.state == .unfinished }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if unfinished {
                VStack(alignment: .leading, spacing: 4) {
                    Label("Old key not confirmed revoked", systemImage: "exclamationmark.triangle.fill")
                        .font(.plex(13, weight: .semibold))
                        .foregroundStyle(Color.danger)
                    if let day = rotation.replacedOn {
                        Text("Replaced \(longDay(day)).").modifier(Prose())
                    }
                    Text("It may still work. Until you finish, this secret can't be replaced again or deleted.").modifier(Prose())
                }
                VStack(spacing: 8) {
                    Button { confirmRevoked = true } label: { Text("It's Revoked").frame(maxWidth: .infinity) }
                    Button { confirmUndo = true } label: { Text("Put Old Key Back").frame(maxWidth: .infinity) }
                    if let page = rotation.keyPageURL {
                        Button { NSWorkspace.shared.open(page) } label: { Text("Open Key Page").frame(maxWidth: .infinity) }
                    }
                }
                .buttonStyle(SecondaryButtonStyle())
                .disabled(model.busy)
                if let page = rotation.keyPageURL { KeyPageAddress(url: page) }
            } else {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Old key").font(.plex(13, weight: .semibold)).foregroundStyle(Color.ink)
                    Text(rotation.deletedOn.map { "You said it's revoked. stash deletes it after \($0)." } ?? "You said it's revoked.")
                        .modifier(Prose())
                    if !rotation.canReplace {
                        Text("This secret's key can't be replaced again before then. If the new key leaks, revoke it, then change the value with Edit.")
                            .modifier(Prose())
                    }
                }
            }
            VStack(spacing: 0) {
                ForEach(detail.oldKeyFields) { field in
                    Rectangle().fill(Color.line).frame(height: 1)
                    FieldRow(field: field, title: ItemDetail.oldKeyTitle(field.label))
                        .padding(.horizontal, -14)
                }
            }
        }
        .padding(14)
        .padding(.bottom, -8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous)
            .strokeBorder(unfinished ? Color.danger.opacity(0.5) : Color.line))
        .confirmationDialog("Is the old key revoked where you made it?", isPresented: $confirmRevoked) {
            Button("It's Revoked") { Task { _ = await model.confirmRevoked(detail.name) } }
        } message: {
            Text("stash can't check. It deletes the old key in 3 days, and until then you can't put it back into use or replace this key again.")
        }
        .confirmationDialog("Put the old key back?", isPresented: $confirmUndo) {
            Button("Put Old Key Back") { Task { _ = await model.putOldKeyBack(detail.name) } }
        } message: {
            Text("This discards the new key, so revoke that one first if it works. If the old key leaked, it's still unsafe.")
        }
    }

    private struct Prose: ViewModifier {
        func body(content: Content) -> some View {
            content
                .font(.plex(12.5))
                .foregroundStyle(Color.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// "22 December 2026" for "2026-12-22", or the text as it is.
func longDay(_ day: String) -> String {
    var utc = Date.ISO8601FormatStyle(timeZone: .gmt)
    utc = utc.year().month().day()
    guard let date = try? utc.parse(day) else { return day }
    var style = Date.FormatStyle.dateTime.day().month(.wide).year()
    style.timeZone = .gmt
    return date.formatted(style)
}

import Foundation

/// One change to an item's fields, as the backend's `edit` message takes it.
/// Labels match ignoring case, spaces, `-`, and `_`.
enum EditChange: Equatable {
    /// Give a field a value, adding the field if it isn't there.
    case set(label: String, kind: FieldKind, value: String)
    /// Remove a field (one that's already gone is fine).
    case remove(label: String)
    /// Replace a secret's key, keeping the old one, along with any visible
    /// fields that belong to it.
    case rotate(value: String, fields: [NewValue])
    /// The user says the old key is revoked.
    case confirmRevoked
    /// Put the old key back, discarding the new one.
    case undoRotation

    struct NewValue: Equatable {
        var label: String
        var value: String
    }
    /// Clear a login's password history.
    case clearPasswordHistory

    var params: [String: Any] {
        switch self {
        case let .set(label, kind, value): ["op": "set", "label": label, "kind": kind.rawValue, "value": value]
        case let .remove(label): ["op": "remove", "label": label]
        case let .rotate(value, fields):
            ["op": "rotate", "value": value, "fields": fields.map { ["label": $0.label, "value": $0.value] }]
        case .confirmRevoked: ["op": "confirm_revoked"]
        case .undoRotation: ["op": "undo_rotation"]
        case .clearPasswordHistory: ["op": "clear_password_history"]
        }
    }
}

/// Changes to an existing item. Only what's listed changes, so a field
/// another app changed meanwhile is kept, and values never loaded stay put.
struct EditRequest: Equatable {
    var name: String
    /// The item's new name.
    var rename: String?
    /// New notes; nil keeps them.
    var notes: String?
    var changes: [EditChange]

    var isEmpty: Bool { rename == nil && notes == nil && changes.isEmpty }
    /// The item's name once this is saved.
    var newName: String { rename ?? name }

    /// The edit itself, as stash-core decodes it.
    var edit: [String: Any] {
        var edit: [String: Any] = ["changes": changes.map(\.params)]
        if let rename { edit["rename"] = rename }
        if let notes { edit["notes"] = notes }
        return edit
    }

    /// The backend's `edit` message.
    var params: [String: Any] { ["name": name, "edit": edit] }

    /// What an editor changed: `fields` is the form as it is now (a nil
    /// value keeps the stored one), `original` the item as it was loaded.
    /// Fields the form dropped are removed; ones it didn't change aren't
    /// sent. `loadedNotes` is nil if the notes were never loaded.
    init(original: ItemDetail, name: String, fields: [SaveField], loadedNotes: String?, notes: String) {
        self.name = original.name
        rename = name == original.name ? nil : name
        let notesBefore = loadedNotes ?? (original.hasNotes ? nil : "")
        self.notes = notesBefore.flatMap { $0 == notes ? nil : notes }
        changes = Self.changes(from: original.editableFields, to: fields)
    }

    init(name: String, rename: String? = nil, notes: String? = nil, changes: [EditChange]) {
        self.name = name
        self.rename = rename
        self.notes = notes
        self.changes = changes
    }

    /// Removals first, so a field re-added under a matching label isn't
    /// removed after being set.
    static func changes(from original: [FieldInfo], to fields: [SaveField]) -> [EditChange] {
        let kept = Set(fields.map { normalize($0.label) })
        var changes: [EditChange] = original
            .filter { !kept.contains(normalize($0.label)) }
            .map { .remove(label: $0.label) }
        for field in fields {
            guard let value = field.value else { continue }
            let stored = original.first { $0.label == field.label }
                ?? original.first { normalize($0.label) == normalize(field.label) }
            if let stored, stored.kind == field.kind, stored.value == value { continue }
            changes.append(.set(label: stored?.label ?? field.label, kind: field.kind, value: value))
        }
        return changes
    }

    /// How labels are compared: case, spaces, `-`, and `_` don't count.
    static func normalize(_ label: String) -> String {
        label.lowercased().filter { $0 != " " && $0 != "-" && $0 != "_" }
    }
}

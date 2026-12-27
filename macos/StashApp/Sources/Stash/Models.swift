import Foundation

enum ItemKind: String, Codable, CaseIterable, Identifiable {
    case login, secret, note, card, bank, ssh
    var id: String { rawValue }

    var title: String {
        switch self {
        case .login: "Login"
        case .secret: "Secret"
        case .note: "Secure Note"
        case .card: "Payment Card"
        case .bank: "Bank Account"
        case .ssh: "SSH Key"
        }
    }

    var isPayment: Bool { self == .card || self == .bank }

    var symbol: String {
        switch self {
        case .login: "person.badge.key"
        case .secret: "key.horizontal"
        case .note: "note.text"
        case .card: "creditcard"
        case .bank: "building.columns"
        case .ssh: "terminal"
        }
    }
}

enum FieldKind: String, Codable {
    case text, concealed, url, email, otp
    var isSensitive: Bool { self == .concealed || self == .otp }
}

struct VaultStatus: Decodable {
    var version: String
    var vaultPath: String
    var vaultExists: Bool
    var locked: Bool
    var touchIdAvailable: Bool
    var touchIdEnabled: Bool
    var needsUpgrade: Bool
    /// The shortest master password the core accepts, in characters.
    var minPasswordLength: Int
}

struct ItemSummary: Decodable, Identifiable, Hashable {
    var name: String
    var kind: ItemKind
    var username: String?
    var url: String?
    var hasOtp: Bool
    var updated: Int
    /// Cards and bank accounts: "Visa •••• 4242 · 08/27".
    var subtitle: String? = nil
    /// The day a secret's key was replaced ("2026-12-22"), while the old one
    /// isn't confirmed revoked.
    var unfinishedRotation: String? = nil
    var id: String { name }

    /// The line under the name in a list: the summary, or a login's username.
    var listLine: String? { subtitle ?? username }

    /// The last path segment, for display ("work/github" → "github").
    var title: String { name.split(separator: "/").last.map(String.init) ?? name }
    var folder: String? {
        let parts = name.split(separator: "/")
        return parts.count > 1 ? parts.dropLast().joined(separator: "/") : nil
    }
}

struct FieldInfo: Decodable, Identifiable, Hashable {
    var label: String
    var kind: FieldKind
    /// Present only for non-sensitive fields.
    var value: String?
    /// A hidden card or account number's last four digits.
    var last4: String? = nil
    var id: String { label }
}

/// What's needed to draw a card face: never the full number.
struct CardFace: Decodable, Hashable {
    var brand: String
    var last4: String
}

/// Where a secret's rotation is, and which of its fields that involves. The
/// core decides both.
struct RotationInfo: Decodable, Equatable {
    enum State: String, Decodable {
        /// It holds no old key.
        case none
        /// The old key may still work.
        case unfinished
        /// The user said the old key is revoked.
        case revoked
    }

    var state: State = .none
    /// "2026-12-22", in UTC.
    var replacedOn: String? = nil
    var deleteAt: Int? = nil
    var keyPage: String? = nil
    /// The visible fields to ask about when replacing the key.
    var asks: [String] = []
    /// The fields the rotation keeps, which can't be edited.
    var keeps: [String] = []

    /// Only ever an https address.
    var keyPageURL: URL? {
        keyPage.flatMap(URL.init(string:)).flatMap { $0.scheme?.lowercased() == "https" ? $0 : nil }
    }

    /// Whether the key can be replaced now. Not while the last old one is
    /// kept: that would push it out early.
    var canReplace: Bool {
        switch state {
        case .none: true
        case .unfinished: false
        case .revoked: deleteAt.map { TimeInterval($0) <= Date().timeIntervalSince1970 } ?? true
        }
    }

    /// The day a revoked old key is deleted, here.
    var deletedOn: String? {
        deleteAt.map {
            Date(timeIntervalSince1970: TimeInterval($0)).formatted(.dateTime.day().month(.wide).year())
        }
    }
}

struct ItemDetail: Decodable {
    var name: String
    var kind: ItemKind
    var subtitle: String?
    var card: CardFace?
    var fields: [FieldInfo]
    var hasNotes: Bool
    var binary: Bool
    /// For a secret whose key can be replaced.
    var rotation: RotationInfo? = nil
    var created: Int
    var updated: Int
    /// When each password in a login's history was replaced, newest first
    /// (0 when unknown).
    var passwordHistory: [Int] = []

    /// A shown field's value, by label.
    func value(_ label: String) -> String? { fields.first { $0.label == label }?.value }

    /// The fields to list: a card's color is shown by the card itself, and
    /// what a rotation keeps is shown with the old key.
    var listedFields: [FieldInfo] {
        kind == .card ? fields.filter { $0.label != CardFinish.fieldLabel } : editableFields
    }

    /// The fields an editor may change: not what a rotation keeps.
    var editableFields: [FieldInfo] {
        guard let kept = rotation?.keeps, !kept.isEmpty else { return fields }
        return fields.filter { !kept.contains($0.label) }
    }

    private static let oldSuffix = " before rotation"

    /// The old key's value and the visible fields replaced with it.
    var oldKeyFields: [FieldInfo] {
        fields.filter { rotation?.keeps.contains($0.label) == true && $0.label.hasSuffix(Self.oldSuffix) }
    }

    /// "Old value" for "value before rotation".
    static func oldKeyTitle(_ label: String) -> String {
        label.hasSuffix(oldSuffix) ? "Old \(label.dropLast(oldSuffix.count))" : label
    }
}

/// An otpauth:// link for an authenticator app. Shown only as a QR code.
struct OTPLink: Decodable {
    var uri: String
    var issuer: String
    var account: String
}

struct OTPCode: Decodable {
    var code: String
    var remaining: Int
    var period: Int
}

/// A field in the item editor's form. `value == nil` keeps the stored value,
/// so editing never requires loading secrets into the app.
struct SaveField: Equatable {
    var label: String
    var kind: FieldKind
    var value: String?
}

/// A new item. Changing one that exists is an `EditRequest`.
/// What the apps ask the core for a new item's name: its kind, and whatever
/// names it (a nickname, a 2FA issuer, "visa 4242") or its website. The core
/// slugs it, picks the folder, and numbers it if it's taken; an item being
/// edited keeps its name unless the text now says something else.
struct NameRequest {
    var kind: ItemKind
    var text = ""
    var website: String?
    var editing: String?

    var params: [String: Any] {
        var p: [String: Any] = ["kind": kind.rawValue, "text": text]
        if let website, !website.isEmpty { p["website"] = website }
        if let editing { p["editing"] = editing }
        return p
    }
}

struct SaveRequest {
    var name: String
    var kind: ItemKind
    var fields: [SaveField]
    var notes: String

    var params: [String: Any] {
        var p: [String: Any] = [
            "name": name,
            "kind": kind.rawValue,
            "fields": fields.map { f -> [String: Any] in
                ["label": f.label, "kind": f.kind.rawValue, "value": f.value ?? ""]
            },
        ]
        if !notes.isEmpty { p["notes"] = notes }
        return p
    }
}

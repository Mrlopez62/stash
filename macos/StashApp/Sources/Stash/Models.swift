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

struct ItemDetail: Decodable {
    var name: String
    var kind: ItemKind
    var subtitle: String?
    var card: CardFace?
    var fields: [FieldInfo]
    var hasNotes: Bool
    var binary: Bool
    var created: Int
    var updated: Int
    /// When each password in a login's history was replaced, newest first
    /// (0 when unknown).
    var passwordHistory: [Int] = []

    /// A shown field's value, by label.
    func value(_ label: String) -> String? { fields.first { $0.label == label }?.value }

    /// The fields to list: a card's color is shown by the card itself.
    var listedFields: [FieldInfo] {
        kind == .card ? fields.filter { $0.label != CardFinish.fieldLabel } : fields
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

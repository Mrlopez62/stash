import SwiftUI
import UIKit
import UniformTypeIdentifiers

extension UTType {
    /// A `.stashvault` file, from `stash export --phone`.
    static let stashVault = UTType(exportedAs: "io.github.mrlopez62.stash.vault", conformingTo: .data)
}

/// Everything the phone app knows. Its vault is either a copy of the one
/// `stash export --phone` wrote on the Mac, or one made here, kept in the
/// app's private storage with complete file protection.
@MainActor
final class PhoneModel: ObservableObject {
    enum Screen { case welcome, locked, unlocked }

    @Published var screen: Screen
    @Published var items: [PhoneItem] = []
    @Published var error: String?
    @Published var busy = false
    @Published var toast: String?
    /// A checked vault file is waiting to replace the current one (asks first).
    @Published var pendingImport = false
    @Published var faceIDEnrolled = FaceIDKeys.enrolled
    /// After a password unlock: ask whether to use Face ID from now on.
    @Published var askAboutFaceID = false
    /// Where the lock screen's mark is, for the unlock animation to carry on from.
    var lockMarkCenter: CGPoint?
    /// The unlock animation starts from there: a password was typed on that screen.
    var unlockFromLockMark = false
    /// The unlock animation is playing over the vault.
    @Published var unlocking = false
    /// This vault was made here, so it's the only copy and can be changed
    /// here. One from the Mac stays read-only: changes belong on the Mac.
    @Published var madeHere = UserDefaults.standard.bool(forKey: madeHereKey) {
        didSet { UserDefaults.standard.set(madeHere, forKey: Self.madeHereKey) }
    }

    private var core: VaultCore?
    /// Ask for Face ID without a tap: only when the app opens or you come
    /// back to it. After you lock it, it waits for "Unlock with Face ID".
    private var offerFaceID = true

    private nonisolated static let madeHereKey = "vaultMadeHere"
    nonisolated static var vaultURL: URL { URL.applicationSupportDirectory.appending(path: "vault.stashvault") }
    /// An incoming file, while it's checked and waits to be confirmed.
    nonisolated static var stagedURL: URL { URL.applicationSupportDirectory.appending(path: "incoming.stashvault") }
    /// A new vault, until it's complete.
    nonisolated static var newVaultURL: URL { URL.applicationSupportDirectory.appending(path: "new.stashvault") }
    /// Files dropped into stash from Finder or the Files app.
    nonisolated static var inbox: URL { URL.documentsDirectory }

    init() {
        screen = FileManager.default.fileExists(atPath: Self.vaultURL.path) ? .locked : .welcome
    }

    var cards: [PhoneItem] { items.filter { $0.kind == .card } }
    var banks: [PhoneItem] { items.filter { $0.kind == .bank } }
    var logins: [PhoneItem] { items.filter { $0.kind == .login } }

    // MARK: Getting the vault

    /// A file arrived (AirDrop, Files, Finder). It's copied aside and checked
    /// first, so nothing that isn't a vault can ever replace the one here.
    /// Replacing asks first; the first vault just goes in.
    func received(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: Self.vaultURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? fm.removeItem(at: Self.stagedURL)
            try fm.copyItem(at: url, to: Self.stagedURL)
            try Self.protect(Self.stagedURL)
            try VaultCore.check(path: Self.stagedURL)
            error = nil
            if screen == .welcome {
                installStaged()
            } else {
                pendingImport = true
                if !canAskToReplace { flash("Unlock stash to replace this vault with the new file.") }
            }
        } catch {
            try? fm.removeItem(at: Self.stagedURL)
            self.error = error.localizedDescription
        }
        // The app has its own copy now: don't leave another lying around, or
        // ask about this file again next time.
        // Only there: a file picked from anywhere else stays the user's.
        let path = url.resolvingSymlinksInPath().path
        let ours = [Self.inbox, URL.temporaryDirectory].map { $0.resolvingSymlinksInPath().path + "/" }
        if ours.contains(where: path.hasPrefix) {
            try? fm.removeItem(at: url)
        }
    }

    /// Look in the folder Finder and the Files app drop files into.
    func checkInbox() {
        let files = (try? FileManager.default.contentsOfDirectory(at: Self.inbox, includingPropertiesForKeys: nil)) ?? []
        if let file = files.first(where: { $0.pathExtension == "stashvault" }) {
            received(file)
        }
    }

    /// Make a vault on this iPhone, for someone skipping the Mac file. It's
    /// built aside and moved into place whole, so a crash can't leave a broken
    /// vault behind.
    func createVault(password: String) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        let fm = FileManager.default
        let new = Self.newVaultURL
        do {
            try fm.createDirectory(at: new.deletingLastPathComponent(), withIntermediateDirectories: true)
            Self.removeVaultFiles(at: new)
            // Argon2 takes a moment: keep the screen responsive.
            let keys = try await Task.detached(priority: .userInitiated) {
                let made = try VaultCore.create(path: new, password: password)
                defer { made.close() }
                guard let keys = made.copyKeys() else { throw VaultError(message: "something went wrong") }
                return keys
            }.value
            try Self.protect(new)
            try fm.moveItem(at: new, to: Self.vaultURL)
            madeHere = true
            // Any saved keys are from an older vault (they outlive the app).
            FaceIDKeys.forget()
            faceIDEnrolled = false
            unlockFromLockMark = false
            await open { try VaultCore.open(path: Self.vaultURL, keys: keys) }
            if screen == .unlocked {
                offerFaceIDSetup()
            } else {
                screen = .locked
            }
        } catch {
            Self.removeVaultFiles(at: new)
            self.error = error.localizedDescription
        }
    }

    /// A vault and any journal SQLite left beside it: a stale journal must
    /// never be applied to the next vault at this path.
    private nonisolated static func removeVaultFiles(at url: URL) {
        try? FileManager.default.removeItem(at: url)
        try? FileManager.default.removeItem(at: URL(filePath: url.path + "-journal"))
    }

    /// A vault made here is the only copy, so only someone who can open it
    /// gets to replace it. The file waits for them to unlock.
    var canAskToReplace: Bool { !madeHere || screen == .unlocked }

    /// Keep the vault in the checked copy, replacing any there.
    func installStaged() {
        pendingImport = false
        let fm = FileManager.default
        do {
            lock()
            try? fm.removeItem(at: URL(filePath: Self.vaultURL.path + "-journal"))
            if fm.fileExists(atPath: Self.vaultURL.path) {
                _ = try fm.replaceItemAt(Self.vaultURL, withItemAt: Self.stagedURL)
            } else {
                try fm.moveItem(at: Self.stagedURL, to: Self.vaultURL)
            }
            try Self.protect(Self.vaultURL)
            madeHere = false
            // New keys: Face ID has to be set up again for this vault.
            FaceIDKeys.forget()
            faceIDEnrolled = false
            screen = .locked
            error = nil
            flash("Vault added. Unlock it with its password.")
        } catch {
            self.error = "Couldn't add that file: \(error.localizedDescription)"
        }
    }

    func cancelImport() {
        pendingImport = false
        try? FileManager.default.removeItem(at: Self.stagedURL)
    }

    /// Readable only while the phone is unlocked, and left out of iCloud and
    /// computer backups, where only the vault's password would protect it.
    /// A new phone gets a new export instead.
    nonisolated static func protect(_ url: URL) throws {
        var url = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
        try (url as NSURL).setResourceValue(URLFileProtection.complete, forKey: .fileProtectionKey)
    }

    /// Remove the vault (and Face ID) from this iPhone.
    func removeVault() {
        lock()
        Self.removeVaultFiles(at: Self.vaultURL)
        FaceIDKeys.forget()
        faceIDEnrolled = false
        madeHere = false
        screen = .welcome
    }

    // MARK: Locking

    func unlock(password: String) async {
        guard !password.isEmpty else { return }
        unlockFromLockMark = true
        await open { try VaultCore.open(path: Self.vaultURL, password: password) }
        if screen == .unlocked { offerFaceIDSetup() }
    }

    /// Face ID opens every card and password here, so it's your choice: ask,
    /// once. Saying no sticks until you turn it on in Settings.
    private func offerFaceIDSetup() {
        askAboutFaceID = FaceIDKeys.available && !FaceIDKeys.enrolled && !FaceIDKeys.turnedOff
    }

    func answerFaceIDQuestion(useIt: Bool) {
        askAboutFaceID = false
        setFaceID(useIt)
    }

    func unlockWithFaceID() async {
        do {
            unlockFromLockMark = false
            let keys = try await FaceIDKeys.unlock(reason: "Unlock your vault")
            await open { try VaultCore.open(path: Self.vaultURL, keys: keys) }
            // They opened the vault: move them to post-quantum protection
            // if they're older (best effort; the old file keeps working).
            if core != nil, FaceIDKeys.needsUpgrade {
                try? FaceIDKeys.enroll(keys)
            }
        } catch is CancellationError {
        } catch {
            faceIDEnrolled = FaceIDKeys.enrolled
            self.error = error.localizedDescription
        }
    }

    private func open(_ make: @escaping @Sendable () throws -> VaultCore) async {
        busy = true
        defer { busy = false }
        do {
            // Argon2 takes a moment: keep the screen responsive.
            let opened = try await Task.detached(priority: .userInitiated) { try make() }.value
            // Left the app while that ran: stay locked.
            if UIApplication.shared.applicationState == .background {
                opened.close()
                return
            }
            core = opened
            items = try opened.list()
            unlocking = true
            screen = .unlocked
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    func lock() {
        offerFaceID = false
        core?.close()
        core = nil
        items = []
        unlocking = false
        askAboutFaceID = false
        if screen == .unlocked { screen = .locked }
    }

    /// Leaving the app locks it, and coming back offers Face ID.
    func wentToBackground() {
        lock()
        offerFaceID = true
    }

    /// Ask for Face ID now if it's due: at most once, so cancelling it (or
    /// tapping Lock) never brings the prompt straight back.
    func offerFaceIDIfDue() async {
        guard offerFaceID, screen == .locked, faceIDEnrolled,
              UIApplication.shared.applicationState == .active else { return }
        offerFaceID = false
        await unlockWithFaceID()
    }

    func setFaceID(_ on: Bool) {
        if on, let keys = core?.copyKeys() {
            do {
                try FaceIDKeys.enroll(keys)
                FaceIDKeys.turnedOff = false
            } catch {
                self.error = "Face ID couldn't be set up: \(error.localizedDescription)"
            }
        } else if !on {
            FaceIDKeys.forget()
            FaceIDKeys.turnedOff = true
        }
        faceIDEnrolled = FaceIDKeys.enrolled
    }

    // MARK: Items

    func detail(_ name: String) -> PhoneDetail? {
        do {
            return try core?.item(name)
        } catch {
            self.error = error.localizedDescription
            return nil
        }
    }

    func reveal(_ name: String, _ field: String) -> String? {
        do {
            return try core?.reveal(name, field: field)
        } catch {
            self.error = error.localizedDescription
            return nil
        }
    }

    /// Add a login, card, or bank account to a vault made here. The name comes
    /// from the nickname or `suggested`, made unique. Throws why it was refused.
    func addItem(fields: [String: String], folder: String, nickname: String, suggested: String) throws {
        guard madeHere, let core else { throw VaultError(message: "This vault can only be changed on your Mac.") }
        let name = unusedName(folder: folder, nickname: nickname, suggested: suggested)
        try core.addItem(name: name, fields: fields)
        items = try core.list()
        flash("Added \(name.split(separator: "/").last ?? "")")
    }

    private func unusedName(folder: String, nickname: String, suggested: String) -> String {
        let slug = ItemText.slug(nickname).isEmpty ? ItemText.slug(suggested) : ItemText.slug(nickname)
        let base = "\(folder)/\(slug)"
        var name = base
        var n = 2
        while items.contains(where: { $0.name == name }) {
            name = "\(base)-\(n)"
            n += 1
        }
        return name
    }

    /// Every value of an item, to fill in its edit form. Not its 2FA secret,
    /// which stays put unless replaced.
    func editableValues(_ name: String) -> [String: String] {
        guard madeHere, let core, let detail = try? core.item(name) else { return [:] }
        var values: [String: String] = [:]
        for field in detail.fields {
            values[field.label] = field.value ?? (try? core.reveal(name, field: field.label))
        }
        return values
    }

    /// Save changes to an item in a vault made here, and return its name,
    /// which changes if the nickname did. `form` uses the add form's keys
    /// ("username", "billing_zip", …): a key left out keeps that value, an
    /// empty one removes it. Only what changed is sent, in one edit, so a
    /// rename never leaves two copies.
    func updateItem(_ item: PhoneItem, fields form: [String: String], folder: String, nickname: String) throws -> String {
        guard madeHere, let core else { throw VaultError(message: "This vault can only be changed on your Mac.") }
        let stored = try core.item(item.name)
        // Hidden values too, so an unchanged one isn't sent again.
        let original = stored.fields.map { f in
            FieldInfo(label: f.label, kind: f.kind,
                      value: f.value ?? (f.kind == .otp ? nil : try? core.reveal(item.name, field: f.label)))
        }
        let slug = ItemText.slug(nickname)
        let name = slug.isEmpty || slug == ItemText.slug(item.title)
            ? item.name : unusedName(folder: folder, nickname: nickname, suggested: slug)
        let request = EditRequest(name: item.name, rename: name == item.name ? nil : name,
                                  changes: EditRequest.changes(from: original, to: Self.formFields(form, stored: original)))
        defer { if let listed = try? core.list() { items = listed } }
        if !request.isEmpty { try core.edit(request) }
        flash("Saved \(name.split(separator: "/").last ?? "")")
        return name
    }

    /// The fields an add/edit form's values stand for. Stored fields the form
    /// doesn't cover are kept as they are.
    static func formFields(_ form: [String: String], stored: [FieldInfo]) -> [SaveField] {
        // Saved ones keep their labels.
        let otpLabel = stored.first { $0.kind == .otp }?.label ?? "one-time password"
        let recoveryLabel = stored.first { ItemText.isRecoveryCodes($0.label) && $0.kind != .otp }?.label
            ?? ItemText.recoveryCodes
        let keys: [String: (label: String, kind: FieldKind)] = [
            "username": ("username", (form["username"] ?? "").contains("@") ? .email : .text),
            "password": ("password", .concealed),
            "website": ("website", .url),
            "otp": (otpLabel, .otp),
            "recovery_codes": (recoveryLabel, .concealed),
            "cardholder": ("cardholder", .text),
            "number": ("number", .concealed),
            "expiry": ("expiry", .text),
            "cvv": ("cvv", .concealed),
            "pin": ("pin", .concealed),
            "billing_zip": ("billing zip", .text),
            "card_color": (CardFinish.fieldLabel, .text),
            "bank": ("bank", .text),
            "holder": ("account holder", .text),
            "account_type": ("account type", .text),
            "routing": ("routing number", .text),
            "account_number": ("account number", .concealed),
            "iban": ("iban", .concealed),
            "swift": ("swift", .text),
        ]
        var fields: [SaveField] = []
        var covered = Set<String>()
        for (key, value) in form.sorted(by: { $0.key < $1.key }) {
            guard let (label, kind) = keys[key] else { continue }
            covered.insert(EditRequest.normalize(label))
            // Spaces can be part of a password.
            let value = kind == .concealed && key != "recovery_codes" ? value : value.trimmingCharacters(in: .whitespacesAndNewlines)
            if !value.isEmpty { fields.append(.init(label: label, kind: kind, value: value)) }
        }
        for field in stored where !covered.contains(EditRequest.normalize(field.label)) {
            fields.append(.init(label: field.label, kind: field.kind, value: nil))
        }
        return fields
    }

    /// A card's color only changes how it looks, so any vault allows it.
    func setCardColor(_ name: String, _ finish: CardFinish?) {
        let change: EditChange = if let finish {
            .set(label: CardFinish.fieldLabel, kind: .text, value: finish.rawValue)
        } else {
            .remove(label: CardFinish.fieldLabel)
        }
        do {
            try core?.edit(EditRequest(name: name, changes: [change]))
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// A login's current 2FA code.
    func otp(_ name: String) -> PhoneOTP? { try? core?.otp(name) }

    /// Delete an item from a vault made here.
    func removeItem(_ name: String) -> Bool {
        guard madeHere, let core else { return false }
        do {
            try core.remove(name)
            items = try core.list()
            return true
        } catch {
            self.error = error.localizedDescription
            return false
        }
    }

    /// Copy a value: kept on this iPhone (no Universal Clipboard) and
    /// cleared after a minute.
    func copy(_ value: String, label: String) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
        flash("Copied \(label) · clears in 60s")
    }

    func flash(_ message: String) {
        withAnimation { toast = message }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(2.2))
            if toast == message { withAnimation { toast = nil } }
        }
    }
}

import AppKit
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    enum Screen { case starting, createVault, locked, unlocked, failed(String) }

    @Published var screen: Screen = .starting
    @Published var status: VaultStatus?
    @Published var items: [ItemSummary] = []
    @Published var selection: ItemSummary.ID?
    @Published var detail: ItemDetail?
    @Published var search = ""
    @Published var error: String?
    @Published var busy = false
    /// A value briefly shown after "Copy", for the toast.
    @Published var toast: String?
    /// The open editor sheet, if any.
    @Published var editor: EditorTarget?
    /// The export file being imported, while its sheet is open.
    @Published var importFile: ImportFile?
    /// The lock screen asks for Touch ID by itself only once, when the app
    /// opens. After you lock (or it locks when idle), it waits for "Unlock
    /// with Touch ID": asking again right away would make locking pointless.
    var offerTouchIDOnShow = true

    let backend: VaultBackend?

    init(backend: VaultBackend?) {
        self.backend = backend
    }

    enum Filter: Hashable {
        case all
        case kind(ItemKind)
        case folder(String)

        var title: String {
            switch self {
            case .all: "All Items"
            case .kind(let k): k == .note ? "Secure Notes" : "\(k.title)s"
            case .folder(let f): f
            }
        }
    }

    enum Sort { case name, updated }

    @Published var filter: Filter = .all
    @Published var sort: Sort = .name

    func matches(_ item: ItemSummary, _ filter: Filter) -> Bool {
        switch filter {
        case .all: true
        case .kind(let k): item.kind == k
        case .folder(let f): item.folder?.split(separator: "/").first.map(String.init) == f
        }
    }

    /// What "New Item" preselects: the kind of category you're viewing.
    var suggestedKind: ItemKind {
        if case .kind(let k) = filter { k } else { .login }
    }

    func count(_ filter: Filter) -> Int { items.filter { matches($0, filter) }.count }

    /// Top-level folders, from names like `work/github`.
    var folders: [String] {
        Array(Set(items.compactMap { $0.folder?.split(separator: "/").first.map(String.init) })).sorted()
    }

    var filtered: [ItemSummary] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        let shown = items.filter { matches($0, filter) }.filter {
            q.isEmpty
                || $0.name.lowercased().contains(q)
                || ($0.username?.lowercased().contains(q) ?? false)
                || ($0.url?.lowercased().contains(q) ?? false)
        }
        switch sort {
        // By the name shown in the table (the last segment), then by folder.
        case .name: return shown.sorted {
            let order = $0.title.localizedCaseInsensitiveCompare($1.title)
            return order == .orderedSame
                ? ($0.folder ?? "").localizedCaseInsensitiveCompare($1.folder ?? "") == .orderedAscending
                : order == .orderedAscending
        }
        case .updated: return shown.sorted { $0.updated > $1.updated }
        }
    }

    /// In this filter's scope, before searching: for "3 of 12 items".
    var scopeCount: Int { count(filter) }

    // MARK: - Lifecycle

    func start() async {
        guard let backend else {
            screen = .failed("Couldn't start the stash backend. Is the stash command-line tool installed?")
            return
        }
        do {
            let s = try await backend.status()
            status = s
            if !s.vaultExists {
                screen = .createVault
            } else if s.locked {
                screen = .locked
            } else {
                await didUnlock()
            }
        } catch {
            screen = .failed(error.localizedDescription)
        }
    }

    private func run(_ work: () async throws -> Void) async {
        busy = true
        defer { busy = false }
        do {
            error = nil
            try await work()
        } catch let e as BackendError where e.isLocked {
            becameLocked()
        } catch let e as BackendError where e.isCancelled {
            // The user dismissed Touch ID: not an error worth shouting about.
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func becameLocked() {
        items = []
        detail = nil
        selection = nil
        screen = .locked
    }

    private func didUnlock() async {
        status = try? await backend?.status()
        screen = .unlocked
        await reload()
    }

    func createVault(password: String) async {
        await run {
            try await backend?.createVault(password: password)
            await didUnlock()
        }
    }

    func unlock(password: String) async {
        await run {
            try await backend?.unlock(password: password)
            await didUnlock()
        }
    }

    func unlockWithTouchID() async {
        await run {
            try await backend?.unlockWithTouchID()
            await didUnlock()
        }
    }

    func lock() async {
        await run {
            try await backend?.lock()
            becameLocked()
        }
    }

    // MARK: - Items

    func reload() async {
        await run {
            items = try await backend?.list() ?? []
            if let selection, items.contains(where: { $0.id == selection }) {
                await select(selection)
            } else {
                detail = nil
            }
        }
    }

    func select(_ name: String?) async {
        selection = name
        guard let name else {
            detail = nil
            return
        }
        await run { detail = try await backend?.item(name) }
    }

    func reveal(_ field: String) async -> String? {
        guard let name = detail?.name else { return nil }
        var value: String?
        await run { value = try await backend?.reveal(name, field: field) }
        return value
    }

    func otp() async -> OTPCode? {
        guard let name = detail?.name else { return nil }
        var code: OTPCode?
        await run { code = try await backend?.otp(name) }
        return code
    }

    func otpLink() async -> OTPLink? {
        guard let name = detail?.name else { return nil }
        var link: OTPLink?
        await run { link = try await backend?.otpLink(name) }
        return link
    }

    func copySecret(_ field: String, label: String) async {
        guard let value = await reveal(field) else { return }
        Clipboard.copySecret(value)
        flash("Copied \(label) · clears in \(Int(Clipboard.clearAfter))s")
    }

    func copyOTP() async {
        guard let code = await otp() else { return }
        Clipboard.copySecret(code.code)
        flash("Copied 2FA code")
    }

    /// One of a login's recovery codes, already revealed.
    func copyRecoveryCode(_ code: String) {
        Clipboard.copySecret(code)
        flash("Copied recovery code · clears in \(Int(Clipboard.clearAfter))s")
    }

    func copyPlain(_ value: String, label: String) {
        Clipboard.copy(value)
        flash("Copied \(label)")
    }

    func flash(_ message: String) {
        toast = message
        Task {
            try? await Task.sleep(for: .seconds(2))
            if toast == message { toast = nil }
        }
    }

    func save(_ request: SaveRequest) async -> Bool {
        var ok = false
        await run {
            try await backend?.save(request)
            ok = true
            await reload()
            showCreated(request.name)
            await select(request.name)
        }
        return ok
    }

    func edit(_ request: EditRequest) async -> Bool {
        if request.isEmpty { return true }
        var ok = false
        await run {
            try await backend?.edit(request)
            ok = true
            await reload()
            await select(request.newName)
        }
        return ok
    }

    func delete(_ name: String) async {
        await run {
            try await backend?.delete(name)
            selection = nil
            detail = nil
            await reload()
        }
    }

    /// Make or import an SSH key, then show it. Returns false on failure;
    /// `needsPassphrase` is set when an imported file needs one.
    func addSSHKey(name: String, make: (VaultBackend) async throws -> SSHKeyInfo) async -> (ok: Bool, needsPassphrase: Bool) {
        var ok = false
        var needsPassphrase = false
        await run {
            guard let backend else { return }
            do {
                _ = try await make(backend)
            } catch let e as BackendError where e.needsPassphrase {
                needsPassphrase = true
                throw e
            }
            ok = true
            await reload()
            showCreated(name)
            await select(name)
        }
        return (ok, needsPassphrase)
    }

    /// After creating an item, make sure the list shows it. If the view
    /// you're on wouldn't (another category, a folder it isn't in, or a
    /// search it doesn't match), go to the item's category and clear the
    /// search, and say where it went. Edits never move you: an item keeps
    /// its kind.
    func showCreated(_ name: String) {
        guard let item = items.first(where: { $0.name == name }) else { return }
        var movedTo: String?
        if !matches(item, filter) {
            filter = .kind(item.kind)
            movedTo = filter.title
        }
        if !search.isEmpty && !filtered.contains(where: { $0.name == name }) {
            search = ""
        }
        if let movedTo { flash("Saved to \(movedTo)") }
    }

    /// Import the chosen entries of an export file, then show the vault
    /// with them. `nil` on failure (`error` says why) or a cancelled
    /// Touch ID prompt.
    func importItems(path: String, entries: [ImportPreview.Entry]) async -> ImportResult? {
        var result: ImportResult?
        await run {
            result = try await backend?.importItems(
                path: path, indices: entries.map(\.index), names: entries.map(\.name))
            await reload()
            // A category, folder, or search could hide what came in: show
            // everything instead.
            if let result, !result.added.isEmpty, filter != .all || !search.isEmpty {
                filter = .all
                search = ""
            }
        }
        return result
    }

    func generate(length: Int, symbols: Bool) async -> String? {
        var pw: String?
        await run { pw = try await backend?.generate(length: length, symbols: symbols) }
        return pw
    }
}

/// Sample data for snapshots and SwiftUI previews. Nothing here is real.
final class MockBackend: VaultBackend {
    var locked: Bool
    var items: [ItemSummary] = {
        let now = Int(Date().timeIntervalSince1970)
        return [
            .init(name: "github", kind: .login, username: "octocat", url: "https://github.com", hasOtp: true, updated: now - 7_200),
            .init(name: "openai/api-key", kind: .secret, username: nil, url: nil, hasOtp: false, updated: now - 86_400),
            .init(name: "stripe/secret-key", kind: .secret, username: nil, url: nil, hasOtp: false, updated: now - 3 * 86_400),
            .init(name: "stripe/dashboard", kind: .login, username: "billing@acme.dev", url: "https://dashboard.stripe.com", hasOtp: true, updated: now - 5 * 86_400),
            .init(name: "work/aws-console", kind: .login, username: "s.aran@acme.dev", url: "https://console.aws.amazon.com", hasOtp: true, updated: now - 9 * 86_400),
            .init(name: "work/vercel", kind: .login, username: "samus", url: "https://vercel.com", hasOtp: false, updated: now - 12 * 86_400),
            .init(name: "work/database-url", kind: .secret, username: nil, url: nil, hasOtp: false, updated: now - 20 * 86_400),
            .init(name: "cloudflare/api-token", kind: .secret, username: nil, url: nil, hasOtp: false, updated: now - 26 * 86_400),
            .init(name: "linear", kind: .login, username: "samus@acme.dev", url: "https://linear.app", hasOtp: false, updated: now - 40 * 86_400),
            .init(name: "notes/home-wifi", kind: .note, username: nil, url: nil, hasOtp: false, updated: now - 60 * 86_400),
            .init(name: "cards/visa", kind: .card, username: nil, url: nil, hasOtp: false, updated: now - 4 * 86_400,
                  subtitle: "Visa •••• 4242 · 08/27"),
            .init(name: "cards/amex-business", kind: .card, username: nil, url: nil, hasOtp: false, updated: now - 30 * 86_400,
                  subtitle: "American Express •••• 0005 · 11/28"),
            .init(name: "ssh/github", kind: .ssh, username: nil, url: nil, hasOtp: false, updated: now - 2 * 86_400,
                  subtitle: "Ed25519 · SHA256:2OdYwq/ygWHl…"),
            .init(name: "banks/chase-checking", kind: .bank, username: nil, url: nil, hasOtp: false, updated: now - 14 * 86_400,
                  subtitle: "Chase · Checking •••• 6789"),
            .init(name: "notes/recovery-codes", kind: .note, username: nil, url: nil, hasOtp: false, updated: now - 90 * 86_400),
        ]
    }()

    /// Snapshots of the lock screen stay locked (Touch ID "cancelled").
    let stayLocked: Bool

    init(locked: Bool) {
        self.locked = locked
        stayLocked = locked
    }

    func status() async throws -> VaultStatus {
        .init(version: "0.7.0", vaultPath: "~/.stash/vault.db", vaultExists: true, locked: locked,
              touchIdAvailable: true, touchIdEnabled: true, needsUpgrade: false)
    }
    func createVault(password: String) async throws {}
    func unlock(password: String) async throws { locked = false }
    func unlockWithTouchID() async throws {
        if stayLocked { throw BackendError(code: -32004, message: "cancelled") }
        locked = false
    }
    func lock() async throws { locked = true }
    func list() async throws -> [ItemSummary] { items }
    func item(_ name: String) async throws -> ItemDetail {
        let summary = items.first { $0.name == name }!
        var fields: [FieldInfo] = []
        switch summary.kind {
        case .login:
            fields = [
                .init(label: "username", kind: .text, value: summary.username),
                .init(label: "password", kind: .concealed, value: nil),
                .init(label: "website", kind: .url, value: summary.url),
            ]
            if summary.hasOtp {
                fields.append(.init(label: "one-time password", kind: .otp, value: nil))
                fields.append(.init(label: ItemText.recoveryCodes, kind: .concealed, value: nil))
            }
        case .secret:
            fields = [.init(label: "value", kind: .concealed, value: nil)]
        case .note:
            fields = []
        case .card:
            fields = [
                .init(label: "cardholder", kind: .text, value: "Samus Aran"),
                .init(label: "number", kind: .concealed, value: nil),
                .init(label: "expiry", kind: .text, value: "08/27"),
                .init(label: "cvv", kind: .concealed, value: nil),
                .init(label: "billing zip", kind: .text, value: "12345"),
            ]
        case .ssh:
            fields = [
                .init(label: "private key", kind: .concealed, value: nil),
                .init(label: "public key", kind: .text,
                      value: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO60iQ4pgY5/xWYrWhdrOrpEvKYcKJnSet59LRMQ1vFq samus@mac"),
                .init(label: "fingerprint", kind: .text, value: "SHA256:2OdYwq/ygWHlId1JmNr04FYAgHKLr7ntZGcoJfk2lDY"),
            ]
        case .bank:
            fields = [
                .init(label: "bank", kind: .text, value: "Chase"),
                .init(label: "account holder", kind: .text, value: "Samus Aran"),
                .init(label: "account type", kind: .text, value: "checking"),
                .init(label: "routing number", kind: .text, value: "021000021"),
                .init(label: "account number", kind: .concealed, value: nil),
            ]
        }
        let card: CardFace? = switch name {
        case "cards/amex-business": CardFace(brand: "American Express", last4: "0005")
        case _ where summary.kind == .card: CardFace(brand: "Visa", last4: "4242")
        default: nil
        }
        let last4: [String: String]? = switch summary.kind {
        case .card: ["number": card?.last4 ?? ""]
        case .bank: ["account number": "6789"]
        default: nil
        }
        return .init(name: name, kind: summary.kind, subtitle: summary.subtitle, card: card, last4: last4, fields: fields,
                     hasNotes: summary.kind == .login || summary.kind == .note, binary: false,
                     created: summary.updated, updated: summary.updated)
    }
    func reveal(_ name: String, field: String) async throws -> String {
        if ItemText.isRecoveryCodes(field) { return "4f9c2-81bd7\na03e6-5c1f8\n77d2b-e940a" }
        return field == "cvv" ? (name.contains("amex") ? "4321" : "123") : "correct-horse-battery"
    }
    func otp(_ name: String) async throws -> OTPCode { .init(code: "482913", remaining: 18, period: 30) }
    func otpLink(_ name: String) async throws -> OTPLink {
        .init(uri: "otpauth://totp/\(name):octocat?secret=JBSWY3DPEHPK3PXP&issuer=\(name)", issuer: name, account: "octocat")
    }
    func save(_ request: SaveRequest) async throws {
        // Enough for the app's flows to work on sample data.
        let value = { (label: String) in request.fields.first { $0.label == label }?.value ?? nil }
        let summary = ItemSummary(name: request.name, kind: request.kind, username: value("username"),
                                  url: value("website"), hasOtp: false, updated: Int(Date().timeIntervalSince1970))
        items.removeAll { $0.name == request.name }
        items.append(summary)
    }
    func edit(_ request: EditRequest) async throws {
        guard let i = items.firstIndex(where: { $0.name == request.name }) else {
            throw BackendError(code: -32002, message: "\(request.name) isn't in the vault")
        }
        for change in request.changes {
            switch change {
            case let .set("username", _, value): items[i].username = value
            case let .set("website", _, value): items[i].url = value
            case .remove("username"): items[i].username = nil
            case .remove("website"): items[i].url = nil
            default: break
            }
        }
        items[i].name = request.newName
        items[i].updated = Int(Date().timeIntervalSince1970)
    }
    func delete(_ name: String) async throws {}
    func generate(length: Int, symbols: Bool) async throws -> String { "q7#Vd!xP2m@Kz9&Lw4$Rt8" }
    func enableTouchID(password: String) async throws {}
    func sshGenerate(name: String, comment: String?) async throws -> SSHKeyInfo {
        if !items.contains(where: { $0.name == name }) {
            items.append(.init(name: name, kind: .ssh, username: nil, url: nil, hasOtp: false,
                               updated: Int(Date().timeIntervalSince1970)))
        }
        return .init(publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO60iQ4pgY5/xWYrWhdrOrpEvKYcKJnSet59LRMQ1vFq \(comment ?? name)",
              fingerprint: "SHA256:2OdYwq/ygWHlId1JmNr04FYAgHKLr7ntZGcoJfk2lDY")
    }
    func importPreview(path: String) async throws -> ImportPreview {
        .init(format: "Chrome, Brave, Edge, or Arc", entries: [
            .init(index: 0, title: "GitHub", name: "github", kind: .login, username: "octocat",
                  website: "https://github.com/login", subtitle: nil, warnings: []),
            .init(index: 1, title: "Netflix", name: "netflix.com", kind: .login, username: "samus@acme.dev",
                  website: "https://www.netflix.com", subtitle: nil, warnings: []),
            .init(index: 2, title: "Chase Sapphire", name: "cards/chase-sapphire", kind: .card, username: nil,
                  website: nil, subtitle: "Visa •••• 4242 · 08/27", warnings: []),
            .init(index: 3, title: "Router", name: "router", kind: .login, username: "admin",
                  website: "http://192.168.1.1", subtitle: nil,
                  warnings: ["its 2FA secret was left out (not a valid 2FA (TOTP) secret)"]),
            .init(index: 4, title: "Wi-Fi", name: "notes/wi-fi", kind: .note, username: nil,
                  website: nil, subtitle: nil, warnings: []),
        ], skipped: [.init(title: "Old card", why: "that card number doesn't pass its checksum (a typo?)")])
    }
    func importItems(path: String, indices: [Int], names: [String]) async throws -> ImportResult {
        let preview = try await importPreview(path: path)
        let chosen = preview.entries.filter { indices.contains($0.index) }
        for e in chosen where !items.contains(where: { $0.name == e.name }) {
            items.append(.init(name: e.name, kind: e.kind, username: e.username, url: e.website,
                               hasOtp: false, updated: Int(Date().timeIntervalSince1970), subtitle: e.subtitle))
        }
        return .init(added: chosen.map(\.kind), same: 0, renamed: [], failed: [])
    }
    func sshImport(name: String, key: String, passphrase: String?) async throws -> SSHKeyInfo {
        try await sshGenerate(name: name, comment: nil)
    }
}

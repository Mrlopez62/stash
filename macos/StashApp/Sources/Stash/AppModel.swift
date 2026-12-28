import AppKit
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    enum Screen: Equatable { case starting, createVault, locked, unlocked, failed(String) }

    @Published var screen: Screen = .starting
    @Published var status: VaultStatus?
    @Published var items: [ItemSummary] = []
    @Published var selection: ItemSummary.ID?
    @Published var detail: ItemDetail?
    @Published var search = ""
    @Published var busy = false
    /// A value briefly shown after "Copy", for the toast.
    @Published var toast: String?
    /// The open editor sheet, if any.
    @Published var editor: EditorTarget?
    /// The secret whose key is being replaced, while its sheet is open.
    @Published var replacing: KeyReplacement?
    /// The export file being imported, while its sheet is open.
    @Published var importFile: ImportFile?
    /// The lock screen asks for Touch ID by itself only once, when the app
    /// opens. After you lock (or it locks when idle), it waits for "Unlock
    /// with Touch ID": asking again right away would make locking pointless.
    var offerTouchIDOnShow = true

    /// Only the call path below talks to it.
    private let backend: VaultBackend?
    private let lookup: BreachLookup
    /// Where the app's own choices are kept; nil (tests, sample data) keeps
    /// them only while it runs.
    private let settings: UserDefaults?
    private static let breachCheckKey = "breachCheck"

    init(backend: VaultBackend?, lookup: BreachLookup = PwnedPasswords(), settings: UserDefaults? = nil) {
        self.backend = backend
        self.lookup = lookup
        self.settings = settings
        breachCheck = settings?.bool(forKey: Self.breachCheckKey) ?? false
    }

    /// Logins whose passwords should change, worst first.
    @Published private(set) var findings: [PasswordFinding] = []
    /// Whether `findings` is the answer to a check, not just empty.
    @Published private(set) var findingsChecked = false
    @Published private(set) var breachStatus: BreachStatus = .idle
    /// Look passwords up in known breaches. Off until the user turns it on:
    /// it's the only thing that makes stash contact a service.
    @Published var breachCheck: Bool {
        didSet {
            guard breachCheck != oldValue else { return }
            settings?.set(breachCheck, forKey: Self.breachCheckKey)
            breachStatus = .idle
            // Otherwise unlocking does it. Settings opens on any screen,
            // even before there's a vault.
            guard screen == .unlocked else { return }
            Task { await refreshFindings() }
        }
    }

    enum Filter: Hashable {
        case all
        case passwordCheck
        case kind(ItemKind)
        case folder(String)

        var title: String {
            switch self {
            case .all: "All Items"
            case .passwordCheck: "Password Check"
            case .kind(let k): k == .note ? "Secure Notes" : "\(k.title)s"
            case .folder(let f): f
            }
        }

        /// The title inside a sentence: "payment cards", "SSH keys".
        var phrase: String { self == .kind(.ssh) ? "SSH keys" : title.lowercased() }
    }

    enum Sort { case name, updated }

    @Published var filter: Filter = .all
    @Published var sort: Sort = .name

    func matches(_ item: ItemSummary, _ filter: Filter) -> Bool {
        switch filter {
        case .all: true
        case .passwordCheck: findings.contains { $0.name == item.name && !$0.dismissed }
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

    /// The item the arrow keys move to: the next one down or up the list as
    /// it's shown, stopping at the ends. With nothing selected (or the
    /// selection filtered out), down starts at the top and up at the bottom.
    func neighbor(_ step: Int) -> String? {
        let shown = filtered
        guard let at = shown.firstIndex(where: { $0.id == selection }) else {
            return (step > 0 ? shown.first : shown.last)?.id
        }
        return shown[min(max(at + step, 0), shown.count - 1)].id
    }

    /// What the list says when it has nothing to show.
    var emptyMessage: String {
        let q = search.trimmingCharacters(in: .whitespaces)
        if !q.isEmpty { return "No items match “\(q)”" }
        guard case .kind = filter else { return "Nothing here yet" }
        return "No \(filter.phrase) yet"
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

    // MARK: - The call path

    /// Where a request started: its password prompt and its error show
    /// there and nowhere else.
    enum Place: Hashable { case window, quickAccess, settings }

    /// The master password prompt for one request to a sensitive item: an
    /// Approval, so it names the request. Answer with `answerPassword`.
    struct PasswordPrompt: Identifiable {
        /// The same for every ask of one request, so a wrong password
        /// updates the open prompt rather than opening another.
        let id: UUID
        let place: Place
        /// What the password is for, such as "Show the cvv of cards/visa".
        let purpose: String
        /// The last password typed for this request was wrong.
        let wrong: Bool
    }

    /// The open password prompt, if any.
    @Published private(set) var passwordPrompt: PasswordPrompt?
    private var passwordAnswer: CheckedContinuation<String?, Never>?

    /// The last failure in each place.
    @Published var failures: [Place: String] = [:]

    /// The main window's failure: the vault, editor, import sheet, and lock
    /// screen show this one.
    var error: String? {
        get { failures[.window] }
        set { failures[.window] = newValue }
    }

    private var calls = 0

    /// Every request a view makes goes through here. `nil` means there's
    /// nothing to show for it: the vault was locked (the lock screen is up),
    /// the user cancelled Touch ID or the password prompt, or it failed and
    /// `failures[place]` says why. Where the backend needs the master
    /// password, this asks for it in `place` and runs `request` again with
    /// it; the password is used for that request only. The prompt says what
    /// the backend says it approves, as Touch ID would, or else `purpose`.
    private func call<T>(
        _ place: Place = .window,
        _ purpose: String = "Continue",
        do request: (VaultBackend, _ password: String?) async throws -> T
    ) async -> T? {
        guard let backend else { return nil }
        calls += 1
        busy = true
        defer {
            calls -= 1
            busy = calls > 0
        }
        failures[place] = nil
        var password: String?
        var purpose = purpose
        let promptID = UUID()
        while true {
            do {
                return try await request(backend, password)
            } catch let e as BackendError where e.isLocked {
                becameLocked()
                return nil
            } catch let e as BackendError where e.isCancelled {
                // The user dismissed Touch ID: not an error worth shouting about.
                return nil
            } catch let e as BackendError where e.needsPassword || (e.isWrongPassword && password != nil) {
                if let approves = e.approves { purpose = approves.prefix(1).uppercased() + approves.dropFirst() }
                guard let typed = await askPassword(promptID, place, purpose, wrong: e.isWrongPassword) else { return nil }
                password = typed
            } catch {
                failures[place] = error.localizedDescription
                return nil
            }
        }
    }

    private func askPassword(_ id: UUID, _ place: Place, _ purpose: String, wrong: Bool) async -> String? {
        cancelPasswordPrompt()
        return await withCheckedContinuation { continuation in
            passwordAnswer = continuation
            passwordPrompt = PasswordPrompt(id: id, place: place, purpose: purpose, wrong: wrong)
        }
    }

    /// The password typed into the prompt, or `nil` for Cancel.
    func answerPassword(_ password: String?) {
        let answer = passwordAnswer
        passwordAnswer = nil
        passwordPrompt = nil
        answer?.resume(returning: password.flatMap { $0.isEmpty ? nil : $0 })
    }

    func cancelPasswordPrompt() {
        if passwordAnswer != nil { answerPassword(nil) }
    }

    /// One lock policy, wherever it's found: nothing from the vault stays
    /// on screen or in memory.
    private func becameLocked() {
        items = []
        findings = []
        findingsChecked = false
        breachStatus = .idle
        detail = nil
        selection = nil
        editor = nil
        replacing = nil
        importFile = nil
        cancelPasswordPrompt()
        screen = .locked
    }

    private func didUnlock() async {
        status = try? await backend?.status()
        screen = .unlocked
        await reload()
    }

    func createVault(password: String) async {
        guard await call(do: { b, _ in try await b.createVault(password: password) }) != nil else { return }
        await didUnlock()
    }

    func unlock(password: String, from place: Place = .window) async {
        guard await call(place, "Unlock", do: { b, _ in try await b.unlock(password: password) }) != nil else { return }
        await didUnlock()
    }

    func unlockWithTouchID(from place: Place = .window) async {
        guard await call(place, "Unlock", do: { b, _ in try await b.unlockWithTouchID() }) != nil else { return }
        await didUnlock()
    }

    func lock() async {
        guard await call(do: { b, _ in try await b.lock() }) != nil else { return }
        becameLocked()
    }

    /// Turn on Touch ID unlock, from Settings. False if it didn't work
    /// (`failures[.settings]` says why).
    func enableTouchID(password: String) async -> Bool {
        guard await call(.settings, do: { b, _ in try await b.enableTouchID(password: password) }) != nil else {
            return false
        }
        status = try? await backend?.status()
        return true
    }

    /// The editor, an import, or the key sheet is over the vault.
    var sheetOpen: Bool { editor != nil || importFile != nil || replacing != nil }

    /// While you fetch a new key at its provider: uses the vault once a
    /// minute, so it doesn't lock under the open sheet, for half an hour at
    /// most. After that it locks when idle as usual, and this closes the
    /// sheet then, rather than when you save what you typed. Runs until it's
    /// cancelled.
    func keepUnlocked(for name: String, every wait: Duration = .seconds(60), times: Int = 30) async {
        var left = times
        while (try? await Task.sleep(for: wait)) != nil, screen == .unlocked, let backend {
            do {
                if left > 0 {
                    left -= 1
                    _ = try await backend.item(name)
                } else if try await backend.status().locked {
                    becameLocked()
                }
            } catch let e as BackendError where e.isLocked {
                becameLocked()
            } catch {
                // Not worth interrupting for: saving says what's wrong.
            }
        }
    }

    // MARK: - Items

    func reload() async {
        guard let list = await call(do: { b, _ in try await b.list() }) else { return }
        items = list
        if let selection, items.contains(where: { $0.id == selection }) {
            await select(selection)
        } else {
            detail = nil
        }
        await refreshFindings()
    }

    /// The user came back to the app: a login may have changed meanwhile, in
    /// the browser or a terminal. Not while something is open or running, or
    /// an error is showing: this would close or clear it.
    func cameBack() async {
        guard screen == .unlocked, !busy, !sheetOpen, passwordPrompt == nil, error == nil else { return }
        await reload()
    }

    // MARK: - Password check

    func finding(for name: String) -> PasswordFinding? { findings.first { $0.name == name } }

    /// Check the passwords again, then look up breaches for any that have no
    /// recent answer, if that's on.
    private func refreshFindings() async {
        guard await loadFindings(), breachCheck else { return }
        // Not waited for: a slow network mustn't hold up a save.
        Task { await checkBreaches() }
    }

    /// In the background: no spinner, and it leaves other errors showing.
    /// False if it couldn't.
    private func loadFindings() async -> Bool {
        guard let backend else { return false }
        do {
            findings = try await backend.findings(breaches: breachCheck)
            findingsChecked = true
            return true
        } catch let e as BackendError where e.isLocked {
            becameLocked()
        } catch {
            findingsChecked = false
            failures[.window] = "Couldn't check your passwords: \(error.localizedDescription)"
        }
        return false
    }

    private var checkingBreaches = false
    /// How many lookups run at once.
    private static let lookupsAtOnce = 6

    func checkBreaches() async {
        guard let backend, breachCheck, !checkingBreaches else { return }
        checkingBreaches = true
        defer { checkingBreaches = false }
        do {
            // Again until there's nothing left: a login may be added or
            // changed while this runs.
            while breachCheck {
                let prefixes = try await backend.breachPrefixes()
                // Each wait is a chance to turn it off: after that, nothing
                // more may be sent.
                if prefixes.isEmpty || !breachCheck { break }
                try await lookUp(prefixes, with: backend)
            }
            // Turned off meanwhile: that already cleared what's shown.
            guard breachCheck else { return }
            if await loadFindings() { breachStatus = .done }
        } catch let e as BackendError where e.isLocked {
            becameLocked()
        } catch {
            guard breachCheck else { return }
            // Show what was found before it failed.
            _ = await loadFindings()
            if breachCheck, screen != .locked { breachStatus = .failed(error.localizedDescription) }
        }
    }

    private func lookUp(_ prefixes: [String], with backend: VaultBackend) async throws {
        var done = 0
        breachStatus = .checking(done: 0, total: prefixes.count)
        let lookup = lookup
        try await withThrowingTaskGroup(of: (String, String).self) { group in
            var waiting = prefixes.makeIterator()
            func next() {
                guard let prefix = waiting.next() else { return }
                group.addTask { (prefix, try await lookup.answer(prefix: prefix)) }
            }
            for _ in 0..<Self.lookupsAtOnce { next() }
            while let (prefix, answer) = try await group.next() {
                // Turned off: send nothing more.
                guard breachCheck else {
                    group.cancelAll()
                    return
                }
                try await backend.breachAnswer(prefix: prefix, answer: answer)
                guard breachCheck else {
                    group.cancelAll()
                    return
                }
                done += 1
                breachStatus = .checking(done: done, total: prefixes.count)
                next()
            }
        }
    }

    func dismiss(_ finding: PasswordFinding, _ dismissed: Bool) async {
        _ = await call { b, _ in try await b.dismissFinding(finding, dismissed: dismissed) }
        guard screen != .locked else { return }
        // Refused if the password changed since this was shown: show what's
        // true now, and still say why (reloading clears the error).
        let refused = error
        await reload()
        if screen != .locked, error == nil { error = refused }
    }

    func revealOldPassword(_ index: Int, replaced: Int) async -> String? {
        guard let name = detail?.name else { return nil }
        return await call { b, _ in try await b.revealOldPassword(name, index: index, replaced: replaced) }
    }

    func copyOldPassword(_ index: Int, replaced: Int) async {
        guard let value = await revealOldPassword(index, replaced: replaced) else { return }
        Clipboard.copySecret(value)
        flash("Copied replaced password · clears in \(Int(Clipboard.clearAfter))s")
    }

    func clearPasswordHistory() async {
        guard let name = detail?.name else { return }
        _ = await edit(EditRequest(name: name, changes: [.clearPasswordHistory]))
    }

    func select(_ name: String?) async {
        selection = name
        guard let name else {
            detail = nil
            return
        }
        if let item = await call(do: { b, _ in try await b.item(name) }),
           // Arrowing down the list can move on before this one arrives.
           selection == name {
            detail = item
        }
    }

    func reveal(_ field: String) async -> String? {
        guard let name = detail?.name else { return nil }
        return await reveal(name, field: field, from: .window)
    }

    private func reveal(_ name: String, field: String, from place: Place) async -> String? {
        return await call(place, "Show the \(field) of \(name)") { b, password in
            try await b.reveal(name, field: field, password: password)
        }
    }

    func otp() async -> OTPCode? {
        guard let name = detail?.name else { return nil }
        return await call { b, _ in try await b.otp(name) }
    }

    /// A free name for a new item, from the core. Nil if it couldn't say.
    func suggestName(_ request: NameRequest) async -> String? {
        await call { b, _ in try await b.suggestName(request) }
    }

    func otpLink() async -> OTPLink? {
        guard let name = detail?.name else { return nil }
        return await call { b, _ in try await b.otpLink(name) }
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
        guard await call(.window, "Save \(request.name)", do: { b, password in
            try await b.save(request, password: password)
        }) != nil else { return false }
        await reload()
        showCreated(request.name)
        await select(request.name)
        return true
    }

    func edit(_ request: EditRequest, purpose: String? = nil) async -> Bool {
        if request.isEmpty { return true }
        guard await call(.window, purpose ?? "Save changes to \(request.name)", do: { b, password in
            try await b.edit(request, password: password)
        }) != nil else { return false }
        await reload()
        await select(request.newName)
        return true
    }

    // MARK: Replacing a key

    func keyUses(_ name: String) async -> KeyUses? {
        await call { b, _ in try await b.keyUses(name) }
    }

    /// Replace a secret's key, keeping the old one. False if it wasn't.
    func replaceKey(_ replacement: KeyReplacement) async -> Bool {
        await edit(replacement.request, purpose: "Replace the key in \(replacement.name)")
    }

    /// The user says the old key is revoked, which finishes the rotation.
    func confirmRevoked(_ name: String) async -> Bool {
        guard await edit(EditRequest(name: name, changes: [.confirmRevoked]),
                         purpose: "Confirm the old key of \(name) is revoked") else { return false }
        flash("Finished replacing the key")
        return true
    }

    func putOldKeyBack(_ name: String) async -> Bool {
        guard await edit(EditRequest(name: name, changes: [.undoRotation]),
                         purpose: "Put the old key back in \(name)") else { return false }
        flash("Put the old key back")
        return true
    }

    func delete(_ name: String) async {
        guard await call(.window, "Delete \(name)", do: { b, password in
            try await b.delete(name, password: password)
        }) != nil else { return }
        selection = nil
        detail = nil
        await reload()
    }

    /// Make a new SSH key, then show it. False on failure.
    func generateSSHKey(name: String, comment: String?) async -> Bool {
        await addSSHKey(name: name) { b, password in
            try await b.sshGenerate(name: name, comment: comment, password: password)
        }.ok
    }

    /// Import an SSH private key, then show it. `needsPassphrase` is set when
    /// the key file needs its passphrase.
    func importSSHKey(name: String, key: String, passphrase: String?) async -> (ok: Bool, needsPassphrase: Bool) {
        await addSSHKey(name: name) { b, password in
            try await b.sshImport(name: name, key: key, passphrase: passphrase, password: password)
        }
    }

    private func addSSHKey(
        name: String, _ make: (VaultBackend, String?) async throws -> SSHKeyInfo
    ) async -> (ok: Bool, needsPassphrase: Bool) {
        var needsPassphrase = false
        let made = await call(.window, "Add the SSH key \(name)") { b, password in
            do {
                return try await make(b, password)
            } catch let e as BackendError where e.needsPassphrase {
                // A question about the key file, not the vault.
                needsPassphrase = true
                throw e
            }
        }
        guard made != nil else { return (false, needsPassphrase) }
        await reload()
        showCreated(name)
        await select(name)
        return (true, false)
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

    /// What an export file holds, for the import sheet to show.
    func importPreview(path: String) async -> ImportPreview? {
        await call { b, _ in try await b.importPreview(path: path) }
    }

    /// Import the chosen entries of an export file, then show the vault
    /// with them. `nil` on failure (`error` says why) or a cancelled
    /// Touch ID or password prompt.
    func importItems(path: String, entries: [ImportPreview.Entry]) async -> ImportResult? {
        let what = [ItemKind](entries.map(\.kind)).summary
        guard let result = await call(.window, "Import \(what)", do: { b, password in
            try await b.importItems(path: path, indices: entries.map(\.index),
                                    names: entries.map(\.name), password: password)
        }) else { return nil }
        await reload()
        // A category, folder, or search could hide what came in: show
        // everything instead.
        if !result.added.isEmpty, filter != .all || !search.isEmpty {
            filter = .all
            search = ""
        }
        return result
    }

    func generate(length: Int, symbols: Bool) async -> String? {
        await call { b, _ in try await b.generate(length: length, symbols: symbols) }
    }

    /// What the core reads in one picture's text. Not through `call`: a
    /// camera asks several times a second, and this needs no unlock, so
    /// there's no spinner, prompt, or error banner. A photo that can't be
    /// read says so (CardScanProblem); a camera picture that can't be is
    /// skipped, since the next comes a moment later.
    func scanCard(_ lines: [String]) async throws -> ScannedCard {
        guard let backend else { throw CardScanProblem.couldNotRead }
        return try await backend.scanCard(lines: lines)
    }

    // MARK: - Copying without opening an item

    /// Copy an item's main value. `place` is where the user asked: a
    /// password prompt or an error shows there, and nowhere else.
    func copyPrimary(_ item: ItemSummary, from place: Place) async -> Bool {
        guard let detail = await call(place, do: { b, _ in try await b.item(item.name) }) else { return false }
        // An SSH key's useful half is public: copy that, never the private key.
        if detail.kind == .ssh {
            guard let key = detail.fields.first(where: { $0.label == "public key" })?.value else { return false }
            Clipboard.copy(key)
            return true
        }
        let field = detail.fields.first(where: { $0.kind == .concealed })?.label
            ?? (detail.hasNotes ? "notes" : nil)
        guard let field, let value = await reveal(item.name, field: field, from: place) else { return false }
        Clipboard.copySecret(value)
        return true
    }

    func copyOTP(for item: ItemSummary, from place: Place) async -> Bool {
        guard let code = await call(place, do: { b, _ in try await b.otp(item.name) }) else { return false }
        Clipboard.copySecret(code.code)
        return true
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
            .init(name: "stripe/secret-key", kind: .secret, username: nil, url: nil, hasOtp: false, updated: now - 3 * 86_400,
                  unfinishedRotation: "2026-12-19"),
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

    /// Secrets that keep an old key.
    private var rotations: [String: RotationInfo.State] = [
        "stripe/secret-key": .unfinished, "cloudflare/api-token": .revoked,
    ]

    /// Snapshots of the lock screen stay locked (Touch ID "cancelled").
    let stayLocked: Bool
    /// Touch ID isn't set up: cards, bank accounts, and SSH keys need the
    /// master password, as from the real backend.
    let noTouchID: Bool

    init(locked: Bool, noTouchID: Bool = false) {
        self.locked = locked
        stayLocked = locked
        self.noTouchID = noTouchID
    }

    func status() async throws -> VaultStatus {
        .init(version: "0.7.0", vaultPath: "~/.stash/vault.db", vaultExists: true, locked: locked,
              touchIdAvailable: true, touchIdEnabled: !noTouchID, needsUpgrade: false,
              minPasswordLength: 8)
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
        var rotation: RotationInfo?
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
            fields = [
                .init(label: "value", kind: .concealed, value: nil),
                .init(label: "key id", kind: .text, value: "AKIAIOSFODNN7EXAMPLE"),
                .init(label: "key page", kind: .url, value: "https://example.com/settings/api-keys"),
            ]
            let state = rotations[name] ?? .none
            let kept: [FieldInfo] = state == .none ? [] : [
                .init(label: "value before rotation", kind: .concealed, value: nil),
                .init(label: "key id before rotation", kind: .text, value: "AKIAI44QH8DHBEXAMPLE"),
                .init(label: "replaced on", kind: .text, value: "2026-12-19"),
            ]
            fields += kept
            rotation = RotationInfo(
                state: state, replacedOn: state == .none ? nil : "2026-12-19",
                deleteAt: state == .revoked ? Int(Date().timeIntervalSince1970) + 2 * 86_400 : nil,
                keyPage: "https://example.com/settings/api-keys", asks: ["key id"], keeps: kept.map(\.label))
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
        // Hidden numbers show their last four, as the core sends them.
        for i in fields.indices {
            switch (summary.kind, fields[i].label) {
            case (.card, "number"): fields[i].last4 = card?.last4
            case (.bank, "account number"): fields[i].last4 = "6789"
            default: break
            }
        }
        return .init(name: name, kind: summary.kind, subtitle: summary.subtitle, card: card, fields: fields,
                     hasNotes: summary.kind == .login || summary.kind == .note, binary: false, rotation: rotation,
                     created: summary.updated, updated: summary.updated,
                     passwordHistory: name == "linear" ? [summary.updated, summary.updated - 200 * 86_400] : [])
    }
    func reveal(_ name: String, field: String, password: String?) async throws -> String {
        let detail = try await item(name)
        guard field == "notes" || detail.fields.contains(where: { $0.label == field }) else {
            throw BackendError(code: -32000, message: "“\(name)” has no field “\(field)”")
        }
        if noTouchID && password == nil && [.card, .bank, .ssh].contains(detail.kind) {
            throw BackendError(code: -32008, message: "Cards, bank accounts, and SSH keys need Touch ID or your master password.")
        }
        if ItemText.isRecoveryCodes(field) { return "4f9c2-81bd7\na03e6-5c1f8\n77d2b-e940a" }
        return field == "cvv" ? (name.contains("amex") ? "4321" : "123") : "correct-horse-battery"
    }
    func otp(_ name: String) async throws -> OTPCode { .init(code: "482913", remaining: 18, period: 30) }
    func otpLink(_ name: String) async throws -> OTPLink {
        .init(uri: "otpauth://totp/\(name):octocat?secret=JBSWY3DPEHPK3PXP&issuer=\(name)", issuer: name, account: "octocat")
    }
    func keyUses(_ name: String) async throws -> KeyUses {
        .init(uses: [
            .init(day: "2026-12-21", client: "claude-code", what: "npm run deploy -- --env production", cwd: "~/code/site"),
            .init(day: "2026-12-14", client: "cursor", what: "curl https://api.example.com/v1/models", cwd: "~/code/bot"),
            .init(day: "2026-12-09", client: "claude-code", what: "npm test", cwd: "~/code/site"),
            .init(day: "2026-12-02", client: "claude-code", what: "npm run seed", cwd: "~/code/site"),
        ], more: 0)
    }
    func suggestName(_ request: NameRequest) async throws -> String {
        // Sample data only: the real rule is the core's.
        request.text.lowercased().split { !$0.isLetter && !$0.isNumber }.joined(separator: "-")
    }
    func save(_ request: SaveRequest, password: String?) async throws {
        // Enough for the app's flows to work on sample data.
        let value = { (label: String) in request.fields.first { $0.label == label }?.value ?? nil }
        let summary = ItemSummary(name: request.name, kind: request.kind, username: value("username"),
                                  url: value("website"), hasOtp: false, updated: Int(Date().timeIntervalSince1970))
        items.removeAll { $0.name == request.name }
        items.append(summary)
    }
    func edit(_ request: EditRequest, password: String?) async throws {
        guard let i = items.firstIndex(where: { $0.name == request.name }) else {
            throw BackendError(code: -32002, message: "\(request.name) isn't in the vault")
        }
        for change in request.changes {
            switch change {
            case let .set("username", _, value): items[i].username = value
            case let .set("website", _, value): items[i].url = value
            case .remove("username"): items[i].username = nil
            case .remove("website"): items[i].url = nil
            case .rotate:
                rotations[request.name] = .unfinished
                items[i].unfinishedRotation = "2026-12-22"
            case .confirmRevoked:
                rotations[request.name] = .revoked
                items[i].unfinishedRotation = nil
            case .undoRotation:
                rotations[request.name] = nil
                items[i].unfinishedRotation = nil
            default: break
            }
        }
        items[i].name = request.newName
        items[i].updated = Int(Date().timeIntervalSince1970)
    }
    func delete(_ name: String, password: String?) async throws {}
    private var dismissed: Set<String> = []
    func findings(breaches: Bool) async throws -> [PasswordFinding] {
        let samples: [PasswordFinding] = [
            .init(name: "linear", username: "samus@acme.dev", url: "https://linear.app", breached: breaches ? 3_861 : nil,
                  weak: true, changeUrl: "https://linear.app/.well-known/change-password"),
            .init(name: "stripe/dashboard", username: "billing@acme.dev", url: "https://dashboard.stripe.com",
                  reusedWith: ["work/vercel"], changeUrl: "https://dashboard.stripe.com/.well-known/change-password"),
            .init(name: "work/vercel", username: "samus", url: "https://vercel.com",
                  reusedWith: ["stripe/dashboard"], similarTo: ["work/aws-console"],
                  changeUrl: "https://vercel.com/.well-known/change-password"),
            .init(name: "work/aws-console", username: "s.aran@acme.dev", url: "https://console.aws.amazon.com",
                  similarTo: ["stripe/dashboard", "work/vercel"],
                  changeUrl: "https://console.aws.amazon.com/.well-known/change-password"),
        ]
        return samples.filter { sample in items.contains { $0.name == sample.name } }
            .map { sample in
                var sample = sample
                sample.dismissed = dismissed.contains(sample.name)
                return sample
            }
    }
    func dismissFinding(_ finding: PasswordFinding, dismissed on: Bool) async throws {
        if on { dismissed.insert(finding.name) } else { dismissed.remove(finding.name) }
    }
    /// Sample data never contacts anyone.
    func breachPrefixes() async throws -> [String] { [] }
    func breachAnswer(prefix: String, answer: String) async throws {}
    func revealOldPassword(_ name: String, index: Int, replaced: Int) async throws -> String { "old-horse-battery-\(index + 1)" }
    func generate(length: Int, symbols: Bool) async throws -> String { "q7#Vd!xP2m@Kz9&Lw4$Rt8" }
    func scanCard(lines: [String]) async throws -> ScannedCard {
        // Sample data only: the real reading is the core's.
        let cardNumberLengths = 12...19
        let number = lines.lazy.map { $0.filter(\.isNumber) }.first { cardNumberLengths.contains($0.count) }
        return ScannedCard(number: number)
    }
    func enableTouchID(password: String) async throws {}
    func sshGenerate(name: String, comment: String?, password: String?) async throws -> SSHKeyInfo {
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
    func importItems(path: String, indices: [Int], names: [String], password: String?) async throws -> ImportResult {
        let preview = try await importPreview(path: path)
        let chosen = preview.entries.filter { indices.contains($0.index) }
        for e in chosen where !items.contains(where: { $0.name == e.name }) {
            items.append(.init(name: e.name, kind: e.kind, username: e.username, url: e.website,
                               hasOtp: false, updated: Int(Date().timeIntervalSince1970), subtitle: e.subtitle))
        }
        return .init(added: chosen.map(\.kind), same: 0, renamed: [], failed: [])
    }
    func sshImport(name: String, key: String, passphrase: String?, password: String?) async throws -> SSHKeyInfo {
        try await sshGenerate(name: name, comment: nil, password: password)
    }
}

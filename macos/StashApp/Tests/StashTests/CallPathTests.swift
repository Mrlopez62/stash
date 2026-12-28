import Foundation
import Testing
@testable import Stash

/// A backend that answers each request from a script: errors first, in
/// order, then success. It records the password each request came with.
/// On the main actor, since the model sends some requests at the same time.
@MainActor
final class ScriptedBackend: VaultBackend {
    /// Errors to throw, per method, before it succeeds.
    var script: [String: [BackendError]] = [:]
    /// Each request as `method` or `method(password)`.
    private(set) var sent: [String] = []
    /// An item whose answer waits for `release()`, like a slow one.
    var slow: String?
    private var waiting: CheckedContinuation<Void, Never>?
    var isWaiting: Bool { waiting != nil }
    func release() { waiting?.resume(); waiting = nil }

    static let locked = BackendError(code: -32001, message: "stash is locked")
    static let cancelled = BackendError(code: -32004, message: "Touch ID was cancelled")
    static let wrongPassword = BackendError(code: -32003, message: "wrong password")
    static let needsPassword = BackendError(code: -32008, message: "needs the master password")
    static let failed = BackendError(code: -32000, message: "it broke")

    let items: [ItemSummary] = [
        .init(name: "github", kind: .login, username: "octocat", url: nil, hasOtp: true, updated: 0),
        .init(name: "cards/visa", kind: .card, username: nil, url: nil, hasOtp: false, updated: 0),
    ]

    private func answer(_ method: String, password: String? = nil) throws {
        sent.append(password.map { "\(method)(\($0))" } ?? method)
        if var errors = script[method], !errors.isEmpty {
            let next = errors.removeFirst()
            script[method] = errors
            throw next
        }
    }

    /// The backend locked itself, which only a request finds out.
    var idleLocked = false
    func status() async throws -> VaultStatus {
        .init(version: "test", vaultPath: "/tmp/vault.db", vaultExists: true, locked: idleLocked,
              touchIdAvailable: false, touchIdEnabled: false, needsUpgrade: false,
              minPasswordLength: 8)
    }
    func createVault(password: String) async throws { try answer("create_vault") }
    func unlock(password: String) async throws { try answer("unlock") }
    func unlockWithTouchID() async throws { try answer("unlock_touch_id") }
    func lock() async throws { try answer("lock") }
    func list() async throws -> [ItemSummary] { try answer("list"); return items }
    func item(_ name: String) async throws -> ItemDetail {
        try answer("item")
        if name == slow { await withCheckedContinuation { waiting = $0 } }
        let kind = items.first { $0.name == name }?.kind ?? .login
        return ItemDetail(name: name, kind: kind, subtitle: nil, card: nil,
                          fields: [.init(label: kind == .card ? "cvv" : "password", kind: .concealed, value: nil)],
                          hasNotes: false, binary: false, created: 0, updated: 0)
    }
    func reveal(_ name: String, field: String, password: String?) async throws -> String {
        try answer("reveal", password: password)
        return "secret"
    }
    func otp(_ name: String) async throws -> OTPCode { try answer("otp"); return .init(code: "123456", remaining: 20, period: 30) }
    func otpLink(_ name: String) async throws -> OTPLink { try answer("otp_uri"); return .init(uri: "otpauth://", issuer: "x", account: "y") }
    func keyUses(_ name: String) async throws -> KeyUses { try answer("key_uses"); return .init(uses: [], more: 0) }
    func suggestName(_ request: NameRequest) async throws -> String { try answer("suggest_name"); return "x" }
    func save(_ request: SaveRequest, password: String?) async throws { try answer("save", password: password) }
    func edit(_ request: EditRequest, password: String?) async throws { try answer("edit", password: password) }
    func delete(_ name: String, password: String?) async throws { try answer("delete", password: password) }
    var found: [PasswordFinding] = []
    private(set) var dismissals: [(finding: PasswordFinding, dismissed: Bool)] = []
    /// Hash prefixes to look up, until each is answered.
    var prefixes: [String] = []
    /// Runs while the model waits for this request.
    var during: [String: @MainActor () -> Void] = [:]
    func findings(breaches: Bool) async throws -> [PasswordFinding] {
        try answer(breaches ? "findings+breaches" : "findings")
        return found
    }
    func dismissFinding(_ finding: PasswordFinding, dismissed: Bool) async throws {
        dismissals.append((finding, dismissed))
        try answer("dismiss")
    }
    func breachPrefixes() async throws -> [String] {
        try answer("breach_prefixes")
        during["breach_prefixes"]?()
        return prefixes
    }
    func breachAnswer(prefix: String, answer text: String) async throws {
        try answer("breach_answer")
        prefixes.removeAll { $0 == prefix }
        during["breach_answer"]?()
    }
    func revealOldPassword(_ name: String, index: Int, replaced: Int) async throws -> String {
        try answer("reveal_old_password")
        return "old"
    }
    func generate(length: Int, symbols: Bool) async throws -> String { try answer("generate"); return "pw" }
    func scanCard(lines: [String]) async throws -> ScannedCard { try answer("scan_card"); return ScannedCard() }
    func enableTouchID(password: String) async throws { try answer("enable_touch_id") }
    func sshGenerate(name: String, comment: String?, password: String?) async throws -> SSHKeyInfo {
        try answer("ssh_generate", password: password)
        return .init(publicKey: "ssh-ed25519 AAAA", fingerprint: "SHA256:x")
    }
    func sshImport(name: String, key: String, passphrase: String?, password: String?) async throws -> SSHKeyInfo {
        try answer("ssh_import", password: password)
        return .init(publicKey: "ssh-ed25519 AAAA", fingerprint: "SHA256:x")
    }
    func importPreview(path: String) async throws -> ImportPreview {
        try answer("import_preview")
        return .init(format: "test", entries: [], skipped: [])
    }
    func importItems(path: String, indices: [Int], names: [String], password: String?) async throws -> ImportResult {
        try answer("import", password: password)
        return .init(added: [], same: 0, renamed: [], failed: [])
    }
}

/// Every request a view makes goes through `AppModel`'s one call path: these
/// check its handling of a locked vault, a cancelled Touch ID, and the
/// master password, through the model's own methods.
@MainActor
struct CallPathTests {
    let backend = ScriptedBackend()
    let model: AppModel

    init() {
        model = AppModel(backend: backend)
    }

    /// An unlocked model looking at the card.
    func opened() async -> AppModel {
        await model.reload()
        await model.select("cards/visa")
        return model
    }

    /// Wait for the call path to open its password prompt.
    func prompt() async -> AppModel.PasswordPrompt? {
        for _ in 0..<1000 {
            if let p = model.passwordPrompt { return p }
            await Task.yield()
        }
        Issue.record("no password prompt")
        return nil
    }

    /// Wait for the prompt to say the last password was wrong.
    func wrongPrompt() async -> AppModel.PasswordPrompt? {
        for _ in 0..<1000 {
            if let p = model.passwordPrompt, p.wrong { return p }
            await Task.yield()
        }
        return nil
    }

    @Test func aLockedAnswerClearsEverythingAndShowsTheLockScreen() async {
        let model = await opened()
        model.editor = .new(.login)
        model.importFile = ImportFile(url: URL(fileURLWithPath: "/tmp/export.csv"))
        backend.script["reveal"] = [ScriptedBackend.locked]

        #expect(await model.reveal("cvv") == nil)
        guard case .locked = model.screen else { Issue.record("not locked: \(model.screen)"); return }
        #expect(model.items.isEmpty)
        #expect(model.detail == nil && model.selection == nil)
        #expect(model.editor == nil && model.importFile == nil)
        #expect(model.error == nil)
    }

    @Test func replacingAKeyNamesWhatItAsksFor() async {
        let model = AppModel(backend: MockBackend(locked: false))
        await model.reload()
        await model.select("openai/api-key")
        var draft = KeyReplacement(model.detail!)!
        draft.value = "new"
        #expect(await model.replaceKey(draft))
        #expect(model.detail?.rotation?.state == .unfinished)
        #expect(model.items.first { $0.name == "openai/api-key" }?.unfinishedRotation != nil)
        #expect(await model.confirmRevoked("openai/api-key"))
        #expect(model.detail?.rotation?.state == .revoked)

        for (ask, purpose) in [
            ({ await self.model.replaceKey(draft) }, "Replace the key in openai/api-key"),
            ({ await self.model.putOldKeyBack("k") }, "Put the old key back in k"),
        ] as [(@MainActor () async -> Bool, String)] {
            backend.script["edit"] = [ScriptedBackend.needsPassword]
            async let done = ask()
            #expect(await prompt()?.purpose == purpose)
            self.model.answerPassword(nil)
            #expect(await done == false)
        }
    }

    @Test func lockingClosesTheKeySheet() async {
        await openKeySheet()
        #expect(model.replacing != nil)
        await model.lock()
        #expect(model.replacing == nil)
    }

    private func openKeySheet() async {
        await model.reload()
        model.screen = .unlocked
        model.replacing = KeyReplacement(ItemDetail(
            name: "k", kind: .secret, subtitle: nil, card: nil, fields: [], hasNotes: false, binary: false,
            rotation: RotationInfo(), created: 0, updated: 0))
    }

    @Test func comingBackLeavesTheKeySheetAlone() async {
        await openKeySheet()
        let sent = backend.sent
        await model.cameBack()
        #expect(backend.sent == sent && model.replacing != nil)
    }

    @Test func theVaultStaysUnlockedForAWhileUnderTheKeySheet() async {
        await openKeySheet()
        let sent = backend.sent.count
        let keeping = Task { await model.keepUnlocked(for: "k", every: .milliseconds(1), times: 3) }
        for _ in 0..<500 where backend.sent.count < sent + 3 {
            try? await Task.sleep(for: .milliseconds(10))
        }
        // Then it only looks, which doesn't hold off the idle lock.
        try? await Task.sleep(for: .milliseconds(50))
        #expect(backend.sent.dropFirst(sent) == ["item", "item", "item"])
        #expect(model.replacing != nil && model.screen == .unlocked)
        backend.idleLocked = true
        await keeping.value
        #expect(model.replacing == nil && model.screen == .locked)
    }

    @Test func aLockIsNoticedUnderTheKeySheet() async {
        await openKeySheet()
        backend.script["item"] = [ScriptedBackend.locked]
        await model.keepUnlocked(for: "k", every: .milliseconds(1))
        #expect(model.replacing == nil && model.screen == .locked)
    }

    @Test func closingTheKeySheetStopsKeepingItUnlocked() async {
        await openKeySheet()
        let keeping = Task { await model.keepUnlocked(for: "k", every: .seconds(60)) }
        keeping.cancel()
        await keeping.value
        #expect(model.screen == .unlocked)
    }

    @Test func deletingAsksForThePasswordWhereTouchIDCant() async {
        let model = await opened()
        backend.script["delete"] = [ScriptedBackend.needsPassword]
        async let deleted: Void = model.delete("cards/visa")
        #expect(await prompt()?.purpose == "Delete cards/visa")
        model.answerPassword("pw")
        await deleted
        #expect(backend.sent.filter { $0.hasPrefix("delete") } == ["delete", "delete(pw)"])
        #expect(model.detail == nil && model.selection == nil)
    }

    @Test func quickAccessFollowsTheSameLockPolicy() async {
        await model.reload()
        backend.script["otp"] = [ScriptedBackend.locked]

        #expect(await model.copyOTP(for: model.items[0], from: .quickAccess) == false)
        guard case .locked = model.screen else { Issue.record("not locked: \(model.screen)"); return }
        #expect(model.items.isEmpty)
    }

    @Test func aCancelledTouchIDIsSilent() async {
        let model = await opened()
        backend.script["reveal"] = [ScriptedBackend.cancelled]

        #expect(await model.reveal("cvv") == nil)
        #expect(model.failures.isEmpty)
        #expect(model.passwordPrompt == nil)
    }

    @Test func aFailureShowsOnlyWhereTheRequestStarted() async {
        await model.reload()
        backend.script["otp"] = [ScriptedBackend.failed]

        #expect(await model.copyOTP(for: model.items[0], from: .quickAccess) == false)
        #expect(model.failures[.quickAccess] == "it broke")
        #expect(model.error == nil)
    }

    @Test func needsPasswordAsksNamingTheRequestAndResendsIt() async {
        let model = await opened()
        backend.script["reveal"] = [ScriptedBackend.needsPassword]

        async let value = model.reveal("cvv")
        let asked = await prompt()
        #expect(asked?.place == .window)
        #expect(asked?.purpose == "Show the cvv of cards/visa")
        #expect(asked?.wrong == false)
        model.answerPassword("hunter2")

        #expect(await value == "secret")
        #expect(backend.sent.suffix(2) == ["reveal", "reveal(hunter2)"])
        #expect(model.passwordPrompt == nil)
        #expect(model.failures.isEmpty)
    }

    @Test func aWrongPasswordKeepsThePromptOpen() async {
        let model = await opened()
        backend.script["save"] = [ScriptedBackend.needsPassword, ScriptedBackend.wrongPassword]
        let card = SaveRequest(name: "cards/amex", kind: .card, fields: [], notes: "")

        async let saved = model.save(card)
        let first = await prompt()
        #expect(first?.purpose == "Save cards/amex")
        model.answerPassword("wrong")
        let second = await wrongPrompt()
        #expect(second?.id == first?.id)
        model.answerPassword("right")

        #expect(await saved)
        #expect(backend.sent.filter { $0.hasPrefix("save") } == ["save", "save(wrong)", "save(right)"])
        #expect(model.failures.isEmpty)
    }

    @Test func thePromptSaysWhatThePasswordApproves() async {
        func needs(_ approves: String) -> BackendError {
            BackendError(code: -32008, message: "needs the master password", approves: approves)
        }
        let model = await opened()
        backend.script["edit"] = [needs("edit k, correcting its new key and still keeping the old one"),
                                  needs("edit k, replacing its current value without keeping it")]

        async let saved = model.edit(EditRequest(name: "k", rename: nil, changes: [.undoRotation]))
        #expect(await prompt()?.purpose == "Edit k, correcting its new key and still keeping the old one")
        model.answerPassword("hunter2")

        // It changed meanwhile, so that password approved something else.
        let again = await prompt()
        #expect(again?.purpose == "Edit k, replacing its current value without keeping it")
        #expect(again?.wrong == false)
        model.answerPassword("hunter2")

        #expect(await saved)
        #expect(backend.sent.filter { $0.hasPrefix("edit") } == ["edit", "edit(hunter2)", "edit(hunter2)"])
    }

    @Test func cancellingThePromptIsSilent() async {
        let model = await opened()
        backend.script["edit"] = [ScriptedBackend.needsPassword]

        async let saved = model.edit(EditRequest(name: "cards/visa", rename: "cards/old", changes: []))
        _ = await prompt()
        model.answerPassword(nil)

        #expect(await saved == false)
        #expect(backend.sent.filter { $0.hasPrefix("edit") } == ["edit"])
        #expect(model.failures.isEmpty)
        #expect(model.passwordPrompt == nil)
    }

    @Test func thePasswordIsNeverKept() async {
        let model = await opened()
        backend.script["reveal"] = [ScriptedBackend.needsPassword]

        async let first = model.reveal("cvv")
        _ = await prompt()
        model.answerPassword("hunter2")
        _ = await first

        // The next request goes without it, and asks again.
        backend.script["reveal"] = [ScriptedBackend.needsPassword]
        async let second = model.reveal("cvv")
        _ = await prompt()
        model.answerPassword("hunter2")
        _ = await second

        #expect(backend.sent.filter { $0.hasPrefix("reveal") } == ["reveal", "reveal(hunter2)", "reveal", "reveal(hunter2)"])
    }

    @Test func lockingClosesAnOpenPrompt() async {
        let model = await opened()
        backend.script["ssh_generate"] = [ScriptedBackend.needsPassword]

        async let made = model.generateSSHKey(name: "ssh/new", comment: nil)
        let asked = await prompt()
        #expect(asked?.purpose == "Add the SSH key ssh/new")
        await model.lock()

        #expect(await made == false)
        #expect(model.passwordPrompt == nil)
        guard case .locked = model.screen else { Issue.record("not locked: \(model.screen)"); return }
    }

    @Test func quickAccessAsksInItsOwnPlace() async {
        await model.reload()
        backend.script["reveal"] = [ScriptedBackend.needsPassword]

        async let copied = model.copyPrimary(model.items[1], from: .quickAccess)
        let asked = await prompt()
        #expect(asked?.place == .quickAccess)
        #expect(asked?.purpose == "Show the cvv of cards/visa")
        model.answerPassword(nil)
        #expect(await copied == false)
    }

    @Test func copyingFromTheListAsksInTheMainWindow() async {
        await model.reload()
        backend.script["reveal"] = [ScriptedBackend.needsPassword]

        async let copied: Void = model.copyFromList(.main, of: model.items[1])
        let asked = await prompt()
        #expect(asked?.place == .window)
        #expect(asked?.purpose == "Show the cvv of cards/visa")
        model.answerPassword(nil)
        await copied
        #expect(backend.sent.filter { $0.hasPrefix("reveal") } == ["reveal"])
    }

    @Test func aFailedCopyFromTheListShowsInTheMainWindow() async {
        await model.reload()
        backend.script["reveal"] = [ScriptedBackend.failed]
        backend.script["otp"] = [ScriptedBackend.failed]

        await model.copyFromList(.main, of: model.items[0])
        #expect(model.error == "it broke")
        #expect(model.failures[.quickAccess] == nil)

        model.error = nil
        await model.copyFromList(.otp, of: model.items[0])
        #expect(model.error == "it broke")
        #expect(model.failures[.quickAccess] == nil)
    }

    @Test func importAsksForThePasswordToo() async {
        backend.script["import"] = [ScriptedBackend.needsPassword]
        let card = ImportPreview.Entry(index: 0, title: "Visa", name: "cards/visa", kind: .card, username: nil,
                                       website: nil, subtitle: nil, warnings: [])

        async let result = model.importItems(path: "/tmp/export.csv", entries: [card])
        let asked = await prompt()
        #expect(asked?.purpose == "Import 1 payment card")
        model.answerPassword("hunter2")

        #expect(await result != nil)
        #expect(backend.sent.filter { $0.hasPrefix("import") } == ["import", "import(hunter2)"])
    }

    @Test func quickAccessUnlocksWithThePasswordAndShowsAWrongOneThere() async {
        backend.script["unlock"] = [ScriptedBackend.wrongPassword]

        await model.unlock(password: "nope", from: .quickAccess)
        #expect(model.failures[.quickAccess] == "wrong password")
        #expect(model.error == nil)
        #expect(model.passwordPrompt == nil)
        if case .unlocked = model.screen { Issue.record("unlocked with a wrong password") }

        await model.unlock(password: "right", from: .quickAccess)
        #expect(model.failures.isEmpty)
        guard case .unlocked = model.screen else { Issue.record("not unlocked: \(model.screen)"); return }
        #expect(model.items.count == 2)
        #expect(backend.sent.filter { $0 == "unlock" }.count == 2)
    }

    @Test func aWrongPasswordForSettingsStaysInSettings() async {
        backend.script["enable_touch_id"] = [ScriptedBackend.wrongPassword]

        #expect(await model.enableTouchID(password: "nope") == false)
        #expect(model.failures[.settings] == "wrong password")
        #expect(model.passwordPrompt == nil)
        #expect(model.error == nil)
    }
}

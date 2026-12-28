import AppKit
import Carbon.HIToolbox
import SwiftUI

@main
struct StashApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        Window("stash", id: "main") {
            RootView()
                .environmentObject(delegate.model)
                .frame(minWidth: VaultLayout.minWindowWidth, minHeight: 520)
                .tint(.keyholeAmber)
                .font(.plex(13))
        }
        .windowStyle(.hiddenTitleBar)
        // The window can't shrink below what its content needs, so nothing
        // is ever clipped.
        .windowResizability(.contentMinSize)
        .defaultSize(width: 1240, height: 760)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Quick Access") { delegate.quickAccess?.toggle() }
                    .keyboardShortcut(.space, modifiers: [.command, .shift])
            }
            CommandGroup(replacing: .importExport) {
                Button("Import Passwords…") { delegate.model.chooseImportFile() }
                    .keyboardShortcut("i", modifiers: [.command, .shift])
            }
        }

        MenuBarExtra {
            MenuBarContent(quickAccess: { delegate.quickAccess?.show() })
                .environmentObject(delegate.model)
        } label: {
            Image(nsImage: menuBarImage())
        }

        Settings {
            SettingsView()
                .environmentObject(delegate.model)
                .tint(.keyholeAmber)
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Group {
            switch model.screen {
            case .starting:
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity).background(Color.canvas)
            case .createVault:
                CreateVaultView()
            case .locked:
                LockView()
            case .unlocked:
                VaultView()
            case .failed(let message):
                VStack(spacing: 16) {
                    StashMark(size: 56)
                    Text(message).font(.plex(14)).foregroundStyle(Color.inkSecondary).multilineTextAlignment(.center)
                }
                .padding(40)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.canvas)
            }
        }
        .task { await model.start() }
    }
}

struct MenuBarContent: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow
    let quickAccess: () -> Void

    var body: some View {
        Button("Quick Access") { quickAccess() }
            .keyboardShortcut(.space, modifiers: [.command, .shift])
        Button("Open stash") {
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "main")
        }
        Divider()
        if case .unlocked = model.screen {
            Button("Lock") { Task { await model.lock() } }
        } else {
            Button("Unlock with Touch ID") { Task { await model.unlockWithTouchID() } }
        }
        Divider()
        Button("Quit stash") { NSApp.terminate(nil) }
            .keyboardShortcut("q")
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @AppStorage("clipboardSeconds") private var clipboardSeconds = 30.0
    @ViewState private var password = ""

    var body: some View {
        Form {
            Section("Clipboard") {
                HStack {
                    Slider(value: $clipboardSeconds, in: 10...60, step: 5)
                    Text("\(Int(clipboardSeconds))s").font(.mono(12)).frame(width: 40)
                }
                Text("Copied secrets are cleared after this long, marked concealed so clipboard managers skip them, and kept off your other devices.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Touch ID") {
                if model.status?.touchIdEnabled == true {
                    Label("Touch ID unlock is on", systemImage: "touchid")
                } else if model.status?.touchIdAvailable == true {
                    SecureField("Master password", text: $password)
                    Button("Turn On Touch ID") {
                        Task { if await model.enableTouchID(password: password) { password = "" } }
                    }
                    .disabled(password.isEmpty)
                    if let message = model.failures[.settings] { Text(message).foregroundStyle(.red).font(.caption) }
                } else {
                    Text("Touch ID isn't available on this Mac.").foregroundStyle(.secondary)
                }
            }
            Section("Breached passwords") {
                Toggle("Check my passwords for breaches", isOn: $model.breachCheck)
                Text(breachCheckExplanation)
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("AI agents (MCP)") {
                Text("claude mcp add stash -- stash mcp --allow 'github/*'")
                    .font(.mono(12))
                    .textSelection(.enabled)
                Text("Agents can use your secrets without seeing them. Every use asks for your fingerprint.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Vault") {
                LabeledContent("Location", value: model.status?.vaultPath ?? "—")
                LabeledContent("Version", value: model.status?.version ?? "—")
            }
        }
        .formStyle(.grouped)
        .frame(width: 480, height: 600)
        // Older versions allowed up to two minutes: show what applies now.
        .onAppear { if clipboardSeconds > 60 { clipboardSeconds = 60 } }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model: AppModel
    var quickAccess: QuickAccessController?
    private var hotKey: HotKey?
    private let options = LaunchOptions.parse()

    override init() {
        BrandFonts.register()
        if options.mock {
            model = AppModel(backend: MockBackend(locked: options.locked, noTouchID: options.noTouchID))
        } else {
            model = AppModel(backend: try? RPCBackend(), settings: .standard)
        }
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        switch options.appearance {
        case "light": NSApp.appearance = NSAppearance(named: .aqua)
        case "dark": NSApp.appearance = NSAppearance(named: .darkAqua)
        default: break
        }
        quickAccess = QuickAccessController(model: model)
        hotKey = HotKey(keyCode: UInt32(kVK_Space), modifiers: UInt32(cmdKey | shiftKey), id: 1) { [weak self] in
            self?.quickAccess?.toggle()
        }
        if let path = options.snapshot {
            Task { await snapshot(to: path) }
        }
        if options.selftest {
            Task { await selftest() }
        }
        if options.modeltest {
            Task { await modeltest() }
        }
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        Task { await model.cameBack() }
    }

    /// `--modeltest`: check the app model's behavior on sample data (no
    /// vault, no backend process). Prints each check and exits 1 on failure.
    private func modeltest() async {
        var failed = 0
        func check(_ ok: Bool, _ what: String) {
            print("\(ok ? "ok  " : "FAIL") \(what)")
            if !ok { failed += 1 }
        }
        func fresh(_ filter: AppModel.Filter, search: String = "") async -> AppModel {
            let m = AppModel(backend: MockBackend(locked: false))
            await m.reload()
            m.filter = filter
            m.search = search
            return m
        }
        func login(_ name: String) -> SaveRequest {
            SaveRequest(name: name, kind: .login,
                        fields: [.init(label: "password", kind: .concealed, value: "pw")], notes: "")
        }
        func bank(_ name: String) -> SaveRequest {
            SaveRequest(name: name, kind: .bank, fields: [], notes: "")
        }

        var m = await fresh(.kind(.ssh))
        _ = await m.save(login("new/login"))
        check(m.filter == .kind(.login), "a login made in SSH Keys goes to Logins")
        check(m.selection == "new/login" && m.filtered.contains { $0.name == "new/login" }, "and is selected and listed")
        check(m.toast == "Saved to Logins", "and says where it went")

        m = await fresh(.all)
        _ = await m.save(bank("banks/new"))
        check(m.filter == .all && m.toast == nil, "All Items stays put")

        m = await fresh(.kind(.bank))
        _ = await m.save(bank("banks/other"))
        check(m.filter == .kind(.bank) && m.toast == nil, "the matching category stays put")

        m = await fresh(.folder("work"))
        _ = await m.save(login("work/new"))
        check(m.filter == .folder("work"), "an item in the folder you're viewing stays there")

        m = await fresh(.folder("work"))
        _ = await m.save(bank("personal/bank"))
        check(m.filter == .kind(.bank), "an item outside the folder goes to its category")

        m = await fresh(.all, search: "zzz")
        _ = await m.save(login("fresh"))
        check(m.search.isEmpty && m.filtered.contains { $0.name == "fresh" }, "a search that hides it is cleared")

        m = await fresh(.all, search: "fre")
        _ = await m.save(login("fresh"))
        check(m.search == "fre", "a search that matches it is kept")

        m = await fresh(.kind(.ssh))
        _ = await m.edit(EditRequest(name: "github", changes: [.set(label: "username", kind: .text, value: "hubot")]))
        check(m.filter == .kind(.ssh) && m.toast == nil, "editing never moves you")

        m = await fresh(.all)
        _ = await m.edit(EditRequest(name: "github", rename: "work/github", changes: []))
        check(m.selection == "work/github" && !m.items.contains { $0.name == "github" }, "a rename selects the new name")

        m = await fresh(.kind(.login))
        _ = await m.generateSSHKey(name: "ssh/new", comment: nil)
        check(m.filter == .kind(.ssh), "an SSH key made in Logins goes to SSH Keys")

        // With the inspector open at the default window size, the table is
        // 608pt wide: it must still say which account or card each row is.
        let inspectorOpen = Columns(width: 608)
        check(inspectorOpen.details && inspectorOpen.updated && !inspectorOpen.site, "the list keeps its details with the inspector open")
        check(!Columns(width: 442).details, "the narrowest list keeps room for the name")
        check(Columns(width: 900).site, "a wide list shows every column")

        m = await fresh(.kind(.ssh), search: "zzz")
        let sample = try? await MockBackend(locked: false).importPreview(path: "/sample.csv")
        let picked = (sample?.entries ?? []).filter { [0, 2].contains($0.index) }
        let imported = await m.importItems(path: "/sample.csv", entries: picked)
        check(imported?.added == [.login, .card], "importing adds only the chosen entries")
        check(m.items.contains { $0.name == "cards/chase-sapphire" } && !m.items.contains { $0.name == "router" },
              "and the list has them")
        check(m.filter == .all && m.search.isEmpty, "and shows them, even from SSH Keys with a search")

        m = await fresh(.passwordCheck)
        check(m.count(.passwordCheck) == 4 && m.findings.allSatisfy { $0.breached == nil },
              "Password Check lists logins to change, and no breaches while that's off")
        if let first = m.findings.first { await m.dismiss(first, true) }
        check(m.count(.passwordCheck) == 3 && m.findings.count == 4, "a dismissed finding stops counting but isn't gone")
        _ = await m.save(login("brand/new"))
        check(m.filter == .kind(.login), "a login made in Password Check goes to Logins")

        // Shared with the iPhone app: what forms say as you type, and names.
        let july2026 = DateComponents(calendar: .current, year: 2026, month: 7, day: 15).date!
        func expiry(_ text: String) -> (ok: Bool, text: String, blocks: Bool)? { PaymentHints.expiryStatus(text, now: july2026) }
        check(expiry("18/89")?.blocks == true && expiry("18/89")?.text.contains("month") == true, "month 18 is refused")
        check(expiry("08/89")?.blocks == true, "a year 60 years away is refused")
        check(expiry("08/46")?.blocks == false && expiry("08/46")?.ok == true, "20 years away is fine")
        check(expiry("06/26")?.blocks == false && expiry("06/26")?.ok == false, "an expired card warns but can be saved")
        check(expiry("08/26")?.ok == true, "this year, later this month or after, is fine")
        check(expiry("1") == nil && expiry("08/2") == nil, "no verdict while it's being typed")
        check(expiry("8/2027")?.ok == true, "a four-digit year works")
        check(PaymentHints.cardStatus("4242 4242 4242 4242")?.note == "looks right", "a good card number looks right")
        check(PaymentHints.cardStatus("4242 4242 4242 4241")?.ok == false, "a typo is caught")
        check(PaymentHints.cardStatus("4242 4242 4242")?.note == nil, "no verdict until the number is complete")
        check(PaymentHints.cardStatus("3782 822463 10005")?.brand == "American Express"
              && PaymentHints.cardStatus("3782 822463 10005")?.note == "looks right", "American Express is complete at 15 digits")
        let label = ItemText.otpLabel("otpauth://totp/GitHub:samus%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Git%20Hub")
        check(label.issuer == "Git Hub" && label.account == "samus@example.com", "a 2FA QR code names its site and account")
        check(ItemText.otpLabel("otpauth://totp/Stash:me?secret=X").issuer == "Stash", "the site can come from the label")
        check(ItemText.otpLabel("https://example.com").issuer == nil, "anything else names nothing")
        check(ItemText.codes(in: " 1234 5678 \r\n\n abcd-efgh\n") == ["1234 5678", "abcd-efgh"], "recovery codes are one per line, spaces kept")
        check(ItemText.codeCount("a") == "1 code" && ItemText.codeCount("a\nb") == "2 codes", "and counted")
        check(ItemText.isRecoveryCodes("Recovery-Codes") && !ItemText.isRecoveryCodes("recovery email"), "their label matches as in the core")
        check(CardNumberDisplay.typed("424242424242424") == "4242 4242 4242 424", "numbers group in fours as typed")
        check(CardNumberDisplay.typed("378282246310005") == "3782 822463 10005", "and 4-6-5 for American Express")

        print(failed == 0 ? "modeltest: ok" : "modeltest: \(failed) failed")
        exit(failed == 0 ? 0 : 1)
    }

    /// `--selftest`: exercise every backend call against a throwaway vault
    /// (STASH_VAULT must point at one) and print the results. Checks that the
    /// Swift client and the Rust backend agree on the protocol.
    private func selftest() async {
        func say(_ s: String) { print(s); fflush(stdout) }
        guard let vault = ProcessInfo.processInfo.environment["STASH_VAULT"], !vault.isEmpty,
              !vault.hasSuffix("/.stash/vault.db") else {
            say("selftest: refusing to run without STASH_VAULT pointing at a throwaway vault")
            exit(2)
        }
        do {
            let b = try RPCBackend()
            var s = try await b.status()
            say("status: exists=\(s.vaultExists) locked=\(s.locked) version=\(s.version)")
            if !s.vaultExists { try await b.createVault(password: "selftest-password") }
            try await b.lock()
            do {
                _ = try await b.list()
                say("FAIL: list worked while locked")
            } catch let e as BackendError where e.isLocked {
                say("locked list refused: ok")
            }
            try await b.unlock(password: "selftest-password")
            try await b.save(SaveRequest(name: "selftest/github", kind: .login, fields: [
                .init(label: "username", kind: .text, value: "octocat"),
                .init(label: "password", kind: .concealed, value: "hunter2!"),
                .init(label: "website", kind: .url, value: "https://github.com"),
                .init(label: "one-time password", kind: .otp, value: "JBSWY3DPEHPK3PXP"),
                .init(label: ItemText.recoveryCodes, kind: .concealed, value: "aaaa-1111\nbbbb-2222\n"),
            ], notes: "recovery codes"), password: nil)
            let items = try await b.list()
            say("list: \(items.map { "\($0.name)[\($0.kind.rawValue) otp=\($0.hasOtp)]" })")
            let d = try await b.item("selftest/github")
            say("item fields: \(d.fields.map { "\($0.label)=\($0.value ?? "<hidden>")" }) notes=\(d.hasNotes)")
            say("reveal password: \(try await b.reveal("selftest/github", field: "password", password: nil))")
            let code = try await b.otp("selftest/github")
            say("otp: \(code.code.count) digits, \(code.remaining)s left")
            try await b.edit(EditRequest(original: d, name: "selftest/github", fields: [
                .init(label: "username", kind: .text, value: "hubot"),
                .init(label: "password", kind: .concealed, value: nil),
                .init(label: "one-time password", kind: .otp, value: nil),
                .init(label: ItemText.recoveryCodes, kind: .concealed, value: nil),
            ], loadedNotes: nil, notes: ""), password: nil)
            let edited = try await b.item("selftest/github")
            say("after edit: \(edited.fields.map { "\($0.label)=\($0.value ?? "<hidden>")" }) notes=\(edited.hasNotes)")
            say("after edit, password kept: \(try await b.reveal("selftest/github", field: "password", password: nil))")
            let codes = try await b.reveal("selftest/github", field: ItemText.recoveryCodes, password: nil)
            say("\(ItemText.codes(in: codes) == ["aaaa-1111", "bbbb-2222"] ? "" : "FAIL: ")after edit, recovery codes kept")
            say("generate: \(try await b.generate(length: 20, symbols: false).count) chars")
            let scanned = try await b.scanCard(lines: ["VISA", "4242 4242 4242 4242", "VALID THRU 08/29", "SAMUS ARAN"])
            let expected = ScannedCard(number: "4242424242424242", expiry: "08/29", cardholder: "SAMUS ARAN")
            say("\(scanned == expected ? "" : "FAIL: ")scan card: \(scanned)")
            let found = try await b.findings(breaches: false)
            say("\(found.first?.name == "selftest/github" && found[0].weak ? "" : "FAIL: ")findings: \(found.map { "\($0.name) \($0.reasons)" })")
            say("\(try await b.breachPrefixes().allSatisfy { $0.count == 5 } ? "" : "FAIL: ")breach prefixes are 5 characters")
            if let shown = found.first { try await b.dismissFinding(shown, dismissed: true) }
            say("\(try await b.findings(breaches: false).first?.dismissed == true ? "" : "FAIL: ")finding dismissed")
            try await b.edit(EditRequest(name: "selftest/github", changes: [
                .set(label: "password", kind: .concealed, value: "hunter3!")]), password: nil)
            let changed = try await b.item("selftest/github")
            if let shown = found.first {
                let refused = (try? await b.dismissFinding(shown, dismissed: true)) == nil
                say("\(refused ? "" : "FAIL: ")an out-of-date warning can't be dismissed")
            }
            let old = try await b.revealOldPassword("selftest/github", index: 0, replaced: changed.passwordHistory.first ?? 0)
            say("\(old == "hunter2!" ? "" : "FAIL: ")the replaced password is in the history")
            try await b.edit(EditRequest(name: "selftest/github", changes: [.clearPasswordHistory]), password: nil)
            say("\(try await b.item("selftest/github").passwordHistory.isEmpty ? "" : "FAIL: ")history cleared")
            try await b.delete("selftest/github", password: nil)
            // A secret's key: replaced, put back, replaced again, and finished.
            if !s.touchIdEnabled {
                let pw = "selftest-password"
                try await b.save(SaveRequest(name: "selftest/key", kind: .secret, fields: [
                    .init(label: "value", kind: .concealed, value: "old"),
                    .init(label: "key id", kind: .text, value: "id-old"),
                    .init(label: "key page", kind: .text, value: "https://example.com/keys"),
                ], notes: ""), password: nil)
                func key() async throws -> ItemDetail { try await b.item("selftest/key") }
                func value() async throws -> String { try await b.reveal("selftest/key", field: "value", password: nil) }
                func edit(_ change: EditChange, _ password: String?) async throws {
                    try await b.edit(EditRequest(name: "selftest/key", changes: [change]), password: password)
                }
                var draft = KeyReplacement(try await key())!
                draft.value = "new"
                draft.fields[0].text = "id-new"
                do {
                    try await b.edit(draft.request, password: nil)
                    say("FAIL: a key replaced without Touch ID or the password")
                } catch let e as BackendError where e.needsPassword {
                    say("replacing a key asks for the password: ok")
                }
                try await b.edit(draft.request, password: pw)
                var now = try await key()
                var ok = try await value() == "new" && now.value("key id") == "id-new" && now.rotation?.state == .unfinished
                    && now.oldKeyFields.count == 2 && now.rotation?.keyPageURL != nil
                say("\(ok ? "" : "FAIL: ")key replaced, old one kept")
                try await edit(.undoRotation, pw)
                now = try await key()
                ok = try await value() == "old" && now.value("key id") == "id-old" && now.rotation?.state == RotationInfo.State.none
                say("\(ok ? "" : "FAIL: ")old key put back")
                try await b.edit(draft.request, password: pw)
                try await edit(.confirmRevoked, nil)
                now = try await key()
                say("\(now.rotation?.state == .revoked && now.rotation?.deletedOn != nil ? "" : "FAIL: ")old key confirmed revoked, without asking")
                say("\(try await b.keyUses("selftest/key").uses.isEmpty ? "" : "FAIL: ")no uses in the audit log")
                try await b.delete("selftest/key", password: pw)
            }
            // A card needs Touch ID or the master password. Without Touch ID
            // set up (a throwaway vault), the backend asks for the password.
            if !s.touchIdEnabled {
                let card = SaveRequest(name: "selftest/card", kind: .card, fields: [
                    .init(label: "number", kind: .concealed, value: "4242 4242 4242 4242"),
                ], notes: "")
                do {
                    try await b.save(card, password: nil)
                    say("FAIL: a card saved without Touch ID or the password")
                } catch let e as BackendError where e.needsPassword {
                    say("card without a password asks for one: ok")
                }
                try await b.save(card, password: "selftest-password")
                let number = try await b.reveal("selftest/card", field: "number", password: "selftest-password")
                say("\(number == "4242424242424242" ? "" : "FAIL: ")card saved and shown with the password")
                try await b.delete("selftest/card", password: nil)
            }
            s = try await b.status()
            say("selftest: ok (locked=\(s.locked))")
            exit(0)
        } catch {
            say("selftest: FAILED: \(error.localizedDescription)")
            exit(1)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// `--mock --snapshot out.png [--select NAME] [--locked] [--quick-access]`:
    /// render the window (with sample data, never your vault) and quit.
    private func snapshot(to path: String) async {
        try? await Task.sleep(for: .seconds(1.5))
        if options.passwordCheck { model.filter = .passwordCheck }
        // Never with your vault: it would save the setting and look things up.
        if options.breachCheck, options.mock { model.breachCheck = true }
        if let name = options.select { await model.select(name) }
        if options.quickAccessSnapshot { quickAccess?.show() }
        if let field = options.reveal {
            // Left waiting if it asks for the password: the snapshot shows the prompt.
            if options.quickAccessSnapshot, let item = model.items.first(where: { $0.name == options.select }) {
                Task { _ = await model.copyPrimary(item, from: .quickAccess) }
            } else {
                Task { _ = await model.reveal(field) }
            }
        }
        if options.importPreview {
            model.importFile = ImportFile(url: URL(fileURLWithPath: "/Users/you/Downloads/Chrome Passwords.csv"))
        }
        if let name = options.editor {
            if name == "choose" {
                model.editor = .choose(model.suggestedKind)
            } else if name == "new" {
                model.editor = .new(.login)
            } else if name.hasPrefix("new-"), let kind = ItemKind(rawValue: String(name.dropFirst(4))) {
                model.editor = .new(kind)
            } else if name == "replace" || name == "replaced" {
                model.replacing = model.detail.flatMap(KeyReplacement.init)
                model.replacing?.replaced = name == "replaced"
            } else if let detail = model.detail {
                model.editor = .edit(detail)
            }
        }
        try? await Task.sleep(for: .seconds(1.0))
        if !options.quickAccessSnapshot, let w = NSApp.windows.first(where: { $0.title == "stash" }) {
            w.setContentSize(options.size ?? NSSize(width: 1240, height: 760))
            try? await Task.sleep(for: .seconds(0.6))
        }
        let main = NSApp.windows.first { $0.title == "stash" && $0.isVisible }
        let window = options.quickAccessSnapshot
            ? NSApp.windows.first { $0 is QuickAccessPanel }
            : (options.editor != nil || options.importPreview || model.passwordPrompt != nil ? main?.attachedSheet : main)
        if let view = window?.contentView?.superview ?? window?.contentView,
           let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
        }
        // terminate(_:) waits on an attached sheet; snapshots hold only mock data.
        exit(0)
    }
}

struct LaunchOptions {
    var mock = false
    var locked = false
    var snapshot: String?
    var select: String?
    var quickAccessSnapshot = false
    /// Snapshots: show Password Check, and with the breach check on (only
    /// with --mock: sample data, and nothing is looked up).
    var passwordCheck = false
    var breachCheck = false
    var selftest = false
    var modeltest = false
    /// Snapshots: show the import sheet (sample data).
    var importPreview = false
    var appearance: String?
    /// `new`, or `edit`, `replace`, or `replaced` (with --select).
    var editor: String?
    /// `--size 900x600`, for checking narrow layouts.
    var size: NSSize?
    /// Snapshots: Touch ID isn't set up, so sensitive items ask for the
    /// master password.
    var noTouchID = false
    /// Snapshots: reveal this field of the selected item (or, with
    /// --quick-access, copy the selected item from Quick Access).
    var reveal: String?

    static func parse() -> LaunchOptions {
        var o = LaunchOptions()
        var args = CommandLine.arguments.dropFirst().makeIterator()
        while let arg = args.next() {
            switch arg {
            case "--mock": o.mock = true
            case "--locked": o.locked = true
            case "--snapshot": o.snapshot = args.next()
            case "--select": o.select = args.next()
            case "--quick-access": o.quickAccessSnapshot = true
            case "--password-check": o.passwordCheck = true
            case "--breach-check": o.breachCheck = true
            case "--selftest": o.selftest = true
            case "--modeltest": o.modeltest = true; o.mock = true
            case "--import-preview": o.importPreview = true
            case "--appearance": o.appearance = args.next()
            case "--editor": o.editor = args.next()
            case "--no-touch-id": o.noTouchID = true
            case "--reveal": o.reveal = args.next()
            case "--card-back": PremiumCard.startFlipped = true
            case "--size":
                let parts = (args.next() ?? "").split(separator: "x").compactMap { Double($0) }
                if parts.count == 2 { o.size = NSSize(width: parts[0], height: parts[1]) }
            default: break
            }
        }
        return o
    }
}

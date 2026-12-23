import Foundation
import SwiftUI
import Testing
@testable import Stash

/// Answers lookups without a network, and records what was sent.
actor FakeLookup: BreachLookup {
    private(set) var asked: [String] = []
    private var failing: Bool
    private let hangs: Bool

    init(failing: Bool = false, hangs: Bool = false) {
        self.failing = failing
        self.hangs = hangs
    }

    func recover() { failing = false }

    func answer(prefix: String) async throws -> String {
        asked.append(prefix)
        if hangs { try await Task.sleep(for: .seconds(60)) }
        if failing { throw BackendError(code: -32000, message: "offline") }
        return "answer"
    }
}

/// Settings with the breach check already on, so turning it on doesn't start
/// a check in the background of a test that runs its own. Saves nothing.
final class BreachCheckOn: UserDefaults {
    override func bool(forKey: String) -> Bool { true }
    override func set(_ value: Bool, forKey: String) {}
}

@MainActor
struct PasswordCheckTests {
    let backend = ScriptedBackend()

    @Test func nothingIsLookedUpWhileItsOff() async {
        backend.prefixes = ["5BAA6"]
        let lookup = FakeLookup()
        let model = AppModel(backend: backend, lookup: lookup)
        #expect(!model.breachCheck)
        await model.reload()
        await model.checkBreaches()
        #expect(await lookup.asked.isEmpty)
        #expect(!backend.sent.contains("breach_prefixes"))
        #expect(backend.sent.contains("findings") && !backend.sent.contains("findings+breaches"))
    }

    @Test func eachPrefixIsLookedUpOnce() async {
        backend.prefixes = (0..<20).map { String(format: "%05X", $0) }
        let all = Set(backend.prefixes)
        let lookup = FakeLookup()
        let model = AppModel(backend: backend, lookup: lookup, settings: BreachCheckOn())
        await model.checkBreaches()
        #expect(await lookup.asked.count == 20)
        #expect(await Set(lookup.asked) == all)
        #expect(model.breachStatus == .done)
    }

    @Test func aFailedLookupSaysSoAndCanBeTriedAgain() async {
        backend.prefixes = ["5BAA6"]
        let lookup = FakeLookup(failing: true)
        let model = AppModel(backend: backend, lookup: lookup, settings: BreachCheckOn())
        await model.checkBreaches()
        #expect(model.breachStatus == .failed("offline"))
        // It's shown there, not as an error over the window.
        #expect(model.error == nil)
        await lookup.recover()
        await model.checkBreaches()
        #expect(model.breachStatus == .done)
    }

    @Test(arguments: [("breach_prefixes", 0), ("breach_answer", 6)])
    func turningItOffStopsAtOnce(during request: String, sent: Int) async {
        backend.prefixes = (0..<20).map { String(format: "%05X", $0) }
        let lookup = FakeLookup()
        let model = AppModel(backend: backend, lookup: lookup, settings: BreachCheckOn())
        backend.during[request] = { model.breachCheck = false }
        await model.checkBreaches()
        // At most the ones already on their way.
        #expect(await lookup.asked.count <= sent)
        #expect(model.breachStatus == .idle)
    }

    @Test func breachesFoundBeforeAFailureStillShow() async {
        backend.prefixes = ["5BAA6"]
        let model = AppModel(backend: backend, lookup: FakeLookup(failing: true), settings: BreachCheckOn())
        backend.found = [PasswordFinding(name: "github", breached: 3)]
        await model.checkBreaches()
        #expect(model.breachStatus == .failed("offline"))
        #expect(model.findings.first?.breached == 3)
    }

    @Test func anEmptyListSaysOnlyWhatWasChecked() async {
        let off = AppModel(backend: backend, lookup: FakeLookup())
        #expect(off.noFindingsNote == "Your passwords haven't been checked.")
        await off.reload()
        #expect(off.noFindingsNote.hasSuffix("Breaches haven't been checked."))

        let model = AppModel(backend: backend, lookup: FakeLookup(), settings: BreachCheckOn())
        await model.checkBreaches()
        #expect(model.noFindingsNote == "No weak, reused, similar, or known breached passwords found.")
        backend.found = [PasswordFinding(name: "github", weak: true, dismissed: true)]
        await model.checkBreaches()
        #expect(model.noFindingsNote == "No warnings except the ones you dismissed.")
        backend.script["findings+breaches"] = [ScriptedBackend.failed]
        await model.checkBreaches()
        #expect(!model.findingsChecked)
        #expect(model.noFindingsNote == "Your passwords haven't been checked.")
    }

    @Test func turningItOnBeforeThereIsAVaultLeavesTheScreenAlone() async {
        let model = AppModel(backend: backend, lookup: FakeLookup())
        model.screen = .createVault
        backend.script["findings+breaches"] = [ScriptedBackend.locked]
        model.breachCheck = true
        for _ in 0..<100 { await Task.yield() }
        #expect(model.screen == .createVault)
        #expect(backend.sent.isEmpty)
    }

    @Test func aRevealedValueHidesUnlessItsTimerWasCancelled() async {
        var shown: String? = "first"
        let revealed = Binding(get: { shown }, set: { shown = $0 })
        // Hidden and revealed again: the first timer is cancelled.
        let first = Task { await hide(revealed, after: .seconds(60)) }
        await Task.yield()
        shown = "second"
        first.cancel()
        await first.value
        #expect(shown == "second")
        await hide(revealed, after: .zero)
        #expect(shown == nil)
    }

    @Test(.timeLimit(.minutes(1))) func aSlowNetworkDoesntHoldUpASave() async {
        backend.prefixes = ["5BAA6"]
        let model = AppModel(backend: backend, lookup: FakeLookup(hangs: true), settings: BreachCheckOn())
        let start = ContinuousClock.now
        await model.reload()
        #expect(ContinuousClock.now - start < .seconds(10))
    }

    @Test func aLockForgetsTheFindings() async {
        backend.found = [PasswordFinding(name: "github", weak: true)]
        let model = AppModel(backend: backend, lookup: FakeLookup())
        await model.reload()
        #expect(model.count(.passwordCheck) == 1)
        backend.script["findings"] = [ScriptedBackend.locked]
        await model.reload()
        #expect(model.findings.isEmpty && model.screen == .locked)
    }

    @Test func dismissingSendsTheWarningThatWasShown() async {
        let shown = PasswordFinding(name: "github", breached: 3, passwordTag: "a1")
        backend.found = [shown]
        let model = AppModel(backend: backend, lookup: FakeLookup())
        await model.reload()
        await model.dismiss(model.findings[0], true)
        #expect(backend.dismissals.count == 1)
        #expect(backend.dismissals.first?.finding == shown && backend.dismissals.first?.dismissed == true)
        #expect(model.error == nil)
    }

    @Test func aRefusedDismissalShowsWhatsTrueNowAndSaysWhy() async {
        backend.found = [PasswordFinding(name: "github", weak: true, passwordTag: "a1")]
        let model = AppModel(backend: backend, lookup: FakeLookup())
        await model.reload()
        let now = PasswordFinding(name: "github", weak: true, passwordTag: "b2")
        backend.found = [now]
        backend.script["dismiss"] = [ScriptedBackend.failed]
        await model.dismiss(model.findings[0], true)
        #expect(model.findings == [now])
        #expect(model.error == "it broke")
    }

    @Test func comingBackToTheAppChecksAgain() async {
        let model = AppModel(backend: backend, lookup: FakeLookup())
        await model.cameBack()
        #expect(backend.sent.isEmpty)
        model.screen = .unlocked
        // Nothing open is closed, and no error is cleared.
        model.editor = .new(.login)
        await model.cameBack()
        model.editor = nil
        model.error = "it broke"
        await model.cameBack()
        #expect(backend.sent.isEmpty && model.error == "it broke")
        model.error = nil
        backend.found = [PasswordFinding(name: "github", weak: true)]
        await model.cameBack()
        #expect(model.findings == backend.found)
    }

    @Test func onlyAHashPrefixIsEverSent() throws {
        let request = try PwnedPasswords.request(prefix: "5BAA6")
        #expect(request.url?.absoluteString == "https://api.pwnedpasswords.com/range/5BAA6")
        #expect(request.value(forHTTPHeaderField: "Add-Padding") == "true")
        for bad in ["", "5BAA", "5BAA61", "hunte", "../.."] {
            #expect(throws: BackendError.self) { try PwnedPasswords.request(prefix: bad) }
        }
    }

    @Test func reasonsReadNaturally() {
        let f = PasswordFinding(name: "a", breached: 1, reusedWith: ["b"], similarTo: ["c", "d", "e", "f"])
        #expect(f.reasons == [.breached, .reused, .similar])
        #expect(f.explain(.breached) == "It has appeared in known data breaches (1 time).")
        #expect(f.explain(.reused) == "It's also the password for b.")
        #expect(f.explain(.similar) == "It's a small variation of the password for c, d, and 2 more.")
    }

    @Test func onlyWebsitesOpen() {
        let site = { (url: String?) in PasswordFinding(name: "a", url: url).website?.absoluteString }
        #expect(site("github.com") == "https://github.com")
        #expect(site("http://localhost:3000") == "http://localhost:3000")
        for bad in [nil, "", "file:///etc/passwd", "ssh://host", "javascript:alert(1)"] {
            #expect(site(bad) == nil)
        }
    }
}

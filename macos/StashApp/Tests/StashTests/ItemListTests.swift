import SwiftUI
import Testing
@testable import Stash

/// Moving through the item list with the arrow keys, and what the list says
/// when it's empty.
@MainActor
struct ItemListTests {
    /// Sorted by title: github, then cards/visa.
    private func model() -> AppModel {
        let model = AppModel(backend: ScriptedBackend())
        model.items = [
            .init(name: "github", kind: .login, username: "octocat", url: nil, hasOtp: true, updated: 0),
            .init(name: "cards/visa", kind: .card, username: nil, url: nil, hasOtp: false, updated: 0),
        ]
        return model
    }

    @Test func arrowsStartAtTheEnds() {
        let model = model()
        #expect(model.neighbor(1) == "github")
        #expect(model.neighbor(-1) == "cards/visa")
    }

    @Test func arrowsMoveAndStopAtTheEnds() {
        let model = model()
        model.selection = "github"
        #expect(model.neighbor(1) == "cards/visa")
        #expect(model.neighbor(-1) == "github")
        model.selection = "cards/visa"
        #expect(model.neighbor(1) == "cards/visa")
    }

    @Test func aSelectionThatIsFilteredOutStartsOver() {
        let model = model()
        model.selection = "github"
        model.filter = .kind(.card)
        #expect(model.neighbor(1) == "cards/visa")
        model.filter = .kind(.ssh)
        #expect(model.neighbor(1) == nil)
    }

    @Test func aSlowItemDoesNotReplaceTheOneMovedTo() async {
        let backend = ScriptedBackend()
        let model = AppModel(backend: backend)
        await model.reload()
        backend.slow = "github"

        async let first: Void = model.select("github")
        for _ in 0..<1000 where !backend.isWaiting { await Task.yield() }
        #expect(backend.isWaiting)
        await model.select("cards/visa")
        #expect(model.detail?.name == "cards/visa")

        backend.release()
        await first
        #expect(model.selection == "cards/visa")
        #expect(model.detail?.name == "cards/visa")
    }

    @Test func aRowOffersOnlyWhatItHas() {
        let items = model().items
        #expect(RowCopy.offered(for: items[0]) == [.username, .main, .otp])
        #expect(RowCopy.offered(for: items[1]) == [.main])
        let note = ItemSummary(name: "wifi", kind: .note, username: nil, url: nil, hasOtp: false, updated: 0)
        #expect(RowCopy.offered(for: note).isEmpty)
    }

    @Test func theKeysHeldWithReturnPickWhatToCopy() {
        #expect(RowCopy.pressed(with: []) == .main)
        #expect(RowCopy.pressed(with: .shift) == .username)
        #expect(RowCopy.pressed(with: .option) == .otp)
        #expect(RowCopy.pressed(with: [.option, .capsLock]) == .otp)
        #expect(RowCopy.pressed(with: .command) == nil)
        #expect(RowCopy.pressed(with: [.shift, .option]) == nil)
    }

    @Test func voiceOverReadsEveryColumn() {
        let login = ItemSummary(name: "work/aws", kind: .login, username: "sam", url: "https://aws.amazon.com/console",
                                hasOtp: true, updated: Int(Date().timeIntervalSince1970) - 2 * 86_400)
        #expect(login.spoken == "work/aws, \(ItemKind.login.title), sam, aws.amazon.com, has 2FA, updated 2d ago")
        let bare = ItemSummary(name: "token", kind: .secret, username: nil, url: nil, hasOtp: false, updated: 0)
        #expect(bare.spoken == "token, \(ItemKind.secret.title)")
        var rotating = bare
        rotating.unfinishedRotation = "2026-12-19"
        #expect(rotating.spoken == "token, old key not confirmed revoked, \(ItemKind.secret.title)")
    }

    @Test func anEmptyCategorySaysWhatIsMissing() {
        let model = model()
        model.filter = .kind(.ssh)
        #expect(model.emptyMessage == "No SSH keys yet")
        model.filter = .kind(.note)
        #expect(model.emptyMessage == "No secure notes yet")
        model.search = "  "
        #expect(model.emptyMessage == "No secure notes yet")
        model.search = "zzz"
        #expect(model.emptyMessage == "No items match “zzz”")
    }
}

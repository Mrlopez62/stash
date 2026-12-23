import Foundation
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

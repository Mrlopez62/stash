import Foundation
import Testing
@testable import Stash

/// The item editor sends only what changed: these check the change list it
/// builds from the item as loaded and the form as it is now.
struct EditRequestTests {
    let github = ItemDetail(
        name: "github", kind: .login, subtitle: nil, card: nil,
        fields: [
            .init(label: "username", kind: .text, value: "octocat"),
            .init(label: "password", kind: .concealed, value: nil),
            .init(label: "website", kind: .url, value: "https://github.com"),
            .init(label: "Team", kind: .text, value: "core"),
        ],
        hasNotes: true, binary: false, created: 0, updated: 0)

    func edit(_ fields: [SaveField], name: String = "github", loadedNotes: String? = nil, notes: String = "") -> EditRequest {
        EditRequest(original: github, name: name, fields: fields, loadedNotes: loadedNotes, notes: notes)
    }

    let unchanged: [SaveField] = [
        .init(label: "username", kind: .text, value: "octocat"),
        .init(label: "password", kind: .concealed, value: nil),
        .init(label: "website", kind: .url, value: "https://github.com"),
        .init(label: "Team", kind: .text, value: "core"),
    ]

    @Test func aNewKeyIsSentWithOnlyTheFieldsThatChanged() {
        let aws = ItemDetail(
            name: "aws", kind: .secret, subtitle: nil, card: nil,
            fields: [
                .init(label: "value", kind: .concealed, value: nil),
                .init(label: "access key id", kind: .text, value: "AKIAOLD"),
                .init(label: "team", kind: .text, value: "core"),
                .init(label: "region", kind: .text, value: "us"),
            ],
            hasNotes: false, binary: false,
            rotation: RotationInfo(keyPage: "http://example.com", asks: ["access key id", "team", "region"]),
            created: 0, updated: 0)
        var draft = KeyReplacement(aws)!
        #expect(draft.keyPage == nil) // Never anything but https.
        draft.value = " \n"
        #expect(!draft.hasValue)
        draft.value = "new-secret\n"
        draft.fields[0].text = " AKIANEW "
        draft.fields[1].text = "core"
        #expect(draft.hasValue)
        #expect(draft.request.changes == [
            .rotate(value: "new-secret", fields: [.init(label: "access key id", value: "AKIANEW")]),
        ])
        #expect(draft.searchCommand == "grep -rnF 'stash://aws' .")
        #expect(KeyReplacement(github) == nil)
    }

    @Test func aKeyCantBeReplacedWhileItsLastOldOneIsKept() {
        let now = Int(Date().timeIntervalSince1970)
        #expect(RotationInfo().canReplace)
        #expect(!RotationInfo(state: .unfinished).canReplace)
        #expect(!RotationInfo(state: .revoked, deleteAt: now + 60).canReplace)
        // It's due, and the next unlock deletes it.
        #expect(RotationInfo(state: .revoked, deleteAt: now - 60).canReplace)
    }

    @Test func anUntouchedFormSendsNothing() {
        #expect(edit(unchanged).isEmpty)
    }

    @Test func sendsOnlyTheFieldsThatChanged() {
        var fields = unchanged
        fields[0].value = "hubot"
        fields[1].value = "n3w-pa55"
        #expect(edit(fields).changes == [
            .set(label: "username", kind: .text, value: "hubot"),
            .set(label: "password", kind: .concealed, value: "n3w-pa55"),
        ])
    }

    @Test func removesOnlyFieldsTheFormDropped() {
        let fields = unchanged.filter { $0.label != "website" }
        #expect(edit(fields).changes == [.remove(label: "website")])
    }

    @Test func aMatchingLabelIsTheSameField() {
        var fields = unchanged
        fields[3] = .init(label: "team", kind: .text, value: "infra")
        #expect(edit(fields).changes == [.set(label: "Team", kind: .text, value: "infra")])
    }

    @Test func aKindChangeIsSent() {
        var fields = unchanged
        fields[0].kind = .email
        #expect(edit(fields).changes == [.set(label: "username", kind: .email, value: "octocat")])
    }

    @Test func aLoginWithoutAPasswordCanBeEdited() {
        var noPassword = github
        noPassword.fields.remove(at: 1)
        var fields = unchanged
        fields[0].value = "hubot"
        let request = EditRequest(original: noPassword, name: "github", fields: fields, loadedNotes: nil, notes: "")
        #expect(request.changes == [.set(label: "username", kind: .text, value: "hubot")])
    }

    @Test func renamesAndNotes() {
        #expect(edit(unchanged, name: "work/github").rename == "work/github")
        #expect(edit(unchanged).rename == nil)
        // Notes never loaded are kept, whatever the (empty) box says.
        #expect(edit(unchanged, notes: "").notes == nil)
        #expect(edit(unchanged, loadedNotes: "ask Sam", notes: "ask Sam").notes == nil)
        #expect(edit(unchanged, loadedNotes: "ask Sam", notes: "").notes == "")
        var noNotes = github
        noNotes.hasNotes = false
        let typed = EditRequest(original: noNotes, name: "github", fields: unchanged, loadedNotes: nil, notes: "hi")
        #expect(typed.notes == "hi")
    }

    @Test func encodesTheBackendsEditMessage() {
        let request = EditRequest(name: "github", rename: "work/github", notes: nil,
                                  changes: [.set(label: "team", kind: .text, value: "x"), .remove(label: "website")])
        let params = request.params
        #expect(params["name"] as? String == "github")
        let edit = params["edit"] as? [String: Any]
        #expect(edit?["rename"] as? String == "work/github")
        #expect(edit?["notes"] == nil)
        let changes = edit?["changes"] as? [[String: String]]
        #expect(changes == [
            ["op": "set", "label": "team", "kind": "text", "value": "x"],
            ["op": "remove", "label": "website"],
        ])
    }
}

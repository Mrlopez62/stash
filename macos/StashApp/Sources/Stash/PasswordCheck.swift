import Foundation
import SwiftUI

/// What's wrong with one login's password, from the core. Never holds the
/// password.
struct PasswordFinding: Decodable, Identifiable, Equatable {
    var name: String
    var username: String?
    var url: String?
    /// How often it's in known breaches. Only looked up if that's turned on.
    var breached: Int?
    var weak = false
    var reusedWith: [String] = []
    var similarTo: [String] = []
    var dismissed = false
    /// Which password this is about, for the core: says nothing by itself.
    var passwordTag = ""
    /// The standard address for changing a password. Not every site has it.
    var changeUrl: String?
    var id: String { name }

    enum Reason: String { case breached = "Breached", weak = "Weak", reused = "Reused", similar = "Similar" }

    /// Worst first.
    var reasons: [Reason] {
        var reasons: [Reason] = []
        if breached != nil { reasons.append(.breached) }
        if weak { reasons.append(.weak) }
        if !reusedWith.isEmpty { reasons.append(.reused) }
        if !similarTo.isEmpty { reasons.append(.similar) }
        return reasons
    }

    func explain(_ reason: Reason) -> String {
        switch reason {
        case .breached:
            let times = breached ?? 0
            return "It has appeared in known data breaches (\(times.formatted()) time\(times == 1 ? "" : "s"))."
        case .weak: return "It's easy to guess."
        case .reused: return "It's also the password for \(Self.names(reusedWith))."
        case .similar: return "It's a small variation of the password for \(Self.names(similarTo))."
        }
    }

    /// "a", "a and b", "a, b, and 3 more".
    static func names(_ names: [String]) -> String {
        switch names.count {
        case 0...2: names.joined(separator: " and ")
        case 3: "\(names[0]), \(names[1]), and \(names[2])"
        default: "\(names[0]), \(names[1]), and \(names.count - 2) more"
        }
    }

    var changePage: URL? { changeUrl.flatMap(URL.init(string:)) }

    /// The saved website, for sites without the standard address. Only ever
    /// a web page: a saved `file:` or app link isn't opened from here.
    var website: URL? {
        guard let saved = url?.trimmingCharacters(in: .whitespaces), !saved.isEmpty else { return nil }
        let full = saved.contains("://") ? saved : "https://\(saved)"
        guard let url = URL(string: full), ["http", "https"].contains(url.scheme?.lowercased()), url.host() != nil else {
            return nil
        }
        return url
    }
}

// MARK: - Looking up breaches

/// Where leaked passwords' hashes come from.
protocol BreachLookup: Sendable {
    /// Every leaked hash that starts with these 5 characters, as text the
    /// core reads.
    func answer(prefix: String) async throws -> String
}

/// Have I Been Pwned's Pwned Passwords: the only service stash contacts,
/// and only once the user turns it on. It's sent 5 characters of a hash.
struct PwnedPasswords: BreachLookup {
    /// Keeps no cookies or cache.
    private let session = URLSession(configuration: .ephemeral)

    static func request(prefix: String) throws -> URLRequest {
        guard prefix.utf8.count == 5, prefix.allSatisfy({ $0.isASCII && $0.isHexDigit }),
              let url = URL(string: "https://api.pwnedpasswords.com/range/\(prefix)") else {
            throw BackendError(code: -32000, message: "That isn't a hash prefix.")
        }
        var request = URLRequest(url: url, timeoutInterval: 20)
        // Pads every answer to a similar size, so its length gives nothing
        // away to someone watching the network.
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.setValue("stash", forHTTPHeaderField: "User-Agent")
        return request
    }

    func answer(prefix: String) async throws -> String {
        let (data, response) = try await session.data(for: Self.request(prefix: prefix))
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw BackendError(code: -32000, message: "Have I Been Pwned didn't answer.")
        }
        return String(decoding: data, as: UTF8.self)
    }
}

/// How the breach check is going.
enum BreachStatus: Equatable {
    case idle
    case checking(done: Int, total: Int)
    case done
    case failed(String)
}

extension AppModel {
    /// What an empty list means: only what was checked, never that the
    /// passwords are safe.
    var noFindingsNote: String {
        guard findingsChecked else { return "Your passwords haven't been checked." }
        guard findings.isEmpty else { return "No warnings except the ones you dismissed." }
        return breachCheck && breachStatus == .done
            ? "No weak, reused, similar, or known breached passwords found."
            : "No weak, reused, or similar passwords found. Breaches haven't been checked."
    }
}

// MARK: - The list

/// Logins whose passwords should change, in place of the item table.
struct PasswordCheckPane: View {
    @EnvironmentObject var model: AppModel
    @ViewState private var showDismissed = false

    private var active: [PasswordFinding] { model.findings.filter { !$0.dismissed } }
    private var dismissed: [PasswordFinding] { model.findings.filter(\.dismissed) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                Text(model.filter.title)
                    .font(.plex(24, weight: .semibold))
                    .foregroundStyle(Color.ink)
                Text(summary)
                    .font(.plex(13))
                    .foregroundStyle(Color.inkSecondary)
            }
            .padding(.horizontal, 28)
            .padding(.top, 36)
            .padding(.bottom, 18)

            Rectangle().fill(Color.line).frame(height: 1).padding(.horizontal, 28)

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    BreachCheckBar()
                    if active.isEmpty {
                        Text(model.noFindingsNote)
                            .font(.plex(13))
                            .foregroundStyle(Color.inkSecondary)
                            .frame(maxWidth: .infinity, minHeight: 140)
                    } else {
                        list(active)
                    }
                    if !dismissed.isEmpty {
                        Button { showDismissed.toggle() } label: {
                            Label("\(dismissed.count) dismissed", systemImage: showDismissed ? "chevron.down" : "chevron.right")
                                .font(.plex(12.5, weight: .medium))
                                .foregroundStyle(Color.inkSecondary)
                        }
                        .buttonStyle(.plain)
                        if showDismissed { list(dismissed).opacity(0.75) }
                    }
                }
                .padding(.horizontal, 28)
                .padding(.vertical, 22)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }

    private var summary: String {
        switch active.count {
        case 0: model.findingsChecked ? "No warnings." : "Not checked."
        case 1: "1 login has a password you should change."
        default: "\(active.count) logins have passwords you should change."
        }
    }

    private func list(_ findings: [PasswordFinding]) -> some View {
        Card(fill: true) {
            LazyVStack(spacing: 0) {
                ForEach(Array(findings.enumerated()), id: \.element.id) { index, finding in
                    if index > 0 { Rectangle().fill(Color.line).frame(height: 1) }
                    FindingRow(finding: finding, selected: model.selection == finding.name)
                        .onTapGesture {
                            Task { await model.select(model.selection == finding.name ? nil : finding.name) }
                        }
                }
            }
        }
    }
}

private struct FindingRow: View {
    let finding: PasswordFinding
    let selected: Bool
    @ViewState private var hovering = false

    var body: some View {
        HStack(spacing: 11) {
            ItemIcon(kind: .login, size: 26)
            VStack(alignment: .leading, spacing: 3) {
                Text(finding.name)
                    .font(.mono(13, weight: .semibold))
                    .foregroundStyle(Color.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let username = finding.username {
                    Text(username).font(.plex(12)).foregroundStyle(Color.inkTertiary).lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            ForEach(finding.reasons, id: \.self) { ReasonTag(reason: $0) }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(selected ? Color.amberTint : (hovering ? Color.hover : Color.clear))
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
    }
}

private struct ReasonTag: View {
    let reason: PasswordFinding.Reason

    var body: some View {
        Text(reason.rawValue)
            .font(.plex(11.5, weight: .medium))
            .foregroundStyle(reason == .breached ? Color.danger : Color.inkSecondary)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(reason == .breached ? Color.danger.opacity(0.5) : Color.line))
            .fixedSize()
    }
}

/// Whether breaches are checked, and how that's going.
private struct BreachCheckBar: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.plex(13, weight: .medium)).foregroundStyle(Color.ink)
                Text(detail)
                    .font(.plex(12))
                    .foregroundStyle(Color.inkSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if !model.breachCheck {
                Button("Turn On") { model.breachCheck = true }.buttonStyle(SecondaryButtonStyle()).fixedSize()
            } else if case .failed = model.breachStatus {
                Button("Try Again") { Task { await model.checkBreaches() } }.buttonStyle(SecondaryButtonStyle()).fixedSize()
            } else if case .checking = model.breachStatus {
                ProgressView().controlSize(.small)
            }
        }
        .padding(14)
        .background(Color.surfaceRaised, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.line))
    }

    private var title: String {
        guard model.breachCheck else { return "Breach check is off" }
        return switch model.breachStatus {
        case .idle: "Breach check is on"
        case let .checking(done, total): "Checking for breaches: \(done) of \(total)"
        case .done: "Checked for breaches"
        case .failed: "Couldn't check for breaches"
        }
    }

    private var detail: String {
        guard model.breachCheck else { return breachCheckExplanation }
        return switch model.breachStatus {
        case .failed(let why): why
        case .done: "A password that isn't in a known breach can still be unsafe."
        default: "Using Have I Been Pwned."
        }
    }
}

/// What turning it on sends, said the same way everywhere.
let breachCheckExplanation =
    "stash can ask Have I Been Pwned whether your passwords have leaked. It sends the first 5 characters of each password's hash, never the password or the full hash."

// MARK: - In the inspector

/// Why a login's password should change, and where to change it.
struct FindingNotice: View {
    @EnvironmentObject var model: AppModel
    let finding: PasswordFinding

    var body: some View {
        if finding.dismissed {
            HStack {
                Text("Password warning dismissed").font(.plex(12)).foregroundStyle(Color.inkTertiary)
                Spacer()
                Button("Show Again") { Task { await model.dismiss(finding, false) } }
                    .buttonStyle(.plain)
                    .font(.plex(12, weight: .medium))
                    .foregroundStyle(Color.amberText)
            }
        } else {
            VStack(alignment: .leading, spacing: 10) {
                Label("Change this password", systemImage: "exclamationmark.shield")
                    .font(.plex(13.5, weight: .semibold))
                    .foregroundStyle(finding.breached == nil ? Color.amberText : Color.danger)
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(finding.reasons, id: \.self) { reason in
                        Text(finding.explain(reason))
                            .font(.plex(12.5))
                            .foregroundStyle(Color.ink)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Text(advice)
                    .font(.plex(12))
                    .foregroundStyle(Color.inkSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 14) {
                    if let page = finding.changePage {
                        Link("Change Password", destination: page)
                            .foregroundStyle(Color.amberText)
                            .help("Opens \(page.host() ?? "the site")'s change-password page. Not every site has one here; if this one doesn't, use Open Website.")
                    }
                    if let website = finding.website {
                        Link("Open Website", destination: website)
                            .foregroundStyle(Color.amberText)
                    }
                    Button("Dismiss") { Task { await model.dismiss(finding, true) } }
                        .buttonStyle(.plain)
                        .foregroundStyle(Color.inkTertiary)
                        .help("Stop warning about this password. The warning comes back if you change it, or if it turns up in a breach.")
                }
                .font(.plex(12.5, weight: .medium))
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .background(Color.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(finding.breached == nil ? Color.line : Color.danger.opacity(0.5)))
        }
    }

    private var advice: String {
        finding.website == nil
            ? "Add this login's website to get a link for changing it."
            : "Change it on the website, then save the new one here. stash keeps the old one in the password history, in case you need it."
    }
}

/// A login's replaced passwords, each hidden until revealed.
struct PasswordHistoryView: View {
    @EnvironmentObject var model: AppModel
    /// When each was replaced, newest first.
    let replaced: [Int]
    @ViewState private var confirmClear = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Eyebrow(text: "Password history")
                Spacer()
                Button("Clear") { confirmClear = true }
                    .buttonStyle(.plain)
                    .font(.plex(12, weight: .medium))
                    .foregroundStyle(Color.inkTertiary)
            }
            Card(fill: true) {
                VStack(spacing: 0) {
                    ForEach(Array(replaced.enumerated()), id: \.offset) { index, at in
                        if index > 0 { Rectangle().fill(Color.line).frame(height: 1) }
                        OldPasswordRow(index: index, replaced: at)
                    }
                }
            }
        }
        .confirmationDialog("Clear this login's password history?", isPresented: $confirmClear) {
            Button("Clear", role: .destructive) { Task { await model.clearPasswordHistory() } }
        } message: {
            Text("This can't be undone. The current password stays.")
        }
    }
}

private struct OldPasswordRow: View {
    @EnvironmentObject var model: AppModel
    let index: Int
    let replaced: Int
    @ViewState private var revealed: String?

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 5) {
                Text(replaced == 0 ? "Replaced earlier" : "Replaced \(relative(replaced))")
                    .font(.plex(11.5, weight: .medium))
                    .foregroundStyle(Color.inkTertiary)
                Text(revealed ?? concealedMask)
                    .font(.mono(13.5))
                    .foregroundStyle(Color.ink)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 4)
            IconButton(revealed == nil ? "eye" : "eye.slash", help: revealed == nil ? "Reveal" : "Hide") {
                if revealed != nil {
                    revealed = nil
                } else {
                    Task {
                        revealed = await model.revealOldPassword(index, replaced: replaced)
                    }
                }
            }
            IconButton("doc.on.doc", help: "Copy replaced password") {
                Task { await model.copyOldPassword(index, replaced: replaced) }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .hidesAfterAWhile($revealed)
    }
}

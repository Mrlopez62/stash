// The app's only link to the vault: a private `stash app-server` child
// process, spoken to with JSON-RPC over its stdin/stdout. All crypto and
// vault logic lives there, in Rust; this file just moves messages.

import Foundation

struct BackendError: LocalizedError {
    let code: Int
    let message: String
    /// What the master password would approve, where the backend says so:
    /// "edit k, replacing its current value without keeping it".
    var approves: String? = nil

    var errorDescription: String? { message }
    var isLocked: Bool { code == -32001 }
    var isCancelled: Bool { code == -32004 }
    var isWrongPassword: Bool { code == -32003 }
    var needsPassphrase: Bool { code == -32007 }
    /// A card, bank account, or SSH key, or a change to a secret's key, needs
    /// the master password: Touch ID isn't set up or can't be used. Resend the request with `password`.
    var needsPassword: Bool { code == -32008 }
}

/// A new or imported SSH key's public half.
struct SSHKeyInfo: Decodable {
    var publicKey: String
    var fingerprint: String
}

/// What the UI needs from a vault. `RPCBackend` is the real one; `MockBackend`
/// serves sample data for snapshots and previews.
///
/// Views never call this: they go through `AppModel`, whose one call path
/// handles a locked vault, a cancelled Touch ID, and the master password.
/// `password`, where taken, is an Approval for a sensitive item, sent only
/// after the backend answered `needsPassword`.
protocol VaultBackend: AnyObject {
    func status() async throws -> VaultStatus
    func createVault(password: String) async throws
    func unlock(password: String) async throws
    func unlockWithTouchID() async throws
    func lock() async throws
    func list() async throws -> [ItemSummary]
    func item(_ name: String) async throws -> ItemDetail
    func reveal(_ name: String, field: String, password: String?) async throws -> String
    func otp(_ name: String) async throws -> OTPCode
    func otpLink(_ name: String) async throws -> OTPLink
    /// Where a secret was used, as far as the audit log knows.
    func keyUses(_ name: String) async throws -> KeyUses
    /// A free name for a new item, by the core's naming rule.
    func suggestName(_ request: NameRequest) async throws -> String
    /// Create an item.
    func save(_ request: SaveRequest, password: String?) async throws
    /// Change an existing one.
    func edit(_ request: EditRequest, password: String?) async throws
    func delete(_ name: String, password: String?) async throws
    /// What's wrong with the logins' passwords. Says nothing about breaches
    /// unless asked to.
    func findings(breaches: Bool) async throws -> [PasswordFinding]
    /// Dismiss this warning, or show it again. Refused if the login's
    /// password has changed since.
    func dismissFinding(_ finding: PasswordFinding, dismissed: Bool) async throws
    /// The 5-character hash prefixes still to look up.
    func breachPrefixes() async throws -> [String]
    func breachAnswer(prefix: String, answer: String) async throws
    func revealOldPassword(_ name: String, index: Int, replaced: Int) async throws -> String
    func generate(length: Int, symbols: Bool) async throws -> String
    /// The card details the core finds in one picture's text, line by line.
    /// Needs no unlock; the backend remembers nothing.
    func scanCard(lines: [String]) async throws -> ScannedCard
    func enableTouchID(password: String) async throws
    func sshGenerate(name: String, comment: String?, password: String?) async throws -> SSHKeyInfo
    func sshImport(name: String, key: String, passphrase: String?, password: String?) async throws -> SSHKeyInfo
    func importPreview(path: String) async throws -> ImportPreview
    /// `names` are the names the preview showed for `indices`, so the
    /// backend can refuse if the file changed since.
    func importItems(path: String, indices: [Int], names: [String], password: String?) async throws -> ImportResult
}

final class RPCBackend: VaultBackend, @unchecked Sendable {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let lock = NSLock()
    private var nextID = 0
    private var pending: [Int: CheckedContinuation<Data, Error>] = [:]
    private var buffer = Data()

    init() throws {
        process.executableURL = try Self.stashBinary()
        process.arguments = ["app-server"]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.standardError
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            self?.receive(handle.availableData)
        }
        process.terminationHandler = { [weak self] _ in
            self?.failAll(BackendError(code: -32099, message: "The stash backend stopped."))
        }
        try process.run()
    }

    deinit {
        process.terminate()
    }

    /// The `stash` binary: `Contents/Helpers/stash` in the app bundle (not
    /// `MacOS/`, where it would collide with the app's own `Stash` executable
    /// on case-insensitive disks), otherwise `$STASH_BIN`, `~/.cargo/bin/stash`,
    /// or `$PATH`.
    static func stashBinary() throws -> URL {
        let fm = FileManager.default
        // The backend holds the vault key, so a release build only ever runs
        // the copy sealed inside its own bundle: never one picked by an
        // environment variable or $PATH, which another program could set.
        var candidates: [URL] = [
            Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/stash")
        ]
        #if DEBUG
        // Development builds (`swift run`) aren't bundled.
        if let env = ProcessInfo.processInfo.environment["STASH_BIN"] {
            candidates.append(URL(fileURLWithPath: env))
        }
        candidates.append(fm.homeDirectoryForCurrentUser.appendingPathComponent(".cargo/bin/stash"))
        for dir in (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":") {
            candidates.append(URL(fileURLWithPath: String(dir)).appendingPathComponent("stash"))
        }
        #endif
        // Never pick up the app's own executable, which is also named `Stash`
        // on case-insensitive disks.
        let me = Bundle.main.executableURL?.resolvingSymlinksInPath()
        guard let found = candidates.first(where: {
            fm.isExecutableFile(atPath: $0.path) && $0.resolvingSymlinksInPath() != me
        }) else {
            throw BackendError(code: -32098, message: "Couldn't find the stash command-line tool.")
        }
        return found
    }

    private func receive(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        buffer.append(data)
        var lines: [Data] = []
        while let newline = buffer.firstIndex(of: 0x0A) {
            lines.append(buffer.subdata(in: buffer.startIndex..<newline))
            buffer.removeSubrange(buffer.startIndex...newline)
        }
        lock.unlock()
        for line in lines { deliver(line) }
    }

    private func deliver(_ line: Data) {
        guard let message = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
              let id = message["id"] as? Int else { return }
        lock.lock()
        let continuation = pending.removeValue(forKey: id)
        lock.unlock()
        guard let continuation else { return }
        if let error = message["error"] as? [String: Any] {
            continuation.resume(throwing: BackendError(
                code: error["code"] as? Int ?? -32000,
                message: error["message"] as? String ?? "Unknown error",
                approves: (error["data"] as? [String: Any])?["approves"] as? String))
        } else {
            let result = message["result"] ?? [:]
            let data = (try? JSONSerialization.data(withJSONObject: result, options: [.fragmentsAllowed])) ?? Data()
            continuation.resume(returning: data)
        }
    }

    private func failAll(_ error: Error) {
        lock.lock()
        let waiting = pending
        pending.removeAll()
        lock.unlock()
        for (_, c) in waiting { c.resume(throwing: error) }
    }

    private func call(_ method: String, _ params: [String: Any] = [:]) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            nextID += 1
            let id = nextID
            pending[id] = continuation
            lock.unlock()
            let message: [String: Any] = ["jsonrpc": "2.0", "id": id, "method": method, "params": params]
            do {
                var data = try JSONSerialization.data(withJSONObject: message)
                data.append(0x0A)
                try input.fileHandleForWriting.write(contentsOf: data)
            } catch {
                lock.lock()
                let c = pending.removeValue(forKey: id)
                lock.unlock()
                c?.resume(throwing: error)
            }
        }
    }

    private func call<T: Decodable>(_ method: String, _ params: [String: Any] = [:], as: T.Type) async throws -> T {
        let data = try await call(method, params)
        return try JSONDecoder.stash.decode(T.self, from: data)
    }

    func status() async throws -> VaultStatus { try await call("status", as: VaultStatus.self) }
    func createVault(password: String) async throws { _ = try await call("create_vault", ["password": password]) }
    func unlock(password: String) async throws { _ = try await call("unlock", ["method": "password", "password": password]) }
    func unlockWithTouchID() async throws { _ = try await call("unlock", ["method": "touch_id"]) }
    func lock() async throws { _ = try await call("lock") }
    func list() async throws -> [ItemSummary] {
        struct Wrapper: Decodable { let items: [ItemSummary] }
        return try await call("list", as: Wrapper.self).items
    }
    func item(_ name: String) async throws -> ItemDetail { try await call("item", ["name": name], as: ItemDetail.self) }
    func reveal(_ name: String, field: String, password: String?) async throws -> String {
        struct Wrapper: Decodable { let value: String }
        return try await call("reveal", approved(["name": name, "field": field], password), as: Wrapper.self).value
    }
    func otp(_ name: String) async throws -> OTPCode { try await call("otp", ["name": name], as: OTPCode.self) }
    func otpLink(_ name: String) async throws -> OTPLink { try await call("otp_uri", ["name": name], as: OTPLink.self) }
    func keyUses(_ name: String) async throws -> KeyUses { try await call("key_uses", ["name": name], as: KeyUses.self) }
    func suggestName(_ request: NameRequest) async throws -> String {
        struct Wrapper: Decodable { let name: String }
        return try await call("suggest_name", request.params, as: Wrapper.self).name
    }
    func save(_ request: SaveRequest, password: String?) async throws {
        _ = try await call("save", approved(request.params, password))
    }
    func edit(_ request: EditRequest, password: String?) async throws {
        _ = try await call("edit", approved(request.params, password))
    }
    func importPreview(path: String) async throws -> ImportPreview {
        try await call("import_preview", ["path": path], as: ImportPreview.self)
    }
    func importItems(path: String, indices: [Int], names: [String], password: String?) async throws -> ImportResult {
        try await call("import", approved(["path": path, "indices": indices, "names": names], password), as: ImportResult.self)
    }
    func delete(_ name: String, password: String?) async throws {
        _ = try await call("delete", approved(["name": name], password))
    }
    func findings(breaches: Bool) async throws -> [PasswordFinding] {
        struct Wrapper: Decodable { let findings: [PasswordFinding] }
        return try await call("findings", ["breaches": breaches], as: Wrapper.self).findings
    }
    func dismissFinding(_ finding: PasswordFinding, dismissed: Bool) async throws {
        _ = try await call("dismiss_finding", [
            "name": finding.name, "dismissed": dismissed,
            "breached": finding.breached != nil, "password_tag": finding.passwordTag,
        ])
    }
    func breachPrefixes() async throws -> [String] {
        struct Wrapper: Decodable { let prefixes: [String] }
        return try await call("breach_prefixes", as: Wrapper.self).prefixes
    }
    func breachAnswer(prefix: String, answer: String) async throws {
        _ = try await call("breach_answer", ["prefix": prefix, "answer": answer])
    }
    func revealOldPassword(_ name: String, index: Int, replaced: Int) async throws -> String {
        struct Wrapper: Decodable { let value: String }
        return try await call("reveal_old_password", ["name": name, "index": index, "replaced": replaced], as: Wrapper.self).value
    }
    func generate(length: Int, symbols: Bool) async throws -> String {
        struct Wrapper: Decodable { let password: String }
        return try await call("generate", ["length": length, "symbols": symbols], as: Wrapper.self).password
    }
    func scanCard(lines: [String]) async throws -> ScannedCard {
        try await call("scan_card", ["lines": lines], as: ScannedCard.self)
    }
    func enableTouchID(password: String) async throws { _ = try await call("enable_touch_id", ["password": password]) }
    func sshGenerate(name: String, comment: String?, password: String?) async throws -> SSHKeyInfo {
        var params: [String: Any] = ["name": name]
        if let comment { params["comment"] = comment }
        return try await call("ssh_generate", approved(params, password), as: SSHKeyInfo.self)
    }
    func sshImport(name: String, key: String, passphrase: String?, password: String?) async throws -> SSHKeyInfo {
        var params: [String: Any] = ["name": name, "key": key]
        if let passphrase { params["passphrase"] = passphrase }
        return try await call("ssh_import", approved(params, password), as: SSHKeyInfo.self)
    }

    /// `params` with the master password, if one was typed for this request.
    private func approved(_ params: [String: Any], _ password: String?) -> [String: Any] {
        guard let password else { return params }
        var params = params
        params["password"] = password
        return params
    }
}

extension JSONDecoder {
    static let stash: JSONDecoder = {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }()
}

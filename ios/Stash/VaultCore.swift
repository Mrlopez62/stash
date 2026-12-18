// Swift side of the Rust vault core (crates/stash-ffi, through
// StashCore.xcframework). The phone opens the same encrypted vault format
// as the Mac, with the same code.

import Foundation
import StashCore

struct VaultError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// An open vault. Opened off the main thread (Argon2 takes a moment), then
/// used from one thread at a time: the core isn't thread-safe.
final class VaultCore: @unchecked Sendable {
    private var handle: OpaquePointer?

    private init(_ handle: OpaquePointer) { self.handle = handle }

    deinit {
        if let handle { stash_close(handle) }
    }

    /// Throws unless the file is a current stash vault. Needs no password.
    static func check(path: URL) throws {
        var error: UnsafeMutablePointer<CChar>?
        let ok = path.path.withCString { stash_check_vault($0, &error) }
        if !ok { throw take(error) }
    }

    /// The shortest master password a new vault accepts, in characters.
    static var minPasswordLength: Int { Int(stash_min_password_length()) }

    /// A new, empty vault at `path`, open. Argon2 runs here too.
    static func create(path: URL, password: String) throws -> VaultCore {
        var error: UnsafeMutablePointer<CChar>?
        var bytes = Array(password.utf8)
        defer { bytes.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }
        let handle = path.path.withCString { p in
            stash_create(p, bytes, bytes.count, &error)
        }
        guard let handle else { throw take(error) }
        return VaultCore(handle)
    }

    static func open(path: URL, password: String) throws -> VaultCore {
        var error: UnsafeMutablePointer<CChar>?
        var bytes = Array(password.utf8)
        defer { bytes.withUnsafeMutableBufferPointer { $0.update(repeating: 0) } }
        let handle = path.path.withCString { p in
            stash_open_password(p, bytes, bytes.count, &error)
        }
        guard let handle else { throw take(error) }
        return VaultCore(handle)
    }

    /// With the 64 key bytes saved for Face ID.
    static func open(path: URL, keys: Data) throws -> VaultCore {
        guard keys.count == 64 else { throw VaultError(message: "the saved keys are damaged") }
        var error: UnsafeMutablePointer<CChar>?
        let handle = path.path.withCString { p in
            keys.withUnsafeBytes { stash_open_keys(p, $0.bindMemory(to: UInt8.self).baseAddress, &error) }
        }
        guard let handle else { throw take(error) }
        return VaultCore(handle)
    }

    /// The main and sensitive keys, for Face ID to wrap.
    func copyKeys() -> Data? {
        var out = Data(count: 64)
        let ok = out.withUnsafeMutableBytes { stash_copy_keys(handle, $0.bindMemory(to: UInt8.self).baseAddress) }
        return ok ? out : nil
    }

    func list() throws -> [ItemSummary] {
        var error: UnsafeMutablePointer<CChar>?
        return try decode(stash_list(handle, &error), error)
    }

    func item(_ name: String) throws -> ItemDetail {
        var error: UnsafeMutablePointer<CChar>?
        let json = name.withCString { stash_item(handle, $0, &error) }
        return try decode(json, error)
    }

    /// A free name for a new item, by the core's naming rule.
    func suggestName(_ request: NameRequest) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: request.params)
        var error: UnsafeMutablePointer<CChar>?
        let name = String(decoding: data, as: UTF8.self).withCString { stash_suggest_name(handle, $0, &error) }
        guard let name else { throw Self.take(error) }
        defer { stash_string_free(name) }
        return String(cString: name)
    }

    /// One secret value, on demand.
    func reveal(_ name: String, field: String) throws -> String {
        var error: UnsafeMutablePointer<CChar>?
        let value = name.withCString { n in field.withCString { f in stash_reveal(handle, n, f, &error) } }
        guard let value else { throw Self.take(error) }
        defer { stash_string_free(value) }
        return String(cString: value)
    }

    /// Add an item, never replacing one. The same request the Mac app
    /// sends; the core checks it.
    func addItem(_ request: SaveRequest) throws {
        let data = try JSONSerialization.data(withJSONObject: request.params)
        var error: UnsafeMutablePointer<CChar>?
        let ok = request.name.withCString { n in
            String(decoding: data, as: UTF8.self).withCString { stash_add_item(handle, n, $0, &error) }
        }
        if !ok { throw Self.take(error) }
    }

    /// Change an existing item: only what `request` lists changes. The same
    /// edit JSON the Mac app sends.
    func edit(_ request: EditRequest) throws {
        let data = try JSONSerialization.data(withJSONObject: request.edit)
        var error: UnsafeMutablePointer<CChar>?
        let ok = request.name.withCString { n in
            String(decoding: data, as: UTF8.self).withCString { stash_edit_item(handle, n, $0, &error) }
        }
        if !ok { throw Self.take(error) }
    }

    func otp(_ name: String) throws -> OTPCode {
        var error: UnsafeMutablePointer<CChar>?
        let json = name.withCString { stash_otp(handle, $0, &error) }
        return try decode(json, error)
    }

    /// Throws unless this is a usable 2FA key or `otpauth://` link.
    static func checkOTP(_ value: String) throws {
        var error: UnsafeMutablePointer<CChar>?
        let ok = value.withCString { stash_check_otp($0, &error) }
        if !ok { throw take(error) }
    }

    /// The card details the core finds in one picture's text, line by line.
    /// Needs no vault, and the core remembers nothing.
    static func scanCard(lines: [String]) throws -> ScannedCard {
        let request = String(decoding: try JSONEncoder().encode(lines), as: UTF8.self)
        var error: UnsafeMutablePointer<CChar>?
        guard let json = request.withCString({ stash_scan_card($0, &error) }) else { throw take(error) }
        defer { stash_string_free(json) }
        return try JSONDecoder().decode(ScannedCard.self, from: Data(String(cString: json).utf8))
    }

    static func generatePassword(length: Int, symbols: Bool) throws -> String {
        var error: UnsafeMutablePointer<CChar>?
        guard let value = stash_generate_password(length, symbols, &error) else { throw take(error) }
        defer { stash_string_free(value) }
        return String(cString: value)
    }

    func remove(_ name: String) throws {
        var error: UnsafeMutablePointer<CChar>?
        let ok = name.withCString { stash_remove(handle, $0, &error) }
        if !ok { throw Self.take(error) }
    }

    func close() {
        if let handle { stash_close(handle) }
        handle = nil
    }

    private func decode<T: Decodable>(_ json: UnsafeMutablePointer<CChar>?, _ error: UnsafeMutablePointer<CChar>?) throws -> T {
        guard let json else { throw Self.take(error) }
        defer { stash_string_free(json) }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(T.self, from: Data(String(cString: json).utf8))
    }

    private static func take(_ error: UnsafeMutablePointer<CChar>?) -> VaultError {
        guard let error else { return VaultError(message: "something went wrong") }
        defer { stash_string_free(error) }
        return VaultError(message: String(cString: error))
    }
}

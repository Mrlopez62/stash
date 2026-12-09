// Face ID unlock, the same way the Mac's Touch ID helper does it
// (swift/stash-touchid): the vault's keys are encrypted to a Secure
// Enclave key that only works after a Face ID match on this device
// (`biometryCurrentSet`), so enrolling a new face makes the saved keys
// unusable, and you decide whether to turn it back on. The Secure Enclave key
// never leaves the chip; the encrypted blob sits in the app's private
// storage with complete file protection.
//
// On iOS 26 and later the keys are post-quantum (version 2): wrapped under
// both a P-256 and an ML-KEM-768 Secure Enclave key, so a copy of the file
// taken today stays shut even to someone who later breaks P-256 with a
// quantum computer. Version 1 files (P-256 only) still open, and are
// rewrapped as version 2 after the next Face ID unlock.

import CryptoKit
import Foundation
import LocalAuthentication

enum FaceIDKeys {
    private static let info = Data("stash/ios-faceid-wrap/v1".utf8)
    private static let infoV2 = Data("stash/ios-faceid-wrap/v2".utf8)
    /// Starts a version 2 file. A version 1 file starts with the length of
    /// a key handle, which is far too small to look like this.
    private static let magicV2 = Data("stash-faceid-v2\n".utf8)
    private static let mlkemCiphertextLength = 1088

    static var file: URL {
        URL.applicationSupportDirectory.appending(path: "faceid.keys")
    }

    /// Face ID (or Touch ID) and a Secure Enclave are there to use.
    static var available: Bool {
        var error: NSError?
        return SecureEnclave.isAvailable
            && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    static var enrolled: Bool { FileManager.default.fileExists(atPath: file.path) }

    /// Face ID is off until you turn it back on yourself: you said no, turned
    /// it off, or the faces on this iPhone changed. Nothing else undoes it.
    static var turnedOff: Bool {
        get { UserDefaults.standard.bool(forKey: "faceIDTurnedOff") }
        set { UserDefaults.standard.set(newValue, forKey: "faceIDTurnedOff") }
    }

    private static func wrappingKey(_ shared: SharedSecret, ephemeral: Data, recipient: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephemeral + recipient, sharedInfo: info, outputByteCount: 32)
    }

    /// The saved keys are only P-256-protected, and this iPhone could do
    /// better: rewrap them (with `enroll`) once they've unlocked the vault.
    static var needsUpgrade: Bool {
        guard enrolled, hybridAvailable, let blob = try? Data(contentsOf: file) else { return false }
        return !blob.starts(with: magicV2)
    }

    /// iOS 26 or later, with a Secure Enclave that does ML-KEM.
    static var hybridAvailable: Bool {
        if #available(iOS 26.0, *) {
            return (try? SecureEnclave.MLKEM768.PrivateKey()) != nil
        }
        return false
    }

    private static func biometryAccess() throws -> SecAccessControl {
        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &cfError)
        else { throw VaultError(message: "Face ID couldn't be set up") }
        return access
    }

    private static func lengthPrefixed(_ data: Data) -> Data {
        Data([UInt8(data.count >> 8), UInt8(data.count & 0xff)]) + data
    }

    /// Save `keys` (64 bytes) so Face ID can unlock them: post-quantum where
    /// the iPhone can, otherwise as version 1.
    static func enroll(_ keys: Data) throws {
        let blob: Data
        if #available(iOS 26.0, *), hybridAvailable {
            blob = try wrapHybrid(keys)
        } else {
            blob = try wrapClassic(keys)
        }
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try blob.write(to: file, options: [.atomic, .completeFileProtection])
        try PhoneModel.protect(file)
    }

    /// Version 1: u16 BE handle length | P-256 SE key handle | ephemeral
    /// public key (x963, 65 bytes) | ChaChaPoly box.
    private static func wrapClassic(_ keys: Data) throws -> Data {
        let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: try biometryAccess())
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: seKey.publicKey)
        let ephemeralPub = ephemeral.publicKey.x963Representation
        let key = wrappingKey(shared, ephemeral: ephemeralPub, recipient: seKey.publicKey.x963Representation)
        let sealed = try ChaChaPoly.seal(keys, using: key).combined
        return lengthPrefixed(seKey.dataRepresentation) + ephemeralPub + sealed
    }

    /// Version 2, the same as the Mac's Touch ID helper: the keys are
    /// sealed under HKDF of both a P-256 agreement and an ML-KEM-768
    /// decapsulation (two Secure Enclave keys behind one Face ID match),
    /// salted with everything public in the exchange.
    ///
    /// magic | u16 BE length | P-256 SE key handle | u16 BE length |
    /// ML-KEM-768 SE key handle | ephemeral P-256 public key (65 bytes) |
    /// ML-KEM-768 ciphertext (1088 bytes) | ChaChaPoly box
    @available(iOS 26.0, *)
    private static func wrapHybrid(_ keys: Data) throws -> Data {
        let access = try biometryAccess()
        let ecKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let kemKey = try SecureEnclave.MLKEM768.PrivateKey(accessControl: access)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let ecShared = try ephemeral.sharedSecretFromKeyAgreement(with: ecKey.publicKey)
        let ephemeralPub = ephemeral.publicKey.x963Representation
        let encapsulated = try kemKey.publicKey.encapsulate()
        let key = hybridWrappingKey(
            ecShared, encapsulated.sharedSecret,
            ephemeral: ephemeralPub, ecRecipient: ecKey.publicKey.x963Representation,
            kemCiphertext: encapsulated.encapsulated, kemRecipient: kemKey.publicKey.rawRepresentation)
        let sealed = try ChaChaPoly.seal(keys, using: key).combined
        return magicV2 + lengthPrefixed(ecKey.dataRepresentation) + lengthPrefixed(kemKey.dataRepresentation)
            + ephemeralPub + encapsulated.encapsulated + sealed
    }

    private static func hybridWrappingKey(
        _ ecShared: SharedSecret, _ kemShared: SymmetricKey,
        ephemeral: Data, ecRecipient: Data, kemCiphertext: Data, kemRecipient: Data
    ) -> SymmetricKey {
        var secret = ecShared.withUnsafeBytes { Data($0) }
        secret += kemShared.withUnsafeBytes { Data($0) }
        defer { secret.resetBytes(in: 0..<secret.count) }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secret),
            salt: ephemeral + ecRecipient + kemCiphertext + kemRecipient,
            info: infoV2, outputByteCount: 32)
    }

    /// Reads a blob front to back, failing on anything short.
    private struct Reader {
        let data: Data
        var offset: Int

        mutating func take(_ count: Int) throws -> Data {
            guard count >= 0, data.count - offset >= count else { throw FaceIDKeys.damaged }
            defer { offset += count }
            let start = data.startIndex + offset
            return data.subdata(in: start..<start + count)
        }

        mutating func lengthPrefixed() throws -> Data {
            let length = try take(2)
            return try take(Int(length[length.startIndex]) << 8 | Int(length[length.startIndex + 1]))
        }

        mutating func rest() throws -> Data {
            guard offset < data.count else { throw FaceIDKeys.damaged }
            return try take(data.count - offset)
        }
    }

    private static let damaged = VaultError(message: "the Face ID data is damaged")

    /// Ask for Face ID, then decrypt the saved keys. Throws `cancelled`
    /// when the person dismissed the prompt.
    static func unlock(reason: String) async throws -> Data {
        let blob = try Data(contentsOf: file)
        let isV2 = blob.starts(with: magicV2)
        var reader = Reader(data: blob, offset: isV2 ? magicV2.count : 0)
        let ecHandle = try reader.lengthPrefixed()
        let kemHandle = isV2 ? try reader.lengthPrefixed() : Data()
        let ephemeralPub = try reader.take(65)
        let kemCiphertext = isV2 ? try reader.take(mlkemCiphertextLength) : Data()
        let sealed = try reader.rest()

        let context = LAContext()
        do {
            try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        } catch let error as LAError where [.userCancel, .appCancel, .systemCancel, .userFallback].contains(error.code) {
            throw CancellationError()
        }
        let key: SymmetricKey
        do {
            let ecKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: ecHandle, authenticationContext: context)
            let ecShared = try ecKey.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: ephemeralPub))
            if isV2 {
                guard #available(iOS 26.0, *) else { throw FaceIDKeys.damaged }
                let kemKey = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: kemHandle, authenticationContext: context)
                let kemShared = try kemKey.decapsulate(kemCiphertext)
                key = hybridWrappingKey(
                    ecShared, kemShared,
                    ephemeral: ephemeralPub, ecRecipient: ecKey.publicKey.x963Representation,
                    kemCiphertext: kemCiphertext, kemRecipient: kemKey.publicKey.rawRepresentation)
            } else {
                key = wrappingKey(ecShared, ephemeral: ephemeralPub, recipient: ecKey.publicKey.x963Representation)
            }
        } catch {
            // A face was added or removed since. It may not be yours, so it
            // stays off until you choose to trust the faces here now.
            forget()
            turnedOff = true
            throw VaultError(message: "The faces on this iPhone changed, so Face ID is off for stash. Unlock with the password. If the change was yours, turn it back on in Settings.")
        }
        return try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: key)
    }

    static func forget() {
        try? FileManager.default.removeItem(at: file)
    }
}

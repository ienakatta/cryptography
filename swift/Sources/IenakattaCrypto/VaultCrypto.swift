import CryptoKit
import Foundation
import Security

public enum VaultCrypto {
    /// Generate separate 256-bit keys for the vault, device and recovery code.
    public static func generateKey() throws -> SymmetricKey {
        var bytes = Data(count: VaultFormatV1.keyByteCount)
        defer { bytes.resetBytes(in: bytes.indices) }
        try fillRandomBytes(&bytes)
        return SymmetricKey(data: bytes)
    }

    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    public static func wrap(
        _ vaultKey: SymmetricKey, using wrappingKey: SymmetricKey, authenticating context: KeyContext
    ) throws -> Data {
        try validateKey(vaultKey)
        try validateKey(wrappingKey)
        return try vaultKey.withUnsafeBytes { bytes in
            try sealBytes(bytes, using: wrappingKey, authenticating: context.bytes)
        }
    }

    public static func unwrap(
        _ wrappedKey: Data, using wrappingKey: SymmetricKey, authenticating context: KeyContext
    ) throws -> SymmetricKey {
        try validateKey(wrappingKey)
        guard wrappedKey.count == VaultFormatV1.wrappedKeyByteCount else {
            throw VaultError.invalidWrappedKey
        }
        let box = try AES.GCM.SealedBox(combined: wrappedKey)
        var bytes = try AES.GCM.open(box, using: wrappingKey, authenticating: context.bytes)
        defer { bytes.resetBytes(in: bytes.indices) }
        return SymmetricKey(data: bytes)
    }

    /// Returns a 32-byte salt followed by the combined AES-GCM box for the JSON payload.
    public static func seal<Value: Encodable>(
        _ value: Value, using vaultKey: SymmetricKey, authenticating context: RecordContext
    ) throws -> Data {
        try validateKey(vaultKey)
        var salt = Data(count: VaultFormatV1.saltByteCount)
        try fillRandomBytes(&salt)
        let recordKey = deriveRecordKey(from: vaultKey, salt: salt, authenticating: context.bytes)
        var plaintext = try JSONEncoder().encode(value)
        defer { plaintext.resetBytes(in: plaintext.indices) }
        return try salt + sealBytes(plaintext, using: recordKey, authenticating: context.bytes)
    }

    public static func open<Value: Decodable>(
        _ type: Value.Type, from record: Data, using vaultKey: SymmetricKey, authenticating context: RecordContext
    ) throws -> Value {
        try validateKey(vaultKey)
        guard record.count >= VaultFormatV1.minimumRecordByteCount else { throw VaultError.invalidRecord }
        let salt = record.prefix(VaultFormatV1.saltByteCount)
        let recordKey = deriveRecordKey(from: vaultKey, salt: salt, authenticating: context.bytes)
        let box = try AES.GCM.SealedBox(combined: record.dropFirst(VaultFormatV1.saltByteCount))
        var plaintext = try AES.GCM.open(box, using: recordKey, authenticating: context.bytes)
        defer { plaintext.resetBytes(in: plaintext.indices) }
        return try JSONDecoder().decode(type, from: plaintext)
    }

    private static func validateKey(_ key: SymmetricKey) throws {
        guard key.bitCount == VaultFormatV1.keyBitCount else { throw VaultError.invalidKeySize }
    }

    private static func fillRandomBytes(_ bytes: inout Data) throws {
        let status = bytes.withUnsafeMutableBytes { buffer in
            guard let address = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, buffer.count, address)
        }
        guard status == errSecSuccess else { throw VaultError.randomGenerationFailed(status) }
    }

    private static func deriveRecordKey(
        from vaultKey: SymmetricKey, salt: Data, authenticating aad: Data
    ) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: vaultKey, salt: salt,
            info: VaultFormatV1.recordKeyInfo + aad, outputByteCount: VaultFormatV1.keyByteCount)
    }

    private static func sealBytes(
        _ plaintext: some DataProtocol, using key: SymmetricKey, authenticating aad: Data
    ) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        guard let combined = box.combined else { throw VaultError.missingCombinedRepresentation }
        return combined
    }
}

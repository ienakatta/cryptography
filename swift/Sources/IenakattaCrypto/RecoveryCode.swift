import CryptoKit
import Foundation

public enum RecoveryCode {
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ".utf8)
    private static let separator = UInt8(ascii: "-")
    private static let ignoredBytes: [UInt8] = [
        separator, UInt8(ascii: " "), UInt8(ascii: "\t"), UInt8(ascii: "\r"), UInt8(ascii: "\n"),
    ]
    private static let groupSize = 4
    private static let maximumInputBytes = 128
    private static let bitsPerSymbol = 5
    private static let symbolMask = (1 << bitsPerSymbol) - 1
    private static let symbolCount = (VaultFormatV1.keyBitCount + bitsPerSymbol - 1) / bitsPerSymbol
    private static let paddingBits = symbolCount * bitsPerSymbol - VaultFormatV1.keyBitCount

    /// Returns 13 groups of four Base32 symbols, most significant bits first.
    /// Throws `VaultError.invalidKeySize` unless the key is 256 bits.
    public static func encode(_ key: SymmetricKey) throws -> String {
        guard key.bitCount == VaultFormatV1.keyBitCount else { throw VaultError.invalidKeySize }
        let separatorCount = (symbolCount - 1) / groupSize
        var output = Data(capacity: symbolCount + separatorCount)
        defer { output.resetBytes(in: output.indices) }

        var symbolsWritten = 0
        func appendSymbol(_ value: Int) {
            if symbolsWritten > 0 && symbolsWritten.isMultiple(of: groupSize) {
                output.append(separator)
            }
            output.append(alphabet[value & symbolMask])
            symbolsWritten += 1
        }

        key.withUnsafeBytes { bytes in
            var buffer = 0
            var bits = 0
            for byte in bytes {
                buffer = (buffer << UInt8.bitWidth) | Int(byte)
                bits += UInt8.bitWidth
                while bits >= bitsPerSymbol {
                    bits -= bitsPerSymbol
                    appendSymbol(buffer >> bits)
                }
            }
            appendSymbol(buffer << paddingBits)
        }
        return String(decoding: output, as: UTF8.self)
    }

    /// The 128-byte limit includes spaces, tabs, CR, LF and hyphens, which the decoder skips.
    /// Letters are case-insensitive. O maps to 0, I and L to 1.
    /// Unwrap the vault key to verify that the code matches this vault.
    public static func decode(_ text: String) throws -> SymmetricKey {
        guard text.utf8.count <= maximumInputBytes else { throw VaultError.invalidRecoveryCode }
        var bytes = Data(capacity: VaultFormatV1.keyByteCount)
        defer { bytes.resetBytes(in: bytes.indices) }
        var buffer = 0
        var bits = 0
        var count = 0
        for byte in text.utf8 {
            if ignoredBytes.contains(byte) { continue }
            guard count < symbolCount, let value = symbolValue(byte) else {
                throw VaultError.invalidRecoveryCode
            }
            count += 1
            buffer = (buffer << bitsPerSymbol) | value
            bits += bitsPerSymbol
            if bits >= UInt8.bitWidth {
                bits -= UInt8.bitWidth
                bytes.append(UInt8(truncatingIfNeeded: buffer >> bits))
            }
        }
        // Only the high bit of the last symbol belongs to the key.
        guard count == symbolCount, buffer & ((1 << paddingBits) - 1) == 0 else {
            throw VaultError.invalidRecoveryCode
        }
        return SymmetricKey(data: bytes)
    }

    private static func symbolValue(_ byte: UInt8) -> Int? {
        let lowercase = UInt8(ascii: "a")...UInt8(ascii: "z")
        let caseOffset = UInt8(ascii: "a") - UInt8(ascii: "A")
        let upper = lowercase.contains(byte) ? byte - caseOffset : byte
        switch upper {
        case UInt8(ascii: "O"): return 0
        case UInt8(ascii: "I"), UInt8(ascii: "L"): return 1
        default: return alphabet.firstIndex(of: upper)
        }
    }
}

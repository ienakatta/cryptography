import CryptoKit
import Foundation
import IenakattaCrypto
import Testing

struct RecoveryCodeTests {
    private struct Vectors: Decodable {
        struct Example: Decodable {
            let key: Data
            let code: String
            let aliases: [String]?
        }
        let valid: [Example]
        let invalid: [String: String]
    }

    /// Preserve the v1 spellings and key mappings so previously issued codes
    /// keep working. Add new examples without replacing the original cases.
    @Test func knownKeyAndAcceptedSpellings() throws {
        let examples = try loadTestVector(Vectors.self, from: "recovery-code-v1").valid
        try #require(!examples.isEmpty)
        for example in examples {
            let key = SymmetricKey(data: example.key)
            #expect(try RecoveryCode.encode(key) == example.code)
            #expect(try RecoveryCode.decode(example.code) == key)
            for alias in example.aliases ?? [] {
                #expect(try RecoveryCode.decode(alias) == key)
            }
        }
    }

    @Test func generatedKeysRoundTrip() throws {
        for _ in 0..<8 {
            let key = try VaultCrypto.generateKey()
            let encoded = try RecoveryCode.encode(key)
            let groups = encoded.split(separator: "-")
            #expect(encoded.utf8.count == 64)
            #expect(groups.count == 13)
            #expect(groups.allSatisfy { $0.count == 4 })
            #expect(try RecoveryCode.decode(encoded) == key)
        }
    }

    @Test func rejectsUnsupportedKeySizes() {
        for size in [SymmetricKeySize.bits128, .bits192] {
            #expect(throws: VaultError.invalidKeySize) {
                try RecoveryCode.encode(SymmetricKey(size: size))
            }
        }
    }

    @Test func rejectsMalformedInput() throws {
        let examples = try loadTestVector(Vectors.self, from: "recovery-code-v1").invalid
        try #require(!examples.isEmpty)
        for (name, text) in examples {
            #expect(throws: VaultError.invalidRecoveryCode, "\(name)") { try RecoveryCode.decode(text) }
        }
    }

    @Test func onlyZeroAndGHaveZeroPaddingBits() throws {
        let prefix = String(repeating: "0", count: 51)
        for last in "0123456789ABCDEFGHJKMNPQRSTVWXYZ" {
            let text = prefix + String(last)
            if last == "0" || last == "G" {
                let key = try RecoveryCode.decode(text)
                var expected = Data(count: 32)
                expected[31] = last == "0" ? 0 : 1
                #expect(key == SymmetricKey(data: expected))
            } else {
                #expect(throws: VaultError.invalidRecoveryCode) { try RecoveryCode.decode(text) }
            }
        }
    }
}

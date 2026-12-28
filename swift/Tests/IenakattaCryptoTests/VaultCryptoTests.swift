import CryptoKit
import Foundation
import IenakattaCrypto
import Testing

struct VaultCryptoTests {
    private let entryID = UUID()
    private let vaultID = UUID()

    private var entryContext: RecordContext {
        VaultHeader.entryAAD(vaultID: vaultID, entryID: entryID, revision: 1)
    }

    @Test func pendingContextRequiresHeaderDigest() {
        for size in [0, 31, 33] {
            #expect(throws: VaultError.invalidHeader) {
                try VaultHeader.pendingAAD(headerDigest: Data(count: size))
            }
        }
    }

    /// RFC 5869 Appendix A.1 defines the expected bytes. Check discrepancies
    /// against the RFC before correcting a transcription error.
    @Test func hkdfMatchesRFC5869Case1() throws {
        struct Vector: Decodable {
            let inputKeyMaterial: Data
            let salt: Data
            let info: Data
            let outputByteCount: Int
            let expectedKey: Data
        }

        let vector = try loadTestVector(Vector.self, from: "hkdf-sha256")
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: vector.inputKeyMaterial),
            salt: vector.salt, info: vector.info, outputByteCount: vector.outputByteCount)
        #expect(derived == SymmetricKey(data: vector.expectedKey))
    }

    /// McGrew and Viega's GCM test case 13 defines the ciphertext and tag.
    /// Never regenerate the expected values from the implementation under test.
    @Test func aes256MatchesGCMCase13() throws {
        struct Vector: Decodable {
            let key: Data
            let nonce: Data
            let aad: Data
            let plaintext: Data
            let expectedCiphertext: Data
            let expectedTag: Data
        }

        let vector = try loadTestVector(Vector.self, from: "aes-256-gcm")
        let box = try AES.GCM.seal(
            vector.plaintext, using: SymmetricKey(data: vector.key),
            nonce: AES.GCM.Nonce(data: vector.nonce), authenticating: vector.aad)
        #expect(box.ciphertext == vector.expectedCiphertext)
        #expect(box.tag == vector.expectedTag)
    }

    @Test func wrapsGeneratedKey() throws {
        let key = try VaultCrypto.generateKey()
        let wrappingKey = try VaultCrypto.generateKey()
        #expect(key.bitCount == 256)
        #expect(key != wrappingKey)
        let aad = VaultHeader.deviceAAD(vaultID: vaultID, slotID: UUID())
        let envelope = try VaultCrypto.wrap(key, using: wrappingKey, authenticating: aad)
        #expect(envelope.count == 60)
        #expect(try VaultCrypto.unwrap(envelope, using: wrappingKey, authenticating: aad) == key)
        #expect(throws: CryptoKitError.self) {
            try VaultCrypto.unwrap(envelope, using: key, authenticating: aad)
        }
    }

    @Test func rejectsModifiedEnvelope() throws {
        let key = try VaultCrypto.generateKey()
        let wrappingKey = try VaultCrypto.generateKey()
        let context = VaultHeader.recoveryAAD(vaultID: vaultID)
        let envelope = try VaultCrypto.wrap(key, using: wrappingKey, authenticating: context)
        for index in envelope.indices {
            var modified = envelope
            modified[index] ^= 1
            expectAuthenticationFailure("Byte \(index)") {
                try VaultCrypto.unwrap(modified, using: wrappingKey, authenticating: context)
            }
        }
    }

    @Test func deviceEnvelopeRequiresOriginalVaultSlotAndPurpose() throws {
        let key = try VaultCrypto.generateKey()
        let wrappingKey = try VaultCrypto.generateKey()
        let slotID = UUID()
        let device = VaultHeader.deviceAAD(vaultID: vaultID, slotID: slotID)
        let envelope = try VaultCrypto.wrap(key, using: wrappingKey, authenticating: device)
        for context in [
            VaultHeader.deviceAAD(vaultID: UUID(), slotID: slotID),
            VaultHeader.deviceAAD(vaultID: vaultID, slotID: UUID()),
            VaultHeader.recoveryAAD(vaultID: vaultID),
        ] {
            expectAuthenticationFailure() {
                try VaultCrypto.unwrap(envelope, using: wrappingKey, authenticating: context)
            }
        }
    }

    @Test func rejectsWrongVaultKey() throws {
        let key = try VaultCrypto.generateKey()
        let other = try VaultCrypto.generateKey()
        let record = try VaultCrypto.seal("test", using: key, authenticating: entryContext)
        expectAuthenticationFailure() {
            try VaultCrypto.open(String.self, from: record, using: other, authenticating: entryContext)
        }
    }

    @Test func rejectsTruncatedAndExtendedRecords() throws {
        let key = try VaultCrypto.generateKey()
        let record = try VaultCrypto.seal("test", using: key, authenticating: entryContext)
        // Shorter prefixes fail the format check covered by rejectsMalformedLengths.
        for length in 61..<record.count {
            expectAuthenticationFailure("Length \(length)") {
                try VaultCrypto.open(String.self, from: record.prefix(length), using: key, authenticating: entryContext)
            }
        }
        expectAuthenticationFailure() {
            try VaultCrypto.open(String.self, from: record + Data([0]), using: key, authenticating: entryContext)
        }
    }

    @Test(arguments: ["", "First snow.", "雪の日 🌨️\nCafe\u{301} — مرحبا"])
    func roundTripsDiaryText(_ text: String) throws {
        let key = try VaultCrypto.generateKey()
        let aad = entryContext
        let record = try VaultCrypto.seal(text, using: key, authenticating: aad)
        let opened = try VaultCrypto.open(String.self, from: record, using: key, authenticating: aad)
        #expect(opened.utf8.elementsEqual(text.utf8))
    }

    @Test func roundTripsNestedValues() throws {
        struct Diary: Codable, Equatable {
            let entries: [String: [String]]
            let attachment: Data
        }
        let diary = Diary(entries: ["Monday": ["morning", "evening"]], attachment: Data(0...255))
        let key = try VaultCrypto.generateKey()
        let aad = entryContext
        let record = try VaultCrypto.seal(diary, using: key, authenticating: aad)
        #expect(try VaultCrypto.open(Diary.self, from: record, using: key, authenticating: aad) == diary)
    }

    @Test func preservesCodingErrors() throws {
        let key = try VaultCrypto.generateKey()
        let aad = entryContext
        #expect(throws: EncodingError.self) {
            try VaultCrypto.seal(Double.nan, using: key, authenticating: aad)
        }
        let record = try VaultCrypto.seal(0, using: key, authenticating: aad)
        #expect(record.count == 61)
        #expect(try VaultCrypto.open(Int.self, from: record, using: key, authenticating: aad) == 0)
        #expect(throws: DecodingError.self) {
            try VaultCrypto.open(String.self, from: record, using: key, authenticating: aad)
        }
    }

    @Test func rejectsWrongKeySizes() throws {
        let key = try VaultCrypto.generateKey()
        let short = SymmetricKey(size: .bits128)
        let aad = VaultHeader.recoveryAAD(vaultID: vaultID)
        #expect(throws: VaultError.invalidKeySize) {
            try VaultCrypto.wrap(short, using: key, authenticating: aad)
        }
        #expect(throws: VaultError.invalidKeySize) {
            try VaultCrypto.wrap(key, using: short, authenticating: aad)
        }
        #expect(throws: VaultError.invalidKeySize) {
            try VaultCrypto.unwrap(Data(count: 60), using: short, authenticating: aad)
        }
        #expect(throws: VaultError.invalidKeySize) {
            try VaultCrypto.seal("test", using: short, authenticating: entryContext)
        }
        #expect(throws: VaultError.invalidKeySize) {
            try VaultCrypto.open(String.self, from: Data(count: 61), using: short, authenticating: entryContext)
        }
    }

    @Test func rejectsMalformedLengths() throws {
        let key = try VaultCrypto.generateKey()
        for size in [0, 59, 61] {
            #expect(throws: VaultError.invalidWrappedKey) {
                try VaultCrypto.unwrap(Data(count: size), using: key, authenticating: VaultHeader.recoveryAAD(vaultID: UUID()))
            }
        }
        for size in [0, 31, 59, 60] {
            #expect(throws: VaultError.invalidRecord) {
                try VaultCrypto.open(Int.self, from: Data(count: size), using: key, authenticating: entryContext)
            }
        }
    }

    @Test func independentSealsAndAuthenticatedContext() throws {
        let key = try VaultCrypto.generateKey()
        let aad = entryContext
        let one = try VaultCrypto.seal("test", using: key, authenticating: aad)
        let two = try VaultCrypto.seal("test", using: key, authenticating: aad)
        #expect(one.prefix(32) != two.prefix(32))
        #expect(one[32..<44] != two[32..<44])
        for offset in [0, 32, 44, one.count - 1] {
            var modified = one
            modified[offset] ^= 1
            #expect(throws: CryptoKitError.self) {
                try VaultCrypto.open(String.self, from: modified, using: key, authenticating: aad)
            }
        }
    }

    @Test func entryRequiresOriginalVaultIDEntryIDAndRevision() throws {
        let key = try VaultCrypto.generateKey()
        let record = try VaultCrypto.seal("test", using: key, authenticating: entryContext)
        for context in [
            VaultHeader.entryAAD(vaultID: UUID(), entryID: entryID, revision: 1),
            VaultHeader.entryAAD(vaultID: vaultID, entryID: UUID(), revision: 1),
            VaultHeader.entryAAD(vaultID: vaultID, entryID: entryID, revision: 2),
        ] {
            expectAuthenticationFailure() {
                try VaultCrypto.open(String.self, from: record, using: key, authenticating: context)
            }
        }
    }
}

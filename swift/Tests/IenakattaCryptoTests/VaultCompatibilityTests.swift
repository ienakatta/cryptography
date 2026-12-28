import CryptoKit
import Foundation
import IenakattaCrypto
import Testing

struct VaultCompatibilityTests {
    @Test func opensOriginalAppleVaultV1() throws {
        struct Manifest: Decodable {
            struct Record: Decodable {
                let id: UUID
                let revision: UInt64
                let digest: Data
            }
            let active: UUID
            let records: [Record]
        }

        struct Entry: Decodable {
            let id: UUID
            let diaryID: UUID
            let text: String
        }

        struct VaultVector: Decodable {
            struct Expected: Decodable {
                let recoveryKey: Data
                let vaultKey: Data
                let headerSHA256: Data
                let entryID: UUID
                let revision: UInt64
                let diaryID: UUID
                let text: String
            }
            let recoveryCode: String
            let header: Data
            let record: Data
            let expected: Expected
        }

        let vector = try loadTestVector(VaultVector.self, from: "vault-v1")
        let headerBytes = vector.header
        let record = vector.record
        let code = vector.recoveryCode
        let expected = vector.expected
        #expect(VaultCrypto.sha256(headerBytes) == expected.headerSHA256)
        let header = try JSONDecoder().decode(VaultHeader.self, from: headerBytes)
        let metadata = header.metadata
        let recoveryKey = try RecoveryCode.decode(code)
        #expect(recoveryKey == SymmetricKey(data: expected.recoveryKey))
        #expect(try RecoveryCode.encode(recoveryKey) == code)
        let key = try VaultCrypto.unwrap(
            metadata.recoveryWrappedKey, using: recoveryKey,
            authenticating: VaultHeader.recoveryAAD(vaultID: metadata.vaultID))
        #expect(key == SymmetricKey(data: expected.vaultKey))
        let manifest = try VaultCrypto.open(
            Manifest.self, from: header.sealedManifest, using: key, authenticating: metadata.manifestAAD)
        #expect(manifest.records.count == 1)
        let ref = try #require(manifest.records.first)
        #expect(ref.id == expected.entryID)
        #expect(ref.revision == expected.revision)
        #expect(manifest.active == expected.diaryID)
        #expect(ref.digest == VaultCrypto.sha256(record))
        let entry = try VaultCrypto.open(
            Entry.self, from: record, using: key,
            authenticating: metadata.entryAAD(entryID: ref.id, revision: ref.revision))
        #expect(entry.id == ref.id)
        #expect(entry.diaryID == manifest.active)
        #expect(entry.text == expected.text)

        // JSON key order can change on re-encoding.
        let original = try #require(JSONSerialization.jsonObject(with: headerBytes) as? NSDictionary)
        let encoded = try JSONEncoder().encode(header)
        let rewritten = try #require(JSONSerialization.jsonObject(with: encoded) as? NSDictionary)
        #expect(original == rewritten)
    }

    @Test func associatedDataMatchesVersionOne() throws {
        struct AssociatedDataVector: Decodable {
            struct Expected: Decodable {
                let device: Data
                let recovery: Data
                let pending: Data
                let manifest: Data
                let entry: Data
            }

            let vaultID: UUID
            let slotID: UUID
            let entryID: UUID
            let generation: UInt64
            let revision: UInt64
            let previousHeaderDigest: Data
            let deviceWrappedKey: Data
            let recoveryWrappedKey: Data
            let expected: Expected
        }

        let vector = try loadTestVector(AssociatedDataVector.self, from: "associated-data-v1")
        let metadata = try VaultHeader.Metadata(
            vaultID: vector.vaultID, generation: vector.generation,
            previousHeaderDigest: vector.previousHeaderDigest, slotID: vector.slotID,
            deviceWrappedKey: vector.deviceWrappedKey, recoveryWrappedKey: vector.recoveryWrappedKey)
        let expected = vector.expected
        #expect(VaultHeader.deviceAAD(vaultID: vector.vaultID, slotID: vector.slotID).bytes == expected.device)
        #expect(VaultHeader.recoveryAAD(vaultID: vector.vaultID).bytes == expected.recovery)
        #expect(try VaultHeader.pendingAAD(headerDigest: vector.previousHeaderDigest).bytes == expected.pending)
        #expect(metadata.manifestAAD.bytes == expected.manifest)
        #expect(metadata.entryAAD(entryID: vector.entryID, revision: vector.revision).bytes == expected.entry)
    }
}

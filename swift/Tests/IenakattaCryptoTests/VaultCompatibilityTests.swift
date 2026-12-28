import CryptoKit
import Foundation
import IenakattaCrypto
import Testing

struct VaultCompatibilityTests {
    private struct Manifest: Decodable {
        struct Record: Decodable {
            let id: UUID
            let revision: UInt64
            let digest: Data
        }
        let active: UUID
        let records: [Record]
    }

    private struct Entry: Decodable {
        let id: UUID
        let diaryID: UUID
        let text: String
    }

    private struct VaultVector: Decodable {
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

    /// Preserve the original v1 header, recovery code and entry. Regenerating them
    /// could hide a change that prevents users from recovering existing diaries.
    @Test func opensOriginalAppleVaultV1() throws {
        let vector = try loadTestVector(VaultVector.self, from: "vault-v1")
        let headerBytes = vector.header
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
        try verifyVault(header: header, key: key, vector: vector)

        // JSON key order can change on re-encoding.
        let original = try #require(JSONSerialization.jsonObject(with: headerBytes) as? NSDictionary)
        let encoded = try JSONEncoder().encode(header)
        let rewritten = try #require(JSONSerialization.jsonObject(with: encoded) as? NSDictionary)
        #expect(original == rewritten)
    }

    /// Keep this second v1 header and its device key fixed. They must continue
    /// to unlock the same diary as the original recovery code.
    @Test func opensVersionOneWithDeviceKey() throws {
        struct DeviceVector: Decodable {
            let deviceKey: Data
            let header: Data
        }

        let device = try loadTestVector(DeviceVector.self, from: "device-v1")
        let vector = try loadTestVector(VaultVector.self, from: "vault-v1")
        let header = try JSONDecoder().decode(VaultHeader.self, from: device.header)
        let metadata = header.metadata
        let key = try VaultCrypto.unwrap(
            metadata.deviceWrappedKey, using: SymmetricKey(data: device.deviceKey),
            authenticating: VaultHeader.deviceAAD(vaultID: metadata.vaultID, slotID: metadata.slotID))
        try verifyVault(header: header, key: key, vector: vector)
    }

    private func verifyVault(header: VaultHeader, key: SymmetricKey, vector: VaultVector) throws {
        let expected = vector.expected
        let metadata = header.metadata
        let record = vector.record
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
    }

    /// V1 authenticates these exact bytes. Any incompatible encoding needs
    /// a new format version and separate vectors. Keep the v1 assertions.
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

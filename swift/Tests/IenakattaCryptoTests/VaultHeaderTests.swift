import CryptoKit
import Foundation
import IenakattaCrypto
import Testing

struct VaultHeaderTests {
    private struct Fields: Encodable {
        var version = 1
        var vault = UUID()
        var generation: UInt64 = 1
        var previous = Data(count: 32)
        var slot = UUID()
        var device = Data(repeating: 1, count: 60)
        var recovery = Data(repeating: 2, count: 60)
        var manifest: Data? = Data(count: 61)

        func metadata() throws -> VaultHeader.Metadata {
            try VaultHeader.Metadata(
                vaultID: vault, generation: generation, previousHeaderDigest: previous,
                slotID: slot, deviceWrappedKey: device, recoveryWrappedKey: recovery)
        }

        func decodeHeader() throws -> VaultHeader {
            try JSONDecoder().decode(VaultHeader.self, from: JSONEncoder().encode(self))
        }
    }

    @Test func sealsAndReopensManifest() throws {
        let vaultID = UUID()
        let slotID = UUID()
        let vaultKey = try VaultCrypto.generateKey()
        let deviceKey = try VaultCrypto.generateKey()
        let recoveryKey = try VaultCrypto.generateKey()
        let recoveryAAD = VaultHeader.recoveryAAD(vaultID: vaultID)
        let metadata = try VaultHeader.Metadata(
            vaultID: vaultID, generation: 1, previousHeaderDigest: Data(count: 32), slotID: slotID,
            deviceWrappedKey: VaultCrypto.wrap(
                vaultKey, using: deviceKey,
                authenticating: VaultHeader.deviceAAD(vaultID: vaultID, slotID: slotID)),
            recoveryWrappedKey: VaultCrypto.wrap(
                vaultKey, using: recoveryKey, authenticating: recoveryAAD))
        let manifest = ["entries": ["first", "second"]]
        let sealed = try VaultCrypto.seal(manifest, using: vaultKey, authenticating: metadata.manifestAAD)
        let header = try VaultHeader(metadata: metadata, sealedManifest: sealed)
        let encoded = try JSONEncoder().encode(header)
        let decoded = try JSONDecoder().decode(VaultHeader.self, from: encoded)
        #expect(decoded.metadata.manifestAAD == metadata.manifestAAD)
        #expect(decoded.sealedManifest == sealed)

        let code = try RecoveryCode.encode(recoveryKey)
        let recoveredKey = try VaultCrypto.unwrap(
            decoded.metadata.recoveryWrappedKey, using: RecoveryCode.decode(code),
            authenticating: VaultHeader.recoveryAAD(vaultID: decoded.metadata.vaultID))
        let opened = try VaultCrypto.open(
            [String: [String]].self, from: decoded.sealedManifest, using: recoveredKey,
            authenticating: decoded.metadata.manifestAAD)
        #expect(opened == manifest)
    }

    @Test func rejectsUnknownVersionsBeforeReadingOtherFields() {
        let bytes = Data(#"{"version":2}"#.utf8)
        #expect(throws: VaultError.unsupportedVersion(2)) {
            try JSONDecoder().decode(VaultHeader.self, from: bytes)
        }
    }

    @Test func generationBoundaries() throws {
        for generation in [UInt64(1), 2, UInt64.max - 1] {
            var fields = Fields(generation: generation)
            if generation > 1 { fields.previous = Data(0..<32) }
            #expect(try fields.metadata().generation == generation)
            #expect(try fields.decodeHeader().metadata.generation == generation)
        }
        for generation in [0, UInt64.max] {
            let fields = Fields(generation: generation)
            #expect(throws: VaultError.invalidHeader) { try fields.metadata() }
            #expect(throws: VaultError.invalidHeader) { try fields.decodeHeader() }
        }
    }

    @Test func rejectsInvalidPredecessorsAndEnvelopes() {
        for fields in [
            Fields(previous: Data(count: 31)), Fields(previous: Data(count: 33)),
            Fields(previous: Data(repeating: 1, count: 32)),
            Fields(device: Data(count: 59)), Fields(device: Data(count: 61)),
            Fields(recovery: Data(count: 59)), Fields(recovery: Data(count: 61)),
        ] {
            #expect(throws: VaultError.invalidHeader) { try fields.metadata() }
            #expect(throws: VaultError.invalidHeader) { try fields.decodeHeader() }
        }
    }

    @Test func incompleteHeadersCannotBeStoredOrDecoded() throws {
        #expect(throws: DecodingError.self) { try Fields(manifest: nil).decodeHeader() }
        for count in [0, 59, 60] {
            let manifest = Data(count: count)
            let fields = Fields(manifest: manifest)
            let metadata = try fields.metadata()
            #expect(throws: VaultError.invalidHeader) {
                try VaultHeader(metadata: metadata, sealedManifest: manifest)
            }
            #expect(throws: VaultError.invalidHeader) { try fields.decodeHeader() }
        }
    }

    @Test(arguments: ["version", "vault", "generation", "previous", "slot", "device", "recovery", "manifest"])
    func rejectsMissingOrMistypedFields(_ field: String) throws {
        let data = try JSONEncoder().encode(Fields())
        var object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        object.removeValue(forKey: field)
        let missing = try JSONSerialization.data(withJSONObject: object)
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode(VaultHeader.self, from: missing)
        }
        object[field] = ["unexpected"]
        let mistyped = try JSONSerialization.data(withJSONObject: object)
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode(VaultHeader.self, from: mistyped)
        }
    }

    enum MetadataField: CaseIterable {
        case vault, generation, previous, slot, device, recovery
    }

    @Test(arguments: MetadataField.allCases)
    func manifestAuthenticatesEachField(_ field: MetadataField) throws {
        var fields = Fields(generation: 2, previous: Data(0..<32))
        let key = try VaultCrypto.generateKey()
        let context = try fields.metadata().manifestAAD
        fields.manifest = try VaultCrypto.seal("manifest", using: key, authenticating: context)
        switch field {
        case .vault: fields.vault = UUID()
        case .generation: fields.generation += 1
        case .previous: fields.previous[0] ^= 1
        case .slot: fields.slot = UUID()
        case .device: fields.device[0] ^= 1
        case .recovery: fields.recovery[0] ^= 1
        }

        let decoded = try fields.decodeHeader()
        expectAuthenticationFailure() {
            try VaultCrypto.open(
                String.self, from: decoded.sealedManifest, using: key,
                authenticating: decoded.metadata.manifestAAD)
        }
    }

    @Test func recordContextsCannotBeInterchanged() throws {
        let metadata = try Fields().metadata()
        let key = try VaultCrypto.generateKey()
        let contexts = [
            metadata.manifestAAD,
            metadata.entryAAD(entryID: UUID(), revision: 1),
            try VaultHeader.pendingAAD(headerDigest: Data(0..<32)),
            try VaultHeader.pendingAAD(headerDigest: Data(1...32)),
        ]
        for (index, original) in contexts.enumerated() {
            let record = try VaultCrypto.seal("test", using: key, authenticating: original)
            for (otherIndex, other) in contexts.enumerated() where index != otherIndex {
                expectAuthenticationFailure("Context \(index) opened as \(otherIndex)") {
                    try VaultCrypto.open(String.self, from: record, using: key, authenticating: other)
                }
            }
        }
    }
}

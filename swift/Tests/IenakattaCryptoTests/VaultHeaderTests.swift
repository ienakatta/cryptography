import CryptoKit
import Foundation
import IenakattaCrypto
import Testing

struct VaultHeaderTests {
    private struct Fields: Encodable {
        var version = 1
        let vault = UUID()
        var generation: UInt64 = 1
        var previous = Data(count: 32)
        let slot = UUID()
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

    @Test func decodingDoesNotAuthenticateTheEnvelopes() throws {
        var fields = Fields()
        let key = try VaultCrypto.generateKey()
        let aad = try fields.metadata().manifestAAD
        fields.manifest = try VaultCrypto.seal("manifest", using: key, authenticating: aad)
        fields.device[0] ^= 1
        let decoded = try fields.decodeHeader()
        #expect(throws: CryptoKitError.self) {
            try VaultCrypto.open(
                String.self, from: decoded.sealedManifest, using: key,
                authenticating: decoded.metadata.manifestAAD)
        }
    }
}

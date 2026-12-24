import Foundation

/// After decoding, open the manifest with `metadata.manifestAAD` to authenticate the header.
public struct VaultHeader: Codable, Sendable {
    public struct Metadata: Sendable {
        public let vaultID: UUID
        public let generation: UInt64
        public let previousHeaderDigest: Data
        public let slotID: UUID
        public let deviceWrappedKey: Data
        public let recoveryWrappedKey: Data

        /// Use 32 zero bytes for generation one. For later generations, hash the previous
        /// header as stored. Re-encoding it can change the JSON key order.
        /// V1 reserves `UInt64.max` so incrementing a valid generation cannot overflow.
        public init(
            vaultID: UUID, generation: UInt64, previousHeaderDigest: Data,
            slotID: UUID, deviceWrappedKey: Data, recoveryWrappedKey: Data
        ) throws {
            guard (1..<UInt64.max).contains(generation),
                previousHeaderDigest.count == VaultFormatV1.digestByteCount,
                generation != 1 || previousHeaderDigest.allSatisfy({ $0 == 0 }),
                deviceWrappedKey.count == VaultFormatV1.wrappedKeyByteCount,
                recoveryWrappedKey.count == VaultFormatV1.wrappedKeyByteCount
            else { throw VaultError.invalidHeader }

            self.vaultID = vaultID
            self.generation = generation
            self.previousHeaderDigest = previousHeaderDigest
            self.slotID = slotID
            self.deviceWrappedKey = deviceWrappedKey
            self.recoveryWrappedKey = recoveryWrappedKey
        }
    }

    public let metadata: Metadata
    public let sealedManifest: Data

    public init(metadata: Metadata, sealedManifest: Data) throws {
        guard sealedManifest.count >= VaultFormatV1.minimumRecordByteCount else {
            throw VaultError.invalidHeader
        }
        self.metadata = metadata
        self.sealedManifest = sealedManifest
    }

    // V1 stores metadata at the top level.
    private enum CodingKeys: String, CodingKey {
        case version, vault, generation, previous, slot, device, recovery, manifest
    }

    public init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        let version = try fields.decode(Int.self, forKey: .version)
        guard version == VaultFormatV1.version else { throw VaultError.unsupportedVersion(version) }

        let metadata = try Metadata(
            vaultID: fields.decode(UUID.self, forKey: .vault),
            generation: fields.decode(UInt64.self, forKey: .generation),
            previousHeaderDigest: fields.decode(Data.self, forKey: .previous),
            slotID: fields.decode(UUID.self, forKey: .slot),
            deviceWrappedKey: fields.decode(Data.self, forKey: .device),
            recoveryWrappedKey: fields.decode(Data.self, forKey: .recovery))
        try self.init(metadata: metadata, sealedManifest: fields.decode(Data.self, forKey: .manifest))
    }

    public func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(VaultFormatV1.version, forKey: .version)
        try fields.encode(metadata.vaultID, forKey: .vault)
        try fields.encode(metadata.generation, forKey: .generation)
        try fields.encode(metadata.previousHeaderDigest, forKey: .previous)
        try fields.encode(metadata.slotID, forKey: .slot)
        try fields.encode(metadata.deviceWrappedKey, forKey: .device)
        try fields.encode(metadata.recoveryWrappedKey, forKey: .recovery)
        try fields.encode(sealedManifest, forKey: .manifest)
    }
}

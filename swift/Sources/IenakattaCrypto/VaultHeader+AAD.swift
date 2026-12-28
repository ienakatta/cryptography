import Foundation

/// Authenticated metadata for device or recovery key wrapping.
public struct KeyContext: Equatable, Sendable {
    public let bytes: Data

    fileprivate init(_ bytes: Data) {
        self.bytes = bytes
    }
}

/// Authenticated metadata for entries, manifests and pending edits.
public struct RecordContext: Equatable, Sendable {
    public let bytes: Data

    fileprivate init(_ bytes: Data) {
        self.bytes = bytes
    }
}

extension VaultHeader {
    public static func deviceAAD(vaultID: UUID, slotID: UUID) -> KeyContext {
        KeyContext(Data("\(VaultFormatV1.domain)device/\(vaultID.uuidString)/\(slotID.uuidString)".utf8))
    }

    /// The slot ID is omitted so the recovery code survives device key changes.
    public static func recoveryAAD(vaultID: UUID) -> KeyContext {
        KeyContext(Data("\(VaultFormatV1.domain)recovery/\(vaultID.uuidString)".utf8))
    }

    public static func entryAAD(vaultID: UUID, entryID: UUID, revision: UInt64) -> RecordContext {
        let label = "\(VaultFormatV1.domain)entry/\(vaultID.uuidString)/\(entryID.uuidString)/\(revision)"
        return RecordContext(Data(label.utf8))
    }

    /// Use the checkpoint from the failed save.
    public static func pendingAAD(headerDigest: Data) throws -> RecordContext {
        guard headerDigest.count == VaultFormatV1.digestByteCount else { throw VaultError.invalidHeader }
        return RecordContext(Data("\(VaultFormatV1.domain)pending/".utf8) + headerDigest)
    }
}

extension VaultHeader.Metadata {
    public var manifestAAD: RecordContext {
        let label =
            "\(VaultFormatV1.domain)manifest/\(vaultID.uuidString)/\(slotID.uuidString)/\(generation)/"
        return RecordContext(Data(label.utf8) + previousHeaderDigest + deviceWrappedKey + recoveryWrappedKey)
    }

    /// An unchanged entry keeps its original revision across saves.
    public func entryAAD(entryID: UUID, revision: UInt64) -> RecordContext {
        VaultHeader.entryAAD(vaultID: vaultID, entryID: entryID, revision: revision)
    }
}

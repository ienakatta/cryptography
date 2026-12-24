import Foundation

extension VaultHeader {
    public static func deviceAAD(vaultID: UUID, slotID: UUID) -> Data {
        Data("\(VaultFormatV1.domain)device/\(vaultID.uuidString)/\(slotID.uuidString)".utf8)
    }

    /// The slot ID is omitted so the recovery code survives device key changes.
    public static func recoveryAAD(vaultID: UUID) -> Data {
        Data("\(VaultFormatV1.domain)recovery/\(vaultID.uuidString)".utf8)
    }

    /// Use the checkpoint from the failed save.
    public static func pendingAAD(headerDigest: Data) -> Data {
        Data("\(VaultFormatV1.domain)pending/".utf8) + headerDigest
    }
}

extension VaultHeader.Metadata {
    public var manifestAAD: Data {
        let label =
            "\(VaultFormatV1.domain)manifest/\(vaultID.uuidString)/\(slotID.uuidString)/\(generation)/"
        return Data(label.utf8) + previousHeaderDigest + deviceWrappedKey + recoveryWrappedKey
    }

    /// An unchanged entry keeps its original revision across saves.
    public func entryAAD(entryID: UUID, revision: UInt64) -> Data {
        Data("\(VaultFormatV1.domain)entry/\(vaultID.uuidString)/\(entryID.uuidString)/\(revision)".utf8)
    }
}

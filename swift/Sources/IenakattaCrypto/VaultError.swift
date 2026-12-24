import Security

/// CryptoKit and Codable errors propagate unchanged.
public enum VaultError: Error, Equatable {
    case invalidKeySize
    case invalidWrappedKey
    case invalidRecord
    case invalidHeader
    case unsupportedVersion(Int)
    case invalidRecoveryCode
    case randomGenerationFailed(OSStatus)
    case missingCombinedRepresentation
}

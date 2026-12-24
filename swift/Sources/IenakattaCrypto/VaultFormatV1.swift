import Foundation

public enum VaultFormatV1 {
    public static let keyByteCount = 32
    public static let keyBitCount = keyByteCount * UInt8.bitWidth
    public static let digestByteCount = 32

    static let version = 1
    static let domain = "ienakatta/1/"
    static let recordKeyInfo = Data("ienakatta/kdf/1/".utf8)
    static let saltByteCount = 32
    static let nonceByteCount = 12
    static let tagByteCount = 16
    static let wrappedKeyByteCount = nonceByteCount + keyByteCount + tagByteCount

    // The shortest JSON payload is one byte, e.g. `0`.
    static let minimumRecordByteCount = saltByteCount + nonceByteCount + 1 + tagByteCount
}

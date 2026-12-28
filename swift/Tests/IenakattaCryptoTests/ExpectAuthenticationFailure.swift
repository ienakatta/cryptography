import CryptoKit
import Testing

// CryptoKitError only supports equality starting with macOS 14.4.
func expectAuthenticationFailure<Value>(
    _ message: Comment? = nil,
    sourceLocation: SourceLocation = #_sourceLocation,
    _ operation: () throws -> Value
) {
    do {
        _ = try operation()
        Issue.record(message ?? "Expected authentication to fail", sourceLocation: sourceLocation)
    } catch CryptoKitError.authenticationFailure {
        return
    } catch {
        Issue.record(error, message, sourceLocation: sourceLocation)
    }
}

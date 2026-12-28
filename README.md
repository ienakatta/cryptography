# Cryptography

IenakattaCrypto is a Swift package for encrypting and recovering ienakatta diaries. It uses Apple’s CryptoKit and Security frameworks.

## Usage

Add the package to your Xcode project, link `IenakattaCrypto` to your app target, and import the module.

```swift
import IenakattaCrypto
```

## Testing

Run `swift test` from the repository root to verify the [test vectors](test-vectors/).

## Documentation

The [v1 wire format](docs/wire-format-v1.md) describes how to read and write vault headers, encrypted records and recovery codes.

The [threat model](docs/threat-model.md) describes the trust boundaries and limitations of ienakatta’s native apps.

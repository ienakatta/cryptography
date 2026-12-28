# Threat model

Draft · Last updated 2026-12-27

This document describes the proposed security design, trust boundaries, and limitations of ienakatta’s native applications.

## System and trust boundaries

Private diary entries are accessible offline. The native application, its distribution and update mechanisms, and the underlying operating system are trusted. The synchronization service, CDN, database, and backups are considered untrusted.

```mermaid
flowchart LR
    subgraph Device["Native app on the user’s device"]
        Editor["Diary editor"]
        Unlock["Vault unlock<br/>Apple Keychain"]
        Crypto["Encrypt · Decrypt<br/><b>AES-256-GCM</b>"]
        Local[("Local storage")]

        Editor <-->|Plaintext| Crypto
        Unlock -->|Vault key| Crypto
        Crypto <-->|Encrypted entries| Local
    end

    subgraph Service["Synchronization service"]
        API["Diary API"]
        subgraph Storage["Storage"]
            direction TB
            DB[("Database")]
            Backup[("Backups")]
            DB --> Backup
        end
        API <--> Storage
    end

    Local <-->|Encrypted records over HTTPS| API

    classDef cipher stroke:#2da981,stroke-width:2px
    class Crypto cipher
```

## Security design

- Private diary entries are encrypted and decrypted exclusively on the user's device.
- The client independently generates 256-bit vault, device, and recovery keys using cryptographically secure randomness.
- The device key and recovery key each wrap the vault key separately. Biometrics or device credentials authorize access to the device key in platform secure storage.
- The user-held recovery code encodes the recovery key and restores access to an intact local vault. Replacing the code rotates all three keys and re-encrypts every entry. Additional device enrollment is still under design.
- For each entry or manifest, the client derives a one-time key from the vault key using HKDF-SHA-256 and a fresh random salt.
- AES-256-GCM provides confidentiality and integrity. Authenticated metadata includes the vault identifier, entry identifier, revision, and protocol version.
- The client verifies the authenticated manifest against its last trusted checkpoint stored securely on the device.
- If the checkpoint is missing, recovery requires the recovery code and explicit user consent to trust the local copy.
- If verification fails, the client preserves stored entries and leaves the trusted checkpoint unchanged. Pending edits held only in memory may be lost if the app terminates.

## Residual risks

- Device compromise or a malicious application update may expose plaintext and cryptographic keys.
- The service can observe record sizes and synchronization activity.
- A malicious service may withhold records or maintain divergent histories across devices.
- A client without a trusted checkpoint cannot independently verify the freshness of synchronized data.

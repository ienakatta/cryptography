# Threat model

Draft · Last updated 2026-12-21

This document describes the proposed security design, trust boundaries, and limitations of ienakatta’s native applications. It is published for independent security review.

## System and trust boundaries

Private diary entries are accessible offline. The native application, its distribution and update mechanisms, and the underlying operating system are trusted. The synchronization service, CDN, database, and backups are considered untrusted.

```mermaid
flowchart LR
    subgraph Device["User device — Native app"]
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
- A device-specific key stored in Apple Keychain protects the vault key.
- Vault recovery and enrollment of additional devices are pending design decisions.
- Each encryption operation derives a one-use entry key from the vault key using HKDF-SHA-256 and a fresh random salt.
- AES-256-GCM provides confidentiality and integrity. Authenticated metadata includes the vault identifier, entry identifier, revision, and protocol version.
- During synchronization, the client verifies the authenticated manifest against its last trusted checkpoint.
- If verification fails, the client preserves local entries and pending edits and leaves the trusted checkpoint unchanged.

## Residual risks

- Device compromise or a malicious application update may expose plaintext and cryptographic keys.
- The service can observe record sizes and synchronization activity.
- A malicious service may withhold records or maintain divergent histories across devices.
- A client without a trusted checkpoint cannot independently verify the freshness of synchronized data.

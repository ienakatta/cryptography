# Threat model

> [!WARNING]
> This threat model describes a superseded browser-based architecture and is retained for historical reference.
>
> See [ADR-0001](../decisions/0001-native-clients.md) for the architectural decision.

**Last updated:** 2026-12-19

This document describes ienakatta’s security design, trust boundaries, and limitations. It is published for independent security review.

## System and trust boundaries

```mermaid
flowchart LR
    subgraph Frontend["Frontend host / CDN"]
        Bundle["JavaScript bundle"]
    end

    subgraph Browser["User device — Browser"]
        Editor["Diary editor"]
        Unlock["Vault unlock<br/>Argon2id"]
        Crypto["Client-side encryption<br/>Encrypt · Decrypt<br/><b>AES-256-GCM</b>"]

        Editor <-->|Plaintext| Crypto
        Unlock -->|Vault key| Crypto
    end

    subgraph Service["Backend host"]
        API["Diary API"]

        subgraph Storage["Storage"]
            direction TB
            DB[("Database")]
            Backup[("Backups")]
            DB <--> Backup
        end

        API <--> Storage
    end

    Bundle -->|Served over HTTPS| Browser
    Crypto <-->|Encrypted entries over HTTPS| API

    classDef cipher stroke:#2da981,stroke-width:2px
    class Crypto cipher
```

## Security design

- Diary content is encrypted and decrypted exclusively on the user's device.
- Argon2id derives a wrapping key from the diary passphrase. The browser uses it to unwrap the vault key locally.
- Each time an entry is encrypted, the browser must use a fresh random salt with HKDF-SHA-256 to derive a one-use encryption key from the vault key.
- AES-256-GCM provides confidentiality and integrity. Each key and nonce pair must be used for at most one encryption, including writes on different devices and retries that re-encrypt an entry.
- During sync, the client authenticates records and verifies changes against its last trusted checkpoint. If it detects a rollback or conflicting edits, it preserves local changes and reports the conflict. When both versions are available, the user can choose or merge them, and the client records the resolution as a new revision.

## Residual risks

- A compromised device or browser, or malicious code delivered by the frontend, can expose diary content and encryption keys.
- Anyone who obtains a wrapped vault key can try passphrases offline. Weak passphrases are easier to guess.
- A device without a trusted checkpoint may accept an older, valid history. Different devices may also receive divergent valid histories until their checkpoints are independently compared.

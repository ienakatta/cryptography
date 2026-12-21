# ADR-0001: Native applications for private diary access

Date: 2026-12-21

Status: Accepted

## Context

The initial architecture relied on a browser-based application performing client-side encryption and decryption of diary content.

This design introduced a dependency on the integrity of dynamically delivered application code. A compromised frontend delivery infrastructure could distribute modified JavaScript capable of accessing plaintext or misusing cryptographic keys.

Browser-based key storage also provides limited guarantees regarding hardware-backed isolation across supported platforms.

## Decision

Private diary access and cryptographic operations will be implemented exclusively within signed native applications.

The browser-based interface will be restricted to public resources and explicitly shared content.

## Consequences

- Reduced dependency on frontend delivery infrastructure.
- Access to platform-specific key protection mechanisms.
- Support for application integrity attestation.
- Increased platform-specific development requirements.
- Continued trust in application signing, distribution, and update infrastructure.

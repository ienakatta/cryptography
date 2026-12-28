# Vault wire format v1

A vault snapshot has a JSON header and one encrypted record per diary entry. The header contains two encrypted copies of the same vault key and an encrypted list of entries called the manifest.

To review the format, start with [vault-v1.json](../test-vectors/vault-v1.json). Base64-decode its `header` and `record` fields once. This gives you the original header bytes and one encrypted entry. The steps below follow that example.

## 1. Read the header

Compute SHA-256 over the **original header bytes** and compare it with `expected.headerSHA256` in the example. Re-encoding JSON can change the digest even when the values stay the same.

Parse the header as UTF-8 JSON. All eight fields are required. Binary values use standard Base64 with padding where needed. Sizes below are in bytes after decoding.

| Field | Value |
| --- | --- |
| `version` | Integer 1. Reject other versions before reading the remaining fields. |
| `vault` | Vault UUID |
| `generation` | Integer from 1 through 2⁶⁴ − 2. Preserve full integer precision. |
| `previous` | 32 zero bytes for generation 1, otherwise SHA-256 of the previous header as stored |
| `slot` | UUID of the device key |
| `device` | Vault key encrypted with the device key, 60 bytes |
| `recovery` | Vault key encrypted with the recovery key, 60 bytes |
| `manifest` | Encrypted manifest, at least 61 bytes |

## 2. Reconstruct the authenticated data

Additional authenticated data (AAD) binds each encrypted value to its purpose and identifiers. Both sides must produce exactly the same bytes.

Substitute the values in braces, then encode the text as UTF-8 with no newline or terminator. Use uppercase UUIDs with hyphens in groups of 8-4-4-4-12 and decimal integers without leading zeros. Append any binary fields directly, in order, using their decoded bytes.

| Purpose | Exact text | Bytes to append |
| --- | --- | --- |
| Device | `ienakatta/1/device/{vault}/{slot}` | None |
| Recovery | `ienakatta/1/recovery/{vault}` | None |
| Manifest | `ienakatta/1/manifest/{vault}/{slot}/{generation}/` | `previous`, `device`, `recovery` |
| Entry | `ienakatta/1/entry/{vault}/{id}/{revision}` | None |
| Pending edit | `ienakatta/1/pending/` | 32-byte trusted header digest from the failed save |

Keep the trailing slash on the manifest and pending labels. The recovery label omits the slot so the device key can change independently.

## 3. Recover the vault key

The vault, device and recovery keys are independent random 32-byte values. Either the device key or the recovery key can unlock the vault.

For the example, decode `recoveryCode` using this Base32 alphabet.

```text
0123456789ABCDEFGHJKMNPQRSTVWXYZ
```

1. Reject input longer than 128 UTF-8 bytes, including separators.
2. Skip ASCII hyphens, spaces, tabs, CR and LF. Uppercase ASCII letters. Map `O` to `0` and `I` or `L` to `1`.
3. Require exactly 52 symbols from the alphabet. Read each symbol's zero-based index as five bits, most significant bit first.
4. Require the last four bits to be zero, then discard them. The remaining 256 bits are the recovery key.

To encode, append four zero bits to the key and write 13 groups of four symbols separated by hyphens. The last symbol is `0` or `G`. See the [accepted and rejected examples](../test-vectors/recovery-code-v1.json).

Use the recovery key to open `recovery` with AES-256-GCM and the recovery AAD from the table above. A valid code can belong to another vault, so always verify the tag. Compare the result with `expected.vaultKey`.

For the device path, use the [second header and device key](../test-vectors/device-v1.json). Open its `device` field with the device AAD. Both paths should yield the same vault key.

## 4. Open the manifest and entries

All values use AES-256-GCM. Read each row from left to right. Numbers are byte counts. The final 16 bytes are always the authentication tag.

| Value | Salt | Nonce | Ciphertext | Tag |
| --- | --- | --- | --- | --- |
| Wrapped vault key | None | 12 | 32 | 16 |
| Manifest, entry or pending edit | 32 | 12 | Total length minus 60, at least 1 | 16 |

For each record, derive a 32-byte key with HKDF-SHA-256. Use the vault key as input key material and the first 32 record bytes as salt. For `info`, append the record's AAD bytes directly to the UTF-8 bytes of `ienakatta/kdf/1/`.

Use that same AAD for AES-GCM. Verify the tag before parsing the plaintext as UTF-8 JSON. When writing, generate a fresh random nonce for every encryption and a fresh random salt for every record.

Open the manifest first. Follow these steps for each reference in `records`.

1. Compare its Base64-decoded `digest` with SHA-256 of the entire encrypted entry, including salt, nonce and tag.
2. Build the entry AAD with the reference's `id` and **its own revision**. An unchanged entry can be older than the current header.
3. Open the entry. Check that its ID matches the reference and its diary exists.

The example entry should read `First snow.`. The separate [AAD example](../test-vectors/associated-data-v1.json) shows an entry at revision 42 in generation 123. Its exact AAD is

```text
ienakatta/1/entry/99A5C4F3-215A-40FE-95E2-02DCA97F6EEA/01234567-89AB-CDEF-0123-456789ABCDEF/42
```

## Apple app JSON fields

The Swift package accepts any JSON-encodable value. The Apple app uses these manifest fields. IDs are UUID strings. Dates count seconds since 2001-01-01 00:00:00 UTC and can include fractions.

| Field | Contents |
| --- | --- |
| `diaries` | List of objects with a unique `id` and a `name` string |
| `active` | ID of a listed diary |
| `records` | Ordered references with unique entry `id`, integer `revision` from 1 through the header generation, and `digest` |
| `revision` | Nonnegative journal edit counter, separate from the header generation |
| `links` | List of objects with `id`, `entryID`, optional `name`, creation date `created` and Boolean `revoked` |
| `conflict` | Optional object with entry `id` and remote text `remote` |

Links and conflicts must refer to listed entries. Pending edits use the same structure with full entries in place of references. The app keeps them in memory.

Every entry has `id`, `diaryID`, `date`, `created` and `modified`. Accept exactly one content form.

- Legacy entries have a `text` string and omit `version` and `blocks`.
- Block entries have `version` 1 and a nonempty ordered `blocks` array. Each block has a unique `id`, `type` equal to `"text"` and a `text` string. Omit top-level `text`.

## What verification establishes

Only show entries after verifying the entire snapshot. If a check fails, preserve the stored data and trusted checkpoint.

An older snapshot can still authenticate. The app tracks freshness with a separately stored header digest. If that checkpoint is missing, the app requires the recovery code and explicit consent to trust the local copy. See the [threat model](threat-model.md).

Run `swift test --filter VaultCompatibilityTests` to check the [frozen examples](../test-vectors/README.md).

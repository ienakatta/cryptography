# Test vector policy

**Never edit, regenerate, rename or delete a frozen JSON file.** Changing a fixture to make a test pass can hide a bug that locks users out of their diaries. When refactoring tests, keep the same inputs and assertions.

## Vault compatibility

Keep the original v1 cases indefinitely. If a change breaks compatibility, introduce a new format version with its own vectors and keep running the v1 tests.

- `vault-v1.json` preserves a fictional diary and its recovery code.
- `device-v1.json` supplies a second header and device key for that same diary.
- `associated-data-v1.json` lists the exact bytes authenticated for each context.
- `recovery-code-v1.json` preserves key mappings, accepted spellings and rejected inputs.

## Published reference values

`hkdf-sha256.json` follows RFC 5869 Appendix A.1. `aes-256-gcm.json` follows McGrew and Viega’s GCM test case 13. These values apply across vault versions.

If you find a transcription error, preserve the original file, add a corrected vector separately and cite the published source in the review. Never generate reference values from the implementation under test.

## Adding vectors

Add a new JSON file and its test. From the repository root, run `shasum -a 256 test-vectors/new-file.json` with the new filename. Insert the output into `SHA256SUMS` in filename order. Keep every existing line intact.

CI compares existing JSON files with the base commit and checks the complete checksum list. To enforce this before merging, require the `frozen-vectors` check on `main`.

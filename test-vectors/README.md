# Test vector policy

You can refactor the tests as long as they keep checking the same inputs and expected results.

## Vault compatibility

Keep the original v1 cases indefinitely. If a change breaks compatibility, introduce a new format version with its own vectors and keep running the v1 tests.

- `vault-v1.json` preserves a fictional diary and its recovery code.
- `device-v1.json` supplies a second header and device key for that same diary.
- `associated-data-v1.json` fixes the exact bytes authenticated for each context.
- `recovery-code-v1.json` preserves key mappings, accepted spellings and rejected inputs.

## Published reference values

`hkdf-sha256.json` follows RFC 5869 Appendix A.1. `aes-256-gcm.json` follows McGrew and Viega’s GCM test case 13. These values apply across vault versions.

If a test fails, compare the fixture with the published source. Correct a transcription error only after verifying it against that source, and cite the source in the commit. Never regenerate expected values from the implementation under test.

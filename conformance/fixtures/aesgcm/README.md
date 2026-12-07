# AES-GCM regression fixtures (bsv-plan-aesgcm)

Retained, pinned regression fixtures for `pkgs/crypto/aes_gcm.bend`.

Expected data never comes from the Bend implementation. It is produced by
`node:crypto` (`createCipheriv`/`createDecipheriv` for `aes-*-gcm` and
`aes-*-ecb`), the native backend used by the pinned SDK `SymmetricKey` fast
path. The three FIPS-197 block vectors are additionally pinned in the generator.

## Layout

| file | executor | content |
|---|---|---|
| `fixtures.jsonl` | readable record | `{"id","capability","args":[hex...],"expected":{"kind","value"},"source"}` |
| `aesgcm_batch.txt` | `conformance/aesgcm_runner.bend` | pipe-delimited batch |
| `generate_aesgcm_fixtures.mjs` | node | deterministic regeneration with pin assertions |

Capabilities: `aes-block` (key, block), `gcm-enc` (key, IV, AAD, plaintext ->
ciphertext||tag), `gcm-dec` (key, IV, AAD, ciphertext, tag -> plaintext or error).

## Coverage

- FIPS-197 AES-128/192/256 block vectors (pinned).
- GCM encrypt/decrypt: empty, 1, 15, 16, 17, 19, 20, 33-byte plaintexts; 32-byte
  SDK IV and 12-byte standard IV; AES-256 and AES-128 keys; empty and 5-byte AAD.
- Authentication rejection: flipped tag, flipped AAD, flipped ciphertext, flipped
  IV, wrong key; bad tag length; empty IV; invalid key length.
- Decryption returns `Fail{AuthenticationFailed{}}` on every tag mismatch, so no
  plaintext escapes through a success result.

## Regeneration

```
node conformance/fixtures/aesgcm/generate_aesgcm_fixtures.mjs
```

## Verification

```
bend conformance/aesgcm_runner.bend -o .scratch/aesgcm_runner
.scratch/aesgcm_runner conformance/fixtures/aesgcm/aesgcm_batch.txt
```

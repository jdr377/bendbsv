# KDF regression fixtures (bsv-plan-sha512-kdf)

Retained, pinned regression fixtures for the paired-U32 SHA-512 / HMAC-SHA512 /
PBKDF2-HMAC-SHA512 module (`pkgs/crypto/kdf.bend`).

Expected data never comes from the implementation under test. It is derived
from Python's standard library `hashlib` (SHA-512 and SHA-256) and
`hashlib.pbkdf2_hmac` / `hmac`. The BRC-75 mnemonic profile is cross-checked
against the private key published in `ReferenceRepos/BRCs/key-derivation/0075.md`
and regeneration aborts on drift.

## Layout

| file | executor | content |
|---|---|---|
| `fixtures.jsonl` | readable record | `{"id","capability","args":[hex...],"expected":{"kind","value"},"source"}` || `kdf_batch.txt` | `conformance/kdf_runner.bend` | same lanes, pipe-delimited; counters hex (iterations 2 bytes, dklen 1 byte) |
| `generate_kdf_fixtures.py` | python3 | deterministic regeneration driver |

## Coverage

- SHA-512: empty, `abc`, padding boundaries (111/112 bytes), all-zero 112 bytes, two-block message.
- HMAC-SHA512: RFC 4231 cases 1 and 2, a 200-byte key (key-hashing branch), empty message.
- PBKDF2-HMAC-SHA512: 1/2/3-iteration short profiles, empty password, the pinned
  2048-iteration BRC-75/BIP-39 mnemonic profile (64-byte seed), plus zero-iteration
  and zero-output-length rejection.
- Invalid parameters return typed errors (`BadIterations`, `BadDkLen`).

## Regeneration

```
python conformance/fixtures/kdf/generate_kdf_fixtures.py
```

No private oracle state is required; Python's standard library is the oracle.

## Verification

Compile and run the bounded batch (from a WSL login shell):

```
bend conformance/kdf_runner.bend -o .scratch/kdf_runner
.scratch/kdf_runner conformance/fixtures/kdf/kdf_batch.txt
```

The runner prints `PASS <id>` / `FAIL <id> <reason>` per lane and `RESULT ok`
only when every lane matches.

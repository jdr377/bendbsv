# S13 — offline split → discard → reconstruct → recover → derive

Runnable demos (built consumer, deterministic public test inputs only):
- JS: `offline_recovery_demo.mjs <built-esm-dir> [normal|mutant-identity]`
- C: `offline_recovery_caller.c <core-worker> <wallet-worker>`

Executed: JS RESULT ok (mutant-identity FAILs `s13-04-identity` exit 1); C RESULT ok; JS and C identities byte-identical AND equal to an expectation computed with **no Bend code** (Node `pbkdf2Sync` BIP39 seed + in-script BigInt secp256k1 BIP32 `m/0'/0'`): `xprv9xFkEEMD49vRdkoBGCZjZMYqz6ELL7wFf8jKyqqBM23Tes4xetXEQ8xHzXhjcMeisUwXD48JRJ7HPiBkUCuiSMdt5gaoaxCCzBMtLuskd5e`. (First independent attempt used `sha256(pub)[:4]` as the parent fingerprint; field-level xprv decode showed Bend's `hash160(pub)[:4]` was correct and the expectation was fixed — see git history of the demo.)

## Host contract (recovery path)

- Split: host supplies the 32-byte secret, threshold `n`, share count `m` (2 ≤ n ≤ m ≤ 256), a 64-byte HMAC seed, and the entropy `tape` (32-byte blocks, consumption order). Tape/seed entropy quality is a host duty; the demos use the pinned deterministic test tape, never for real backups.
- Discard: after split, only share strings are retained. The demo literally zeroes/drops the key and sentence before reconstructing.
- Reconstruct/recover: any `n` distinct shares (any order, surplus allowed) → key; the integrity tag is verified inside Bend (`WrongIntegrity` collapses to status `invalid-format` with no key/entropy/seed payload on the JS/C surfaces). Width: pass the recorded entropy width (16/20/24/28/32) or `null`/`-1` for the fallback heuristic — every pinned vector agrees under both, but recorded width is the contract when the original entropy length is known.
- Seed derivation: `seedFromRecoveryShares` returns only the 64-byte seed (never key/entropy/words). Passphrase handling is host-side NFKD (JS `String.normalize('NFKD')`; C callers pass already-normalized bytes — Bend does no normalization).
- Identity derivation after recovery: `hdMaster(seed)` then hardened `hdDeriveChild(..., 0x80000000)` per BIP32 level (public consumer entrypoints only).

## Explicitly separate (not claimed here)

- BRC-39 encrypted backup (Argon2id sealer absent in Bend; header counting-KDF seam is S16 design-only).
- BRC-225 TKQR1 transport (recovery shares already pass it in the retained G/W6 suites; not re/demoed here).
- Sibling native UI / persistence: shares are returned as text; secure storage, display, and backup UX remain host/sibling duties.

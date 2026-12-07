# Crypto regression fixtures (bsv-plan-crypto-regressions)

Retained, pinned regression fixtures for the full-width crypto backend.
Expected data never comes from the implementation under test: every expected
value is derived from an independent oracle (python-ecdsa 0.19.2 under
RFC 6979, python hashlib, the published BRC-42 test vectors, or exact integer
arithmetic mod the secp256k1 group order n).

## Layout

| file | executor | content |
|---|---|---|
| `fixtures.jsonl` | `conformance/crypto_runner.bend` via `scripts/conformance.py --runner` (verify.ps1 step 4) | hex-argument lanes: scalar/Inverse boundary arithmetic, RFC 6979 sign, low-S sign, ECDSA verify (incl. zero/order scalar, low-S policy, wrong digest/key, off-curve), strict DER parse, BRC-42 child private/public derivation |
| `checksig.jsonl` | `conformance/crypto_driver.mjs` (verify.ps1 step 5) | SigContext lanes: CHECKSIG/CHECKSIGVERIFY/CHECKMULTISIG against the authenticated P2PKH context (correct amount, wrong amount, wrong key, FORKID-clear OTDA routing, FORKID-disabled routing, flipped sig byte, require_low_s gate, strict-DER tag/short, bad pubkey prefix, insufficient stack, 2-of-2 valid, NULLDUMMY, wrong-profile sig) |
| `generate_fixtures.py` | python3 + python-ecdsa 0.19.2 | regeneration driver; recomputes everything and ABORTS on any pin mismatch (RFC 6979 pin, generator-point pin, BRC-42 published vectors, BIP-143 digest pin, RFC 6979 r of the checksig sig) |

## Schema

`fixtures.jsonl`: `{"id","capability","args":[hex...],"expected":{"kind","value"},"source":{...}}`
- `capability`: `scalar-digest-to-scalar | scalar-add256s | scalar-sub256s | inverse-mod-n | ecdsa-sign | ecdsa-verify | ecdsa-sign-verify | ecdsa-sign-and-verify-hex | ecdsa-sign-verify-digest | der-parse | der-roundtrip | rfc6979-nonce | brc42-child-private | brc42-child-public | brc42-child-private-tweak-sum | brc43-public-key | brc43-explicit-counterparty | secp256k1-add | secp256k1-double | secp256k1-assoc | hash-ripemd160 | hash-sha256`
- `args`: lowercase hex strings, consumed positionally by the capability
  (e.g. ecdsa-sign: `[priv, digest, low_s_flag("00"|"01")]`)
- `expected.kind`: `hex` (compare normalized lowercase hex; 32/33/64-byte results
  are zero-free lowercase BE hex), `bool` (`"true"|"false"`), `error`
  (exact variant name of the failing module: `SignMalformedDigest`,
  `PrivateKeyInvalid`, `ZeroScalarR`, `ZeroScalarS`, `ScalarNotInRange`,
  `LowSPolicy`, `PublicKeyInvalid`, `BadSequence`, `Trailing`, `ZeroValue`,
  `OutOfRange`, `NegativeInteger`, `RedundantZero`, ...)

`checksig.jsonl`: `{"id","capability":"checksig|checksigverify|checkmultisig|checkmultisigverify","stack":[hex...],"context":{tx,script,separator,input_index,source_satoshis,flags},"expected":{"kind","value"},"source":{...}}`
- `expected.kind`: `stack` (`"true-push"|"false-push"|"empty"`) or `error`
  (exact SigOpError constructor: `InsufficientStackItems`,
  `BadSignatureEncoding`, `BadPublicKeyEncoding`, `LowSRequired`,
  `NullDummy`, `CheckSigVerifyFailed`, ...)
- `stack` lists items with the FIRST element on top of the stack (e.g.
  `[PUB, SIG]` for CHECKSIG); the multisig lanes list bottom-to-top
  (`[N, keyB, keyA, M, sigB, sigA, dummy]`)

The original-law fixtures take no arguments. The runner uses the literal
operands of the reviewed statements.

- `secp256k1-original-double-vector` checks the original Jacobian equality
  and the compressed SEC encoding of 2G from python-ecdsa.
- `secp256k1-original-add-duplicate`, `secp256k1-original-neg-vector`,
  `secp256k1-original-assoc-vector` and `secp256k1-original-scalar-two`
  check the original self-addition, inverse, ordering and multiplication
  expressions against independent encodings or the exact infinity constructor.
- `crypto-check-sign-prep-k1-original` expects typed `Done{True{}}` for the
  original public test vector with nonce 1, private scalar 1, zero digest,
  low-S enabled, and the uncompressed generator public key. The generator
  verifies the same fixed-nonce case independently.

## Regeneration

```
python -m pip install --target .scratch/pydeps ecdsa==0.19.2
python conformance/fixtures/crypto/generate_fixtures.py
```

The generator aborts on any mismatch against the pinned values (RFC 6979 r of
the k1/zero-digest vector, the generator point, the five BRC-42 published
private and public vectors recomputed from scratch, the BIP-143 digest
`f0641c25d6688812c439cbff31a009af56275a91f8e1aa31e510f7631b4becda` of the
pinned transaction, and the RFC 6979 r of the pinned checksig signature).
No private local oracle state is required; python-ecdsa comes from PyPI.

## Independent oracles

- python-ecdsa 0.19.2 `sign_digest_deterministic(..., hashfunc=hashlib.sha256, sigencode=sigencode_string)` — byte-equal to the Bend signer for all 24 signed vectors (and to the DER-encoded vectors)
- python hashlib (SHA-256 / double-SHA256) — all hashing
- python bigint arithmetic mod n — scalar/inverse boundary expectations
- BRC-42 published test vectors (`ReferenceRepos/BRCs/key-derivation/0042.md`) — all ten derivations
- hand-rolled minimal X.690 DER rules — strict-DER expectations
- CHECKSIG context pairs a python-computed BIP-143 digest with RFC 6979 signatures; the wrong-amount lanes prove the amount binding, not testability of the harness

## Coverage

- scalar boundary: digest == 0, 1 (late byte), n, n+1, 2^256-1, mid value; add/sub wraparound at n-1; (n+1) mod n
- inverse: 1, n-1 (=-1), K2
- ECDSA sign: 12 RFC 6979 vectors x {raw s, low-S}; rejections: digest length, zero d, d == n
- ECDSA verify: 12 positive raw + 12 positive low-S + 6 low-S policy rejections + 3 wrong digest + 2 wrong key + r==0/s==0/r==n/r==n-1 + pubkey prefix/off-curve
- strict DER: valid, bad SEQUENCE tag, trailing byte, r == 0, s == n, negative INTEGER, redundant zero
- BRC-42: all ten published derivations (5 private + 5 public) + late-byte sensitivity (first/last invoice byte) + zero priv + bad pub prefix
- Combined ECDSA sign+verify (`bsv-crypto.1` closure): `ecdsa-sign-and-verify-hex` (deterministic low-S signing matched against `python-ecdsa 0.19.2` AND immediate `ecdsa_verify == true`) on high-entropy keys `K2`/`K3`, plus wrong-key and wrong-digest mismatch controls on the combined sign+verify path
- Real-curve secp256k1 (`bsv-crypto.2` closure): left/right identity (`O + P = P`, `P + O = P`), additive inverse (`P + (-P) = O`), doubling (`2G`, `2*(K2*G)`, `2*O = O`, `CheckedAdd(P, P) = 2P`), two concrete associativity instances (`(G + 2G) + K2*G == G + (2G + K2*G)` and `(K1*G + K2*G) + K3*G == K1*G + (K2*G + K3*G)` checked in both Jacobian equality and affine compressed SEC output against `python-ecdsa 0.19.2`), and off-curve rejection
- CHECKSIG 16 lanes incl. wrong amount (BIP-143 amount binding), FORKID-clear OTDA, FORKID-disabled OTDA, NULLDUMMY, require_low_s

## Notes

- The Bend runner lane executes in the native backend (~7 s for 103 lanes at
  Batch F/G/H machine speeds; compile ~27 s cached thereafter). The CHECKSIG
  lane uses ESM because the authenticated SigContext is not expressible as
  hex arguments; the driver only converts bytes/constructors and compares.
- No law in LAWS.bend claims runtime correctness of full sign/verify paths;
  this is executable regression evidence, not a proof.
- Both suites were demonstrated to fail nonzero under a deliberately
  corrupted expected value (see .scratch/evidence/bsv-plan-crypto-regressions.txt).

# BRC-43-derive fixtures (bsv-plan-brc43-derive)

Retained 27-lane corpus for the validated BRC-43 request boundary wired to
the real BRC-42 derivation (`pkgs/crypto/brc43_contract.bend` ->
`pkgs/crypto/brc42_limb.bend`, full 256-bit limb backend). Executed by
`conformance/brc43_derive_driver.mjs` via `scripts/verify.ps1` step [10/10].

- `fixtures.jsonl` \u2014 27 lanes (committed)
- `generate_brc43_derive_fixtures.py` \u2014 self-verifying regeneration driver
  (python-ecdsa 0.19.2 in `.scratch/pydeps`)

## What the corpus proves

### Published BKDS vectors (BRC-42 "Test Vectors", cited verbatim)

All ten published vectors are verified against the library:

- 5 public derivation vectors (senderPrivateKey + recipientPublicKey ->
  child public key), raw-invoice path;
- 5 private derivation vectors (senderPublicKey + recipientPrivateKey ->
  child private key), raw-invoice path.

### Private/public derivation agreement

- `agree-explicit` \u2014 sender derives the child public key from the
  recipient's public key over the structured invoice; recipient derives the
  child private key from the sender's public key; `priv*G == pub` holds.
- `agree-self` \u2014 the same agreement with `counterparty=self` (ECDH with
  one's own public key point).

### Self / anyone / explicit counterparty paths

- `self-structured` \u2014 self-derivation over the structured
  `1-document signing-1337` invoice.
- `anyone-structured` \u2014 anyone derivation over the same invoice (owner can
  derive; the public derivation is anyone-computable).
- `anyone-public` \u2014 anyone-counterparty public derivation; the result is
  computable from the sender public key alone.
- `anyone-private` \u2014 private operation succeeds for the anyone counterparty
  (owner-derived child).

### Invoice sensitivity (no truncation, no normalization)

- `late-char-mutation` \u2014 flipping one character of a published invoice
  derives a different child (the library treats invoices as opaque bytes).
- `nonascii-public` \u2014 known-answer derivation over a UTF-8 invoice with
  non-ASCII bytes (`document signing-\xfcn\xefc\xf6d\xe9-(coffee)`), re-derived with
  python-ecdsa at regeneration.

### BRC-44 namespace gate (explicit decisions)

- `brc29-private-notpermitted` \u2014 the BRC-29 payment namespace
  (`3241645161d8`) rejects a Private{} request as `NotPermitted`
  (a well-formed request with a known outcome, NOT an error and NOT a
  fabricated key).
- `brc29-public-ok` \u2014 public derivation remains available for that
  namespace.
- `admin-protocol-rejected` \u2014 an admin-prefixed protocol name is rejected
  at the protocol-name boundary (`make_protocol_name` never accepts it).

### Malformed inputs fail closed

- `offcurve-counterparty` \u2014 an explicit counterparty with an 0x02 prefix
  but off-curve x is rejected.
- `zero-priv` \u2014 all-zero private key is rejected (`secret_from_bytes`).
- `grouporder-priv` \u2014 private key equal to the curve order N is rejected.

### Structured invoices

`structured-1337` / `structured-e2` \u2014 the exact BRC-43 invoice bytes
(`<level>-<protocol>-<keyID>`) are threaded to the derivation without
truncation or re-normalization; `e2` differs from `1337` in the last
character only and derives a different child.

## Why the fixtures are trustworthy

`generate_brc43_derive_fixtures.py` verifies ALL published vectors against
python-ecdsa (0.19.2) and re-derives every expected value before writing;
any drift aborts regeneration. The generator pins its dependency note here:
python-ecdsa is used as the independent oracle, never inside the library.

## Regeneration

```
python -m pip install --target .scratch/pydeps ecdsa==0.19.2
PYTHONPATH=.scratch/pydeps python conformance/fixtures/brc43-derive/generate_brc43_derive_fixtures.py
```

## Honest limits

- The agreement lanes use deterministic wallets; they don't exercise the
  app-permission layer (BRC-100) or the signer boundary.
- Private outputs (ChildPrivate) are returned by the module because the
  signer boundary needs them; a wallet interface must never emit them.
- The anyone-private lane checks the owner's derivation only; "anyone can
  derive the child public key" is covered by `anyone-public`.
- No BRC-44 enforcement for the `admin` prefix at this layer: it is
  rejected earlier by `make_protocol_name`; the derivation never sees it.

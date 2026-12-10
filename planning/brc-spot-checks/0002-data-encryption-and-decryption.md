# BRC-2: Data Encryption and Decryption — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0002.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `b14dcf4463ac60175d947ca9c7e39042133d250ebe1847c11215fcccf633b81e`)
- **Normative dependencies read:** BRC-42/43 (child derivation, invoice),
  BRC-44 (namespace gate interaction), BRC-100 lines 1114–1125
  (operative `encrypt`/`decrypt` surface per 0002.md line 15).
- **Bend modules reviewed:** `pkgs/wallet/interface100.bend` (primary
  wallet surface), `pkgs/crypto/aes_gcm.bend` (primitive),
  `pkgs/crypto/brc42_limb.bend` + `brc43_contract.bend` (derivation),
  `pkgs/crypto/key_linkage.bend` (second BRC-72 composition),
  `pkgs/protocols/wallet_crypto.bend` (permission wrapper).
  Adjacent BRC-78 path in `messages_real.bend` reviewed only to avoid
  conflating formats (§5.5).
- **Review date / mode:** 2026-12-09; inspection only (ECDH-X key path,
  authenticate-before-release gate, and official-vector lanes
  re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**core construction conforms;
  IV freshness and permissions are disclosed adapter duties**).

## 1. What the BRC requires

Encryption (0002.md lines 25–32):

```
invoice  = <level>-<protocol>-<keyID>                      (BRC-43)
childPub = BRC42_public(invoice, counterparty=recipient)  (recipient child)
childPriv= BRC42_private(invoice, self)                   (sender child)
S        = ECDH(childPriv, childPub)                      (point)
key      = X(S) as exactly 32 big-endian bytes, NO hashing of X or Y
ct       = AES-256-GCM(key, random 32-byte IV, plaintext)
output   = IV(32) ‖ ciphertext ‖ tag(16)
```

Decryption is the mirror (lines 34–41): recompute invoice, derive sender
child pub + own child priv, same ECDH X key; split IV/tag/ciphertext —
**values shorter than 48 bytes are invalid**; authentication failure
MUST error and unauthenticated plaintext MUST NOT be returned.
Counterparties: explicit pubkey, `self`, or `anyone` (priv 1) — with the
warning that anyone-encryption MUST NOT be represented as confidential
(line 51). Earlier prose (hash X‖Y, no tag) is explicitly superseded and
not automatically compatible (line 45). Error object:
`{status:"error", code, description}` (lines 89–95) — fields only; JSON
framing is BRC-100/adapter territory. Published vector (lines 114–151):
priv `6a2991…b8`, level 2, `BRC2 Test`, keyID `42`, counterparty
`0294c479…71a1`, 86-byte ciphertext → `BRC-2 Encryption Compliance
Validated!`, plus an HMAC vector whose key derivation the spec body never
defines (vector-only).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Invoice + child priv/pub (both directions) | `brc2_sym_from_inv` derives `Private{}` + `Public{}` children under one invoice/counterparty (`pkgs/wallet/interface100.bend:3405-3410`, verified) | BRC-44 payment-namespace private refusal surfaces as `Invalid` (`:3390-3391`) |
| ECDH → X-only 32B BE key, no hashing | `brc2_shared_ecdh`: `ScalarMulBits(childPriv, childPubPoint)`, affine-normalize, infinity rejected, key = `fe256_to_be_bytes_reversed(x)` (`interface100.bend:3374-3384`, verified) | Leading zeros preserved by fixed-width encoding |
| AES-256-GCM, 32B IV, 16B tag, no AAD | Consumers narrow the general primitive: `exec_encrypt` requires exact-32 IV else `ERR_INVALID_IV`, `aes_gcm_encrypt(pt, iv, key, Nil{})`, output `iv‖ct‖tag` (`interface100.bend:3501-3521` per research); primitive at `pkgs/crypto/aes_gcm.bend:3062-3071` | Primitive also supports AES-128/192, arbitrary IV, AAD — profile broadening, narrowed at consumers |
| ≥48-byte rule | `brc2_ciphertext_ok` ≥48 octets (`interface100.bend:2355-2356`), enforced in decrypt validation (`:2410-2413`) | |
| Authenticate-before-release | `aes_gcm_decrypt.release` runs GCTR **only** in the tag-equal branch, else `Fail{AuthenticationFailed{}}` (`aes_gcm.bend:3093-3098`, verified); tag exactly 16B (`:3115-3117`); engine maps any failure to `ERR_DECRYPTION_FAILED` with no plaintext field (`interface100.bend:3523-3528`) | Structurally satisfies line 41 |
| Counterparty self/anyone/explicit; defaults | `Self/Anyone/Explicit{SEC}` (`interface100.bend:180-183`), parsed from `self`/`anyone`/hex (`:1387-1394`); absent → `Self{}` both directions (`:3518, 3545`) | Silent default (§5.2) |
| HMAC (vector-pinned) | Same symmetric key as HMAC-SHA256 key; create/verify with tamper → `ERR_INVALID_HMAC` (`interface100.bend:3553-3573`) | Derivation matches the vector (fixture §4) |
| Second composition (BRC-72 transport) | `key_linkage.brc2_symmetric_key/brc2_encrypt/brc2_decrypt`: identical X-key + `IV‖ct‖tag`, raw-invoice path (`pkgs/crypto/key_linkage.bend:613-701`) | Independent implementation, same construction |
| Error shape | Typed `WalletError{status, code, description}` via `engine_err` (`interface100.bend:432-433, 3307-3308`) | JSON encoding is adapter duty |

## 3. Correctness argument

Sender/receiver symmetry is BRC-42 agreement twice over: both sides
derive matching child pairs from the same invoice, and ECDH between the
child keys is commutative (`a_child·B_child = b_child·A_child`), so both
compute the same X-only key. Decryption splits the framing exactly as
specified (32-byte prefix IV, 16-byte suffix tag, ≥48 total) and the
GCM primitive's release gate makes plaintext release *structurally*
dependent on tag equality — there is no code path that returns
unauthenticated plaintext. Key derivation hashes nothing beyond BRC-42's
own tweak HMAC: the AES key is the raw big-endian X coordinate, as the
current spec lines 30/45 require.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed args/results, exact-32 IV gate, ≥48 gate, explicit-counterparty on-curve validation (`interface100.bend:2320-2327, 2355-2356`) | Freshness of the context IV is unenforceable in-library (§5.1) |
| Vectors | **Published spec vector in two independent compositions:** `engine-brc2-official-decrypt-vector` → exact plaintext (`conformance/fixtures/interface100/fixtures.jsonl:130`, verified), `brc2-published-official-decrypt` via `key_linkage` (verified); HMAC official vector + tamper reject (`:131-132`); roundtrip + tamper lanes (`:133-134`); byte-exact published *encryption* reproduction with published IV (`conformance/fixtures/wallet-crypto/real_crypto.mjs:59` per research). Primitive: 30-lane AES-GCM suite vs independent node:crypto/FIPS oracles (`conformance/fixtures/aesgcm/`) | Fixed inputs; encryption byte-equality only with the published IV pinned |
| General proof | Closed AES/GCM vectors + tag-rejection laws (`LAWS.bend:5133-5143, 11166-11177`); quantified *shape* guards (bad-byte/short-response ∀ rests, `:12028-12041`); wallet-crypto closed vectors (`:5660-5721`) | **No quantified `decrypt(encrypt(pt)) = pt` roundtrip, no key-symmetry theorem, no universal tamper theorem for the BRC-2 compositions** (no `brc2_encrypt/decrypt` occurrences in `LAWS.bend`) |
| Kernel | Reflexivity proofs for closed laws; manifest scope is validation-only | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clause `2/cl-2-encrypt-hmac`
is `delivered-bounded` (validation scope) with the sole assumption
"Caller supplies root private key and fresh 32-byte encryption IV
entropy." Consistent with this review.

## 5. Gaps, divergences, and adapter-delegated parts

1. **IV freshness is entirely adapter-side (main bound).** The spec
   requires a *randomly generated* IV (line 31); Bend never generates
   entropy — the engine context carries **one** IV
   (`interface100.bend:3287-3290`), so per-message uniqueness (hence
   GCM nonce-reuse safety under a reused invoice/counterparty key) is a
   host duty the type system cannot enforce. Disclosed in the capability
   assumption and consumer docs (CSPRNG assignment); still the sharpest
   edge in this surface.
2. **`anyone` carries no friction.** Anyone-encryption is accepted with
   no warning path, though the spec forbids representing it as
   confidential (line 51) — anyone with sender pub + invoice +
   ciphertext derives the same key (priv 1). No confidentiality is
   represented by the code, so this is a host/UI disclosure duty.
   Absent counterparty silently defaults to `Self` (safe: wrong-party
   decrypt fails authentication, never returns plaintext).
3. **Permissions are wrapper-enforced only.** `execute_engine` performs
   no `WalletDecision` check; gating lives in
   `wallet_crypto.execute_crypto` (`wallet_crypto.bend:344-351`), and
   `seekPermission` is shape-checked only. BRC-43 level semantics
   (0 free / 1 per-protocol / 2 per-counterparty) are host behaviour —
   direct engine callers bypass them (same pattern as BRC-3 doc §5.7).
4. **No constant-time claim** (correctly disclaimed): GHASH branches,
   table S-boxes, and the scalar/curve substrate are variable-time
   conformance code. Production custody needs a vetted backend.
5. **Format conflation trap:** the adjacent BRC-78 `messages_real`
   envelope (version word, different invoice, anyone-rejecting rules)
   shares the ECDH-X+GCM core but is a *different* format — and its
   version word has three circulating byte orders (recorded ambiguity).
   Neither rule set should be read into the other.
6. **Legacy ciphertexts fail closed:** pre-clarification hash-X‖Y
   ciphertexts are unsupported and fail authentication →
   `ERR_DECRYPTION_FAILED`. Correct direction per spec line 45; no
   migration helper exists (ledger GAP G5).
7. Typed GCM errors collapse to single engine codes at the wallet
   boundary (diagnostic granularity loss only; spec mandates only
   code+description shape).

## 6. Verdict

**Conforms (bounded) — no blocking divergence in the core construction.**
Invoice → child derivation both directions → commutative ECDH →
unhashed 32-byte big-endian X key → AES-256-GCM with 32-byte IV →
`IV‖ct‖tag`, ≥48 rule, and authenticate-before-release are each
implemented exactly as current BRC-2 specifies, in two independent
compositions, with the published vector reproduced (decrypt exactly;
encrypt byte-exactly under the published IV) and tamper controls
behaving correctly. The bounds are the disclosed ones: IV
generation/freshness, anyone-confidentiality disclosure, and permission
prompting are host/adapter duties; there is no general roundtrip proof
and no constant-time claim. `delivered-bounded` at validation scope is
the correct claim strength.

## 7. Suggested follow-ups (separate tasks, not done here)

- Quantified roundtrip/tamper laws over the `brc2_*` compositions
  (small-scalar or symbolic-key cases) to lift evidence beyond vectors.
- Host guidance: per-message fresh IV is a *safety* requirement, not
  hygiene — worth stating in consumer docs next to the CSPRNG assignment.

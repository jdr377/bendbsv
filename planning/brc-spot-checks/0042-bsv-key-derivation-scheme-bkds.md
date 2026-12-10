# BRC-42: BSV Key Derivation Scheme (BKDS) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0042.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `f243f3f66775cfa48258f4061d588e5f8f79a0e2b3b7867847e26aba89602ed9`)
- **Normative dependencies read:** none beyond secp256k1 itself (curve
  `y² = x³ + 7`, field `p = 2²⁵⁶ − 2³² − 977`, group order `n`); the
  compressed-shared-secret encoding detail comes from the ts-stack
  reference implementation (see §1 note).
- **Bend modules reviewed:** `pkgs/crypto/brc42_limb.bend`,
  `pkgs/crypto/brc43_contract.bend` (structured wiring),
  `pkgs/crypto/scalar256.bend`, `pkgs/crypto/secp256k1_limb.bend`,
  `pkgs/primitives/fe256.bend`, `pkgs/crypto/inverse256.bend`,
  `pkgs/crypto/public_key.bend`, `pkgs/crypto/hmac.bend`,
  `pkgs/primitives/hash.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed, no
  gate re-run; fixture/law claims refer to retained repo records.
- **Status:** spot-checked with findings (proof-tier split, §4–§5).

## 1. What the BRC requires (mathematics)

Identity keys are secp256k1 scalars/points. For master scalars `a` (sender),
`b` (recipient), `A = aG`, `B = bG`, and invoice bytes `I` (UTF-8):

```
S = a·B = abG = b·A                                   (ECDH, spec lines 27, 33)
t = BE(HMAC-SHA256(S_key, I)) mod n                   (lines 28–29, 45–46)
childPub  = B + t·G                                   (sender, lines 30–32, 46–48)
childPriv = (b + t) mod n                             (recipient, lines 35, 55)
```

Agreement is the identity `(b+t)G = B + tG`. The spec text says HMAC is
keyed by "the shared secret" without pinning its byte encoding; the
reference implementations (ts-stack `PrivateKey.deriveChild` /
`PublicKey.deriveChild`, cited in `brc42_limb.bend:14-32`) use the
**SEC-compressed** shared point as the HMAC key, and the spec's own test
vectors (lines 75–151) only reproduce under that encoding. Bend follows
the reference encoding, validated by those vectors (§4).

Security note in the spec (lines 61–65): derivation is additive, so anyone
knowing a child private key and its tweak recovers the master —
`master = child − t (mod n)` — acute for `counterparty = anyone` (tweak
public). Bend has no code-level guard against exporting child privates;
containment is a wallet/signer-boundary policy (see `brc43_contract.bend`
header, and the BRC-44 doc for the namespace layer).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Shared point `S = priv·Pub` | `brc42_tweak.k.done` computes `ScalarMulBits(priv, pub_point)`, affine-normalizes (`pkgs/crypto/brc42_limb.bend:92-100`, `:81-90`) | Pub decoded/validated by `Sec.decode_sec_pubkey` (`pkgs/crypto/public_key.bend:331-336`: prefix ∈ {02,03,04}, `x,y < p`, on-curve, parity y-recovery) |
| HMAC key = SEC-compressed `S` | `Sec.encode_sec_pubkey(x, y)` (`public_key.bend:291-292`) fed to `brc42_tweak.hmac` (`brc42_limb.bend:78-79`) | 33-byte `02/03‖x` |
| HMAC-SHA256 | `hmac_sha256` (`pkgs/crypto/hmac.bend:48-51`) over whole-message SHA-256 (`pkgs/primitives/hash.bend:558-559`) | RFC 2104 key normalization (hash if >64 B), pads `0x36/0x5c` |
| Tweak reduction `BE(bytes) mod n` | `digest_to_scalar`: `acc = 256·acc + byte (mod n)` (`pkgs/crypto/scalar256.bend:956-964`); full 32-byte HMAC, no truncation | `add256s`/`mul256s` over 16×16-bit limbs, `n` at `scalar256.bend:123-125` |
| `childPub = B + t·G` | `brc42_child_public` (`brc42_limb.bend:158-175`): `CheckedAdd(B, ScalarMulBits(t, G))`, infinity → `Fail{Internal{}}` | `G` at `pkgs/crypto/secp256k1_limb.bend:33-38` |
| `childPriv = (b+t) mod n` | `brc42_child_private` (`brc42_limb.bend:119-142`) via `Scalar.add256s` (`scalar256.bend:217-270`); zero-sum → `Fail{Internal{}}` | Zero child scalar is not a valid private key; spec is silent, fail-closed is correct |
| Scalar validity `1 ≤ d < n` | `Scalar.secret_from_bytes` (`scalar256.bend:924-952`) | Rejects 0, ≥ n, wrong length, byte ≥ 256 before any curve math |
| Field/curve arithmetic | `Fe256` mod `p` (`pkgs/primitives/fe256.bend:4-8`, `p256()` at `:62-63`); Jacobian add/double for `a = 0` (`secp256k1_limb.bend:85-99, 119-144`); `ScalarMulBits` LSB double-and-add (`:235-284`); affine inverse via binary-GCD mod `p` (`pkgs/crypto/inverse256.bend:6-34`) | Jacobian `z=0` canonicalized to infinity at the checked boundary (`CheckedAdd`/`CheckedPoint`, `secp256k1_limb.bend:346-353`) |

## 3. Correctness argument

Sender/receiver agreement reduces to four components, each implemented
independently of the derivation logic:

1. **Scalar arithmetic mod n** — `add256s`, `mul256s` (Montgomery CIOS,
   emitted at `scalar256.bend:553-866`).
2. **Field arithmetic mod p + Jacobian group law** — `Fe256.mul256` etc.,
   `JacobianAdd`/`JacobianDouble`/`ScalarMulBits`.
3. **SEC encode/decode** — compressed parity round-trip (`public_key.bend`).
4. **HMAC-SHA256** — `hmac.bend` over `hash.bend`.

`brc42_tweak` composes them in the spec's order and nothing else: one
scalar multiplication for ECDH, one HMAC, one reduction, then either
`t·G + B` (public) or `b + t` (private). There is no truncation, no
first-byte shortcut, and no alternate code path between the two sides —
the same `brc42_tweak(priv, pub, invoice)` feeds both
(`brc42_limb.bend:141-142, 174-175`), so agreement is exactly the
commutativity `a·(bG) = b·(aG)` of the implemented scalar multiplication
plus `(b+t)G = bG + tG`.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | `Brc42Error` sum type distinguishes `PrivateKeyInvalid`/`PublicKeyInvalid`/`BadInvoice`/`Internal` (`brc42_limb.bend:66-70`); opaque-invoice discipline: bytes ≤ 255 checked, content never decoded/normalized (`:109-117`) | Encoding of the HMAC key (compressed point) is pinned by reference-implementation behaviour + vectors, not by BRC-42's prose alone |
| Vectors | All 10 published BRC-42 test vectors reproduced in `conformance/fixtures/brc43-derive/fixtures.jsonl:1-10` (5 public + 5 private, raw-invoice path, independently re-derived with python-ecdsa at generation — see that suite's README); `agree-explicit`/`agree-self` cross-party agreement lanes (lines 11–12); anyone/non-ASCII/mutation lanes; fail-closed lanes (zero key, key = n, off-curve counterparty) | Fixed inputs; agreement lanes use deterministic wallets |
| General proof | **Scalar layer (strong):** quantified CIOS composition laws over the proved mirror functions (`bsv_plan_scalar_composition_mont256s_lift_correct`, `…_mul256s_euclid544` — `mul256s(a,b) + Q·n == a·b` in `Word(544)` — `…_to_mont256_mul_homomorphism`, `LAWS.bend:14857-14932`), linked to the emitted code by the quantified `bsv_scalar_cios_emitted_link: mont256s(a,b) == mont256s_from_rows(a,b) ∀a,b` (`LAWS.bend:15524-15527`). **Curve layer (structural only):** quantified identity laws `O+P = P`, `P+O = P` (`bsv_secp256k1_limb_identity_left/right`, `LAWS.bend:563-574`) with the header at `:557-559` explicitly disclaiming heavy real-curve proof vectors. **Derivation layer:** closed rejection lanes (`bsv_plan_brc42_real_*`, `LAWS.bend:4247-4268`) + quantified zero-sum rejection (`:11332-11336`) | No quantified law states `ScalarMulBits` correctness, Jacobian group-law completeness, or cross-party child agreement ∀ keys. The scalar-mul proof covers mod-n arithmetic only, not the `Fe256` multiplication inside point ops |
| Kernel | `PROOF.bend` entries exist for the above laws; `--verdict` not re-run in this review | Inspection-level verdict only |

Repo cross-check: `planning/capability-evidence.json` clause
`42/bkds-derive` is `delivered-bounded`. Note the `scalar256.bend` header
(lines 74–77) still says the CIOS invariant is "documented, not
machine-checked here yet" — stale relative to the composition laws +
emitted-link law above; the laws, not the header, describe the current
proof state.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Curve-arithmetic proof gap** (main finding): `Fe256.mul256`, Jacobian
   formulas, `ScalarMulBits`, binary-GCD inverse, and HMAC/SHA-256 are
   correct-by-construction and vector-validated, but have no ∀-quantified
   correctness laws comparable to the scalar layer's. Bit-evaluating
   256-bit point ops in the proof reducer is cited as impractical
   (`LAWS.bend:557-559`).
2. **HMAC key encoding is underdetermined by BRC-42 prose** ("shared
   secret" could be read as x-only). Bend's compressed-point choice
   matches ts-stack and the published vectors; an x-only reading would be
   a different (non-interoperable) scheme. Recorded here because the spec
   text alone does not pin it.
3. **Additive-key exposure risk is policy, not code.** Nothing in
   `brc42_limb` prevents a caller from exporting `ChildPrivate`; the
   structured layer (`brc43_contract.derive_child`) returns child private
   bytes for signer-internal use and documents that wallet interfaces
   must never emit them. BRC-42 lines 61–65 put this on the wallet.
4. **Variable-time:** binary-GCD inversion and lazy conditional addition
   in `ScalarMulBits` are data-dependent (`inverse256.bend:36-37`,
   `scalar256.bend:91-93`). Conformance reference only, per repo doctrine.
5. **Toy namesake remains:** `pkgs/crypto/brc42.bend` (toy curve) is
   untouched and quarantined (`brc42_limb.bend:62-63`); only the limb
   module is the real BKDS. Any import audit must distinguish them.
6. Degenerate outcomes are stricter than the spec's silence: child-priv
   zero and child-pub infinity fail closed (`Fail{Internal{}}`) instead
   of emitting an invalid key. Probability ~2⁻¹²⁸ for honest inputs.

## 6. Verdict

**Conforms.** The implementation is a line-for-line transcription of
BRC-42's derivation (ECDH → HMAC-SHA256 over compressed shared point →
big-endian mod-n tweak → `B + t·G` / `(b+t) mod n`), passes all ten
published spec vectors plus cross-party agreement lanes against an
independent oracle, and its mod-n scalar arithmetic — the layer with the
most intricate hand-written limb code — is backed by quantified
composition laws tied to the emitted code by an explicit link law. The
remaining proof gap is the curve/field layer (`Fe256`, Jacobian,
`ScalarMulBits`, inverse), which is structural/vector evidence only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh the stale "not machine-checked" comment in `scalar256.bend`.
- Consider quantified checkpoint laws for `Fe256.mul256` (e.g. against a
  `Word(512)` reference) and for `ScalarMulBits` small-scalar cases, in
  the style of the existing scalar-row laws.

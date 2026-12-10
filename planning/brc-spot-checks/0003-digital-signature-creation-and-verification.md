# BRC-3: Digital Signature Creation and Verification — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0003.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `1ad0e4adf6c2dacd31402832abaf5ddcaa1186523e096338977ecd9f75c09720`)
- **Normative dependencies read:** BRC-42/43 (child derivation + invoice),
  BRC-44 (namespace gate), BRC-100 (current typed surface — status note
  at 0003.md line 21 makes BRC-100 the operative interface; BRC-1 message
  framing is historical).
- **Bend modules reviewed:** `pkgs/wallet/interface100.bend`
  (create/verify exec), `pkgs/crypto/ecdsa_limb.bend`,
  `pkgs/crypto/rfc6979.bend`, `pkgs/crypto/der.bend`,
  `pkgs/crypto/brc43_contract.bend`, `pkgs/crypto/brc42_limb.bend`,
  `pkgs/protocols/wallet_crypto.bend` (permission wrapper).
- **Review date / mode:** 2026-12-09; inspection only (sign/verify chain,
  defaults, low-S flags, and fixture lanes re-verified directly). No code
  changed, no conformance run executed; "passes" = encoded as an
  expected-pass compiled fixture in the repo.
- **Status:** spot-checked with findings (BRC-100 boundary divergences
  recorded, §5; no full-operation proof, §4).

## 1. What the BRC requires

Process clauses (0003.md lines 31–40), the operative mathematics:

```
signer:   invoice = <level>-<protocol>-<keyID>          (BRC-43)
          d_child = BRC42_private(master, counterparty, invoice)
          sig     = ECDSA_sign(d_child, message)        (DER out, line 58)
verifier: invoice = same
          Q_child = BRC42_public(ownPriv, signerPub, invoice)   [= d_child·G]
          valid   = ECDSA_verify(Q_child, message, sig)
```

`valid` is `true` if valid, otherwise `false` (lines 75–79). The spec is
explicitly **silent on ECDSA k-value utilization** (line 34) and defines
headers conceptually in terms of counterparty `anyone`/`self`
(lines 52, 68) — but its own test vector (lines 101–127) needs an
explicit signer pubkey: verifier priv `…01`, level 2, protocol
`BRC3 Test`, keyID `42`, signer `0294c479…71a1`, 70-byte DER signature,
message `BRC-3 Compliance Validated!`. Correct reading (BRC-43 Example 2,
0043.md lines 81–83): the signature was made with `counterparty=anyone`
(signer priv × G); the verifier with priv `1` + signer root pub derives
the child pub. The spec's "(counterparty=anyone)" parenthetical describes
the *creation* side, not the verifier's input.

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Typed request/response (BRC-100 surface) | `CreateSignatureArgs`/`VerifySignatureArgs` (`pkgs/wallet/interface100.bend:345-355`); validation exactly-one(data/hash), 32-byte hash, DER ≤72B parse gate (`:2435-2443, 904-912`) | Direct-hash modes are BRC-100 additions (§5.2) |
| Invoice + child private (sign) | `exec_create_signature` → `build_invoice43` → `Brc43.derive_child(priv, inv, cp, Private{})` (`interface100.bend:3629-3639`, esp. `:3634`) | Absent counterparty on create → `Anyone{}` (`:3639`) |
| Digest | `sig_digest_of`: data→`SHA256(data)`, hash→verbatim, neither→`Nil{}` (`:3582-3591`) | Exactly-one enforced at validation; helper alone is lax (§5.9) |
| ECDSA sign, RFC6979 k, low-S | `ecdsa_sign(digest, cpriv, True{})` (`:3627`); RFC6979 HMAC-DRBG with `bits2octets` (`pkgs/crypto/rfc6979.bend:63-139`); `r = x(kG) mod n`, `s = k⁻¹(z+rd) mod n`, retry on degenerate k (16 attempts → `ResourceLimit`) (`pkgs/crypto/ecdsa_limb.bend:296-421`) | Low-S forced on signing (`s ≤ halfN`, flip `n−s`) — implementation policy, BRC-3 silent |
| DER out | `Der.der_encode` canonical minimal integers (`pkgs/crypto/der.bend:218-247, 466-489`); r/s re-validated via `secret_from_bytes` (`interface100.bend:3600-3609`) | |
| Child public (verify) | `derive_public_key_with_target(priv, inv, cp, for_self)` (`interface100.bend:3667`); `forSelf=false` → counterparty child pub `cp + t·G`; `forSelf=true` → public image of `(priv+t)` (`brc43_contract.bend:511-519`) | Absent counterparty on verify → `Self{}`, absent `forSelf` → false (`interface100.bend:3671-3672`) |
| ECDSA verify relation | `ecdsa_verify(digest, r, s, pub, False{})` (`interface100.bend:3653`): `R = z·s⁻¹·G + r·s⁻¹·Q`, accept iff `x_R mod n == r`, infinity → false-not-error (`ecdsa_limb.bend:144-203`) | **Low-S not enforced on verify** — high-S form of a valid signature verifies (math view) |
| DER rejects | Strict parser (`der.bend:12-43`): short-form lengths only, exact SEQUENCE consumption, minimal positive ints, `1≤r,s<n`; trailing sighash byte rejected (`interface100.bend:3649-3651`; law `LAWS.bend:1697-1699`) | Stricter than "DER format" (§5.4) |
| Result mapping | `Done{True}` → `valid:true`; **every** other outcome → `ERR_INVALID_SIGNATURE` error (`interface100.bend:3641-3646`) | Never emits `valid:false` (§5.1) |
| BRC-44 interaction | Signing in `3241645161d8` namespace → `ERR_NOT_PERMITTED` (`interface100.bend:3622-3623`) | Correct per BRC-44; verify (public) unaffected |
| Permission gate | `execute_crypto` requires host-supplied `PermitAuthorized` (`pkgs/protocols/wallet_crypto.bend:327-351`) | Pure engine discards privileged/seekPermission fields (`interface100.bend:3638, 3671`) — §5.7 |

## 3. Correctness argument

Signing/verification agreement is BRC-42 agreement (0042 doc §3) composed
with the standard ECDSA relation: signer computes `(r,s)` from
`d_child`; verifier derives `Q_child = d_child·G` via the public
counterparty route (or the `forSelf` private-image route — same point by
BRC-42 agreement) and checks `x(z·s⁻¹·G + r·s⁻¹·Q) mod n == r`. Digest
handling is uniform: full 32-byte SHA-256 (data mode) or caller-supplied
32 bytes (direct mode), reduced mod n in full (`rfc6979.reduce_bytes32`)
— no truncation path exists (`ecdsa_limb.bend:23-25`). Nonce generation
(RFC6979) affects determinism/interop of signature bytes, not validity:
any valid `k` yields a verifiable signature, and the verifier accepts
both low-S and high-S forms.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed args/results, exactly-one digest mode, DER ≤72B + strict parse gates (`interface100.bend:2435-2443`); BRC-44 not-permitted mapping | Permission enforcement is host-side (§5.7) |
| Vectors | `conformance/fixtures/interface100/fixtures.jsonl:135-140`: `engine-brc3-official-verify-vector` (the spec vector, encoded verifier-priv=1 + Explicit signer pub, expected `valid:true`), counterparty sign/verify roundtrip, forSelf-true ok, forSelf-false reject, tampered-message reject, direct-hash roundtrip (driver `conformance/interface100_driver.mjs:298-344`, Python RFC6979/low-S/DER oracle in generator). `conformance/fixtures/wallet-crypto/real_crypto.mjs`: published-verify + message-change/wrong-target/denied/prompt-required cases | **Verification-side vector is exact; creation-side is roundtrip-only** — no fixture asserts `createSignature` output equals the published DER (signer priv for `0294c4…` is not in the spec vector, and k is unspecified). Roundtrips assert `valid:true`, never signature bytes vs oracle |
| General proof | DER roundtrip + rejection classes (`LAWS.bend:1653-1699`), RFC6979/key rejection (`:1706-1736`), ECDSA/domain rejection + low-S boundary laws (`:4111-4171`), wallet-crypto shape laws incl. one using the exact published DER bytes as *shape* input (`:5660-5709`) | Header at `LAWS.bend:4101-4107` explicitly: full verify/sign exceeds the normalizer, runs in compiled JS, "Runtime coverage is NOT relabeled as a law". **No law asserts the official vector cryptographically, and no engine roundtrip law exists** |
| Kernel | `PROOF.bend` entries for DER/RFC6979/rejection laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: `planning/capability-evidence.json` clause
`3/cl-3-ecdsa-sig` is `delivered-bounded` at *validation* scope (not proof),
citing the six interface100 fixtures + one DER law. Consistent with this review.

## 5. Gaps, divergences, and adapter-delegated parts

1. **`valid:false` is never returned by the engine.** BRC-3 line 79 says
   the result is `false` when invalid; the engine maps every failure to
   `ERR_INVALID_SIGNATURE` (`interface100.bend:3641-3646`), following
   BRC-100's `valid: true`-typed result. The shape helper in
   `wallet_crypto.bend` accepts both booleans. Split surface (ledger
   AMBIGUITY A2) — conformant to BRC-100, divergent from BRC-3's literal
   text. Consumers must not expect a boolean false from the engine.
2. **Direct-hash modes are BRC-100-only.** BRC-3 payloads are only "the
   data"; `hashToDirectlySign/Verify` (exactly-one enforced) is a
   later-interface addition. Additive, not a violation of the process
   clauses, but not BRC-3 behaviour.
3. **k and low-S are implementation choices.** RFC6979 deterministic
   nonces + forced low-S on sign / permissive verify are interoperable
   but unspecified by BRC-3 (line 34). Signature *bytes* from this
   implementation need not match another conformant signer's.
4. **DER strictness exceeds BRC-3.** Long-form lengths (valid DER per
   X.690), redundant leading zeros, trailing bytes, >72B total are all
   rejected. Fail-closed and consensus-aligned, but a BRC-3-counterparty
   signature in non-canonical-but-valid DER would be refused.
5. **Counterparty domain wider than BRC-3 tables** (`anyone`/`self` only):
   implementation accepts explicit pubkeys (required by BRC-3's own
   vector and BRC-100). Correct resolution of a spec inconsistency.
6. **Defaults are BRC-100's, absent in BRC-3:** create cp absent →
   `Anyone`, verify cp absent → `Self`, `forSelf` absent → false.
7. **Permissioning/`seekPermission` not enforced in pure Bend.** The
   engine discards privileged/seekPermission fields; authorization is
   the host-supplied decision in `execute_crypto`. BRC-43 level semantics
   (0043 doc §5.1) therefore remain host behaviour.
8. **BRC-1 framing not implemented** (deliberate per 0003.md line 21
   status note): typed BRC-100 records instead; error shape
   `{status,code,description}` is preserved via `engine_err`.
9. **Error-code layering quirk:** identical malformed DER yields
   `ERR_INVALID_ARGS` at request validation vs `ERR_INVALID_SIGNATURE`
   in-engine; all signing failures collapse to `ERR_SIGNATURE_FAILED`.
   Cosmetic interop friction, recorded in the wallet-crypto ledger.
10. **No constant-time claim** (`ecdsa_limb.bend:273-277`): child privates
    and RFC6979 state transit a variable-time module — production signing
    belongs to the signer adapter per repo doctrine.

## 6. Verdict

**Conforms on the cryptographic core; diverges at the BRC-100 boundary
in recorded, deliberate ways.** The BRC-3 process (BRC-43 invoice →
BRC-42 child key → ECDSA over SHA-256(message) → DER; verifier derives
the matching child pub and checks the ECDSA relation) is implemented
exactly, the published spec vector verifies as an explicit-counterparty
fixture, and negative controls (tamper, wrong target, wrong `forSelf`,
malformed DER) behave correctly. Evidence is Contract + Vectors with
bounded laws for DER/RFC6979/rejection lanes — there is intentionally no
general proof of the full sign/verify operation, and creation-side byte
equality with the spec's DER is neither claimed nor claimable (k
unspecified). The `valid:false`→error mapping, direct-hash modes,
defaults, DER strictness, and host-side permissioning are BRC-100-layer
properties that must be understood as part of — not contradictions of —
the current surface, per BRC-3's own status note.

## 7. Suggested follow-ups (separate tasks, not done here)

- Record AMBIGUITY A2's resolution (`valid:false` vs error) prominently
  in consumer docs so BRC-3-era callers are not surprised.
- Consider a creation-side fixture with a *known* signer priv + pinned
  RFC6979 output DER (self-consistent vector; still not spec-canonical).

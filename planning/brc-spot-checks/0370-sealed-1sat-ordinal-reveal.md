# BRC-370: Sealed 1Sat Ordinal Reveal — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0370.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8f606805b0b0a70220562ec8e4d43899b0a4b7d070a4060946454aa4f9b5f91a`)
- **Normative dependencies read:** BRC-160 envelope (inscription site),
  BRC-369 keyed content (k/commitment substrate — distinct protocol),
  BRC-216 timed reveal (explicit TKORV1 feed-isolation, 109 — fence §5).
- **Bend modules reviewed:** reveal section of
  `pkgs/protocols/inscriptions.bend` (`reveal_public_check`/`grant_check`/
  `wrap_shape` per research `:51-176`; closed Case A/B/C laws).
  Explicitly no AES/ECDH crypto (`:68`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded record-shape checks only; §5 cryptographic verification chain explicitly unimplemented**).

## 1. What the BRC requires

Owner MUST fresh BRC-369 k per ordinal never reuse (79); sealed field
nonce12‖GCM‖tag16‖key_commitment32 +60B no AAD single blob not segmented
(81–87); MUST inscribe valid 1Sat envelope SHOULD neutral CT; MUST NOT
fingerprinting cleartext metadata (89–91). Public reveal exactly
`OP_FALSE OP_RETURN <"TKORV1"> <script_id:32> <data_key:32> <outpoint>`
zero sats minimal pushes no trailing; script_id=SHA256(inscription script)
(95–109). Grant TKRG1 v1 typed string fields outpoint regex
`^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$` sane bounds reject malformed **before**
signature check (115–130); signed range 8 fields D‖0x00‖canonical
D="sealed-ordinal-reveal-grant-v1" ECDSA/RFC6979/low-S/DER (132–138); BIE1
wrap pinned byte SHA512 split AES-128-CBC HMAC "BIE1"‖E‖C (140–149); MUST NOT
attach BRC-217 author section (151). Verification §5 public reader
parse→script_id→commitment→tag fall-through failure; targeted 4.2→sig→wrap
open→commitment→script_id-at-outpoint→tag (157–159).

## 2. Bend implementation map

Header records/errors (`inscriptions:51-176` per research); explicit
no-AES-GCM/AES-128-CBC/HMAC/ECDH (`:68`), grant auth/decrypt = key release port (`:61-62`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Public reveal parse | `reveal_public_check` TKORV1 marker/script_id32/data_key32/outpoint shape (Case A closed law) | Record framing ✓ |
| Grant parse | `grant_check` typed fields + canonical bytes vs pinned Case B 474B (Case B/C closed laws) | Shape ✓; sig verify absent |
| BIE1 wrap framing | `wrap_shape` strict DER/framing (Case C shape law) | **No ECDH open, no AES/HMAC execution** |
| Sealed-field construction/parse (nonce‖ct‖tag‖commitment) | **Absent:** no GCM decrypt/commitment recompute in module | §81–87 unchecked |
| §5 verification chain (public: script_id/commitment/tag; targeted: sig→wrap→commitment→script_id@outpoint→tag) | **Absent open per capability assumptions** (`:4816-4818`): sig verify, wrap opening, commitment binding, chain matching, sealed decrypt all remain | Core crypto missing |
| Author-section absence (§4.5/151) | Asserted boundary, not enforced in grant_check path (research) | Check owed |
| Fresh-k/neutral-CT/no-metadata inscription duties | Creator-side absent (no builder) | Owner duties host-side |

Relation: timed_reveal.bend is BRC-216 different protocol; spec requires
TKORV1 isolation from it (109) — never cross-credit sealed-record code.

## 3. Correctness argument

Pinned-vector byte equalities hold: Case A reveal framing, Case B canonical
474B signed bytes construction, Case C wrap shape/DER strictness — closed
full-width vectors. Cryptographic claims (commitment binds k, BIE1 wrap
opens only for grantee, script_id binds inscription, tag authenticates
plaintext) are entirely unproven in Bend: shape-valid grants are consistent
with forged signatures, wrong keys, mismatched scripts.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed reveal/grant/wrap records + strict DER framing | No crypto types |
| Vectors | insc-reveal-public-ok, grant-case-b-ok, wrap-case-c-ok + negatives (pinned BRC text oracle) | Recorded, not re-run here |
| General proof | Closed full-width Case A/B/C/canonical laws (`LAWS.bend:6404-6416`); no quantified law | Single-vector pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `370/cl-370-reveal` ("TKORV1/TKRG1 records, strict
DER and BIE1 framing… 474 canonical signed bytes", `delivered-bounded`;
assumptions §5 sig/wrap/commitment/chain/decrypt remain open) exemplary
honest scoping.

## 5. Gaps, divergences, and adapter-delegated parts

1. **§5 crypto chain absent** (main finding, §2): sealed-field parse, AES-GCM decrypt, BIE1 ECDH open, grant ECDSA verify vs owner, chain outpoint/script resolution, author-absence enforcement.
2. Host: owner k generation/inscription, wallet reveal UX, chain queries.
3. Fence: 216 timed-reveal sealed records ≠ 370 sealed fields (isolation MUST 109).

## 6. Verdict

**Delivered-bounded record-shape checks only.** Public-reveal parsing and
grant/wrap framing reproduce pinned vectors exactly, but cryptographic
verification chain in §5 — the substance — explicitly unimplemented.
Cite Case A/B/C shape lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement §5 verification (sig + BIE1 open + commitment + script_id@outpoint) reusing 369 commitment substrate if reveal flow required.

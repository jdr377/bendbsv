# BRC-93: Limitations of BRC-69 Key Linkage Revelation — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0093.md`
  (analysis essay, no algorithm; pinned SHA-256 in
  `planning/brc-coverage.json`:
  `59af35c8ddb3b8ef2275cb4c6644f5fa858aa360312527f7cda99ceba11ca6bf`)
- **Normative dependencies read:** BRC-69 (Methods 1/2 under analysis),
  BRC-72 (encryption "not a fix", line 44), BRC-94 replacement proof.
- **Bend modules reviewed:** `pkgs/crypto/key_linkage.bend`
  (verified/unverified types `:93-103`, envelope gate `:531-562` —
  verified); structural port `pkgs/protocols/linkage.bend`.
  Not in public `library.bend` (verified: no import).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded as guard
  ledger; limitations documented, not executable protections**).

## 1. What the BRC requires

BRC-93 mandates nothing — it analyzes (load-bearing claims, no MUST
except descriptive "must trust the prover", 38):

- Core problem (7): verifiers cannot independently verify revealed
  linkage without private keys; "lays groundwork for discussions" (9).
- Method 1 (revealing shared secret S): verifier cannot confirm
  authenticity / non-forgery (15, 24–27); "forced to trust the prover…
  unsuitable for trustless verification" (29).
- Method 2 (specific association): IDs supplied by prover; verifier
  cannot check correct computation for claimed protocol/key ID (16, 35–36).
- Consequence (18, 42, 48): trust prover or hold privkeys; BRC-69 lacks
  trustless mechanism.
- BRC-72 encryption cannot fix unverifiability (44).
- Future work (60–68): independent verification (BRC-94's premise),
  ZKPs, metadata, authentication layers.

Crucially, Bend's own module spells out Method-1 leak scope
(`key_linkage.bend:56-60`): revealing S enables deriving child keys for
*all* protocols/key IDs of the pair; BRC-94 proof does not restrict that.

## 2. Bend implementation map

| 93 limitation | Bend disposition (`file:line`) | Notes |
|---|---|---|
| Method-1 authenticity unverifiable | **Remediated by BRC-94 code** (`schnorr_prove`/`verify_counterparty_linkage`, see 0094 doc) | 93 itself needs no code; proof exists under 94 |
| Method-2 correctness unverifiable | **Type-enforced:** proof-type-0 yields distinct `UnverifiedSpecificLinkage` (only constructor `NoProofZero{}`, `:99-103`); `decrypt_and_check_specific_revelation` can only return that type (`:959-960`, verified); runner prefixes `unverified:` | Never conflated with verified ZKP (header `:43-47`) |
| Envelope discipline from 97 | `parse_proof_envelope`: tag0+empty ✓, tag0+nonempty `BadProofPayload`, tags 1–255 `UnsupportedProofType` (`:536-562`) | Quantified laws exist (§4) |
| Self-linkage (69 duty surfaced) | Prover/verifier/revelation self checks (`:394-502,784-909` per research) | Real gates on main paths |
| Disclosure consequence of revealing S | **Doc-only:** header assumptions (`:55-68`); no warning/consent/scope API; `privacy_method_gate` in `linkage.bend:204-209` defined but never called (dead) | `schnorr_prove` proceeds on direct invocation |
| `anyone` counterparty ineffectiveness (69:23) | **Not rejected:** only A==B compared (`:410,502`) | Generator uses priv=1 internally; no exclusion gate |

## 3. Correctness argument

The enforceable residue of 93 is exactly the type/envelope discipline:
Method-2 results are *unrepresentable* as verified (distinct type, no
constructor path), Method-1 authenticity is separately remediated by
94, and self-linkage/proof-type gates are real. Everything else 93
identifies — trust, disclosure scope, retention/redistribution by
verifier (module `:64-66`) — remains documented assumption, correctly
labelled: "Privacy limits of BRC-69/93 remain documented assumptions,
not anonymity theorems" (`LAWS.bend:14944`). That's honest allocation,
but it means "delivered" here = guards + documentation, not protection.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Verified/Unverified type split; closed envelope errors; documented trust assumptions in-module | No consent/disclosure API exists |
| Vectors | `brc69-reject-self-linkage → err:SelfLinkage`; `brc72-brc97-specific-proof-type-0-ok → unverified:…` (trust lane); type-0-nonempty reject; types 1/255 unsupported (`fixtures.jsonl:11,24-27`) | Method-2 lane correctly expected as unverified |
| General proof | Quantified: zero-nonempty reject ∀, unsupported-type ∀ (`LAWS.bend:14957-14974`); closed zero/empty/bad-byte (`:14947-14982`) | Envelope only — no trust/disclosure theorem (none possible) |
| Kernel | Reflexivity proofs; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `93/key-linkage-limitation-and-envelope-guards`
(`delivered-bounded`; assumption: custody/disclosure host adapters) cites
self-linkage + envelope evidence but **not** the Method-2 `unverified:`
lane — its most 93-specific evidence. Structural-port laws under
"Arithmetic remains behind typed unavailable port" (`LAWS.bend:8502`)
are stale vs real-curve module.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Disclosure consequence doc-only** (main bound): no warning/consent/
   scope gate for Method-1 S revelation; dead `privacy_method_gate`.
2. **`schnorr_verify_raw` self-bypass:** exported entry passes
   `False{}` for reject-self (`:421-424`, verified presence) while public
   verifier passes `True{}` (`:426-429`) — guard is convention, not
   encapsulation (also in 0069 doc).
3. **`anyone` (G) not rejected** (§2) despite 69's ineffectiveness warning.
4. **Wallet custody/disclosure policy host-side** (clause assumption) —
   correctly allocated, but therefore 93's harms are mitigated nowhere in Bend.
5. Clause under-citation (§4).

## 6. Verdict

**Delivered-bounded as a guard ledger; limitations are NOT executable
protections.** Honest enforceable residue: Verified/Unverified type
split + self-linkage/proof-type gates. Trust/disclosure consequences are
documented assumptions; Method-1 authenticity remediated by BRC-94
(proof does not limit what S leaks), Method-2 correctness trust-forced
by design. Cite the `unverified:` lane for any Method-2 claim.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite Method-2 unverified lane under clause 93; remove/wire dead privacy gate.
- Reject `anyone` counterparty or record explicitly in ledger; restrict/export-audit `schnorr_verify_raw`.

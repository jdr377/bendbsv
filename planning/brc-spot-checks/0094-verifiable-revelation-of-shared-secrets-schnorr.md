# BRC-94: Verifiable Revelation of Shared Secrets Using Schnorr Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0094.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `dedb1810ab51aed0e29fe2040c4f420b73ea97b0aa32058193919527cd578e23`.
  Byte encoding R‖S′‖z comes from BRC-97, not 94 — §1.)
- **Normative dependencies read:** BRC-93 (problem: Method-1
  unverifiability), BRC-97 (wire format), BRC-72/2 (encrypted end-to-end).
- **Bend modules reviewed:** `pkgs/crypto/key_linkage.bend`
  (`schnorr_challenge :311`, `verify_counterparty_linkage :426`,
  `schnorr_prove :526` — verified). Not in public `library.bend`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**implementation faithful;
  proof/evidence linkage incomplete — clause cites availability constant, not equation lanes**).

## 1. What the BRC requires

Inputs `A=a·G, B` counterparty pub, `S=a·B, R=r·G, S'=r·B`, order `n`
(36–44). Prover: `S=a·B` (54); `r∈[1,n−1]` random (58); `R,S'` (62–63);
`e = H(A‖B‖S‖S'‖R) mod n`, H e.g. SHA-256 (67); `z=(r+e·a) mod n` (71);
send `(R,S',z)` (75) with payload incl. `S` (108), optionally BRC-72
encrypted (109). Verifier: recompute `e` (81); verify **both**
`z·G = R+e·A` and `z·B = S'+e·S` — "Both equations must hold" (85–88).
Claims: ZK, unforgeability, trustless verification (92–94); replay
prevention via hash unpredictability (100). Duties: CSPRNG nonce,
no reuse (114); collision-resistant H (115); never expose `a/r` (116).
94 defines **no encodings**; BRC-97 pins `R(33)‖S'(33)‖z(var BE)`.

## 2. Bend implementation map

Module pins instantiation exactly (`key_linkage.bend:34-42`): points via
`Sec.decode_sec_pubkey`, `z∈[1,n)`, `e=SHA256(enc33(A)‖enc33(B)‖enc33(S)
‖enc33(S')‖enc33(R)) mod n` (165-byte transcript).

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `e=H(A‖B‖S‖S'‖R) mod n` | `schnorr_transcript` concat order A,B,S,S′,R (`:302-309`); `schnorr_challenge :311` (verified) | Order is load-bearing pinned by oracle fixtures |
| `z=(r+e·a) mod n` | `add256s(r, mul256s(e,a))` (`:460-461`); prover entry `:526` | `z=0` → `CryptoInternal{}` fail, no resample loop (`:446-451`) |
| `S=a·B, R=r·G, S'=r·B` | ScalarMulBits paths (`:471-510` per research) | Prover rejects self-linkage (`:484-502`) |
| Eq1 `z·G=R+e·A` / Eq2 `z·B=S'+e·S` | Both via `ScalarMulBits`/`CheckedAdd`; Eq2 only after Eq1 passes; distinct errors `Equation1/2Failed` (`:320-356`) | Eq2-isolation lane exists (§4) |
| Point/scalar validity | All 5 points decoded per-point errors; `z` range `[1,n)` (`parse_response_scalar` → `scalar256.bend:924-952`) | Decode rejects ∞/hybrid/bad-prefix/wrong-len, checks x<p and curve eqn |
| Wire (via 97) | Serialize `R‖S'‖z` (`:293-296`); parse 67–98B, slices 33/33/rest, compressed shape (`:163-296`) | Bytes path compressed-only; typed path accepts 0x04, re-encodes canonically for transcript (internal canonicalization, not input requirement) |
| Encrypted e2e | `decrypt_and_verify_counterparty_revelation :841-842` | BRC-72+94 composition |
| Nonce CSPRNG (114) | **Adapter input** `nonce_r` (`:526`); range-checked only | No CSPRNG/uniqueness/reuse detection possible in pure Bend |

Result type `VerifiedCounterpartyLinkage{prover,counterparty,shared_secret,
challenge_bytes}` — distinct from unverified (§0093 doc).

## 3. Correctness argument

Completeness: honest `z=r+e·a` ⇒ `z·G = r·G+e·a·G = R+e·A` and
`z·B = r·B+e·a·B = S'+e·S` — both equations hold by construction, and
the transcript binds (A,B,S,S′,R) so tampering any input breaks e.
Soundness rests on discrete-log + hash modelling (fixture-level here,
§4). Replay: same tuple replays verbatim — verify takes no
freshness/context input; spec's replay claim (100) holds only as
transcript-binding, freshness conceded application policy.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed proof/result/error taxonomy per-point (`:71-103,320-356`) | No quantified completeness/soundness theorem |
| Vectors | 22-lane oracle suite (`key-linkage/fixtures.jsonl:2-23`): prove-fixed, verify-valid 98B, minimal-z, tampered R/S′/z/A/B→Eq1, **Eq1-pass/Eq2-fail isolation (:10)**, self-linkage, off-curve ∞/hybrid, z=0/z=n, 66/99B widths, BRC-72+94 e2e ok/tampered/wrong-verifier. Independent JS oracle (concat-compressed SHA-256 mod N) | Fixed keys/cases; strongest equation evidence in repo, but **uncited by clause 94** |
| General proof | Boundary laws only: scalar/proof-bytes edges, invoice bytes (`LAWS.bend:14984-15029`); header explicitly allocates full-width to fixtures (`:14938-14944`) | No law states transcript order, either equation, or prove→verify |
| Kernel | Reflexivity proofs; not re-run here | Inspection-level verdict only |

Repo cross-check (**citation defect**): clause `94/cl-094-schnorr-envelope`
cites only fixture `schnorr-verify-available` (returns constant
`LinkageAvailable{}` — zero curve arithmetic) + shape law over old
structural port. Neither cited item demonstrates either equation,
despite assumption "Full-curve fixtures exercise both equations"
(true of the *suite*, false of the *cited set*).

## 5. Gaps, divergences, and adapter-delegated parts

1. **No quantified proof** (main evidence bound): completeness/soundness/ZK
   rest on closed fixtures by repo's own allocation.
2. **Entropy/freshness adapter-trusted:** `r` explicit input, range-only
   check; core verify has no freshness input — replay of same tuple succeeds.
3. **Clause under-citation** (§4): cite `brc94-*` lanes incl. Eq2 isolation.
4. **Prover edges:** `z=0` fail without resample guidance; `e=0` never
   rejected (spec doesn't forbid; minor).
5. **Encoding freedom in typed path** (§2): 0x04 accepted, canonicalized
   internally — "exact 165-byte transcript" is internal, not input-required.
6. **`schnorr_verify_raw` self-bypass** + **`anyone` not rejected** —
   same as 0093 gaps 2–3 (`:421-429`).

## 6. Verdict

**Delivered-bounded; implementation faithful, evidence linkage incomplete.**
Prover/verifier implement spec formulas exactly — transcript order,
`z=r+e·a`, both equations with per-point taxonomy — backed by
oracle-generated full-curve fixtures including Eq1/Eq2 isolation.
But no quantified law, nonce entropy/freshness adapter-trusted, and the
capability clause's cited evidence does not itself demonstrate the
equations. Cite fixtures, not the availability constant.

## 7. Suggested follow-ups (separate tasks, not done here)

- Re-cite clause 94 to `brc94-*`/`brc72-brc94-*` lanes; drop availability fixture.
- Document `z=0` retry duty + replay/freshness as caller policy in ledger.
- Restrict `schnorr_verify_raw`; reject `anyone` counterparty explicitly.

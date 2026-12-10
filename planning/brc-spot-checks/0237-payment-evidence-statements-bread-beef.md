# BRC-237: Payment Evidence Statements for BREAD and BEEF — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0237.md` (669 lines;
  roles separable maker/reader/optional method, MUST binds named role, 29–35)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `2e33da67a1584e2403f0ee0c187ae18c12d54e06f201392c9bf73f84c44c1f56`)
- **Normative dependencies read:** BRC-74 path admissibility, BRC-62/95/96
  BEEF material, BRC-77 statement signatures.
- **Bend modules reviewed:** reader/record slice of
  `pkgs/protocols/subject_evidence.bend` (scope `:36-68` per research;
  statement gates `:899-1483`, sig verify `:1485-1512`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded reader/record conformance only; maker/anchor/Electrum/method absent by design**).

## 1. What the BRC requires

Maker/reader/§8 method separable, statement never mined-claim (7,29–35,619).
Terms txid display/internal, maker compute txids held bytes (46); material
BEEF V1/V2/Atomic or own records (47); MTP-11 (49); **anchor** (a) own-path
fold root exactly tree-height steps (b) height≤tip header held (c) root==
header Merkle (d) tx≠64B (e) no step hashes 64B decoding as tx (51–53).
Maker walk visit-once payment, (b)-paths anchors non-(b) no-path, inputs
held-only (61); refusals no-statement MALFORMED/ANCHOR_MISMATCH/CONFLICT/
OVER_BOUND (67–78); BRC-74 admissibility (76); four bounds statement SHOULD
1,000,000B (78). Distance fullyAnchored⇔no unresolved; distanceMax null
unless fully; distanceMin null iff no anchor (84–88). Validation all-three
(scripts next-block consensus incl sigs; amounts no creation; locktime
coinbase/confiscation/MTP/pre-Genesis BIP68) run+passed X+U-ancestors fully-
anchored required (92–96); failed completed MUST refuse SCRIPT_FAILED/
VALUE_CREATED/PREMATURE incomplete/stricter only exclusion never refuse
(98–112). lowestFeeRate validated-only tie smallest txid (116); status.event
furthest mined⇔payment anchor (120–130); conflicts.at≤madeAt tip=header tip
(138–147). Statement exactly 15 fields version `bsv-payment-evidence/v1`
64-lowerhex strictly-ascending arrays (151–171); canonical sorted keys no
ws decimal 0..2⁵³−1 ASCII maker MUST emit (175–182). Reader ordered refusals
OVER_BOUND pre-parse, MALFORMED_STATEMENT, UNKNOWN_VERSION stops, canonical/
field/agreement fullyAnchored⇔unresolved-empty location distances validated
mined⇔anchors+depth (186–205); MUST NOT over-read (205). Electrum MAY branches;
conversion MUST txid refuse MALFORMED bad shape (>64 siblings p≥2^n) write
BRC-74 dup rules (209–215). MAY sign BRC-77 beside, verifier exact bytes
(219); optional getPaymentEvidence canonical unchanged ERR_EVIDENCE_* no
BRC-100 change (223–233). Vectors S1–S16 M1–M25 R1–R22 Electrum S1-sig
(253–611); not-tested incl no mainnet/§8 wallet (639–650).

## 2. Bend implementation map

Module scopes record+§5 binding+§4 encoder S1/S6 byte-exact; NOT maker,
Merkle check, JSON parse, size bounds (`subject_evidence:36-68`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Typed statement | 15-field record (`:110-150`) | Exact shape |
| §5 reader gates | Groups A/B/C version/ascending/anchor-height (`:899-906`), disjoint/location/unresolved/validated/payment-validated (`:966-974`), conflicts/fee/event/depth/validation/distance coherence (`:1135-1172`) | Coherence exact-shape |
| §4 canonical emission | Emitter validates-first byte-exact S1/S6 (`:1425-1483`) | ✓ pinned vectors |
| §7 signature verify | BRC-77 over received bytes (`:1485-1512`): S1 pass, R3 whitespace reject (ledger `:48-50`) | Verification only (no signer claimed) |
| Maker walk/anchors (a)–(e)/validators/refusals/fee argmin | **Absent GAP G1–G5/G7** (ledger `:242-248`) | Maker role absent by design |
| Electrum conversion (§6) | Absent (header mention only `:23`) | Conversion host-side |
| JSON decode/bounds/status observation/§8 method | Absent ADAPTER (ledger `:62,127,141-170`) | Reader runtime partial |
| §5 anchors-holds-only corner | No dedicated gate G6 (ledger `:152,247`) | Known gap |

## 3. Correctness argument

Reader coherence equalities are exact over supplied records: ascending/
disjointness, fullyAnchored⇔unresolved, validated⇒anchored ancestry,
mined⇔anchor membership, distance nullability, fee/event consistency —
lies rejected (payment-validated-not-fully-anchored, fully-anchored lie
lanes). Canonical emission byte-identity vs S1/S6 pins encoding.
Maker truth (anchor validity, script/value/locktime checks, fee argmin)
is entirely external: Bend validates statements about payments, never
payments themselves.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed statement + gates | No maker/anchor types |
| Vectors | S1/S6 validate+emit pinned-BRC oracle lanes; 35/35 interpreter recorded (native overflow not relabelled); S2–S16/M/R not transliterated (ledger `:263`) | Recorded, not re-run here |
| General proof | Closed laws S1/S6/lies/port (`LAWS.bend:6877-6962` "no universal claim"); **no 237 quantified law** | Single-input pins |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `237/…` ("canonical emission byte-exact; binding
coherent; validated-not-anchored + anchored-lie rejected",
`delivered-bounded`; assumption sig/ancestry at BEEF/SPV boundary, binding
only) accurate. `validated:false` in capabilities understates lanes — fix flag.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Maker absent** (main bound, §2): walk/anchors/MedPast/validation/refusals/fee/Electrum = GAP G1–G5/G7.
2. JSON decode, size bounds (statement SHOULD 1M unenforced in module), status observation, §8 method = ADAPTER.
3. G6 corner (§2).
4. Host: BEEF gathering, header chain, script engine, signing.

## 6. Verdict

**Bounded reader/record conformance only:** typed §3 record, §5 coherence
gates, §4 canonical emission (byte-exact S1/S6), §7 signature verification
evidenced. No maker/anchor-validity/Electrum/method claim supported —
consistent with `delivered-bounded`. Not whole-BRC conformant.

## 7. Suggested follow-ups (separate tasks, not done here)

- Transliterate M/R refusal vectors as reader lanes; bind S1/S6 under clause (fix validated flag).
- Maker implementation is major scoped work (walk+validators) — separate task.

# Formalization roadmap (coordinator synthesis — read with COVERAGE.md/GAPS.md)

> **Historical intake at 9354719.** Figures and defect descriptions below predate repairs. Use [the active work order](../CORE-ASSURANCE.md), local Beads and the [updated inventory](README.md#resync-checkpoint) for current decisions.

Audit complete: 250/250 documents, 5,335 requirements, strict `validate.py` passes
(0 errors, 0 warnings). This roadmap orders *follow-up implementation/proof work*
by consequence of failure × reachability × confidence, then frequency × complexity.
It is not a conformance percentage: denominators differ per measurement below.

## Separate measurements (do not collapse into one score)

- Document coverage: 250/250 assessed (231 active requirement-level + 19 deferred dispositions).
- Requirement verdicts: SATISFIED 481 · PARTIALLY_SATISFIED 2,890 · VIOLATED 54 ·
  INDETERMINATE 1,394 · UNASSESSED 70 · JUSTIFIED_DEFERRAL 446.
  By priority: P0 (479 reqs) 180 satisfied / 6 violated; P1 (256) 80 / 2;
  P2 (4,132) 209 / 46; deferred (422) 12 / 0.
- Implementation status: IMPLEMENTED 483 · PARTIAL 2,655 · UNIMPLEMENTED 964 ·
  HOST_CONTRACT 845 · CONTRADICTION 34 · UNREACHABLE 29 · UNKNOWN 112 · NOT_APPLICABLE 213.
- Evidence tiers actually credited: IMPLEMENTATION_INSPECTED 6,265 records;
  TEST_PRESENT_UNCONFIRMED 868; EXECUTABLE 296 (retained records + bounded
  oracle/wallet-harness executions this audit — not fresh full-suite runs);
  PROVED 123 (quantified laws with stated scope); BOUNDARY_CHECKED 137;
  INTEROPERABILITY_TESTED 9; INSUFFICIENT_EVIDENCE 719; NO_EVIDENCE 330.
  **KERNEL_VERIFIED: 0** — this audit ran no kernel qualification (by design);
  historical verdict records were never upgraded to claims.
- Consumer surfaces (5,335 reqs): Bend AVAILABLE 664 / PARTIAL 2,743 / MISSING 863;
  library AVAILABLE only 529 (MISSING 3,282); CLI AVAILABLE 162;
  C AVAILABLE 237, JS 237; native wallet 109, JS wallet 200.
  The dominant structural finding is *pkgs-present but library/consumer-unreachable*
  (see CONSUMER-MATRIX.md per-requirement detail).

## Ordered follow-up work

Grouped into seven new beads under epic `bsv-j64p` (`.265`–`.271`), cross-referencing
pre-existing `bsv-av1e`/`bsv-h1wa` work (e.g. `bsv-av1e.43` BRC-69/72 integration,
`bsv-av1e.31` SASM, `bsv-h1wa.11/.12` market evidence). All 54 VIOLATED requirements
are `static_contradiction` and were coordinator-verified in source (clusters sampled
per root cause where one cause spans records).

### P0 — funds, secrets, irreversible loss
1. **Approval/derivation boundaries** (`bsv-j64p.265`): BRC-116 fail-open JS default
   (`wallet_runtime.mjs:360` auto-authorize), BRC-181 fee field absent from the
   decision record (fee escape), BRC-213/214 coin-protocol namespaces not refused
   by the Bend engine (identity key derivable under `<chain> coin` protocols).
   Reachable today through library/JS surfaces; highest consequence.
2. **Recovery format completion** (`bsv-j64p.266`): BRC-38 JCS/export and BRC-39
   Argon2id/NFC/export are missing — backups currently rely on a custom JS format;
   a conforming BRC-38/39 restore path does not exist. Irreversible-loss risk.
3. **Payment-path correctness** (`bsv-j64p.267`): BRC-221 wallet secret unstable in
   *both* production wallets (fresh per spend / SHA256(review nonce) dual-use);
   BRC-121 suffix must be `base64(time)`; BRC-166 verifier demands a signature the
   wire payload cannot carry; BRC-162 binary deploy at vout≠0 accepted;
   BRC-255 member totals discarded; BRC-65 negative offsets unrepresentable.

### P1 — acceptance-rule correctness (invalid acceptance / false rejection)
4. **Key/identifier validation wiring** (`bsv-j64p.268`): prefix-only compressed-key
   screens in BRC-125/202/370 parsers, alphabet-only CHIRP/DID identifiers (BRC-167),
   nonempty-only 20-byte dest (BRC-117), vacuous MIME header bound + unauthenticated
   delivery verifier capability (BRC-232 R007), HMAC minimal-length encoding
   (BRC-56, shared with AES fixed-32 path — split the encodings carefully).
   `Common.sec_compressed_ok` already exists in-repo; wire it.
5. **Evidence/swap gates** (`bsv-j64p.269`): BRC-237 U32-only canonical emission
   (spec allows 2^53−1) and missing payment-is-anchor distance exemption;
   BRC-220 univocal-reporting (silent member skip reported valid);
   BRC-256 unsigned offer acceptance + makerPub shape-only gate;
   BRC-257 lowest-index entry not checked (discarded fields).

### P2 — protocol completion and UX contracts
6. **Missing protocol cores** (`bsv-j64p.270`): BRC-141 fountain coded parts/decoder
   (11 violated reqs, one root cause), BRC-159/150 ancestry composition over the
   existing unavailable ports, BRC-126 SubtreeID truncation acceptance, BRC-127
   ProtoVer/length gates, BRC-50 legacy internalize envelope inspection (fix or
   formally retire the legacy guard; successor BRC-100 path is the real surface).
7. **Version/prompt contracts** (`bsv-j64p.271`): BRC-205/212 reachable validators
   reject extended version strings, brc212 digit decode bug (`c−4`), Color207
   literal-only flag consumer, BRC-219 extension wall-clock prompt aborts,
   BRC-232 delivery-evidence verifier shape.

### Catalogue disposition actions (no code yet)
- **BRC-234**: deferral as "opinion" is not justified — it is a normative schedule
  spec with vectors and a passing upstream verifier, zero Bend implementation.
  Recommend re-disposition to planned (or an explicit deferral rationale) in
  `planning/brc-coverage.json` by the project owners.
- **BRC-80**: embedded IPv6 addressing clauses (7 UNASSESSED) need an explicit
  promote/supersede decision against the implemented BRC-129 model.
- **BRC-110/137**: mostly app/host specs; deterministic residues are recorded
  INDETERMINATE and belong to app-side work, not Bend library claims.

### Evidence strengthening (after correctness fixes)
- Re-execute P0 fixture lanes at HEAD (most audit evidence is inspection/retained).
- Kernel-qualify the quantified P0 laws specifically (e.g. BRC-43/44 gates,
  BRC-221 chooser invariance `LAWS.bend:14623`) and record verdicts by revision;
  do not generalize from historical corpus runs.
- Close the 70 UNASSESSED requirements (concentrated in BRC-253/256/257/80):
  they are absent mechanisms with no claimant; disposition requires owner
  decisions (implement, defer explicitly, or track under successor BRCs).

## Risk summary
- Loss of funds / wrong payment acceptance: `.265`, `.267` (221 secret, 121/166 gates, 162 deploy).
- Key compromise / over-disclosure: `.265` (coin namespaces, BRC-69/72 via `bsv-av1e.43`), BRC-232 verifier shape.
- Irreversible recovery failure: `.266`.
- Invalid-key acceptance (funds to unspendable keys): `.268`.
- Interoperability breakage: `.267`–`.271`, BRC-56 HMAC divergence (4 of 6 vectors),
  BRC-212 flag decode, BRC-237 emission cap, BRC-65 offsets, SASM (`bsv-av1e.31`).

## Method note
Verdict grading follows the standing QC precedents applied consistently:
unreachable-but-honest bounded slices = PARTIAL with static counterexamples;
reachable predicates that *accept* what the spec forbids = VIOLATED;
absent mechanisms with no claimant = INDETERMINATE/UNASSESSED, never VIOLATED.
Two coordinator downgrades applied this rule (BRC-79 conceptual text,
BRC-176 R011 disclosed opt-in with CLI erasure kept as static counterexample).

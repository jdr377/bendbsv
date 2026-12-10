# BRC-215: Block-Height Deadline Covenant Templates (OP_PUSH_TX) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/scripts/0215.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `7bdfbb9ecac14f7adac1594a90fad275db2c83ce5e8bfef62847b680f672def6`.
  "OP_PUSH_TX" = BRC-21 preimage-push technique, not opcode, 33.)
- **Normative dependencies read:** BRC-21 PushTX (doc 0021 — preimage
  reconstruction), BRC-171 covenant state (adjacent), BIP143 FORKID.
- **Bend modules reviewed:** `pkgs/script/covenants.bend`
  (`is_deadline :129`, `check_template :251` — verified). **Not**
  `templates.bend` (search-verified absent there — trap §5).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL-STRONG delivered-bounded: generation + after-deadline validation real; min-value + raw recognition gaps**).

## 1. What the BRC requires

Deadline gate: one input, nLockTime∈[D,500000000), seq `0xFFFFFFFE`;
D 1≤D<500000000 (7,55–67). Part A Push-TX auth (forced sig d=2,k=3,P=2G,
942 published bytes) (77–99); one-input rule (109–115); Part B split/
chronicle forms (119–136). Builder MUST refuse D outside, emit minimal
NUM(D) (140). Three templates two-key (148–152), threshold 1≤m≤n≤16
(156–160), gate-alone (164–168). Reader MUST recognize byte-for-byte
rebuild both forms report kind/form/D/keys, MUST NOT accept near matches
(172–174). Minimum value: builder MUST refuse underfunded (R13), sole
output ≥dust (R14) (178). Spending anytime shape (184); after-deadline
MUSTs one-input/locktime/seq/preimage/dust (188–196); mineable only D+1
strict (200–204); split SHOULD default (212); R1–R14 (216–231). Vectors
two interpreters (235).

## 2. Bend implementation map

| Requirement | Bend disposition (`covenants.bend`) | Notes |
|---|---|---|
| Deadline gate/build | Caller height (`:11-15`); Part A (`:44-82`), one-input (`:84-85`), split/chronicle+seq feffffff (`:87-99`), WITHIN guard 500000000=`040065cd1d` (`:124-127`); `is_deadline :129` (verified) 1≤D<5·10⁸ + build (`:129-140`) | Generation exact |
| Templates | `DeadlineTemplate` GateAndKey/TwoKey/Threshold (`:21-24`); builds two-key/threshold 1≤req≤count≤16 (`:171-235`) | ✓ |
| Recognition | `check_template :251` (verified) rebuild-compare vs **caller-supplied template** (`:237-252`) | **No parser** extracting kind/form/D/keys from arbitrary script (R9 partial) |
| After-deadline spend | FORKID BIP143 preimage scope65 (`:264-271`), equality (`:287-288`), tx check one-input/seq4294967294/locktime/strict-finality vs authenticated height (`:311-330`), chronicle gate (`:397-439`) | Real verifier |
| Min value R13/R14 | **Absent:** no dust/fee logic in module | Builder MUSTs unimplemented |
| Anytime branch R11/spender pre-broadcast hash R6 | Caller duties (no branch spend construction verified) | Host-side |
| Templates module trap | `templates.bend` zero deadline hits — implementation only covenants.bend | Never credit templates lanes |

## 3. Correctness argument

Generation byte-equality (942B Part A, minimal NUM(D), WITHIN bound,
both gate forms) and after-deadline conjunction (one-input, locktime
range, seq, genuine FORKID preimage, strict D+1 finality vs authenticated
height) are correct and quantified-law pinned for boundary cases.
Recognition-by-rebuild against *supplied* template proves equality but
not discovery; dust/min-value refusals absent break builder MUSTs.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed templates/gates + closed errors | No dust/fee types |
| Vectors | 92 `brc215-*` lanes templates + delayed/script spends (two-interpreter spec vectors lineage) | Recorded, not re-run here |
| General proof | Closed zero/5·10⁸ + quantified: missing-height, at-locktime-not-final, above-final, final-seq-rejected, below-deadline, non-FORKID preimage (`LAWS.bend:11584-11617`) | Boundary theorem pockets |
| Kernel | `validated/quantified:true` recorded, kernel false; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `215/…` ("positive deadlines, authenticated height,
non-finality, locktime thresholds", `delivered-bounded`; assumption
92 fixtures + 6 quantified laws, height caller-supplied) accurate —
strongest script-covenant tier in batch. Note assumption omits R13/R14 gap.

## 5. Gaps, divergences, and adapter-delegated parts

1. **R13/R14 min-value absent** (main finding, §2) + R9 raw-parser/reporting partial, R11/R6 caller duties.
2. Host: authenticated height source, funding/signing/broadcast, dust/fee policy at build time.
3. Chronicle activation gate present in verifier (§2) — height/context caller-supplied.

## 6. Verdict

**PARTIAL-STRONG (delivered-bounded).** Template generation and
after-deadline spend validation implemented + fixture/law-backed within
caller-supplied authenticated-height/FORKID context; min-value enforcement
and raw-script recognition/reporting gaps. Cite quantified boundaries by name.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add R13/R14 builder refusals + script parser extracting kind/form/D/keys with near-match reject lanes.

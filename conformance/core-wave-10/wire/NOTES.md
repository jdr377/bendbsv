# Sweep 10 · worker-b · T03–T06 + T28–T29 notes (bsv-av1e.34 / bsv-av1e.33)

Worker-b lane only. No Bend, proof, conformance, build, Python, or Node
execution was run by this worker; every command below is for the
coordinator's serialized heavy queue. No commit made. Frozen wave-6
fixtures, `LAWS.bend`, `PROOF.bend`, `library.bend`, consumer adapters,
and `planning/**` were not edited.

Pins verified by reading `planning/brc-coverage.json` (lines 731–732,
875–876, 1117–1118, 1129–1130); hashes match Wave 9 findings:
BRC-62 `bfd8343f…029c`, BRC-74 `27dff591…e97c`, BRC-95 `fd78fbab…ae18`,
BRC-96 `a926b715…4e79`.

## Per-ID acceptance mapping

### T03 (bsv-av1e.34) — F receipts bind to real execution (check_f.py)

Implemented in `conformance/core-wave-6/F/check_f.py` (only F file touched):

- Each execution stage (`core`/`cli`/`retained`, separately or via `all`)
  emits one `F-RECEIPT {json}` line binding: exact ordered
  `expected_ids`/`pass_ids`/`fail_ids`, altered-control target + rejected
  verdict, full `command` (`sys.argv`), SHA-256 of every input (core+CLI
  fixtures, `f_runner.bend`, `f_driver.mjs`, `check_f.py` itself,
  `cli/verify_core.bend`, `cli/verify.mjs`, retained fixtures+driver),
  prepared-artifact `source_sha256`+file hash, and tested git
  `revision`+`clean`.
- Exact-ID enforcement: pass list must equal the fixture ID list ordered;
  missing/shortened, duplicated, extra, or reordered IDs fail the stage.
  Retained stage now parses per-case `PASS`/`FAIL` IDs against the retained
  fixture file instead of a substring `RESULT ok` scan.
- Stale enforcement: input digests recomputed after each stage; drift (or a
  missing input, or an artifact plan without a 64-hex `source_sha256`)
  fails the stage. Missing revision fails closed.
- Controls are executed inside each execution stage (core + CLI altered
  rows; retained via a mutated temp fixture file through the retained
  driver's `--fixtures`), and recorded in the receipt.
- `--self-test` is distinct: scope_kind `self-test-only`,
  `execution_credit: false`, empty ID lists, controls only. It never
  substitutes for `--stage` execution.
- `execution_credit` is also false on a dirty tree (honest recording;
  the checker still reports execution PASS/FAIL via `RESULT ok/fail`).

Coordinator-owned remainder: `conformance/check_core_wave6.py` still
registers track F as `--self-test`/self-test-only scope. To earn execution
credit the coordinator must switch the F argv to execution stages (see
Blockers). Other tracks unchanged.

### T04 (bsv-av1e.34) — count-fits-U32 + subject domain (N30)

Implemented in place, no `_v2`/`_checked` wrappers beside originals:

- `pkgs/transactions/beef_wire.bend`: `count_fits_u32` (scalar
  `Nat.is_lt(n, 4294967296n)`; argument is `List.length` of an existing
  list — nothing allocated proportional to any protocol max) and
  `count_gate` (fail `TooLong{}`) beside `u64_from_nat_lo`.
  `serialize_v1`/`serialize_v2` now route through `.gate` wrappers that
  run `v1_count_gate`/`v2_count_gate` (nBUMPs, nTransactions) before the
  existing checked paths. Public signatures unchanged; syntax encoders
  `encode_v1`/`encode_v2` stay total by design. Bump indices were already
  range-checked against the BUMPs length, so a gated length makes every
  emitted index fit.
- `pkgs/transactions/atomic_beef.bend`: `atomic_serialize` gets the count
  gate transitively via `BeefWire.serialize_v2` (documented in place).
  Parser: `atomic_parse.subject_ok` adds the `Validated.bytes_ok(subject)`
  domain check (31/32/33 length handling unchanged upstream; non-byte word
  → `BadPrefix{}`, mirroring the serializer). Hex inputs unaffected.
- `AtomicError.Trailing` preserved reachable at both existing sites
  (`atomic_error_of_wire`, `atomic_serialize.subject_len`); J09 attribution
  and the W3-J03 SPEC_CONFLICT (table-order V2 codec) untouched.
- 31/32/33-byte, last/equal-count index, and trailing coverage already in
  frozen F rows (unchanged); the four new N30 rows are in
  `n30-fixtures.jsonl` (lane copy; coordinator installs into frozen F).

### T05 (bsv-av1e.34) — txidonly_roundtrip_iff helper + components (N31)

- Production helper landed in `pkgs/transactions/beef_wire.bend` (V2
  fixtures section): `txidonly32_roundtrip_ok` (+ `.go`/`.done`),
  exactly the Wave 6 F proposed helper. Accepted domain is precise:
  RHS = `Validated.exactly_32(xs) && Validated.bytes_ok(xs)`.
- Exact proposed law text (5 laws: `w6f_beef_exactly_32_bounds`,
  `w6f_beef_wire_list_eq_refl`, `w6f_beef_ser_txidonly32_bytes`,
  `w6f_beef_deserialize_txidonly32`, `w6f_beef_ser_txidonly_roundtrip_iff`)
  is in `PROPOSED_LAWS_APPEND.bend`; concrete prerequisite proof terms and
  per-law reduction plans are in `PROPOSED_PROOFS_APPEND.bend`.
  Coordinator lands both (LAWS.bend + `beef_proofs.bend`/`PROOF.bend` stubs).
- Still OPEN (not claimed): general V1 inverse, general V2 raw/BUMP inverse,
  decode/re-encode of non-canonical bytes, parser-side parse-range invariant.

### T06 (bsv-av1e.34) — CLI graph V1 via public surface

The CLI stage of check_f exercises `cli/verify.mjs` graph V1 (frozen rows
`W6F-CLI-F01-v1-graph-valid`, atomic V1/V2, wrong-subject and
missing-ancestor rows already present) against a fresh `verify_core`
artifact, now with exact-ID receipts. Exercising graph V1 and checked
encoding through the **public consumer** (`adapters/consumer/**`) is
coordinator-owned (not worker-b lane); exact coordinator commands are in
the queue below. No consumer files edited here.

### T28 (bsv-av1e.33) — BUMP duplicate/order at true domain (N32)

- Production already rejects at the true domain: `encode_shape` first-error
  order shape → duplicate → order (`level_has_dup` adjacent-EQ,
  `canonical_order` strictly ascending). `pkgs/merkle/bump_wire.bend` got
  one in-place comment recording that domain (non-adjacent repeats in a
  non-ascending level reject as `BadOrder`; parser lanes sort first, where
  adjacent-EQ is exactly "some offset twice"). No behavior change.
- Proposed quantified laws (`bsv_w6e_bump_encode_rejects_duplicate_offset`,
  `..._bad_order`, plus both `leaf_shape_none_flag0/2` discharge lemmas) in
  `PROPOSED_LAWS_APPEND.bend` with reduction plans in
  `PROPOSED_PROOFS_APPEND.bend`. Non-vacuous witnesses: frozen E01 rows +
  lane E08 rows below.
- Lane fixtures: `fixtures.jsonl` = 17 frozen E07 rows (verbatim copy) +
  7 E08 rows (from `W6-E08.proposed.jsonl`, JSONL-converted), exact
  bytes/expectations, wave-6 E checker format. Frozen wave-6 files untouched.

### T29 (bsv-av1e.33) — E05 prerequisites + incremental progress (N33)

- Proposed (in the append files): `bsv_w6e_bump_u64_cmp_refl`,
  `bsv_w6e_bump_list_eq_refl` (concrete proof terms supplied),
  singleton self-merge ×3 + one-level composition, closed decimal
  boundaries `u64_decimal_zero`/`_ten`.
- OPEN, explicitly not landed: general decimal exactness (three stuck
  goals transcribed in `PROPOSED_PROOFS_APPEND.bend`), multi-leaf merge
  idempotence (sortedness preservation), E05(1) validate/tree fold,
  general JSON round trip. BUMP consumer op remains a documented boundary
  (no consumer BUMP operation exists; coordinator/consumer lane owns it).

## Files changed (worker-b lane only)

Modified in place:

1. `pkgs/transactions/beef_wire.bend` — `count_fits_u32`/`count_gate`;
   `v1_count_gate`/`v2_count_gate`; `serialize_v1.gate`/`serialize_v2.gate`
   wired into `serialize_v1`/`serialize_v2` (signatures unchanged);
   `txidonly32_roundtrip_ok` helper (+`.go`/`.done`).
2. `pkgs/transactions/atomic_beef.bend` — `atomic_parse.subject_ok`
   byte-domain check in `atomic_parse.split.go`; comment documenting the
   transitive V2 count gate on `atomic_serialize`. No signature changes.
3. `pkgs/merkle/bump_wire.bend` — true-domain comment at `level_has_dup`
   only; no behavior change.
4. `conformance/core-wave-6/F/check_f.py` — exact-ID stage checks,
   per-stage `F-RECEIPT` binding (IDs/controls/command/input hashes/
   artifact/revision), in-stage altered controls incl. retained,
   self-test receipts distinct with no execution credit.

New files (all under `conformance/core-wave-10/wire/`):

5. `PROPOSED_LAWS_APPEND.bend` — exact coordinator landing text:
   T04 ×3 witnesses, T05 ×5, T28 ×4, T29 ×8 landable; general decimal
   theorem present only as a commented OPEN.
6. `PROPOSED_PROOFS_APPEND.bend` — concrete `u64_cmp_refl`,
   `u32_is_eq_refl_pf`, `bool_and_true`, `list_eq_refl_acc`,
   `beef_list_eq_refl_acc` proof terms; reduction plans for the remaining
   quantified laws; decimal OPEN stuck goals.
7. `fixtures.jsonl` — E07 (17, verbatim) + E08 (7) witness rows.
8. `n30-fixtures.jsonl` — 4 new F rows (atomic-V1 inner trailing, typed
   V1/V2 index==len-nonzero, typed V1 index==last).
9. `NOTES.md` — this file.

## Exact serialized heavy commands for the coordinator

Run one at a time via `agent_job.sh job` (defaults retained; no resource
overrides). Expected markers in brackets.

```bash
# 1) Module checks for changed Bend modules
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t04-beef-wire -- bend pkgs/transactions/beef_wire.bend --check-only
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t04-atomic -- bend pkgs/transactions/atomic_beef.bend --check-only
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label t28-bump -- bend pkgs/merkle/bump_wire.bend --check-only
# [exit 0, no diagnostics]

# 2) Track F stages separately (core, cli, retained), then self-test distinct
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --stage core
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --stage cli
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --stage retained
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --self-test
# [each: RESULT ok; execution stages print one F-RECEIPT line with
#  status PASS and (on a clean tree) execution_credit true.
#  self-test receipt: scope_kind self-test-only, execution_credit false]

# 3) Track E: frozen E07 via explicit items, then E08 after install (below)
bash scripts/agent_job.sh probe -- diff <(head -17 conformance/core-wave-10/wire/fixtures.jsonl) conformance/core-wave-6/E/W6-E07.jsonl
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/E/check.py --items E01,E02,E03,E04,E06,E07
# [138-row run, RESULT ok]
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/E/check.py --items E08
# [only after coordinator installs conformance/core-wave-6/E/W6-E08.jsonl
#  from the E08 rows of wire/fixtures.jsonl; RESULT ok]

# 4) T06 public consumer (coordinator-owned; cli stage above already covers
#    cli/verify.mjs graph V1 / Atomic through the public CLI)
bash scripts/agent_job.sh job -- python3 -B adapters/consumer/build.py --out .scratch/consumer-sweep10
# [then run the consumer graph/Atomic caller test from the T30 lane against
#  that build; reuse frozen F01/F03 rows incl. wrong-subject
#  (W6F-CLI-F03-atomic-missing-subject-reject) and missing-ancestor
#  (W6F-CLI-F05-v2-missing-parent-reject)]

# 5) Only AFTER landing PROPOSED_LAWS_APPEND.bend (+ proof stubs):
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix w6f_beef_
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6e_
# [+ ledger rows in planning/LEGACY-LAW-SCOPE.md, capability-evidence
#  citations, ALLOW_LAW_UPGRADE=1 at commit, then:
#  bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label tcap -- python3 -B scripts/check_capability_evidence.py]
```

Altered controls (must FAIL on exactly the target ID, recorded in receipts):
core → first core row; cli → first CLI row (`W6F-CLI-F01-v1-graph-valid`,
detail mutated); retained → first retained row (`tx-parses`, outcome mutated).

## Law-change summary

None landed by worker-b. Proposed for coordinator landing (all ADDED, each
needs its own ledger row): `w6f_beef_count_fits_u32_boundary`,
`w6f_beef_u64_from_nat_lo_wraps_at_2pow32`,
`w6f_beef_bump_index_bytes_wraps_at_2pow32` (N30/T04);
`w6f_beef_exactly_32_bounds`, `w6f_beef_wire_list_eq_refl`,
`w6f_beef_ser_txidonly32_bytes`, `w6f_beef_deserialize_txidonly32`,
`w6f_beef_ser_txidonly_roundtrip_iff` (N31/T05);
`bsv_w6e_bump_leaf_shape_none_flag0/2`,
`bsv_w6e_bump_encode_rejects_duplicate_offset`, `..._bad_order` (N32/T28);
`bsv_w6e_bump_u64_cmp_refl`, `bsv_w6e_bump_list_eq_refl`,
`bsv_w6e_bump_merge_leaves_self_flag0/1/2`,
`bsv_w6e_bump_merge_levels_self_singleton`, `bsv_w6e_bump_u64_decimal_zero`,
`bsv_w6e_bump_u64_decimal_ten` (N33/T29). Nothing corrected, strengthened,
moved to fixtures, or retired by worker-b; the N30 parse-side count cap
stays `Truncated` per findings (fixture `W3-J01-07` preserved).

## Unresolved blockers (one next command each)

1. Proposed laws unlanded (LAWS/PROOFS are coordinator-owned) →
   land appends, then run command (5) `w6f_beef_` prefix above.
2. E08 not yet a retained checker item (`E/check.py` ALL_ITEMS + frozen
   file are coordinator-owned) → install E08 rows as
   `conformance/core-wave-6/E/W6-E08.jsonl`, then `--items E08` command (3).
3. N30 rows not in frozen F fixtures (coordinator-owned) → append
   `n30-fixtures.jsonl` rows to `conformance/core-wave-6/F/fixtures.jsonl`,
   then `--stage core` command (2).
4. Aggregator F scope still self-test-only (`check_core_wave6.py`
   coordinator-owned) → after (2) passes on a clean revision, register F
   execution argv/scope there; next command: `--stage core` in (2).
5. T06 public-consumer graph V1 exercise is consumer-lane work →
   build command (4) above, then the T30 consumer caller test.
6. General decimal exactness OPEN (no digit/divmod reconstruction lemmas) →
   coordinator to register the bounded-digit Word lemma as its own slice;
   no worker command until designed.
7. Closed 2^32 boundary law reduction cost unknown → if the `w6f_beef_`
   group exceeds budget, drop only `w6f_beef_count_fits_u32_boundary`
   (documented in PROPOSED_PROOFS_APPEND.bend); next command (5).

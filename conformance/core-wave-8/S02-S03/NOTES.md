# Sweep 8 S02–S03 — Wave-6 track H fix + receipt scope separation (Worker A)

Owned files changed: `conformance/check_core_wave6.py` only, plus this NOTES.md.
No other file edited, no commit, no heavy job run by this worker (no bend /
proof_groups / conformance.py / agent_job job-probe). Light Windows Python
runs used: `py_compile`, `--self-test`, `--validate`, `--aggregate-only`
(pure Python, no Bend/Node execution). Baseline at start: HEAD
`1e97da9c7d029eae90d2abd084d417c72b6122de`, pre-existing self-test 12/12 PASS,
`--validate` exit 0, `--aggregate-only` exit 1 (no receipts). An unrelated
untracked `conformance/core-wave-8/S04/` (other worker) was present throughout
and was not touched.

## Findings per track (actual checker argv/scope as invoked by this runner)

| Track | Invocation in `check_core_wave6.py` | What the checker actually does in that mode | Credited scope (new receipt label) |
|---|---|---|---|
| A | `check_wave6_a.py` (default lanes spend,iface,caller) | Node drivers over prepared artifacts; altered mutants in spend+iface lanes; caller lane has no mutant | compiled-bend-execution via node drivers; no built-consumer parity |
| B | `check_wave6_b.py --validate` | Pin-hash check (INFO-skip if pin file absent locally) + Python-oracle regeneration vs `fixtures.jsonl`. **No Bend runs** | structural-validation-only |
| C | `check.py --no-cjs` | Frozen-oracle validation + altered-expectation detected by oracle, then `frame_contract_runner.bend` via conformance.py native+esm. **JS/C consumer drivers skipped** | structural+compiled-bend, **no consumer parity** |
| D | `check.py --lane bend` | Prepare `address.bend` ESM artifact + `driver.mjs` over `fixtures.jsonl` only. Altered lane, JS lane, C lane **not run** | compiled-bend-execution-only |
| E | `check.py --validate` | Loads items E01,E02,E03,E04,E06 (`ALL_ITEMS`; **no E05 fixture exists in the checker**), validates fields/dup/pipe/empty, prints `fixtures valid: …`, exit 0. No RESULT line, no Bend | structural-validation-only (scope text now names the five items and the E05 absence) |
| F | `check_f.py --self-test` | Structural precondition, prepares `f_runner`+`verify_core` artifacts, then runs **only the two altered-expectation controls** (mutated core via `f_driver.mjs`, mutated CLI via `cli/verify.mjs`). Unmutated core/CLI/retained stages are not run in this mode | self-test-only (altered controls) |
| G | `check.py` (no `--consumer`) | Structural counts, prepares interface100+receive_discovery artifacts, altered self-test (G01, G03-rcv), runs G01–G04 lanes via `driver.mjs`. Consumer parity only under `--consumer`, which this runner does not pass | compiled-bend-execution + altered self-test; no consumer parity |
| H | **was** `sys.executable driver.mjs` (Python parsing JS!) | Old code fed `driver.mjs` to Python: a SyntaxError traceback, possibly with substring "ok", could be receipted as 6 identical PASS records. Driver was never Node-run; no artifact was ever prepared; no fixture file was ever opened | **fixed, see below** |

Old receipt defects confirmed in code: `SUCCESS_MARKERS` substring match
(`"ok"`/`"PASS"` anywhere in output), `make_receipt` PASS on exit 0 alone,
identical command+output_sha written to all six packages per track with no
scope declaration, no revision-equality/fixture-digest checks in aggregate,
and `run_track` on Windows/other tracks writing receipts for a fenced child
whose output was truncated to 4000 chars for display but hashed in full.

## S02 design — track H (bsv-h1wa.10)

`run_track_h()` in `conformance/check_core_wave6.py`:

1. Enumerate `W6-H01..H06.jsonl` first (`load_h_fixtures`): file must exist
   (omitted file = problem naming the package), every row parses, has
   `id`, `capability`, `args`, `expected{kind:value,value:str}`, and IDs are
   unique within and across files. Any enumeration problem fails the lane
   closed before Node runs (manual per-fixture commands below still give
   individual outcomes).
2. Prepare the artifact **exactly once** for the lane:
   `python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-6/H/http402_wave6_runner.bend`
   inside the existing `agent_deadline.py job` fence. Parse the JSON plan;
   reject missing/empty/non-file artifact and missing/non-hash
   `source_sha256` (the harness dependency fingerprint). Record artifact
   path, artifact SHA-256, `source_sha256`, runner SHA-256, cache_hit.
   Before **each** fixture use, re-hash artifact+runner; any change refuses
   the run as stale mid-lane.
3. Invoke **Linux Node only** (`shutil.which("node")`, built by
   `h_node_command`) as `node …/H/driver.mjs <artifact> <fixture>` once per
   actual fixture file, each inside its own deadline fence. Python never
   executes `driver.mjs`; a Python traceback in output is flagged as a
   harness error, never a result/control.
4. `parse_h_output` accounts every expected ID exactly once: line-anchored
   `PASS <id>` set == fixture ID set (12/14/7/10/5/5), no `FAIL` line, no
   duplicate/extra PASS, exactly one result line equal to `RESULT ok`,
   exit 0.
5. Altered-expectation control through Node on the same artifact: first
   H01 row copied to `.scratch/core-wave6-h-control/mutated-h01.jsonl` with
   `expected.value += "-ALTERED"`; must exit nonzero, FAIL exactly that ID,
   print `RESULT fail`, and never PASS it (`h_control_ok`).
6. Per-package receipts H01–H06 (scope_kind `per-package`,
   individually_executed=true, own command/output_sha/case_ids/fixture
   digest/artifact binding) plus authoritative lane receipt `H.json`
   (prepare_calls=1, six subreceipts, control record). Missing node is
   reported once (exit 127) with FAIL accounting records, never a pass.
   `--package H0x` keeps prior semantics: it runs the whole H lane.

## S03 design — receipts and scopes

- Every receipt (lane + package) carries explicit `scope` (exact string per
  track, above), `scope_kind` (`track-lane`|`per-package`), checker SHA-256,
  fixture SHA-256 map (+`fixture_missing`), output SHA-256 + line count,
  revision, clean flag, timestamp, status.
- Authoritative lane receipts `<track>.json` (A–H) in
  `.scratch/core-wave6-receipts/`; per-package records reference the lane
  file by its SHA-256. A–G checkers run a whole lane in one invocation, so
  their six package records honestly declare the shared lane basis
  (`lane_run_id`, `packages_covered` = the track's six,
  `individually_executed=false`) — one lane execution is credited as one
  lane execution covering six registry packages, not six executions.
  H package records are real per-fixture executions.
- `check_receipts` / `check_lane_receipts` / `check_receipt_sets` collect
  **all** independent problems (no early exit) and reject: substring
  "ok"/"PASS" in failure text (marker is now line-anchored `RESULT ok`,
  track-E `fixtures valid:` line, or line-anchored PASS fallback with no
  RESULT/FAIL verdict line), empty output, dirty receipt, stale revision
  (≠ current HEAD), checker/fixture digest drift, missing/wrong scope,
  tampered `marker_line`, duplicate package/case IDs, partial coverage
  (lane `packages_covered` ≠ track six; H `case_ids` ≠ fixture IDs),
  copied-across-six (identical command+output claimed per-package within a
  track; mixed `lane_run_id`/lane-file binding within a lane; package
  record not bound to its lane file; identical lane command+output across
  tracks; identical H subreceipt for distinct fixture files), wrong exit
  (PASS requires exit 0 + marker; 124 = TIMEBOXED), and for H: missing
  artifact at aggregate time, artifact/runner digest drift,
  prepare_calls ≠ 1, unrejected/absent altered control, non-Node H command.
- `--aggregate-only` loads lane+package files (malformed JSON is a collected
  problem, not a crash), prints every FAIL, exits nonzero on any problem.
  Old-format receipts (package-only files, no scope/lane files) are
  therefore rejected; rerun all tracks on the new revision.
- Main aggregate (no selector) now attempts **every** track even after a
  failure, prints each failing track, exits 1 if any failed. Supported
  modes preserved: `--validate`, `--self-test`, `--track X`, `--package`,
  `--aggregate-only`, default all-tracks; non-Linux execution still BLOCKED
  (exit 2, no receipts). J03 strict semantics unchanged.

## Light verification actually run by this worker (Windows, pure Python)

```
python -B -m py_compile conformance/check_core_wave6.py        -> exit 0
python -B conformance/check_core_wave6.py --self-test           -> exit 0 (49/49 PASS, RESULT ok)
python -B conformance/check_core_wave6.py --validate            -> exit 0 (48 packages, pins ok, RESULT ok)
python -B conformance/check_core_wave6.py --aggregate-only      -> exit 1 (expected: no receipts yet;
                                                                     lists 8 missing lanes + 48 missing packages)
```

Self-test covers, beyond the original 12 controls: substring-ok/PASS in
failure text, RESULT-fail veto, E scope-specific marker, empty output,
dirty receipt, stale revision, wrong/missing scope, tampered marker_line,
honest lane set accepted, honest H per-package set accepted, copied-across-six
per-package rejected, foreign lane record rejected, duplicate case ID,
partial H execution, partial lane coverage, lane-file binding, H artifact
plan good/missing/nonexistent/unfingerprinted, omitted H fixture file,
duplicate H fixture ID, H output missing/duplicate/extra PASS, changed
expected rejected on the right ID, altered control good/bad, Python-traceback
on driver.mjs never a control, node-only H command, collect-all validation.

## Exact acceptance commands for coordinator (WSL, serialized heavy queue)

Commit this patch first and run track/aggregate steps on a **clean** tree:
receipts bind `clean=true` + HEAD, so pre-commit receipts are correctly
rejected as dirty. Run tracks as separate `agent_job.sh job` invocations
(one 600 s outer fence each), not the no-selector mode inside a single job.

```bash
# light gates
bash scripts/agent_job.sh probe -- python3 -B conformance/check_core_wave6.py --self-test
bash scripts/agent_job.sh job   -- python3 -B conformance/check_core_wave6.py --validate

# S02 manual H acceptance: prepare once, then Node per fixture file
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-6/H/http402_wave6_runner.bend
# set ARTIFACT=<artifact path printed in the JSON plan above>
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H01.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H02.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H03.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H04.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H05.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" conformance/core-wave-6/H/W6-H06.jsonl
# expect per file: 12/14/7/10/5/5 PASS lines, final RESULT ok, exit 0 each

# S02 altered-expectation control (independent of the checker's internal control)
mkdir -p .scratch
python3 -B -c "import json,pathlib; rows=[json.loads(l) for l in pathlib.Path('conformance/core-wave-6/H/W6-H01.jsonl').read_text().splitlines() if l.strip()]; rows[0]['expected']['value']=rows[0]['expected']['value']+'-ALTERED'; pathlib.Path('.scratch/w6-h-alt.jsonl').write_text(json.dumps(rows[0])+'\n')"
bash scripts/agent_job.sh job -- node conformance/core-wave-6/H/driver.mjs "$ARTIFACT" .scratch/w6-h-alt.jsonl
# expect: FAIL h01-suffix-len12-171950000000 ..., RESULT fail (1), exit 1

# checker-internal H lane (prepare-once + 6 node runs + internal altered control + receipts)
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track H

# remaining lanes for a complete aggregate (one job each, serialized), clean tree
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track A
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track B
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track C
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track D
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track E
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track F
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track G
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --aggregate-only
# expect RESULT ok exit 0 only if all 8 lane receipts + 48 package records pass;
# otherwise every independent FAIL is printed and exit is nonzero
```

## Remaining gaps (not credited by this change)

- **E05**: registry package E05 has no fixture file and is not in E checker's
  `ALL_ITEMS`. The E lane receipt lists registry coverage, but there is no
  E05 fixture evidence; E's scope string and this note disclose it. Needs an
  E-checker/fixture decision by its owner, not a receipt relabel.
- Generic lane marker for A–G trusts each checker's final exact `RESULT ok`
  line + exit 0; internal mutant FAIL lines (track A altered lanes) are not
  re-parsed by this runner. Strict per-output re-parsing is implemented for
  H only (plus every checker's own internal controls).
- Aggregate-time marker verification is form+status+output-hash binding
  (receipts store SHA-256 + marker line, not full output text); strict
  marker computation happens at receipt creation and is self-tested.
- If `.scratch` artifacts are cleaned between track H and aggregate, the H
  lane receipt fails closed ("artifact missing at aggregate time"); rerun
  `--track H`. Receipts from the pre-S03 format are rejected by design.
- No consumer-parity credit anywhere in A–H as invoked here (C `--no-cjs`,
  D bend-only, G without `--consumer`, F self-test drivers only, H node
  driver over Bend artifact only). Built C/JS consumer evidence remains
  whatever the individual track checkers produce outside these modes.
- Wave-7 summaries/receipts were out of ownership and untouched; S03's
  Wave-7 half still needs its owner to apply the same scope labels there.

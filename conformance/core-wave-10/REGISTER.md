# Ember Sweep 10 register (coordinator, resumable)

Base at sweep start: `5333943` (coordinator update on `ecc3638` pre-sweep repair).
Sibling wallet `E:\bendbsv-wallet` @ `0c2ba70` — untouched (verify before any demo copy).
Plan: `planning/brc-reviews/EMBER-SWEEP-10.md` incl. coordinator update.
Rules: coordinator-only heavy queue (one `agent_job.sh job` at a time, run_bounded /
proof_groups / conformance defaults, no timeout/RSS/swap overrides); workers do
lightweight inspection + edits to owned files only, no Bend/proofs/builds/commits.
No `verify.ps1`, no `--verdict`, no push, no network/live ops. Live field validation: **NOT RUN**.

Op allocation (T02, confirmed free on HEAD — protocol.h max 60, 31 is a gap):
61 receive-decide, 62 receive-finish, 63 receive-prune, 64 receive-deep-resurrect,
65 receive-recover, 66 PayIdent, 67 CHIRP-URI, 68 WalletDocument, 31 HTTP402.
Reserved-but-not-yet-implemented ops are NOT advertised in capabilities.json.

| ID | Owner | Bead | Status | Evidence / first missing check |
|---|---|---|---|---|
| T01 | coordinator | — | VERIFIED | doctor PASS; test_agent_deadline 2 tests OK; run_bounded control exit0 `bounded-ok`; deliberate exit3 propagated (exit_code 3, outer EXIT:3). Baseline replay (cached `.scratch/consumer-wave9-final/js/esm`): normal RESULT ok (pending 7000, fee 500, verified 2500, final 4000); mutant-balance exit1 FAIL s09-03-credit. Generator scan: no unbounded protocol-max allocation found except the recorded W9 `brc155_delivery_oracle.py` symbolic case (already bounded form). |
| T02 | coordinator | bsv-av1e.35 | VERIFIED | `conformance/core-wave-10/check_opcode_registry.py --self-test` exit0: PASS registry 57-65 implemented, 31/66/67/68 reserved-not-advertised; injected duplicate-op, mismatched-dispatch and reserved-advertised each detected. `OPCODE_REGISTRY.md` records the W9 61-63 collision and the 66/67/68 renumber. |
| T03 | coordinator + worker-b | bsv-av1e.34 | PARTIAL | check_f.py binds per-stage receipts to ordered IDs, controls, command, input hashes and revision; self-test is a distinct no-credit receipt. Executed: F core 50/50 `RESULT ok`, F cli 19/19, F retained 63/63 (revision 9c6150e + working tree, `clean:false`). Missing: register the F execution argv in the Wave-6 aggregator (still self-test-only there). |
| T04 | worker-b | bsv-av1e.34 | PARTIAL | beef_wire: `count_fits_u32` (`Nat.is_le(n, 4294967295n)`) + V1/V2 count gate; atomic_beef: subject `Validated.bytes_ok` domain. Both modules `ALL PROOFS CHECK`. Missing: new count F rows (`conformance/core-wave-10/wire/n30-fixtures.jsonl` not merged into the frozen F set) and E checker run. |
| T05 | worker-b | bsv-av1e.34 | PARTIAL | Production helper `txidonly32_roundtrip_ok` landed in beef_wire; exact law `w6f_beef_ser_txidonly_roundtrip_iff` (domain exactly-32 && bytes_ok) is text-only in `conformance/core-wave-10/wire/PROPOSED_LAWS_APPEND.bend` (coordinator serial law queue). General V1/V2 inverse cases remain open. |
| T06 | coordinator | bsv-av1e.34 | PARTIAL | CLI graph V1 exercised: F cli 19/19 PASS incl. `W6F-CLI-F01-v1-graph-valid`; altered control rejected. Missing: E checker and consumer-lane graph run. |
| T07-T10 | worker-c edits integrated by coordinator | bsv-j64p.265 | PARTIAL | spend_policy/interface100/actions100 compile (`ALL PROOFS CHECK`); spend-policy contract 37/37 PASS. The worker stopped before NOTES and new distinguishing fixtures, so no NEW T07-T10 case has been executed. Next commands: W9 REPORT item 1 (reserve half via spend contract runner) and item 2 (BRC-214 via interface100 check). |
| T11-T13 | worker-d edits integrated by coordinator | bsv-j64p.266 | PARTIAL | brc38_document compiles and S16 59/59 `RESULT ok` after coordinator repair of the worker's non-compiling code. Missing: adjudication table for the 11 W9 differences (no ADJUDICATION.md was written before the worker stopped), fields driver 215/222 and export 32/36 reruns. |
| T21-T22 | worker-d edits integrated by coordinator | bsv-j64p.266 | PARTIAL | Pure §6 selection and §10 import-plan functions present in brc38_document and compile. Missing: driver execution of selection/import rows, library wrappers, host atomic-apply demonstration. |
| T14-T17 | coordinator (primary) | bsv-av1e.35 | T15/T16/T17 VERIFIED, T14 PARTIAL | Ops 61-65 shipped through public C/JS (`bendbsv_wallet_receive_{decide,finish,prune,deep_resurrect,recover}` + wallet.mjs `receive{Decide,Finish,Prune,DeepResurrect,Recover}`/DSV1-EVT1 encoders). FIRST DEMO `python3 -B conformance/core-wave-10/demo.py` (fresh build 5333943+working tree, manifest 41ce288e…): RESULT ok — S09 7000→fee500→2500 verified→final 4000 (+ mutant fails s09-03-credit); JS ext 18 IDs incl. withheld-save retry, restart phase2, unsee; C caller 12 IDs incl. behind-cursor, duplicate-skip, trailing no-output; C==JS final_dsv1/final_rcv1 parity. T14: N21 UTF-8 rows are prepared but the interface100 fixture lane has not been rerun this sweep; C spec-encoding helper not added. Live field validation NOT RUN. |
| T18-T20 | worker-e (PeerPay/DID) | bsv-j64p.268 | PARTIAL | `resolution.bend` `chirp_uri_decision` added (compiles); `conformance/core-wave-10/peerpay/{fixtures.jsonl (117 rows),BRIDGE_PATCH_66-67.md,NOTES.md}` delivered with per-clause dispositions. Missing: DID parser library reachability (import+wrapper text recorded), bridge application (66/67 reserved), Wave-6 B lane execution. |
| T23 | coordinator | bsv-j64p.266 | QUEUED | Op 68 WalletDocument bridge (receive demo now runnable). |
| T24-T27 | worker-f edits integrated by coordinator | bsv-av1e.37 / bsv-h1wa.10 | PARTIAL | http402 staged decisions compile (`ALL PROOFS CHECK`) after coordinator repair; `conformance/core-wave-10/http402/{BRIDGE_PATCH_31.md,fixtures.jsonl}` and `recovery/RUNNER_PATCH.md` delivered. Missing: OP_HTTP402 bridge application/build/lane, HD recovery lane execution. |
| T28-T29 | worker-b | bsv-av1e.33 | PARTIAL | bump_wire comment records the adjacent-pair domain; E07/E08 witnesses in `conformance/core-wave-10/wire/fixtures.jsonl`; OPEN-A/N33 law+proof text in PROPOSED_* files. Missing: law landing (serial queue), E07/E08 installation, proof-prefix runs. |
| T30 | coordinator | all 8 | PARTIAL | Fresh build from integrated source into a new scratch target inside the T17 demo: manifest 41ce288e…; wallet.mjs 3152eaf1…, wallet_core 96ca64fd…, consumer_core 6c8d7fa8…, libbendbsv.a 06f16815…, wallet worker 21977200…, worker 5ade5264…. Public C/JS exercised for the new receive ops + S09 baseline. Missing: S08/S12/S13 regressions and the isolated sibling package tests in this build. |
| T31 | coordinator | all 8 | PARTIAL | Controlled subset on one revision (base 5333943 + working tree, then 57c525c+): F core/cli/retained, S16, interface100, actions100, receive-discovery, spend-policy, tracks B/E; module checks for every changed module; opcode registry self-test. Missing: Wave 6 A/C/D/G/H compiled lanes, Wave 3 execution-only, graph/capability validators after final edits. |
| T32 | coordinator | all 8 | VERIFIED | `bd show` re-read all eight parents; one Sweep 10 note appended to each (no duplicates); 0 closed. REPORT.md + this register published with exact commands, expected/observed transcripts, and per-lane evidence. |

## Progress log continuation
- 2026-12-17 9c6150e: first runnable wallet demo RESULT ok (JS+C, restart, withheld save, mutants); opcode registry self-test PASS; committed.
- 2026-12-17 57c525c: integrated wire/spend/brc38/CHIRP/http402 worker slices after coordinator compile repair; F core/cli/retained, S16, interface100, actions100, receive-discovery, spend-policy all PASS; tracks B/E structural valid.
- 2026-12-17 report commit: 8 bead notes, 0 closures; REPORT.md published. No verify.ps1, no --verdict, no push.

## Progress log
- T01 baseline replay PASS (normal ok / mutant exit1 on s09-03-credit) on cached Wave-9 build.
- T02 allocation decided (see top); registry test to be added with bridge slice.

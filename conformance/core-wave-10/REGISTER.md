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
| T03-T06 | worker-b (wire) | bsv-av1e.34 | QUEUED | Files: pkgs/transactions/beef_wire.bend, atomic_beef.bend, pkgs/merkle/bump_wire.bend, conformance/core-wave-6/F/check_f.py, conformance/core-wave-10/wire/** |
| T07-T10 | worker-c (spend) | bsv-j64p.265 | QUEUED | Files: pkgs/wallet/actions100.bend, interface100.bend, pkgs/protocols/spend_policy.bend, conformance/core-wave-10/spend/** |
| T11-T13,T21-T22 | worker-d (brc38) | bsv-j64p.266 | QUEUED | Files: pkgs/protocols/brc38_document.bend, conformance/core-wave-10/brc38/** |
| T14-T17 | coordinator (primary) | bsv-av1e.35 | T15/T16/T17 VERIFIED, T14 PARTIAL | Ops 61-65 shipped through public C/JS (`bendbsv_wallet_receive_{decide,finish,prune,deep_resurrect,recover}` + wallet.mjs `receive{Decide,Finish,Prune,DeepResurrect,Recover}`/DSV1-EVT1 encoders). FIRST DEMO `python3 -B conformance/core-wave-10/demo.py` (fresh build 5333943+working tree, manifest 41ce288e…): RESULT ok — S09 7000→fee500→2500 verified→final 4000 (+ mutant fails s09-03-credit); JS ext 18 IDs incl. withheld-save retry, restart phase2, unsee; C caller 12 IDs incl. behind-cursor, duplicate-skip, trailing no-output; C==JS final_dsv1/final_rcv1 parity. T14: N21 UTF-8 rows are prepared but the interface100 fixture lane has not been rerun this sweep; C spec-encoding helper not added. Live field validation NOT RUN. |
| T18-T20 | worker-e (peerpay) | bsv-j64p.268 | QUEUED | Files: pkgs/protocols/pay_identifiers.bend + identity/chirp modules it identifies, conformance/core-wave-10/peerpay/** |
| T23 | coordinator after T02 | bsv-j64p.266 | QUEUED | Op 68 WalletDocument bridge (after 61-65 demo runnable). |
| T24-T27 | worker-f (recovery/http402) | bsv-av1e.37 / bsv-h1wa.10 | QUEUED | Files: pkgs/protocols/http402.bend + recovery modules it identifies, conformance/core-wave-10/{recovery,http402}/** |
| T28-T29 | worker-b (wire) | bsv-av1e.33 | QUEUED | Same wire files; proposed laws as lane text for coordinator serial landing. |
| T30-T32 | coordinator | all 8 | QUEUED | Clean build, controlled regression, REPORT.md + this register, bead reconciliation. |

## Progress log
- T01 baseline replay PASS (normal ok / mutant exit1 on s09-03-credit) on cached Wave-9 build.
- T02 allocation decided (see top); registry test to be added with bridge slice.

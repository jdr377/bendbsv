# Ember Sweep 8 report — make the checks reliable and ship receive and recovery operations

Base `d3aeaf3` (on Wave 7 `4d230fe`) → final source `fb56f5e`, gate-tested clean at
`afc4946` (report/docs commit on top). Sibling wallet `E:\bendbsv-wallet` @ `0c2ba70`
untouched. All computational work ran in WSL under `scripts/agent_job.sh`
(`probe` 120 s / `job` 600 s, bounded-harness defaults inside, one heavy job at a time).
**verify.ps1 and `--verdict` were NOT run. Nothing pushed.** Workers: 3+3 implementation
subagents + 1 beads-audit subagent; coordinator owned the heavy queue, shared files, integration.

## Final integrated gate (exact)

- `bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave3.py --execution-only`
  on clean `afc4946`: **exit 0, `RESULT ok`** — 1,693 scenarios, GREEN=143,
  exactly one non-GREEN card `W3-J03 (SPEC_CONFLICT)` preserved. J09 (S01 fix) passes inside the gate.
- Evidence validator: `check_capability_evidence.py` exit 0 (`EVIDENCE CHECK OK`, 231 bound
  capabilities / 1,694 refs) and `--self-test` OK (7 controls reject mutants).
- `audit_library_graph.py` PASS (library closure 99 modules).
- Fresh consumer build from clean `fb56f5e` PASS (manifest `41ce288e…`); S08/S09/S12/S13 JS
  callers and S08/S12 C callers re-run against it: all `RESULT ok`, JS⇄C byte-identical
  (receive final blob `52435631…2e30`, recovery seed `878386ef…096`).
- Downstream: isolated sibling copy @0c2ba70 + fresh local install (resolved path/hash verified
  before tests): `test_address_bend OK`, `run_all WALLET_KIT_JS_OK`. **P08 answered: the sibling's
  previously installed `@bendbsv/core` was stale** (`d2ae6b37…` vs fresh `cf3ebd5a…`).

## Law-change summary (ledger: `planning/LEGACY-LAW-SCOPE.md`)

- **Added (14):** S15 `w6f_beef_ser_v1_{minimal_ok,bad_bump_index}` (checked `serialize_v1`);
  S14 `bsv_w6e_bump_`×8 (quantified flag/height/empty-level rejects, merge-empty base case,
  2 shape-gate congruence laws via `Equal.cong`) and `bsv_w6e_tree_`×4 (odd-tail duplication lifts).
  Proof prefixes PASS (`w6f_beef_`, `bsv_w6e_bump_`, `bsv_w6e_tree_`, `bsv_plan_cat_overlay_sessions_`).
- **Corrected (fixture expectation, not a law):** W3-J09-12 `Inner/Trailing` → `Trailing`
  (BRC-95 pin names only MissingSubject/Unrelated; parse-lane attribution pinned by
  `w6f_beef_atomic_parse_trailing`, F03-07, CLI-F03; `Inner/Trailing` is serializer lane F02-11).
- **Strengthened / moved to fixtures / retired:** none.
- Standalone `bend PROOF.bend --check-only`: previously failed fast on undefined `Sessions.*`
  (PROOF.bend never imported `overlay_sessions`, masking via proof-group generation). Fixed by
  mirroring LAWS' 9 import aliases (`fb56f5e`); monolithic check then ran **600 s TIMEBOXED (124)
  with no errors reported** — full-corpus normalization exceeds even the job fence; proof groups
  remain the prescribed per-namespace path and all affected groups PASS. No kernel claim made.

## Package disposition

| ID | Verdict | Evidence (exact) |
|---|---|---|
| S01 | DONE | doctor PASS (Linux node22/py3/bend), deadline self-test PASS, F controls PASS; J09 reproduced 12/13 then fixed 13/13 + altered-on-ID (`1e97da9`). |
| S02 | DONE | Track H executes via prepared `http402_wave6_runner.bend` artifact + Linux Node per fixture file, IDs accounted once, altered control fails exact H01 ID; lane PASS clean-tree (`3675e62`; receipts in `.scratch/core-wave6-receipts`). |
| S03 | DONE (code) | Scoped receipts (B/E validate, F self-test, C `--no-cjs`, D bend-only labelled; none claim consumer parity), substring/stale/copied/dirty rejected, all-failures-nonzero aggregate; 49 self-tests + validate PASS in WSL. A–G lane executions outstanding (below). |
| S04 | DONE | 163 bindings triaged: 159 formatting-only, 4 semantic, 0 missing; per-target source commits (`S04-EVIDENCE.md`). |
| S05 | DONE | Reruns before credit (interface100 391 rows, batch-v CLI, permissions prefix PASS), surgical refresh 139+22+2, validator+self-test PASS, **0 stale remaining**. Law citations retained at partial scope (origin component). |
| S06 | DONE | `receive_discovery_*` library wrappers (Bend cannot resolve nested module paths externally) + compiled trace 13/13 through `library.bend`; G regression PASS; non-Base64/wrong-peer pinned by ID. |
| S07 | DONE | `OP_WALLET_RECEIVE_*` 57–60 (RCV1 exact-end codec) in `wallet_bridge.bend` + ABI/C/JS/worker; negatives (truncated/trailing/wrong-magic/bad ingestion) typed `bad-argument`. |
| S08 | DONE | Disposable file-store traces JS+C: failed-save→retry→persist/adopt→restart→duplicate→unsee→rediscover; mutants (premature seen, wrong balance 8000) detected on-ID; final blobs identical. |
| S09 | DONE | Public receive→spend example (OP40 credit 7000, no double credit on dup/replay, spend+verify PASS, final 4000); atomic-persist contract in `S09/NOTES.md`. |
| S10 | DONE (audit) | Pins verified; Bend complete modulo 2 documented divergences (m≤256 local cap, surplus strictness); boundary matrix B1–B31 (`S10/NOTES.md`). |
| S11 | DONE | OP_HD 7–11 in `bridge.bend` (split u16le n=threshold/m=count, tape chunking, per-field shares, width byte, seed composition), subop 6 preserved; worker field gates widened; `ShareResourceLimit`→[17] only. |
| S12 | DONE | C/JS entrypoints (+session); pinned-vector tests PASS JS=C (dealer split exact, permuted reconstruct, too-few/corrupt/wrong-tag no-secret failures, BRC-157 w+fallback, seed-from-shares == direct). |
| S13 | DONE | Offline split→discard→reconstruct→seed→`m/0'/0'` == independent non-Bend BIP32 expectation (JS+C identical); altered identity rejected. |
| S14 | DONE (tractable) | 12 laws + E07 fixtures (above). OPEN: quantified dup/order rejects, JSON decimal/roundtrip folds, E05(1) validate-fold, E05(2) merge idempotence (stuck goals verbatim in `S14/NOTES.md` §5). |
| S15 | DONE | Checked `serialize_v1` (syntax encoder renamed `encode_v1` in place, sole caller updated); F 50/50 + CLI 19/19 + retained PASS; wire suite PASS; altered F02-15 on-ID. |
| S16 | DONE | Phase 1: JCS/header/timestamp lanes + counting-KDF seam (invalid headers calls=0 incl. 0xFFFFFFFF hostile rows, valid calls=1, stops before GCM; E27 Unavailable). Phase 2: `PacketBrc38` dialect + `pkgs/protocols/brc38_document.bend` validate/canonical — **59/59 RESULT ok**, altered J01/E09 on-ID. JCS oracle `\u000a` bug fixed (`8bf4370`), fixtures byte-stable except provenance note. Limits: Argon2id `Unavailable`, NFC host-only, no sealer, SS7/5.2/5.3/5.4/6.4/10 follow-ons. |
| S17 | DONE | Fresh build + isolated sibling install/tests PASS (above); sibling checkout untouched. |
| S18 | DONE | This report; gate above; beads reconciled (below); register finalized. |

## What a new wallet can call today

- **Receive:** `receiveAllocate/Discover/Adopt/Unsee` (JS) / `bendbsv_wallet_receive_*` (C, +session) over RCV1 blobs; credit via `internalizeAction`/`balanceBreakdown`.
- **Recovery:** `splitRecoveryShares`, `reconstructRecoveryShares`, `recoverEntropy`, `recoverMnemonic`, `seedFromRecoveryShares` (JS) / `bendbsv_split_recovery_shares` et al. (C, +session), then `hdMaster`/`hdDeriveChild`.
- **Documents:** BRC-38 validate/canonical in pure Bend (`pkgs/protocols/brc38_document.bend`, library-conformance lane S16); BRC-39 header parse + counting-KDF seam is test-lane only (no production importer yet).

Host duties remain: atomic one-write/CAS persistence of {WST1, RCV1, index metadata}, single-writer serialization, entropy for split tape/seed, NFKD passphrase normalization (JS does it; C callers must supply normalized bytes), Argon2id/NFC/sealer for BRC-39, scan/clock/storage ports (§S09/S13 NOTES).

## Beads decision (0 closed, 8 noted)

`S18-BEADS-AUDIT.md` audited 8 beads strictly against sweep evidence: **closures = 0/8**.
Append-only `bd note` applied to `bsv-av1e.33/.34/.35/.37`, `bsv-h1wa.10`, `bsv-j64p.266/.265/.268`
(verified via `bd show`; status unchanged). Report-only overlaps: `bsv-j64p.267`, `bsv-c8yt.4.5`.
No Wave-7 C/D closures repeated.

## Precise remaining obligations (one next command each)

1. **S16 follow-ons** (typed rows/Argon2id/NFC/sealer): port decision for Argon2id in Bend — audit a Blake2b/Argon2 dependency vs defer, before any sealer claim. Next: `bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-8/S16/s16_gen_fixtures.py --check` (regen stability) then scope SS7 row schemas.
2. **S14 open folds**: `bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6e_` after landing dup/order statements from `S14/NOTES.md` OPEN-A.
3. **Wave-6 A–G lane receipts**: `bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track A` (likewise B–G, clean tree), then `--aggregate-only`.
4. **Monolithic PROOF.bend standalone**: exceeds 600 s by design of corpus size — keep proof-groups as the gate (user option: `-FreshProofs` full `verify.ps1`).
5. **User gate**: `pwsh -NoProfile -File scripts/verify.ps1` (never run by agents this sweep).

## Failures / resource notes (exact)

- Exit 124 TIMEBOXED: full `LAWS.bend --check-only` at 120 s probe (superseded by group PASS 141 s); standalone `PROOF.bend --check-only` at 600 s job (no errors; see above). No 123 swap kills, no leaked descendants.
- One placeholder invocation in S05 (wrong artifact path, exit 2, scratch-only) immediately superseded by the correct run — no evidence credited from it.
- S07 bridge diff initially flipped CRLF file-wide; detected from diffstat and amended to a minimal +276/−0 diff before any downstream use.

Clean status: final tree clean at `afc4946` + this report commit; `.scratch/` holds all receipts/logs (ignored). Kernel (`--verdict`): not run, no kernel claim.

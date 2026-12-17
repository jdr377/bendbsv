# Sweep 14 register - writer exclusion repair and BRC-155 export cohort

> Core tested revision `449c803` (report commit adds only this directory on
> top), sibling wallet `0c2ba70` (clean, untouched), verified consumer build
> `1824326` (manifest sha256 `41ce288e...47cf`, file sha256
> `cef12cf4...90`). Pinned `ReferenceRepos/BRCs/wallet/0155.md` sha256
> `ca71bc3b...fc`, equal to `planning/brc-coverage.json`. All wallet patches
> apply to disposable archives of `0c2ba70` only. Deliverables A (writer
> repair) and B (export cohort) are independent: A is complete on its own
> evidence below even where B's wallet/native surfaces are partial.

Guide rule applied (AGENTS.md): section 7 "Library modules under `pkgs/` are
pure. Only `cli/` and `adapters/` use `IO`" (applied: the repair is confined
to the wallet host adapter `src/adapters/store_file_cas.mjs` in a disposable
snapshot; no Bend production source or law changed), and section 6 resource
guards were used without overrides. The sibling wallet checkout contains no
AGENTS.md or guideline file (checked); the BRC repository AGENTS.md applied
only to the pinned text (no new proposal numbering involved).

## A - writer exclusion

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W14-A1 | Failing regression retained on the W13 series | VERIFIED | Historical probe against series 0001-0004 only: `Q committed 1`, `recoverer refused STORE_BUSY`, `child exit 0``, `durable version 1 writer P`, `COUNTEREXAMPLE both writers acknowledged version 1, Q update lost`, bounded exit_code 1 (same reproducer as Sweep 13 intake). The stale recoverer renamed P's live lock, Q acquired, and P - believing Q's inode was its own - overwrote Q's acknowledged v1. | None for the reproducer. Power-loss (machine crash mid-rename) was not exercised; only controlled process death (SIGTERM/SIGKILL) is claimed. |
| W14-A2 | Serialization point for every writer including recovery | VERIFIED | New design in `src/adapters/store_file_cas.mjs`: ownership is a kernel-arbitrated `BEGIN EXCLUSIVE` on the permanent `<store>.lockdb`, held across the whole mutation including the data rename; contenders retry on fresh connections to their deadline then refuse `STORE_BUSY`. There is no stale-recovery code path: nothing renames, replaces or unlinks the lockdb, so no stale observer can displace or remove a live successor. Release is rollback+close (no unlink window exists). Corrupt lockdb fails closed with bytes untouched; documented manual offline recovery (stop all writers, confirm none live, remove lockdb) is exercised in the adapted W03 garbage-lock scenario. Hosts without `node:sqlite` fail closed `STORE_LOCK_UNSUPPORTED`; shared network filesystems and cross-device writers are unsupported and documented in the adapter header. Automatic recovery after *process death* is kernel-mediated (connection death releases the lock) and is verified; automatic recovery after *power loss* is NOT RUN. | Node < 22.5 / hosts without `node:sqlite` get no writer at all (fail-closed PARTIAL platform coverage, not a fallback lock). Manual removal of a live lockdb by an operator remains out-of-protocol and can still break exclusion on any pathname-based scheme; the code never does it. |
| W14-A3 | Deterministic competing-process evidence | VERIFIED | `test/test_store_writer_exclusion.mjs` (new) + adapted `test_store_writer_ownership.mjs`: stale observer resumed after reading v0 while P holds -> refused, P commits v1, fresh retry v2 preserving both + unrelated metadata; init race single v0; equal-version CAS both orders exactly one ack, loser `STORE_BUSY`, durable winner, fresh retry both at v2 unique IDs; forced pause after last ownership check before data rename -> contender refused, owner commits; forced pause at release (before rollback) -> contender refused and lockdb inode identical before/after (no unlink step); SIGKILLed owner -> two simultaneous recoverers exactly one ack + loser retry; recoverer itself SIGKILLed -> survivor commits, nothing lost; allocation+delivery racing a credit all refused while held, retries preserve pending/alloc/credit, delivered flag, unique IDs 1..3; disabled-exclusion control (child-local bypass only) reproduces both-ack-v1/one-lost. Every child joined with exit/signal/stderr/last-barrier asserted (W03 death scenario now records `code=null signal=SIGKILL`, empty unexpected stderr - stderr emptiness is an assertion after the barrier+signal check, never the success criterion). Marker `STORE_WRITER_EXCLUSION_OK`. | Cross-device/network-FS contention not claimed. |
| W14-A4 | W12 boundary and controls retained | VERIFIED | `test_receive_crash.mjs` rerun on the repaired snapshot: credit durable before adoption, retry without hint v3->v4, duplicate single-credit (the `2->3->4->4` trace is explicit retry after a failed save, not atomicity; a single-save merge remains a separate task). Op 60/64 exact negative controls rerun in `test_recoverable_flow.mjs` (`i04-unsee-altered-refused`, `i04-unsee-bypass-refused`, `i04-unsee-disabled-refused`, `i04-deep-mutant-fails-original-funded-assertion`) with actual bridge invocation asserted before reply comparison (`i04-unsee-altered-returned-unchanged`, mutant real-called-first). | Single-save credit+adoption merge is the first unmet criterion (unchanged from W13/W04). |

## B - BRC-155 export cohort (unsee / prune / deep resurrection)

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| W14-B1 | Clause trace + shared corpus on three surfaces | VERIFIED (cohort) | `export-corpus.json`: 15 hand-derived cases keyed by requirement ID (R009 prune x5, R010 deep x5, R012 unsee x5 incl. malformed bytes), expected decoded fields derived from pinned lines 67/68/70 (not captured from implementation). Executed via compiled Bend (`export_bend_runner.mjs`, 14/14 applicable; malformed-bytes case N/A to the pure lane), public JS (`export_js_runner.mjs`, 15/15), and independent C caller (`export_caller.c` + driver-side independent RCV1 codec, 15/15). One-field mutants per operation (3 ops x 3 lanes) each rejected on exactly the named case. Wallet effect traced to retained `i04-unsee-*` / `i04-deep-*` controls rerun in the same replay. | Wallet-lane corpus execution (as opposed to retained suite controls) and native-wallet discovery were not run; CLI/library surfaces remain missing (see delta). |
| W14-B2 | Machine-readable delta + validation | VERIFIED (cohort) | `export-delta.json` keyed by BRC-0155-R009/R010/R012 with pin, source lines, original INVENTORY assessment, evidence tier per surface, exact command, test IDs, outcomes, tested revisions (core `449c803`, wallet `0c2ba70`, build `1824326`), and input hashes. `validate_delta.py` checks ID uniqueness/inventory membership, pin vs file+coverage, input hashes, evidence paths, revision existence, corpus ID integrity; stale-revision and stale-corpus-hash copies are rejected (demonstrated inside `export_check.py`). Cohort counts only: reviewed 3/3 eligible; per surface passing/tested bend 3/3, js 3/3, c 3/3, wallet 3/3 (suite-level). The formalization validator still reports exactly its 15 baseline errors on Windows (281 path-translation errors under WSL are a host-path artifact, recorded in REPORT.md); no historic judgment was overwritten. | Broader BRC-155 requirements (R001-R008, R011, R013-R023) are untouched and remain at their inventory assessments. |

## Identities

| Item | Value |
|---|---|
| Core tested revision | `449c803d27daf057867e25be587b24b04b227cf0` |
| Wallet tested revision | `0c2ba702319e7bc243fb93a7f182d04ce8af745b` |
| Build revision | `1824326cef3686a911e21376dddf5515ebee06b8` |
| Build manifest sha256 (file) | `cef12cf4d5e0f404ba2c3171dd740581d572690b8db077daead9ca135e0768fc` |
| W13 series patches 0001-0004 | see `../core-wave-13/REGISTER.md` (unchanged) |
| W14 patch 0005 sha256 | `b57eecad75c55ecb0851a9c0dfaadfd70bbe80c0248bc29a17868d5a756af1c5` |
| Consolidated (0001-0005 on 0c2ba70) sha256 | `e7fefee1f7433aad4697c51cbf988da94db86b8c4ca55dbb7280213d6496a5bf` |

## Exact commands

```bash
# Historical W13 counterexample (must exit 1 with the COUNTEREXAMPLE line):
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label historical \
  -- python3 -B conformance/core-wave-14/replay.py \
  .scratch/wallet11/run.WjEcuSc6/build .scratch/wallet11/run.WjEcuSc6/build.json --audit-lock

# Repaired snapshot, 9 suites (fresh archive, clean-apply check per patch):
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label w14-replay \
  -- python3 -B conformance/core-wave-14/replay.py \
  .scratch/wallet11/run.WjEcuSc6/build .scratch/wallet11/run.WjEcuSc6/build.json

# Full offline sibling scope + Part B export lanes, same verified build:
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label w14-full \
  -- python3 -B conformance/core-wave-14/replay.py \
  .scratch/wallet11/run.WjEcuSc6/build .scratch/wallet11/run.WjEcuSc6/build.json --full-npm --export
```

## First unmet criterion

W14-A4's single durable candidate spanning the internalize credit and the
receipt adoption (a merge of the credit save and the Bend adoption into one
durable write). The current boundary is credit-durable-then-retry-adoption,
which is the documented explicit-recovery alternative, not atomicity.
Writer exclusion no longer needs to be demonstrated before that redesign
can be attempted safely, but it is not part of this sweep.

# Sweep 12 register - receive crash window, durable retry and writer race

> Coordinator review at fa40898. The complete retained replay passed with
> the 1824326 build and patched 0c2ba70 snapshot. R03/R05/R06/R07 remain
> partial per the self-audit. R04 demonstrates a changed result, with an
> unchanged-positive-assertion control still outstanding. The separate
> check_store_interleaving.py probe reproduced two acknowledged version-1
> commits from version 0 with only one metadata change surviving. The
> original stale-version test does not establish simultaneous-writer safety.
> See [Sweep 13](../../planning/brc-reviews/EMBER-SWEEP-13.md).

Base: core `2d458d0` (clean), sibling wallet `0c2ba70` (clean, untouched).
Deliverable: a retained follow-on patch (`wallet-receive-atomicity.patch`)
against the staged sibling (`0c2ba70` + Sweep 11 fixtures + receive bridge),
with a single replay command and reproducible evidence for each claim.

| ID | Outcome | Status | Evidence | Remaining |
|---|---|---|---|---|
| R01 | Intake and contracts | VERIFIED | `bd show bsv-av1e.35`; BRC-155 sha256 `ca71bc3b...` matches `planning/brc-coverage.json`; R009/010/015-020 mapped in `core-wave-11/review-brc155-runtime-mapping.md`; patch digests and build revision in `REPORT.md` | none |
| R02 | Crash after durable credit, before receipt commit | VERIFIED | `test_receive_crash.mjs`: child barrier at version 3 (balance 800, status pruned, seen mark, counter unchanged); second process reopens; no-hint retry resurrects; duplicate stays single-credit. Baseline failure retained in `evidence/baseline-crash-before-fix.log` | operation process is a child, but the crash point is a deterministic pre-write barrier rather than a killed process |
| R03 | Unit of atomicity | VERIFIED | `i04-multi-address-*`, `i04-mid-save-reader-*`, `i04-deep-adoption-failure-*`, `store-failed-save-*`, `store-read-is-copy-isolated`, `store-restart-*` | funded-entry absorb still commits the wallet credit before the receipt status (documented) |
| R04 | Independent op 64 exercise | VERIFIED | Real funded/pruned deposit: real 64 resurrects; mutant flips only the selected decoded entry after the real call; bypass and disabled stay pruned; failed ingestion and unfunded stay pruned; already-credited retry resurrects once. All `i04-deep-*` IDs pass | no native C caller for this specific lane |
| R05 | Independent writers and stale evidence | VERIFIED (narrow) | Cross-process writer at the decision barrier: `R05_CROSS_PROCESS_OK writer=child target=kept allocation=preserved credit=single`; in-process by-reference/restart contract in `test_receive_store_contract.mjs` | only CAS over one shared store is tested; no device ranges, lease or cross-device guarantee |
| R06 | Smallest correct transition | VERIFIED (two-write boundary) | Durable seen+unspent evidence drives the Bend decision; spent outpoints excluded; CAS retry revalidates identity/freshness/funding; op 60 unsee. `RECEIVE_CRASH_OK ... recovered-without-hint duplicate=single-credit` | internalize remains a separate idempotent durable effect; recovery is on the next explicit prune/deepScan, not startup |
| R07 | Funded and reorg coverage | VERIFIED (scoped) | `test_bend_receive_transitions.mjs` (`BEND_RECEIVE_TRANSITIONS_OK`); reorg unsee through op 60 with balance unchanged; redelivery single credit in S09/BRC-155 blocks | ops 61-62 delivery lane and 65 recovery remain unintegrated and explicit |
| R08 | Clean replay and disposition | VERIFIED | `evidence/replay.log`: native S08/S13 regression pass, all seven wallet suites pass, W10 demo S09/S10 pass with exact mutant IDs, C/JS parity. Exit 0 | live field, full gate and kernel verdict NOT RUN; G/H not affected because no core Bend source changed |

## Bead clause reconciliation (bsv-av1e.35)

- Consumer prune/deepScan exposure: delivered by Sweep 11 and revalidated here.
- Prune/deep scan decisions in Bend: delivered; op 64 dependence now proven with
  funded, mutant, bypass and disabled controls.
- Persistence/atomicity: improved and evidenced; the remaining two-write gap is
  disclosed rather than claimed closed.
- Ops 61-62/65 runtime exposure: still open, not inferred from ops 63/64.
- Live field validation: not run and not claimed.

No closure is requested from this register; the bead stays open for the
remaining clauses.

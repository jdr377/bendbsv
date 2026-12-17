# Sweep 13 report - enforceable single writer and receive-control dependencies

Status: **offline integration demonstrated**. Installed-wallet, read-only
live-wallet and live-spend verdicts: **NOT RUN**. Native S08/S13 and the W10 C
caller: **BLOCKED on this host**. Sibling checkout: **untouched**.

## Intake and contract

- Core `ba87575`, sibling wallet `0c2ba70` (clean), verified build `1824326`
  from `.scratch/wallet11/run.WjEcuSc6` (manifest sha256
  `41ce288e...47cf`). Consumer inputs are unchanged from the build revision to
  the tested core revision.
- `ReferenceRepos/BRCs/wallet/0155.md` lines 55-114 were read; its sha256 is
  `ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc`, equal
  to the pin in `planning/brc-coverage.json`. Applicable IDs include R009,
  R010 and R015-R020.
- `bd show bsv-av1e.35` was read. BRC-155 requires atomic mutation, committed
  read isolation, copy isolation and, across instances, a single durable
  writer (or device ranges / a lease).

## W01 - first failing trace

`conformance/core-wave-12/check_store_interleaving.py` against the unpatched
wallet `0c2ba70` with the verified package:

```text
B committed 1
A committed 1
child exits [ 0, 0 ] durable version 1 writer A
FAIL same-version double success, one update lost
```

Both children read version 0, both passed the version check, both renamed a
complete file over the store and both returned success. Only writer A's
metadata survived. This is simultaneous admission, not a stale-version retry:
the loser never saw a newer version. Rename made each replacement atomic; it
did not make read-check-replace atomic.

## W02 - writer model

`src/adapters/store_file_cas.mjs` now enforces ownership around every
mutation and around first initialization:

- Ownership is a hard link at `<store>.lock` publishing a complete owner
  record (pid, host, boot id, `/proc` process start time, nonce). A crash
  cannot leave a half-written record.
- The holder keeps the lock inode identity. Every `_atomicWrite` verifies the
  path still names that inode immediately before the rename. A removed or
  replaced lock aborts the write (`STORE_OWNERSHIP_LOST`).
- A contender that finds a live owner is refused with `STORE_BUSY`. It never
  waits past its explicit deadline and never breaks a lock by age.
- A lock is recoverable only when its owner is provably dead: same host,
  changed boot id, or a missing/changed `/proc` start time (PID reuse), or
  `ESRCH` on platforms without `/proc`. Unreadable records and other hosts are
  refused, with the lock path and owner in the error for operator recovery.
- Supported deployment: one local wallet directory on a local filesystem
  (ext4 and NTFS exercised), one durable writer process at a time. Process
  lifetime is per mutation; a crashed owner is recovered by the next writer.
  Shared network filesystems and cross-device writers are unsupported.

## W03 - contention evidence

`test/test_store_writer_ownership.mjs` (disposable synthetic metadata only):

| Scenario | Observed |
|---|---|
| Two constructors on an absent store | both exit 0, one valid version-0 document, no owner residue |
| Same version, A then B | A refused `STORE_BUSY`, B committed version 1 |
| Same version, B then A | B refused `CAS_CONFLICT`, A committed version 1 |
| Owner paused inside a write | contender refused `STORE_BUSY`; durable version unchanged |
| Retry after release | owner's outbox entry and contender's entry both present, ids unique |
| `markDelivered` vs deposit commit | delivered flag and new entry both durable, version 2 |
| Owner killed | lock remains, next writer proves death, recovers, writes version 1 |
| Garbage lock | refused `STORE_BUSY`; not stolen; manual removal unblocks |

The observed loser distinction is deliberate: a contender arriving while the
owner holds the lock is refused by ownership; one arriving after the owner
released but with an old expected version gets a CAS conflict.

## W04 - receipt persistence boundary

Retained crash and store-contract suites pass on the patched package:

- At the adoption barrier: version 3, balance 800, one output, status
  `pruned`, seen mark present, counter unchanged.
- Retry without a new hint: version 4, status `active`, same single credit.
- Duplicate: version 4 unchanged, no second credit.
- Failed final save: status, counter, deep range and version unchanged; retry
  adopts.
- Mid-save reader sees the committed pre-adoption state.
- By-reference metadata mutation does not reach durable state; restart keeps
  the same isolation.

The internalize credit and the Bend receipt adoption remain two durable
writes. The credit is an idempotent external effect; adoption is retried from
committed state with no new hint. This is the documented explicit-recovery
alternative, not a single-save merge. A merge of the credit and the adoption
decision is the first unmet criterion.

## W05 - op 60 and op 64 controls

Op 60 (`receiveUnsee`) through the real wallet runtime:

- real: selected mark removed, balance unchanged, version advanced;
- altered: host returns the input bytes unchanged, runtime refuses
  `invalid-format`, no adoption;
- bypass: selected mark removed but an unrelated mark corrupted, refused
  `invalid-format`, no adoption;
- disabled: seam throws, error reported, no host fallback;
- unrelated mark preserved, duplicate returns false without a version change,
  redelivery internalizes idempotently and restores the mark without a second
  credit.

Op 64 (`receiveDeepResurrect`): op 63 is genuine, the selected funded entry is
resurrected by the real op 64, and the same funded-success assertion fails on
exactly `i04-deep-funded-real-resurrects` when only that decoded entry is
flipped. The real reply passes the unchanged assertion. The unrelated pruned
entry stays pruned and the balance is one credit.

## W06 - patch series

Disposable snapshot: `0c2ba70` + the ordered series below. The real sibling is
unmodified.

| Order | Patch | sha256 |
|---|---|---|
| 1 | W11 test fixtures | `edda7d9217f36ae2e96ba851898c1a41246312c54867c83091b841dad92aea90` |
| 2 | W11 receive bridge | `fdc4cab1411b508c7a31192e4d708d1071d541f8455c8fddf45d8857488ad7a1` |
| 3 | W12 receive atomicity | `286a0d21723c66cf52ad7de484ad699fe0412f26e28f54ac7f8509c85f9a37f0` |
| 4 | W13 ownership and controls | `5f9f7d5caea8385b15483d074ac9cb7ad6c2687702b5205d583c1b53ed807322` |

Consolidated patch: `ba6b3f2034aa33b18af52360c561984e297ed023d86bed488a5f31537bf1a712`.
Incremental store patch: `5421fc873f7d4b987a01387cbe35763f8ae2edbc4f6012ee5607ace46df85155`.

## W07 - replay

One command, from the core root with the verified build:

```powershell
python -B conformance/core-wave-13/replay.py .scratch/wallet11/run.WjEcuSc6/build .scratch/wallet11/run.WjEcuSc6/build.json
```

It stages a fresh archive of `0c2ba70`, applies the four patches in order,
installs the hash-checked JS package, and runs the eight suites. Result:
`RESULT ok (offline Sweep 13 package)` with `STORE_WRITER_OK`,
`RECEIVE_STORE_CONTRACT_OK`, `BEND_RECEIVE_TRANSITIONS_OK`,
`RECEIVE_PROJECTION_OK`, `RECEIVE_BRIDGE_OK`, `RECEIVE_CRASH_OK`,
`RECONCILER_OK`, `RECOVERABLE_FLOW_OK`.

The sibling's full `npm test` scope also exits 0 on the same staged tree. The
W10 demo JS lanes exit 0 with `--skip-c`; the mutant fails exactly
`s10-ext-05-decide-accept`.

Before/after transcript (short):

```text
before (unpatched store): B committed 1 / A committed 1 / child exits [0,0] / FAIL lost update
after  (patched store):   exactly one success; loser STORE_BUSY or CAS_CONFLICT;
                          durable version 1 has the winner's marker;
                          markDelivered and allocation preserved; killed owner recovered
```

## W08 - disposition

No BRC-155 closure is requested. The store defect is corrected and exercised;
receipt adoption remains a two-write retry boundary; ops 61-62/65, cross-device
writers and live field validation remain open. Native S08/S13 and the W10 C
caller were not run on this host and are not claimed. This is offline and
installed-package evidence, not live-wallet or live-spend evidence.

## Law-change summary

No core Bend production source changed. The work is wallet JS host persistence
and tests, so no `LAWS.bend` change and no `planning/LEGACY-LAW-SCOPE.md` row is
required.

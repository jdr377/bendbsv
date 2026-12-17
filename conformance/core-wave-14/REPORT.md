# Sweep 14 report - writer exclusion repair and BRC-155 export cohort

Status: **offline integration demonstrated** for both deliverables.
Installed-wallet, read-only live-wallet and live-spend verdicts: **NOT RUN**.
Sibling checkout `0c2ba70`: **untouched** (all wallet changes are retained
patches applied only to disposable archives). No `verify.ps1`, no
`--verdict`, no network, no live wallets in this sweep.

## Intake

- Guide rule applied (AGENTS.md section 7): "`pkgs/` modules are pure. Only
  `cli/` and `adapters/` use `IO`" - the repair is confined to the wallet
  host adapter (`src/adapters/store_file_cas.mjs`) inside a disposable
  snapshot; no Bend production source changed. Section 6 resource guards
  were used with no overrides (600 s job wrapper; 120 s probes only for
  diagnostics).
- Probe (WSL, `/mnt/e/bendbsv`): node v22.23.5 via `scripts/agent_job.sh`
  wrapper (no second Node installed), `cc` present, `bend guide` and
  `bend base` ran.
- Historical reproducer before any change: exit 1 with the exact line
  `COUNTEREXAMPLE both writers acknowledged version 1, Q update lost`.
- Core tested revision `449c803`; sibling wallet `0c2ba702...` clean;
  verified build `1824326` from `.scratch/wallet11/run.WjEcuSc6`
  (manifest file sha256 `cef12cf4...90`; build.json sha256 `f5ceb1d2...a4`).
  `ReferenceRepos/BRCs/wallet/0155.md` sha256 `ca71bc3b...fc` equals the pin
  in `planning/brc-coverage.json`; lines 59-105 were read directly.
  `bd show bsv-av1e.35` was read (Windows `bd`; WSL has no `bd` on PATH):
  BRC-29 UTF-8 parity plus BRC-155 consumer exposure follow-up, still open.
- Formats of evidence in this directory follow AGENTS.md section 4 tiers:
  store repair claims are **Vectors** tier (real implementation passes
  compiled-fixture-style deterministic process suites); the unsee clause
  additionally cites existing quantified **General proof** laws. No
  **Kernel** claim is made in this sweep.

## A - writer exclusion

### Failure retained

The Sweep 13 hard-link lock's `_recoverStale` renamed `<store>.lock` to a
tombstone based on an owner record read earlier. Schedule (retained
`audit-lock-adoption.mjs`, run against series 0001-0004 only, exit 1):
stale recoverer reads dead owner S and pauses; P recovers S and links its
own lock, pausing between link and stat; the recoverer resumes and renames
P's live lock to its tombstone, Q links its own lock, P resumes and stats
Q's inode as if it were P's; Q commits version 1; P passes its ownership
re-check (the path names Q's inode, which is what P recorded) and renames
its complete file over Q's record. Both acknowledged version 1; Q's update
was lost. Inode comparison after the link addresses only that one window:
the recoverer's rename itself was the displacement, and the release path
had the symmetric check-then-unlink window.

### Repair

`FileCasStore` ownership is now a successful `BEGIN EXCLUSIVE` on the
permanent `<store>.lockdb` SQLite sidecar - a single kernel-arbitrated
serialization point (POSIX fcntl locks on Linux/macOS, LockFileEx on
Windows) held across the whole mutation including the data rename.
Contenders retry on fresh connections until their deadline, then refuse
`STORE_BUSY` explicitly; simultaneous `BEGIN EXCLUSIVE` upgrade contention
is absorbed by the retry grace rather than double-refusing. There is no
stale-recovery code: no path renames, replaces or unlinks the lockdb, so
a stale observer can never displace or remove a live successor, and
release (rollback + close) has no check-then-unlink window. A SIGKILLed
owner's connection death releases the kernel lock - automatic recovery
for process death is therefore kernel-mediated, never age-based and never
a rename of someone else's lock. The same holds when a *recoverer* is
itself killed mid-write (exercised). A corrupt (non-database) lockdb
fails closed byte-for-byte untouched; manual *offline* recovery is
documented in the adapter header (stop all writers, confirm none live,
remove `<store>.lockdb` and sidecars). Hosts without `node:sqlite`
(Node < 22.5) fail closed `STORE_LOCK_UNSUPPORTED` instead of falling
back to a mutually unaware second scheme - platform coverage is PARTIAL
there by design. Shared network filesystems and cross-device writers are
unsupported. The lockdb's mere existence is never ownership, and operator
removal of a live lockdb remains out-of-protocol (no pathname scheme
survives it; this code never performs it).

Point after which no stale actor can replace, write or unlink: from
`BEGIN EXCLUSIVE` success until rollback/close, no cooperating writer can
acquire, and no code path in any writer removes the lockdb. Controlled
exit (SIGTERM/SIGKILL) releases are exercised below; power loss is
**NOT RUN** and is not claimed (fsync+rename of the data file is the
pre-existing durability mechanism).

### Evidence (deterministic competing processes, all children joined)

`test/test_store_writer_exclusion.mjs` (new) plus the W03 suite adapted to
the new decision points. Every killed child is asserted with exit code,
signal, filtered stderr and last completed barrier. Retained W03 log
analysis: every W13 child was joined; its only non-zero termination was
the death child (`code=null signal=SIGTERM` from the parent's default
`kill()`, last barrier `holding.killed`, stderr empty) - explained, not
anomalous. The adapted suite uses SIGKILL and asserts all four fields for
both kills (`code=null signal=SIGKILL`, no unexpected stderr after the
single suppressed SQLite experimental warning, last barrier present).

| Schedule | Observed |
|---|---|
| Stale observer read v0, resumed while P holds mid-write; Q also attempts | both refused `STORE_BUSY`; durable v0 unchanged; P commits v1; stale fresh-retries v2; both entries + unrelated metadata (`keep`, `counter`) preserved; lockdb inode unchanged. Exactly one ack from v0. |
| Pause after last ownership check, immediately before data rename | contender refused `STORE_BUSY`; owner commits first; retry preserves both at v2. |
| Pause at release, before rollback | contender refused; lockdb inode identical before/after (there is no unlink step to race). |
| Init race (both orders) | one valid v0 document, no transient lock sidecars. |
| Equal-version CAS, both spawn orders | exactly one ack v1; loser `STORE_BUSY`; durable winner only; allocated IDs unique. |
| Owner SIGKILLed mid-write | lock released by kernel; two simultaneous recoverers: exactly one ack, loser explicit, fresh retry preserves both at v2. |
| Recoverer SIGKILLed while holding | survivor commits cleanly; all prior entries intact, lockdb inode unchanged throughout. |
| Allocation + delivery racing a credit | all contenders refused while allocation holds; retries preserve pending/alloc/credit entries, delivered flag, unique IDs 1-3, `nextOutboxId` 4. |
| Exclusion disabled (control) | both writers ack v1, one update lost - the failure shape reproduces, proving the barriers are sensitive to the lock. |
| Garbage/corrupt lockdb | refused fail-closed, bytes untouched; manual offline removal unblocks (adapted W03). |

Suites on the repaired snapshot (fresh archive, `git apply --check` per
patch): `STORE_WRITER_OK`, `STORE_WRITER_EXCLUSION_OK`,
`RECEIVE_STORE_CONTRACT_OK`, `BEND_RECEIVE_TRANSITIONS_OK`,
`RECEIVE_PROJECTION_OK`, `RECEIVE_BRIDGE_OK`, `RECEIVE_CRASH_OK`,
`RECONCILER_OK`, `RECOVERABLE_FLOW_OK` - all eight W13 suites plus the new
exclusion suite. Full sibling `npm test` scope also passes on the staged
tree (`FULL_NPM_OK`).

The W12 boundary is unchanged and is **not** called atomic: credit is
durable before adoption, a failed adoption save leaves
status/counter/deep-range/version unchanged, and retry without a new hint
adopts (`2->3->4->4` trace in `test_receive_crash.mjs`). Op 60/64 exact
negative controls (`i04-unsee-altered-*`, `i04-unsee-bypass-*`,
`i04-unsee-disabled-*`, `i04-deep-mutant-fails-original-funded-assertion`)
rerun green with actual bridge invocation asserted before reply
comparison. The single-save credit+adoption merge remains the first unmet
criterion and a separate task.

## B - BRC-155 export cohort (R009 prune, R010 deep resurrection, R012 unsee)

Clauses were selected from the pinned text (line 67 prune, line 68
deepScan, line 70 unsee) and traced per requirement to the pure transition
(`prune_state`, `deep_resurrect`, `unsee` in
`pkgs/protocols/receive_discovery.bend`), laws where applicable (unsee:
`LAWS.bend` lines 16519-16533; no prune/deep laws located), opcode
(63/64/60), JS method (`receivePrune` / `receiveDeepResurrect` /
`receiveUnsee`), C call (`bendbsv_wallet_receive_*`), and wallet effect
(retained `i04-*` controls). Derived local policy is separated in
`export-delta.json` (host-supplied fresh-scan flags and ingestion tokens;
whole-candidate discard rules; pruned-resurrection on unsee).

One shared corpus (`export-corpus.json`, 15 cases: positive, duplicate,
wrong-target/unrelated, malformed, absent-funding/failed-ingestion) with
hand-derived expected decoded fields was executed on three surfaces
against the same verified build: compiled Bend 14/14 applicable (the
malformed-bytes case has no pure-lane decode boundary), JS 15/15, C
15/15 via an independent caller whose driver encodes/decodes RCV1 itself.
One-field mutants per operation were rejected on exactly the named case
on every lane (3 ops x 3 lanes). Cohort counts (this cohort only):
reviewed 3/3 eligible; passing/tested per surface bend 3/3, js 3/3,
c 3/3, wallet 3/3 (wallet is suite-level retained-control evidence, not
corpus execution - stated in the delta).

`export-delta.json` is keyed by existing requirement ID with pin, source
lines, original inventory assessment, per-surface evidence tiers, exact
command, test IDs, outcomes, tested revisions and input hashes.
`validate_delta.py` proves uniqueness, inventory membership, pin vs file
and coverage, hashes, evidence paths and revision existence; stale
revision and stale corpus-hash copies are rejected (demonstrated inside
`export_check.py`). The formalization validator reports exactly the same
15 baseline errors after this sweep as at intake (Windows run; byte-for-
byte identical output). Under WSL it reports 281 `E:/bendbsv-wallet/...`
path-translation artifacts - a host-path artifact of running the Windows-
path validator under Linux, recorded here and not silenced.

## Results by lane (reported separately)

| Lane | Result |
|---|---|
| Installed sibling | Not applicable - sibling untouched at `0c2ba70`; nothing installed. |
| Patched snapshot (disposable) | 9/9 suites + full `npm test` PASS (`RESULT ok (offline Sweep 14 package)`). |
| Historical W13 target | Counterexample reproduced, bounded exit 1 (retained, not a pass). |
| Native (same verified build) | W11 `native_replay.py` PASS (S08/S13, C/JS final equal); W10 `demo.py` without `--skip-c` PASS including C caller and C/JS byte parity. These lanes do not exercise the new store. |
| Export corpus (same verified build) | Bend/JS/C lanes PASS with exact-case mutants (`EXPORT_OK`); delta validation PASS with stale rejection. |
| Field / live wallet | NOT RUN. |

## Patch series

Disposable snapshot: `0c2ba70` + ordered series 0001-0005 below. Clean
`git apply --check` verified for the series and for the consolidated patch
on fresh pristine archives; series-applied and consolidated-applied trees
are byte-identical for the touched files.

| Order | Patch | sha256 |
|---|---|---|
| 1 | W11 test fixtures | `edda7d9217f36ae2e96ba851898c1a41246312c54867c83091b841dad92aea90` |
| 2 | W11 receive bridge | `fdc4cab1411b508c7a31192e4d708d1071d541f8455c8fddf45d8857488ad7a1` |
| 3 | W12 receive atomicity | `286a0d21723c66cf52ad7de484ad699fe0412f26e28f54ac7f8509c85f9a37f0` |
| 4 | W13 ownership and controls | `5f9f7d5caea8385b15483d074ac9cb7ad6c2687702b5205d583c1b53ed807322` |
| 5 | W14 writer exclusion | `b57eecad75c55ecb0851a9c0dfaadfd70bbe80c0248bc29a17868d5a756af1c5` |

Consolidated patch (0001-0005 on `0c2ba70`):
`patches/wallet-sweep14-consolidated.patch` sha256
`e7fefee1f7433aad4697c51cbf988da94db86b8c4ca55dbb7280213d6496a5bf`.

Tested revisions are distinct from the report commit that contains this
directory: tested core `449c803`, tested wallet `0c2ba70`, tested build
`1824326`.

## Law-change summary

No Bend production source, law, or consumer input changed. No
`LAWS.bend` change and no `planning/LEGACY-LAW-SCOPE.md` row is required.
Work product is wallet JS host persistence, retained patches, compiled-
fixture-style conformance runners, and requirement-level evidence.

## Disposition

No BRC-155 closure is requested. The store lost-update defect is
corrected and deterministically exercised on process-death schedules;
power-loss, network-filesystem, cross-device, Node-without-sqlite,
installed-wallet and live-field validation remain open and unclaimed.
Ops 61-62/65 and the remaining BRC-155 requirements are untouched by the
export delta.

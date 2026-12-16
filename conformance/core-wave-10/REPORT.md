# Ember Sweep 10 report — receive demo first, then integrate the pending implementations

> Coordinator correction after 5ed6cb2. The original extension mutant printed a
> failure without executing receiveDecide. Its reported negative-control pass
> is withdrawn. The corrected runner changes the expected decision and checks
> both complete ID sequences and the sole failure. The original positive C/JS
> parity result stands. The examples use separate stores and do not establish
> that the sibling wallet consumes these operations. See EMBER-SWEEP-11.md.

Base at intake: `5333943` (coordinator update on `ecc3638` pre-sweep repair).
Sibling wallet `E:\bendbsv-wallet` @ `0c2ba70` — clean, untouched (no copy made this sweep).
All computational work ran in WSL through `scripts/agent_job.sh` (probe 120 s / job 600 s),
one heavy process tree at a time. **`verify.ps1` and `--verdict` were NOT run. Nothing was
pushed. No network, no live wallet, no real keys.** Live field validation: **NOT RUN**.

## First runnable wallet demonstration (T14–T17) — exact replay

Setup (repo root, Linux/WSL shell; PowerShell prefix `wsl.exe --cd /mnt/e/bendbsv -e`):

```bash
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
bash scripts/agent_job.sh doctor
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-10/demo.py
```

`demo.py` builds a **fresh** consumer package into a new temporary directory (no pre-existing
wallet data, no sibling install, no network), then runs every lane against that build with a
new disposable store per lane. To reuse artifacts instead, pass
`--esm <dir> --manifest <build.json>`: the manifest's file hashes must match before any run.

Expected transcript (abridged; every listed ID is asserted):

```
PASS fresh-build
PASS s09-01-allocate ... PASS s09-03-credit want pending=7000 ... PASS s09-06-sign-spend ok fee=500
PASS s09-06-verify-spend ... PASS s09-07-final-balance pending=4000 ... RESULT ok
PASS s09-mutant-control exit=1 ; FAIL s09-03-credit want pending=8000 got=7000
PASS s10-ext-01-allocate ... PASS s10-ext-08-withheld-save-retry-identical
PASS s10-ext-10-duplicate-skip ... PASS s10-ext-13-trailing-rejected ... RESULT ok
PASS s10-ext-14-restart-continues ... PASS s10-ext-17-unsee-removes-mark ... RESULT ok
PASS s10-ext-mutant-control exit=1 ; FAIL s10-ext-05-decide-accept
PASS c-caller-compiles ; PASS s10-c-01 ... s10-c-12 ; PASS c-js-dsv1-parity ; PASS c-js-rcv1-parity
RESULT ok
```

Observed (final run, exit 0): the full transcript above with
`final_dsv1=445356311300646973636f766572792d736f757263652d30310500000000000000650000000000000001002200…a12e30`
and `final_rcv1=524356310200000000000000020000000000000000000100000100000000000000010000` produced
identically by the JS wallet process and the independent C caller. Earlier runs of the same
entrypoint found and fixed four real defects in the new lane (DSV1 adopt misuse, duplicate
ordering, a C output-aliasing bug, an over-strict no-output assertion), which is why the
mutant controls exist: each fails on its exact intended ID, not on a general marker.

Build identity (fresh build, source revision `5333943` + working tree,
manifest sha256 `41ce288e23d3b6e80ee24d5874171def46e8e03b1948627e7bb21becb9f447cf`):

| Artifact | SHA-256 |
|---|---|
| `js/esm/wallet.mjs` | `3152eaf1c4b8353904f72ae3df63ab8d03b3fbd7141d02072b886780418ef7da` |
| `js/esm/wallet_core.mjs` | `96ca64fd91c7de581a3f5748782829007b64ecd77fc238a53fd853b6a712ff7c` |
| `js/esm/consumer_core.mjs` | `6c8d7fa8f7133fa6b371c184afed24d781fc03654387bc775b2eec2ba7d29db1` |
| `c/lib/libbendbsv.a` | `06f168153596223bee79c85831bfd17474357ade425f6ce37d906353a64bb7f8` |
| `c/libexec/bendbsv-wallet-worker` | `21977200f9cd2c65100fc4e0eb62cb3ef816dd7207a21ceca79304674ea6352b` |
| `c/libexec/bendbsv-worker` | `5ade5264062f3c92847cc9d7fbdcab70742e0fd0f767c3bc3be1a5e31c34c6c7` |

What the demo proves, per lane:

- **Receive → credit → spend (existing baseline)**: allocate index 0 → internalize a
  two-output BRC-29 payment (7000) → discover both outputs → adopt after one atomic save →
  restart from durable bytes → duplicate discover and replay internalize credit nothing
  (pending stays 7000) → spend output 0 (fee 500) → `verifyPayment` accepts the 2500 payment →
  final pending 4000.
- **New delivery lane (ops 61–62)**: decide accepts a fresh event; a failed ingestion leaves
  the state unchanged (no credit); finish with durable ingestion advances the cursor and
  records the outpoint; a duplicate outpoint ahead of the cursor is skipped; old generation
  and behind cursor are rejected with typed reasons; a trailing byte is rejected by the
  exact-end decoder. A withheld save is retried and produces the identical candidate; the
  host adopts only the persisted bytes.
- **New receipt lane (ops 63–65)**: prune retires a stale unfunded entry but keeps a stale
  funded one; mismatched flag lists leave the state unchanged; invalid flag bytes fail; deep
  resurrect only with durable ingestion; recover is refused on a non-empty state without
  force and rebuilds the full range with a matching single-word counter. All of it survives a
  process restart and an unsee/re-discover round trip.
- **C/JS parity**: the independent C caller, built against the same `libbendbsv.a` and wallet
  worker, produces the same final DSV1 and RCV1 bytes as the JS wallet process.

The demo is an **offline wallet process on a disposable mock store** (single-write JSON
store with temp-file+rename; CAS/fsync are host obligations), not a shipped wallet feature and
not live network evidence. A proposed field trial is at the end of this report.

## Capability status (five levels kept separate)

| Capability | Proposed | Implemented in Bend | Compiled+exercised | Public C/JS | Used by a wallet |
|---|---|---|---|---|---|
| receive decide/finish (61–62) | W9 N23 | yes | JS 8 IDs + C 5 IDs | `wallet.mjs`, `bendbsv_wallet_receive_decide/finish` | offline demo |
| receive prune/deep/recover (63–65) | W9 N22 | yes | JS 7 IDs + C 3 IDs | `wallet.mjs`, `bendbsv_wallet_receive_{prune,deep_resurrect,recover}` | offline demo |
| prune staleness / gap scan | W9 N22 | yes (`is_stale`, `gap_scan`) | library only (module check) | library.bend wrappers | no |
| BEEF count gates + Atomic subject domain | W9 N30 | yes | F core/cli/retained | v2 library surface unchanged | consumer lanes |
| txid-only roundtrip helper | W9 N31 | yes (helper) | F core | internal | no (law text unlanded) |
| BRC-38 §6 selection / §10 import plan | W9 N17/N20 | yes (pure) | module check + S16 (existing rows) | library wrappers not added | no |
| CHIRP decision entry | W9 N27 | yes | module check + B structural | patch 67 prepared | no |
| HTTP402 staged decisions | W9 N34-36 | yes (stages) | module check | patch 31 prepared | no |
| PeerPay/DID/CHIRP/BRC-38 consumer ops | W9 | no (patch text) | no | no | no |

## Evidence executed this sweep

All commands via `bash scripts/agent_job.sh job`, defaults of `run_bounded.py` /
`proof_groups.py` / `conformance.py`, no timeout/memory/swap overrides.

| Lane | Command (abridged) | Result |
|---|---|---|
| T01 guards | doctor; test_agent_deadline; bounded control; deliberate exit 3 | PASS; exit 3 propagated |
| T01 baseline replay | S09 example on cached W9 build, normal + mutant | RESULT ok; mutant exit 1 on `s09-03-credit` |
| T02 registry | `check_opcode_registry.py --self-test` | PASS; duplicate/dispatch/reserved injections detected |
| T14–T17 demo | `conformance/core-wave-10/demo.py` | RESULT ok (see above) |
| F core | `conformance/core-wave-6/F/check_f.py --stage core` | 50/50, `RESULT ok`, execution receipt |
| F cli | `--stage cli` | 19/19, `RESULT ok` |
| F retained | `--stage retained` | 63/63, `RESULT ok` |
| S16 (BRC-38) | prepare `s16_runner.bend`; `driver.mjs <artifact> s16_fixtures.jsonl` | 59/59, `RESULT ok` |
| interface100 | prepare `pkgs/wallet/interface100.bend`; `interface100_driver.mjs <artifact> fixtures.jsonl` | `RESULT ok` |
| actions100 | `conformance.py --fixtures …/actions100/fixtures.jsonl --runner actions100_runner.bend` | 36/36, exit 0 |
| receive-discovery contract | `conformance.py --fixtures …/receive-discovery/contract_fixtures.jsonl --runner receive_discovery_contract_runner.bend` | 15/15, exit 0 |
| spend-policy contract | `conformance.py --fixtures …/spend-policy/contract_fixtures.jsonl --runner spend_policy_contract_runner.bend` | 37/37, exit 0 |
| E track (BUMP) | `check_core_wave6.py --track E` | exit 0; structural validation 121 rows E01/E02/E03/E04/E06 |
| B track (PeerPay/CHIRP) | `check_core_wave6.py --track B` | `RESULT ok`; pins match, 77 oracle fixtures frozen (structural only, no Bend execution) |
| Module checks | `bend <module> --check-only` for every changed module + `library.bend` | ALL PROOFS CHECK |

## Law-change summary (ledger: `planning/LEGACY-LAW-SCOPE.md`)

No law was added, corrected, strengthened, retired or moved this sweep. Proposed law text
(`conformance/core-wave-10/wire/PROPOSED_LAWS_APPEND.bend` and `PROPOSED_PROOFS_APPEND.bend`,
derived from W9 N30–N33) is **text only, not landed**; the obligations remain open on
`bsv-av1e.33`/`.34`. No ledger row was required and no `ALLOW_LAW_UPGRADE` was used.

## Failures, differences and resource notes (exact)

- No job ended 123 (swap/RSS), 124 (timebox), 125 (descendant leak) or 127 (launch).
- Peak RSS observed: ~5.4 GiB for the wallet bridge C emission and ~3.1 GiB for JS emission;
  all within the default per-slot guard, zero swap.
- Three delegated workers stopped on the provider's free-usage limit mid-task (BRC-38,
  spend, recovery/HTTP402). Their in-tree edits were preserved, repaired to compile by the
  coordinator, and registered as PARTIAL; no work was silently dropped.
- S16, interface100, actions100, receive-discovery, spend-policy, F core/cli/retained and
  tracks B/E all pass; no new failing ID was observed in those lanes.
- Not executed: G/H compiled lanes, BRC-38 fields/export drivers, HD recovery lane,
  the new T07–T13 distinguishing fixtures, OP_HTTP402/66/67/68 bridge application, new law
  proofs, E07/E08 installation.

## Beads decision (T32)

`bd show` re-read all eight parents. One Sweep 10 note was appended to each of
`bsv-av1e.33`, `.34`, `.35`, `.37`, `bsv-h1wa.10`, `bsv-j64p.265`, `.266`, `.268`.
**Closures = 0/8**: every bead still has a named unmet acceptance item (see the register).
No duplicate general note, no invented approval.

## Precise remaining obligations (one next command each)

1. **BRC-38 differences (T11–T13, bsv-j64p.266)**: write the adjudication table, then
   `bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-8/S16/s16_runner.bend` and rerun the fields/export drivers.
2. **BRC-38 selection/import execution (T21–T22)**: add lane fixtures and run them through
   the prepared `brc38_runner.bend` artifact.
3. **Spend distinguishing cases (T07–T10, bsv-j64p.265)**: apply the W9 reserve/sign cases,
   then `bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --fixtures conformance/fixtures/spend-policy/contract_fixtures.jsonl --runner conformance/spend_policy_contract_runner.bend`.
4. **Wire E07/E08 + laws (T28–T29, bsv-av1e.33)**: install the lane rows in the E checker,
   land the proposed laws with ledger rows, then
   `bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6e_`.
5. **Recovery lane (T24–T25, bsv-av1e.37)**: apply `conformance/core-wave-10/recovery/RUNNER_PATCH.md`, then
   `bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/hd_runtime_runner.bend`.
6. **HTTP402 bridge (T26–T27, bsv-h1wa.10)**: apply `conformance/core-wave-10/http402/BRIDGE_PATCH_31.md`, rebuild, run H01–H06.
7. **PeerPay/DID bridge (T18–T20, bsv-j64p.268)**: apply `conformance/core-wave-10/peerpay/BRIDGE_PATCH_66-67.md`, rebuild, run the B lane with Bend execution.
8. **Wallet Document op 68 (T23)**: apply the W9 `OP_WALLET_DOCUMENT` hunks renumbered to 68.
9. **User gate**: `pwsh -NoProfile -File scripts/verify.ps1` (not run by agents).

## Proposed field trial (separate from this sweep; requires the user)

- Prerequisites: a funded test wallet on a disposable machine, a read-only node endpoint,
  explicit written authorization, and the offline demo passing on the same binary.
- Step 1 (read-only): observe one address's history without sending.
- Step 2: receive one small payment and confirm the recorded balance against an independent
  explorer.
- Step 3: spend to a change address you control and verify the returned transaction.
- Stop criteria: any balance mismatch, any unsee that changes a balance, any save that is
  adopted without a durable write, or any unexpected network call.
- Expected evidence: the same PASS transcript plus the transaction IDs, independently
  confirmed. Agents must not run this.

## Wallet developer table

| Surface | Guaranteed behavior | Required host inputs | Unsupported / explicit boundary |
|---|---|---|---|
| JS `wallet.mjs` receive | allocate/discover/adopt/unsee (RCV1) + decide/finish (DSV1/EVT1) + prune/deep-resurrect/recover | one-write atomic store, CAS, durable ingestion verdict, index metadata, scanner/internalize ports | no scanner/network; no delivery adopt op (host adopts persisted bytes); recovery counter single-word |
| C `bendbsv.h` receive | same oneshot + session entrypoints | same as JS | same as JS |
| `library.bend` BRC-155 | counter/allocate/can_discover/discover/unsee/adopt/decide/finish/commit + prune/deep-range/deep-resurrect/recover-full + is-stale/gap-scan | host facts only | no persistence, scanning, clock |
| HTTP402 / PeerPay / BRC-38 document consumer ops | patch text prepared, not shipped | — | not available through C/JS yet |

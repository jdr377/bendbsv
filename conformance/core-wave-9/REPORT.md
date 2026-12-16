# Ember Sweep 9 report — wallet data portability, spend authorization, transaction integrity

Base at intake: `f59d23d` (plan commit on the documented `313a37e` baseline).
Gate-tested revision: `7131e9e` (clean). Final evidence commit: `3f0cf6a`, then this
report-only commit. Sibling wallet `E:\bendbsv-wallet` @ `0c2ba70` untouched/clean.
All computational work ran in WSL under `scripts/agent_job.sh` (probe 120 s / job 600 s),
one heavy process tree at a time. **`verify.ps1` and `--verdict` were NOT run. Nothing was
pushed.** Workers: 8 delegated packages (spend, consumer, wire/BUMP, BRC-38 fields,
BRC-38 export/import, recovery, PeerPay/DID, HTTP-402); the coordinator owned shared
files, the heavy queue, staging, commits and Beads.

## Final integrated gate (exact)

On clean `7131e9e`:

- `python3 -B conformance/check_core_wave6.py --self-test` → exit 0, 49 controls, `RESULT ok`.
- Tracks A–H, one command per letter → every track exit 0 (A, B, C, D, E, F, G, H).
  Scopes as printed and recorded: A compiled spend/iface/caller lanes with altered
  controls; B structural validation only; C structural + compiled Bend without consumer
  parity (`--no-cjs`); D compiled Bend only (`--lane bend`); E structural validation of
  E01–E04/E06; F altered-expectation self-test only; G compiled node-driver lanes +
  self-test, no consumer parity; H per-package Node execution with an altered control.
- `python3 -B conformance/check_core_wave6.py --aggregate-only` → `RESULT ok`.
- `python3 -B conformance/check_core_wave3.py --execution-only` → `RESULT ok`:
  1,693 scenarios / 1,572 distinct inputs, `GREEN=143`, exactly one non-green card
  `W3-J03 (SPEC_CONFLICT)` preserved, no execution failures.
- `python3 -B scripts/audit_library_graph.py` → OK (library closure 100 modules, CLI 51).
- `python3 -B scripts/check_capability_evidence.py` → `EVIDENCE CHECK OK` (231 bound
  capabilities, 1,694 refs: 999 fixtures, 695 laws, 0 kernel refs); `--self-test` → OK.

Retained suites re-run: S16 controls 59/59; actions100 36/36; spend-policy contract
37/37; receive-discovery contract 15/15; outpoint-metadata contract 56/56; interface100
407/407 (392 tracked + 15 N21 rows). BRC-38 field oracle 215/222; BRC-38 export rows
32/36. All differences are listed below and are interpretation/scope differences, not
crashes.

## N38 consumer build and sibling isolation

- Fresh build on clean integrated source `42dd584`:
  manifest `41ce288e23d3b6e80ee24d5874171def46e8e03b1948627e7bb21becb9f447cf`,
  `source_status []`, `wallet.mjs` `cf3ebd5a7265bc5565647975644b3f56e6983295b832c7aa4bb26e74a3963049`,
  `consumer.mjs` `b4dcdcd127848937f810ba79c557bb5d84e37b9f938abf07f7186070f96cab31`,
  `consumer_core.mjs` `cd504ca0e6cd056f83abde98d18bd572849aca94c9c0f7a4c0bf5c036ee27660`,
  `libbendbsv.a` `85c0c659f57084481e0b5b7ca6dc044d9dfc9cb3303184be7d13dc94502c9914`.
  Commits after `42dd584` touch only conformance checkers/fixtures and evidence.
- Callers against that build: S08 JS normal `RESULT ok` (+ premature/balance mutants fail on
  ID), S09 `RESULT ok`, S12 JS `RESULT ok`, S13 JS `RESULT ok` (+ identity mutant fails on
  `s13-04`), S08 C `RESULT ok`, S12 C `RESULT ok`, S13 C `RESULT ok`.
- Isolated sibling copy @`0c2ba70` + offline local install of the fresh JS:
  resolved path/hash verified **before** tests (`wallet.mjs cf3ebd5a…`), `test_address_bend`
  exit 0, `run_all` → `WALLET_KIT_JS_OK … brc100_history_restart=ok brc46_relinquish=ok
  recipes=3/3 arc_http=ok negative_controls=ok`. The real sibling checkout was not modified.

## Requirement-level changes landed this sweep

- **BRC-38 typed rows (N08–N16):** new schema-driven typed layer in
  `pkgs/protocols/brc38_document.bend`: 167 pinned fields across document, sourceStorage,
  user and all 13 tables, each mapped once to a kind and presence class; strict RFC 4648
  base64 for the eight §5.2 binary fields; §5.3 history/notify/error shapes and syncMap
  object gate; all seven §9 minimum FK edges; `validated_canonical_document`.
- **BRC-38 defects fixed:** `provenTxs` was absent from primary-key dispatch (every valid
  provenTx row rejected `MissingKey`); the export sort dropped the final table
  (`syncStates`); base64 pad-bit and quantum-position tracking were wrong (`==` rejected,
  ASCII instead of decoded values).
- **BRC-38 BRC-39 boundary (N37):** `open_brc38_and_validate` = parse header → open under
  supplied Argon2id key → typed BRC-38 validation; authenticated-but-invalid contents
  cannot reach a commit point.
- **BRC-100 actions (N04):** `createAction` now refuses when the reserved outpoint list is
  not the draft transaction's input list (final stage, so existing duplicate/conflict error
  precedence is preserved).
- **BRC-155 library exposure (N22):** flat prune/deep-scan/deep-resurrect/recover-full
  wrappers.
- **BRC-38 library exposure (N29):** validate/canonical/validated-canonical/open-validate.
- **Checker repairs (N39):** track A control verdicts can no longer impersonate the lane
  verdict; track H per-package receipts are bound to their lane run.

## Law dispositions (ledger: `planning/LEGACY-LAW-SCOPE.md`)

No law was added, corrected, strengthened, retired or moved. Proposed but **unlanded**
laws (S14 OPEN-A duplicates/order, decimal exactness, E05 folds, `txidonly_roundtrip_iff`)
are text-only in `conformance/core-wave-9/wire/PROPOSED_LAWS.bend` /
`PROPOSED_PROOFS.bend`; the obligations stay open on `bsv-av1e.33`/`.34`. No ledger row was
required and no `ALLOW_LAW_UPGRADE` was used.

## Evidence tiers (claimed only at the recorded level)

| Kind | This sweep |
|---|---|
| Contract | BRC-38 row/field schema, presence classes, §5.2/§5.3 rules, §9 edges; BRC-39 header/open ordering; BRC-100/181/213 paths traced; BRC-155/140/157 states mapped |
| Vectors | Interface100 407/407; S16 59/59; outpoint-metadata 56/56; actions100 36/36; spend-policy 37/37; receive-discovery 15/15; BRC-38 field 215/222; export 32/36; N37 4/4 |
| General proof | None added; existing law corpus unchanged |
| Kernel | Not run; no kernel claim |

## Wallet developer table

| Surface | Guaranteed behavior | Required host inputs | Unsupported / explicit boundary |
|---|---|---|---|
| `library.bend` BRC-38 | `brc38_validate_document`, `brc38_canonical_document`, `brc38_validated_canonical_document` (typed validate + §8 sort), `brc38_open_and_validate` | NFC-normalized password and Argon2id-derived key for the open path; entropy/storage are host duties | No Argon2id, NFC, sealer or header serializer in Bend; deep syncMap shape and §10 ID remapping not implemented |
| `library.bend` BRC-155 | `receive_discovery_prune`, `_deep_scan_range`, `_deep_resurrect`, `_recover_full` plus existing counter/allocate/discover/adopt | Durable atomic receipt store, scan/internalize ports, clock, funding facts, ingestion verdict | No scanner/network; `recover_full` counter is limited to 32 bits in the implementation |
| JS consumer (`wallet.mjs`/`consumer.mjs`) | Receive allocate/discover/adopt/unsee (RCV1), recovery split/reconstruct/entropy/mnemonic/seed, HD derive, BRC-29 internalize, BRC-100 action lifecycle | Atomic one-write/CAS persistence, entropy, clock, SPV chain view/anchors, proof monitor | No BRC-38 document op, no prune/deepScan/recover op, no 402 op, no PeerPay/DID/BRC-232 op |
| C consumer (`bendbsv.h`) | Same receive/recovery/action oneshot + session entrypoints; internalize spec is exact UTF-8 prefix/suffix text | Same as JS plus worker process paths | Same unsupported set; C callers must normalize passwords themselves |
| HTTP-402 | Pure preflight/verified stage model and vectors prepared | Deterministic clock, chain evidence, custody/settlement store | No production 402 consumer operation; settlement is host-side |

## Failures, differences and resource notes (exact)

- No Bend job ended 123 (swap/RSS), 124 (timeboxed), 125 (descendant leak) or 127 (launch).
- One host resource event: a worker's raw Python child materialized a >2^32-entry list
  (~16 GB RSS). It ran outside the Bend/agent_job harness, so the fuel and `run_bounded`
  failsafes did not apply; the coordinator killed it (PID 29296) and the worker kept the
  bounded symbolic form. Nothing of it remains running.
- BRC-38 field rows 215/222. The 7 differences: six expect `MissingKey` for absent
  history/notify/syncMap while production accepts absence per §5.4 (shape still enforced
  when present); one expects `WrongType` for `user.userId` as a string while the earlier
  `br38_user_of` stage returns `BadDocument`.
- BRC-38 export rows 32/36. The 4 differences: `validated_canonical` is typed-validate +
  sort, not full import-order validation; two rows expect required `userId` on
  transactions/outputs (production follows the if-present reading); one expects
  `certificateFields.userId` equality (local policy, not in §9's minimum list).
- The F track receipt is self-test-only; an executable F suite receipt is still outstanding.

## Beads decision (0 closed, 8 noted)

`bd show` re-read all eight parent beads. One new Sweep9 note was appended to each of
`bsv-av1e.33`, `.34`, `.35`, `.37`, `bsv-h1wa.10`, `bsv-j64p.265`, `.266`, `.268`
(verified via `bd show`; no duplicate). **Closures = 0/8**: every bead still has a named
unmet acceptance item (see the register). Statuses were not changed. Unrelated epics and
the historical audit were left intact.

## Precise remaining obligations (one next command each)

1. **N04 reserve half** (bsv-j64p.265): design the single-pass hash+parse or canonical-commitment change described in `conformance/core-wave-9/spend/N02-N07-FINDINGS.md`, then `bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --fixtures conformance/fixtures/spend-policy/contract_fixtures.jsonl --runner conformance/spend_policy_contract_runner.bend`.
2. **BRC-214 profile refusal** (bsv-j64p.265): `bash scripts/agent_job.sh job -- bend pkgs/wallet/interface100.bend --check-only` after wiring the profile-aware refusal.
3. **BRC-38 §6 selection** (bsv-j64p.266): apply the N17 patch from `conformance/core-wave-9/brc38/export/FINDINGS.md`, then `bash scripts/agent_job.sh job -- bend pkgs/protocols/brc38_document.bend --check-only`.
4. **BRC-38 §10 import plan** (bsv-j64p.266): apply the N20 patch, then `bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-9/brc38/brc38_runner.bend`.
5. **BRC-38 consumer ops** (bsv-j64p.266): apply `conformance/core-wave-9/peerpay/proposed-consumer-patch.md` equivalents for `OP_WALLET_DOCUMENT`, then `bash scripts/agent_job.sh job -- python3 adapters/consumer/build.py --out .scratch/consumer-next`.
6. **Wire N30/N31** (bsv-av1e.34): apply the count-fits/subject-domain patch, add the `txidonly_roundtrip_iff` helper+law, then `bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/F/check_f.py --stage core`.
7. **BUMP N32/N33** (bsv-av1e.33): land the OPEN-A laws and the reflexivity/list-equality lemmas, add E07 to the checker items, then `bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6e_`.
8. **Recovery execution** (bsv-av1e.37): turn `conformance/core-wave-9/recovery/n24_vectors.jsonl` into an OP_HD contract lane, then `bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/hd_runtime_runner.bend`.
9. **PeerPay/DID consumer ops** (bsv-j64p.268): apply ops 61–63 from `conformance/core-wave-9/peerpay/proposed-consumer-patch.md`, then `bash scripts/agent_job.sh job -- python3 adapters/consumer/build.py --out .scratch/consumer-next`.
10. **HTTP-402** (bsv-h1wa.10): apply the stage functions and `OP_HTTP402` patch from `conformance/core-wave-9/http402/FINDINGS.md`, then `bash scripts/agent_job.sh job -- bend pkgs/protocols/http402.bend --check-only`.
11. **BRC-39 dependency decision** (bsv-j64p.266): choose an Argon2id/NFC port strategy (audit a real dependency vs host-only), then `bash scripts/agent_job.sh job -- python3 -B scripts/check_capability_evidence.py`.
12. **User gate**: `pwsh -NoProfile -File scripts/verify.ps1` (not run by agents).

Clean status: final tree clean at the report commit; `.scratch/` holds receipts, logs and the isolated build/sibling copies (ignored). Kernel (`--verdict`): not run, no kernel claim.

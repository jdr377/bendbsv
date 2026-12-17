# Sweep 15 shared contract (lead-frozen before worker coding)

Intake (lead, 2026-12-17): core HEAD `c41f4c8c11f8a56f07a348d22db57e037be9742e`
(descendant of `ae16363`, clean tree); sibling wallet
`E:\bendbsv-wallet` HEAD `0c2ba702319e7bc243fb93a7f182d04ce8af745b` (clean,
NEVER edit it). Pin: `ReferenceRepos/BRCs/wallet/0155.md` sha256
`ca71bc3be138800f47c85d82eb988783c5d634def41366aefeea584542fed4fc` equals
`planning/brc-coverage.json` (verified by lead). First root commit of core:
`e199657f336b814cb2d97d7e57b82003b0da6bce`. Verified build:
`.scratch/wallet11/run.WjEcuSc6/build` + `build.json`/`manifest.json`
(build revision `1824326cef3686a911e21376dddf5515ebee06b8` per W14).
W14 ordered series = core-wave-13 patches 0001-0004 + core-wave-14 patch 0005;
staging logic = `conformance/core-wave-14/replay.py:stage()`.

## JSONL execution record (one file per lane: `receipts.jsonl`)

One JSON object per executed case:
`{"lane":"A|B|C","case":"<id>","requirement":"<id>","surface":"wallet|bend|js|c|validator|host","expected":<any>,"actual":<any>,"exit":<int>,"command":"<exact command>","tested_revision":{"core":"<sha>","wallet":"<sha>","build":"<sha>"},"input_hashes":{"<path>":"<sha256>"}}`
Timeouts are recorded `exit:"timeout"` and are NEVER a negative control.
Mutant controls record the exact failing case ID in `actual`.

## Stable case IDs

- A (requirement BRC-0155-R017 atomicity, R005 internalize idempotence):
  `w15-a-trace`, `w15-a-second-address-failure`, `w15-a-rejected-final-save`,
  `w15-a-gated-reader`, `w15-a-exit-before-publication`,
  `w15-a-restart-no-hint`, `w15-a-duplicate-delivery`,
  `w15-a-concurrent-allocation`, `w15-a-premature-publication-mutant`,
  `w15-a-redelivery-original-hint`, `w15-a-w14-exclusion-retained`,
  `w15-a-killed-owner-retained`.
- B (BRC-0155-R007 allocation op59, BRC-0155-R013 recovery op65):
  `w15-b-alloc-empty`, `w15-b-alloc-existing`, `w15-b-alloc-repeated`,
  `w15-b-alloc-metadata`, `w15-b-alloc-invalid`, `w15-b-recover-zero`,
  `w15-b-recover-nonzero-unfunded`, `w15-b-recover-nonzero-funded`,
  `w15-b-recover-refuses-nonempty`, `w15-b-recover-forced`,
  `w15-b-recover-invalid`, each executed per applicable lane
  (`-bend`, `-js`, `-c` suffixes) or explicitly marked absent.
- C (evidence integrity clauses C01-C12, validating W14 delta entries
  BRC-0155-R009/R010/R012): `w15-c-build-zeroes`, `w15-c-invented-case`,
  `w15-c-core-first-root`, `w15-c-dirty-source`, `w15-c-missing-case`,
  `w15-c-wrong-requirement`, `w15-c-cross-lane-swap`,
  `w15-c-duplicate-receipt`, `w15-c-stale-patch`, `w15-c-expected-actual-mismatch`,
  `w15-c-failed-subprocess`, `w15-c-inflated-counts`, `w15-c-baseline-ok`,
  `w15-c-w14-migration`.

## Rules for all workers

- Run in WSL from `/mnt/e/bendbsv`; probe first (120s):
  `bash scripts/agent_job.sh probe -- bash -c 'command -v node && node -v && command -v cc && bend guide && bend base'`
  and report one relevant Bend rule before implementation.
- Heavy jobs (600s fence, no limit overrides):
  `bash scripts/agent_job.sh job -- flock -x .scratch/w15-heavy.lock python3 -B scripts/run_bounded.py --label w15-<lane> -- <cmd>`
  (flock serializes the one-heavy-process rule across lanes).
- No verify.ps1, no --verdict, no push, no network/live wallets/real keys,
  no installs. Never edit `E:\bendbsv-wallet`. Disposable archives only.
- Workers write ONLY under `conformance/core-wave-15/<lane>/`. No git index,
  Beads, past waves, global inventory, or shared law files. Lead integrates.
- Each worker delivers: command(s), positive run, exact negative control,
  and a first unmet criterion (in `REPORT.md` in its lane dir).

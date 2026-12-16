# Ember Sweep 9 register (coordinator, resumable)

Base at sweep start: `f59d23d561544efae0c0612192ebc7d020d66775` ("Plan Sweep 9…", parent of
baseline `313a37e`). Sibling wallet `E:\bendbsv-wallet` @ `0c2ba70` (untouched, clean).
Plan: `planning/brc-reviews/EMBER-SWEEP-9.md` (N01–N40).

Rules for this register: one row per ID; statuses QUEUED / ACTIVE / BLOCKED / TIMEBOXED /
PARTIAL / VERIFIED / ALREADY_VERIFIED. Every claim points at a command with an exit code and
a tested source commit. Heavy work runs only through `bash scripts/agent_job.sh`
(probe ≤120 s for cheap diagnostics, job 600 s from first attempt for Bend/proofs/fixtures/
builds/validators), one heavy process tree at a time. No `verify.ps1`, no `--verdict`, no push,
no live wallet/network, `bendbsv-wallet` untouched. Resource flags are never overridden.

Legend: `SHA` = tested source commit for that row (the commit the check ran against; for rows
whose evidence is in this register commit, the parent SHA is named in the evidence text).

| ID | Owner | Bead | Pin / requirement | Status | Paths | Evidence (command / exit) | Tested SHA | First missing check |
|---|---|---|---|---|---|---|---|---|
| N01 | coordinator | — | baseline: doctor, deadline controls, capability validator, S16 stability + read-only `--check` | DONE | `conformance/core-wave-8/S16/s16_gen_fixtures.py` | doctor PASS; `test_agent_deadline.py` exit0; `check_capability_evidence.py` exit0 (231 caps/1694 refs); `s16_gen_fixtures.py --check` exit0 (59 rows, 75169 B, sha256 766f6558…); one-byte copy exit1 + unknown flag exit1 + both inputs byte-unchanged; S16 driver 59/59 `RESULT ok` | f59d23d | none |
| N02 | worker-a | bsv-j64p.265 | BRC-116-R038 (protected methods / approval provider) | QUEUED | `pkgs/wallet/interface100.bend`, `pkgs/protocols/spend_policy.bend` | — | — | trace missing/rejecting/throwing/malformed provider vs explicit approval |
| N03 | worker-a | bsv-j64p.265 | BRC-181-R019 (fee ceiling) | QUEUED | spend policy + consumer | — | — | fee boundary matrix + caller-report mutation |
| N04 | worker-a | bsv-j64p.265 | A03 input substitution at reservation/sign | QUEUED | spend policy / tx parser | — | — | draft-derived outpoints, substituted txid/index, reservation release |
| N05 | worker-a | bsv-j64p.265 | BRC-181 present-destination cap selection | QUEUED | spend policy | — | — | two recipients unequal caps + absent stricter recipient |
| N06 | worker-a | bsv-j64p.265 | BRC-213-R018/R055, BRC-214-R014/R018 | QUEUED | interface100 / namespace guards | — | — | every engine route: getPublicKey/sign/encrypt/HMAC/linkage |
| N07 | worker-a | bsv-j64p.265 | replay/expiry at public boundary | QUEUED | spend policy + durable state | — | — | approve→reserve→restart→sign→replay + revoked/frozen/expired |
| N08 | coordinator | bsv-j64p.266 | BRC-0038-R005..R019 (§2–7 field inventory) | QUEUED | `pkgs/protocols/brc38_document.bend` | — | — | inventory consistency test (dropped field / duplicate mapping) |
| N09 | worker-b | bsv-j64p.266 | BRC-0038-R003,R005,R006,R007,R010 (§5.1/5.4, §3–4) | QUEUED | brc38_document + S16 fixtures | — | — | omitted vs null/false/0/"", calendar/time precision mutations |
| N10 | worker-b | bsv-j64p.266 | BRC-0038-R008 (§5.2 binary) | QUEUED | brc38_document + fixtures | — | — | base64 residue/whitespace/padding/alphabet/placement |
| N11 | worker-b | bsv-j64p.266 | BRC-0038-R003,R009 (§5.3 structured) | QUEUED | brc38_document + fixtures | — | — | history/notify/syncMap malformed text, escapes, non-ASCII |
| N12 | worker-b | bsv-j64p.266 | BRC-0038-R015 (§7.1–3) | QUEUED | brc38_document + fixtures | — | — | user singleton, proof refs, request status/txid equality |
| N13 | worker-b | bsv-j64p.266 | BRC-0038-R016 (§7.4–7) | QUEUED | brc38_document + fixtures | — | — | basket/commission/output linkage, exact satoshis |
| N14 | worker-b | bsv-j64p.266 | BRC-0038-R017 (§7.8–11) | QUEUED | brc38_document + fixtures | — | — | same numeric ID across tables, dup composite, dangling map |
| N15 | worker-b | bsv-j64p.266 | BRC-0038-R018,R019 (§7.12–14) | QUEUED | brc38_document + fixtures | — | — | composite field identity, missing parent, inactive sync |
| N16 | coordinator | bsv-j64p.266 | BRC-0038-R002 (integration) | QUEUED | brc38_document + library/consumer | — | — | full+minimal document, byte idempotence, S16 controls kept |
| N17 | worker-c | bsv-j64p.266 | BRC-0038-R011,R012,R014 (§6.1–3,6.5) | QUEUED | brc38_document | — | — | two owners, cross-linked maps, singleton omission |
| N18 | worker-c | bsv-j64p.266 | BRC-0038-R013 (§6.4) | QUEUED | brc38_document | — | — | request-only/shared/unrelated/missing proof closure |
| N19 | worker-c | bsv-j64p.266 | BRC-0038-R020,R021 (§8–9) | QUEUED | brc38_document + fixtures | — | — | table sort tuples, dup final element, per-edge deletion |
| N20 | worker-c | bsv-j64p.266 | BRC-0038-R022,R023 (§10) | QUEUED | brc38_document + host model | — | — | export→validate→plan→atomic apply→export, late failures |
| N21 | worker-d | bsv-av1e.35 | BRC-29 (pin 8339e106…) | QUEUED | interface100 + consumer | — | — | arbitrary UTF-8 prefix/suffix, independent derivation bytes |
| N22 | worker-d | bsv-av1e.35 | BRC-155 (pin ca71bc3b…) | QUEUED | discovery + consumer | — | — | prune/deepScan/recover decisions, ops 57–60 preserved |
| N23 | worker-d | bsv-av1e.35 | delivery decide/finish semantics | QUEUED | consumer C/JS | — | — | failed ingestion→retry→commit, stale writer, reorg |
| N24 | worker-e | bsv-av1e.37 | BRC-140 (pin bc0140ee…) | QUEUED | threshold shares + OP_HD | — | — | dealer bounds/exhaustion/malformed/surplus/cross-split |
| N25 | worker-e | bsv-av1e.37 | BRC-157 (pin 72a519f7…) | QUEUED | recovery + consumer | — | — | 15/18/21-word split→quorum→sentence→identity |
| N26 | worker-f | bsv-j64p.268 | BRC-98/99/111/112/73 | QUEUED | PeerPay/DID/grant/CHIRP parsers | — | — | compressed-key/on-curve at real decode entrypoints |
| N27 | worker-f | bsv-j64p.268 | BRC-117/232/56 | QUEUED | parsers | — | — | 19/20/21-byte destinations, MIME length, HMAC encoding |
| N28 | worker-f | bsv-j64p.268 | PeerPay/DID consumer exposure | QUEUED | `adapters/consumer/*` | — | — | C+JS equivalent parses, typed errors, no usable result |
| N29 | worker-f | bsv-j64p.266 | BRC-38 consumer boundary | QUEUED | library + consumer | — | — | C/JS roundtrip canonical bytes, typed failures |
| N30 | worker-g | bsv-av1e.34 | BRC-62/95/96 V1/V2/Atomic serializers | QUEUED | `pkgs/transactions/*` | — | — | 31/32/33-byte IDs, BUMP index, typed records, trailing bytes |
| N31 | worker-g | bsv-av1e.34 | wire inverse components | QUEUED | LAWS/PROOF + F fixtures | — | — | txidonly_roundtrip_iff with well-formed domain |
| N32 | worker-g | bsv-av1e.33 | BRC-74 dup/order rejection proofs | QUEUED | LAWS/PROOF + E fixtures | — | — | OPEN-A quantified invalid class, non-vacuous witnesses |
| N33 | worker-g | bsv-av1e.33 | decimal exactness + E05 merge/fold | QUEUED | LAWS/PROOF | — | — | reflexivity/list-equality/hash congruence lemmas |
| N34 | worker-h | bsv-h1wa.10 | BRC-121/166 (pins da3ef884…/3f575c28…) | QUEUED | http402 library + docs | — | — | raw vs encoded time, sender/server mismatch, H01–06 Node |
| N35 | worker-h | bsv-h1wa.10 | 402 pure decisions | QUEUED | http402 | — | — | under/overpay, wrong destination, stale, swapped, replay |
| N36 | worker-h | bsv-h1wa.10 | 402 consumer export | QUEUED | consumer C/JS | — | — | retry/merge/failed save; no paid before settlement |
| N37 | coordinator | bsv-j64p.266 | BRC-39 (pin 2461f304…) readiness (§14, counting KDF, typed BRC-38) | QUEUED | `pkgs/protocols/outpoint_metadata.bend` + S16 | — | — | one-field header mutations avoid expensive work; no sealer claim |
| N38 | coordinator | all 8 | consumer rebuild + isolated sibling install | QUEUED | `adapters/consumer`, `.scratch` | — | — | hash resolved package before tests; run S08/S09/S12/S13 + test_address_bend + run_all |
| N39 | coordinator | all 8 | receipts: graph, capability, wave6 A–H, aggregate, wave3 execution-only | QUEUED | `conformance/check_core_wave6.py`, wave3 | — | — | one track letter per job on one clean revision |
| N40 | coordinator | all 8 | Bead reconciliation + REPORT.md + register | QUEUED | `conformance/core-wave-9/*` | — | — | bd show each bead; close only fully met scopes |

## Pins verified in this sweep

(Filled per slice as workers report path + SHA-256 against `planning/brc-coverage.json`.)

## Law changes

(Every law change needs a row in `planning/LEGACY-LAW-SCOPE.md`; none yet.)

## Deadline / resource events

- N01: none (all probes/jobs under the fence).
- Worker-d left a Python child materializing a >2^32-entry list (~16 GB RSS, host swapping) outside the Bend harness; the coordinator killed it (PID 29296) and the worker kept the bounded symbolic form. No Bend computation was involved, so the fuel/`run_bounded` failsafes did not apply.

## Progress log

- 2026-12-16 N01: baseline doctor/deadline/evidence/S16 PASS; `s16_gen_fixtures.py --check` added with strict flags and a one-byte mismatch control; committed `e962528`.
- 2026-12-16 N08/N09-N15/N16 slice: typed BRC-38 row layer landed in `pkgs/protocols/brc38_document.bend` (per-table field specs with kind + presence classes, strict RFC 4648 base64, SS5.3 history/notify/syncMap/error shapes, required-field pass, integrated at pipeline5) plus `validated_canonical_document`; `bend --check-only` PASS, S16 driver 59/59 `RESULT ok`; Wave 9 runner `conformance/core-wave-9/brc38/brc38_runner.bend` check PASS. Fixtures/inventory delegated to worker-b.
- Worker-a (N02-N07), worker-d (N21-N23), worker-g (N30-N33) reports received; worker-b (N08-N15), worker-c (N17-N20), worker-e (N24-N25), worker-f (N26-N29), worker-h (N34-N36) in flight. Their files are uncommitted until reviewed.
- 2026-12-16 N37: published BRC-39 Vector 1 (987 B, sha256 90e7c4cb…) opens under the supplied key and validates as typed BRC-38; authenticated invalid header/empty payload rejected; wrong key fails authentication. `conformance/core-wave-9/brc38/brc39/n37_fixtures.jsonl` 4/4 PASS. Committed `11c2899`. Argon2id/NFC/sealer dependency decision documented in `N37-BRC39-READINESS.md`.
- 2026-12-16 N29 (library half) `11d5ad5`: BRC-38 validate/canonical/validated-canonical/open-validate wrappers on `library.bend`; `bend library.bend --check-only` PASS; graph audit PASS (library closure 100 modules). Consumer half still missing.
- 2026-12-16 N04 `93451de` + `620992d`: reserved-vs-draft outpoint gate at `createAction` finalize (after duplicate/conflict gates); new `create-reject-reserved-not-in-draft` control; actions100 suite 36/36 PASS. `reserve_draft_spend` still hashes draft bytes without parsing them (linearity: hash and parser both consume the byte list; exact options in the N02-N07 findings).
- 2026-12-16 retained suites: actions100 36/36, spend-policy contract 37/37, receive-discovery contract 15/15, S16 59/59 (altered J01 and E09 controls fail on-ID), `check_core_wave6.py --self-test` 49 controls `RESULT ok`.
- 2026-12-16 N38 partial: consumer build from `11d5ad5` (dirty only in conformance dirs) PASS, manifest `41ce288e23d3b6e80ee24d5874171def46e8e03b1948627e7bb21becb9f447cf`, staged `.scratch/consumer-wave9`. Final clean-revision rebuild still required.
- 2026-12-16 N21 executed: combined `interface100_driver.mjs` fixture set (392 tracked + 15 N21 UTF-8 rows) **407/407 PASS, RESULT ok**; the N21 rows distinguish exact-text BRC-29 derivation from base64 decoding, NFC/NFD, CJK/astral/TAB, 800/801-byte boundary and empty prefix/suffix. `bendbsv.h` internalize spec layout documented (`d64c71d`, no ABI change).
- 2026-12-16 N22 (library half) `944c5d5`: prune/deep-scan/deep-resurrect/recover-full wrappers; library check + graph audit PASS. Consumer ops and pure staleness/gap-scan decisions remain.
- 2026-12-16 retained outpoint-metadata contract suite 56/56 PASS (BRC-39 header/open lanes).



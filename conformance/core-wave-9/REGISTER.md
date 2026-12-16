# Ember Sweep 9 register (coordinator, resumable) — FINAL

Base at sweep start: `f59d23d561544efae0c0612192ebc7d020d66775` ("Plan Sweep 9…").
Gate-tested revision for N38/N39: `7131e9e008c41c3248637000bea7709bbfd58f44`
(clean). Final evidence commit: `3f0cf6a`. Sibling wallet `E:\bendbsv-wallet`
@ `0c2ba70` (clean, untouched). Plan: `planning/brc-reviews/EMBER-SWEEP-9.md`.

Rules applied: statuses QUEUED / ACTIVE / BLOCKED / TIMEBOXED / PARTIAL / VERIFIED /
ALREADY_VERIFIED; every claim points at a command with an exit code and a tested
source commit. Heavy work ran only through `bash scripts/agent_job.sh` (probe ≤120 s for
cheap diagnostics, job 600 s from the first attempt for Bend/proofs/fixtures/builds/
validators), one heavy process tree at a time. No `verify.ps1`, no `--verdict`, no push,
no live wallet/network; resource flags never overridden.

| ID | Owner | Bead | Pin / requirement | Status | Paths | Evidence (command / exit) | Tested SHA | First missing check |
|---|---|---|---|---|---|---|---|---|
| N01 | coordinator | — | baseline + read-only fixture check | VERIFIED | `conformance/core-wave-8/S16/s16_gen_fixtures.py` | doctor PASS; deadline self-test exit0; capability validator exit0; `--check` exit0 (59 rows, sha256 766f6558…); one-byte copy exit1; unknown flag exit1; inputs byte-unchanged; S16 lane 59/59 | e962528 | none |
| N02 | worker-a | bsv-j64p.265 | BRC-0116-R038 | PARTIAL | spend/consumer findings | Bend protected path denies missing/rejecting/malformed events (existing cases); sibling JS default-denial BLOCKED (outside area) | 4b5851c | sibling `WalletRuntime` default-deny + provider-error control |
| N03 | worker-a | bsv-j64p.265 | BRC-0181-R019 | PARTIAL | spend policy | five §5.3 fee checks + signed `max_fee` binding present; fee-report attestation is host trust | 4b5851c | host attestation of the fee report |
| N04 | coordinator | bsv-j64p.265 | A03 input substitution | PARTIAL | `pkgs/wallet/actions100.bend`, fixtures | reserved-vs-draft gate at createAction finalize + mismatch control, actions100 36/36 | 93451de | `reserve_draft_spend` draft parsing (hash and parser both consume bytes; options in spend findings) |
| N05 | worker-a | bsv-j64p.265 | BRC-0181-R025 / §5.2 (6) | PARTIAL | spend policy | present-destination cap selection COMPLIES on production reserve path; direct-envelope callers keep global-min (tighten-only) | 4b5851c | per-destination caps in `PolicyRecord`/direct-envelope callers |
| N06 | worker-a | bsv-j64p.265 | BRC-0213-R018/R055; BRC-0214-R014/R018 | PARTIAL | interface100 / spend | BRC-213 coin reservation pin-exact at production dispatch; BRC-214 profile rules helper-only, createAction amount-only | 4b5851c | BRC-214 profile-aware refusal in the wallet engine |
| N07 | worker-a | bsv-j64p.265 | BRC-0181-R025/R030 | PARTIAL | spend policy + host contract | pure frozen/expired/superseded gate COMPLIES; rollback exact | 4b5851c | post-sign consumption state and expiry bound to signed revision (host atomicity) |
| N08 | worker-b + coordinator | bsv-j64p.266 | BRC-0038-R005..R019 | PARTIAL | `pkgs/protocols/brc38_document.bend`, fields/inventory | 167 pin fields mapped exactly once; independent extraction check + self-test exit0; Ambiguities AMB-01..09 recorded | 0229b22 | wire `inventory_check.py` into a gate; resolve ambiguities |
| N09 | worker-b | bsv-j64p.266 | BRC-0038-R003,R005,R006,R007,R010 | PARTIAL | brc38_document + fields oracle | kind/presence engine + 53 N09 rows; 215/222 agree overall | 0229b22 | pin interpretation of optionality/null boundary |
| N10 | worker-b + coordinator | bsv-j64p.266 | BRC-0038-R008 | PARTIAL | brc38_document + fields oracle | strict RFC 4648 base64, pad bits over decoded values; two bugs found by the oracle and fixed | 0258acd | resource-limit dialect decision (8192 code points) |
| N11 | worker-b | bsv-j64p.266 | BRC-0038-R003,R009 | PARTIAL | brc38_document + fields oracle | history/notify/error shapes, syncMap object; 35 rows | 0229b22 | deep syncMap inner shape |
| N12 | worker-b | bsv-j64p.266 | BRC-0038-R015 | PARTIAL | brc38_document + fields oracle | 31 rows; user/provenTx/request types | 0229b22 | §6.4 proof closure is export selection, not document integrity |
| N13 | worker-b | bsv-j64p.266 | BRC-0038-R016 | PARTIAL | brc38_document + fields oracle | 27 rows; basket/transaction/commission/output types | 0229b22 | remaining §9 relations (closed by 1e1631c for the seven minimum edges) |
| N14 | worker-b | bsv-j64p.266 | BRC-0038-R017 | PARTIAL | brc38_document + fields oracle | 17 rows; tag/label map tables | 0229b22 | oracle-vs-production tag readings documented |
| N15 | worker-b | bsv-j64p.266 | BRC-0038-R018,R019 | PARTIAL | brc38_document + fields oracle | 26 rows; certificate/field/sync types | 0229b22 | deep syncMap shape |
| N16 | coordinator | bsv-j64p.266 | BRC-0038-R002 | PARTIAL | brc38_document, library | typed check integrated at pipeline5; `validated_canonical_document` (typed validate + sort); S16 59/59, altered J01/E09 controls fail on ID | 0258acd | full-validate + canonical in one parse; import-order rejection on the validated canonical path is a documented scope difference |
| N17 | worker-c | bsv-j64p.266 | BRC-0038-R011,R012,R014 | PARTIAL | `brc38/export/` | independent host model + 11 cases; no Bend selection exists | 1e1631c | apply proposed pure selection patch |
| N18 | worker-c | bsv-j64p.266 | BRC-0038-R013 | PARTIAL | `brc38/export/` | 9 proof-closure cases (request-only/shared/unrelated/missing/duplicate) | 1e1631c | Bend proof closure (depends on N17) |
| N19 | worker-c + coordinator | bsv-j64p.266 | BRC-0038-R020,R021 | PARTIAL | brc38_document, export rows | fixed `provenTxs` PK dispatch, last-table sort drop, all seven §9 FK edges; rows 32/36 | 1e1631c | userId presence reading for transactions/outputs; certificateFields uid is local policy |
| N20 | worker-c | bsv-j64p.266 | BRC-0038-R022,R023 | PARTIAL | `brc38/export/` | 9 import-plan cases + atomic host model; no Bend plan | 1e1631c | apply proposed import-plan patch |
| N21 | worker-d + coordinator | bsv-av1e.35 | BRC-29 (8339e106…) | PARTIAL | interface100 fixtures | executed interface100 407/407 (392 tracked + 15 N21); BRC-29 exact UTF-8 text, not base64; independent oracle reproduces 10 published vectors + G06 | d64c71d | one engine-lane positive payment; C spec-encoding helper |
| N22 | worker-d + coordinator | bsv-av1e.35 | BRC-155 (ca71bc3b…) | PARTIAL | library, receive_discovery | prune/deep-scan/deep-resurrect/recover-full wrappers on library.bend; contract suite 15/15 | 944c5d5 | consumer prune/deepScan/recover ops; pure staleness/gap-scan decisions |
| N23 | worker-d | bsv-av1e.35 | delivery decide/finish | PARTIAL | consumer findings | independent 40-case oracle with RCV1 hex; host atomic/CAS/proof duties recorded | 4b5851c | C/JS consumer parity for decide/finish |
| N24 | worker-e | bsv-av1e.37 | BRC-140 (bc0140ee…) | PARTIAL | `recovery/` | oracle reproduces published shares + pinned dealer; 34 vectors; m≤256 = local profile, surplus tag/threshold pinned | cff2d29 | executed B4 minimal 2-of-2 fixture |
| N25 | worker-e | bsv-av1e.37 | BRC-157 (72a519f7…) | PARTIAL | `recovery/` | oracle reproduces worked example root key; 35 vectors incl 15/18/21-word, leading zeros, malformed | cff2d29 | executed 15-word split→quorum→sentence→identity row |
| N26 | worker-f | bsv-j64p.268 | BRC-98/99/111/112/73 | PARTIAL | `peerpay/` | 113-vector oracle RESULT ok; boundary pairs independently computed; no duplicate curve code | 1245815 | Bend execution of Wave-6 B01–B03 lanes |
| N27 | worker-f | bsv-j64p.268 | BRC-117/232/56 | PARTIAL | `peerpay/` | identifier/MIME/HMAC vectors; non-ASCII header accounting | 1245815 | Bend execution of B04–B05; BRC-232 not exposed |
| N28 | worker-f | bsv-j64p.268 | consumer exposure | PARTIAL | `peerpay/proposed-consumer-patch.md` | exact ops 61–63 bridge/ABI/JS patches + C/JS tests | 1245815 | apply/build ops; DID parser not in library graph |
| N29 | worker-f + coordinator | bsv-j64p.266 | BRC-38 consumer boundary | PARTIAL | library.bend, `peerpay/` | library wrappers landed (11d5ad5); proposed `OP_WALLET_DOCUMENT` dispatch prepared | 1245815 | apply/build consumer dispatch |
| N30 | worker-g | bsv-av1e.34 | BRC-62/95/96 | PARTIAL | `wire/` | 33 frozen F rows replayed by the model, 0 mismatches; `AtomicError.Trailing` reachable (stale dead-arm claim corrected); exact patches prepared | c1cf164 | apply count-fits + subject-domain patches, run F core |
| N31 | worker-g | bsv-av1e.34 | wire inverse | PARTIAL | `wire/` | law statement + preconditions prepared; helper absent | c1cf164 | `txidonly_roundtrip_iff` helper + law; executable F suite separate from self-test |
| N32 | worker-g | bsv-av1e.33 | BRC-74 dup/order | PARTIAL | `wire/` | 7 E08 witness rows; 34 frozen roots re-derived, 0 mismatches | c1cf164 | land OPEN-A quantified rejection laws; add E07 to checker items |
| N33 | worker-g | bsv-av1e.33 | decimal + E05 folds | PARTIAL | `wire/` | bounded lemma statements prepared | c1cf164 | land reflexivity/list-equality/hash-congruence lemmas; BUMP consumer op |
| N34 | worker-h | bsv-h1wa.10 | BRC-121/166 (da3ef884…/3f575c28…) | PARTIAL | `http402/` | read-only re-derivation of all 53 H01–H06 expectations RESULT ok; track H executed in aggregate | 42dd584 | apply proposed doc/capability updates |
| N35 | worker-h | bsv-h1wa.10 | 402 pure decisions | PARTIAL | `http402/` | 30 stage/binding vectors from an independent model | 42dd584 | compile proposed stage functions (`bend http402.bend --check-only`) |
| N36 | worker-h | bsv-h1wa.10 | 402 consumer export | PARTIAL | `http402/` | C/JS parity test text + generated vectors | 42dd584 | apply `OP_HTTP402` bridge patch, build, run lanes |
| N37 | coordinator | bsv-j64p.266 | BRC-39 (2461f304…) | PARTIAL | brc38_document, `brc38/brc39/` | Vector 1 open→validate ok; authenticated bad header/empty rejected; wrong key auth-fails; 4/4; counting seam E01–E27; Argon2id/NFC/sealer decision documented | 11c2899 | NFC + Argon2id dependency decision, sealer/header serializer |
| N38 | coordinator | all 8 | consumer rebuild + isolated sibling | VERIFIED | `adapters/consumer`, `.scratch` | clean build at 42dd584, manifest 41ce288e…, wallet.mjs cf3ebd5a…, consumer.mjs b4dcdcd1…; S08/S09/S12/S13 JS + S08/S12/S13 C PASS (mutants fail on ID); isolated sibling 0c2ba70 offline install, resolved hash verified, test_address_bend exit0, run_all WALLET_KIT_JS_OK | 42dd584 | none (later commits touch only conformance/evidence) |
| N39 | coordinator | all 8 | receipts | VERIFIED | checkers, receipts | Wave-6 tracks A–H exit0 + aggregate `RESULT ok` on clean 7131e9e; Wave-3 execution-only `RESULT ok` (1693 scenarios, 143 GREEN + sole W3-J03 SPEC_CONFLICT); graph audit OK (100/51 modules); capability evidence OK + self-test OK | 7131e9e / 3f0cf6a | none for the swept scopes; user `verify.ps1` not run by agents |
| N40 | coordinator | all 8 | reconciliation + report | VERIFIED | `core-wave-9/REPORT.md`, this register, Beads | 8 beads noted via `bd note`, 0 closed (all remain partial), notes verified via `bd show`; report cites tested SHAs | this commit | none |

## Pins verified in this sweep

All raw-pin SHA-256 values matched `planning/brc-coverage.json` before use:
BRC-38 `57371dab…2ce6`, BRC-39 `2461f304…7420`, BRC-29 `8339e106…cf6b`,
BRC-155 `ca71bc3b…d4fc`, BRC-116 `bd5a71d5…ac79`, BRC-181 `2ce8fe99…7d0e`,
BRC-213 `04d57f9f…bdec`, BRC-214 `edee9490…7c7c`, BRC-140 `bc0140ee…b9f8`,
BRC-157 `72a519f7…715c`, BRC-121 `da3ef884…038f`, BRC-166 `3f575c28…c386`,
BRC-62 `bfd8343f…029c`, BRC-74 `27dff591…e97c`, BRC-95 `fd78fbab…ae18`,
BRC-96 `a926b715…4e79`, BRC-117 `ae6b939e…024e`, BRC-232 `b3e8bf0b…5ac3`,
BRC-56 `d48bd578…d8ee`.

## Law changes

No law was added, corrected, strengthened, retired or moved this sweep. Proposed law
text that is NOT landed lives in `conformance/core-wave-9/wire/PROPOSED_LAWS.bend`
and `PROPOSED_PROOFS.bend`; the existing open obligations remain tracked on
bsv-av1e.33/.34. No `ALLOW_LAW_UPGRADE` was needed.

## Deadline / resource events

- N01: none (all probes/jobs under the fence).
- Worker-d left a Python child materializing a >2^32-entry list (~16 GB RSS, host swapping)
  outside the Bend harness; the coordinator killed it (PID 29296) and the worker kept the
  bounded symbolic form. No Bend computation was involved, so the fuel/`run_bounded`
  failsafes did not apply. No Bend job hit 123/124/125/127 in this sweep.

## Progress log

- 2026-12-16 N01 `e962528`: baseline PASS; `--check` mode + strict flags + mismatch control.
- 2026-12-16 N08/N16 `6b7071d`: typed BRC-38 layer + validated canonical; S16 59/59.
- 2026-12-16 N37 `11c2899`: BRC-39 Vector 1 open→validate 4/4.
- 2026-12-16 N02-N07/N21-N23 evidence `4b5851c`; N04 action gate `93451de`/`620992d` (actions100 36/36).
- 2026-12-16 N29 library `11d5ad5`; N22 library `944c5d5`; N21 header doc `d64c71d`.
- 2026-12-16 N30-N33 evidence `c1cf164`; N24-N25 `cff2d29`; N26-N29 `1245815`; N34-N36 `42dd584`.
- 2026-12-16 N19 `1e1631c`: PK dispatch, last-table sort, seven FK edges; S16 59/59.
- 2026-12-16 N08-N15 `0229b22`: inventory + 222-row oracle; executed 215/222.
- 2026-12-16 N10 `0258acd`: base64 pad-bit/quantum fixes.
- 2026-12-16 N39 `7131e9e`: Wave-6 checker fixes (A control verdict, H lane binding); tracks A–H + aggregate PASS; Wave-3 execution-only PASS; N38 consumer build/callers/sibling PASS.
- 2026-12-16 N39 `3f0cf6a`: refresh 14 actions100 fingerprints; capability evidence OK + self-test OK.
- 2026-12-16 N40: 8 bead notes, 0 closures; report + this register.

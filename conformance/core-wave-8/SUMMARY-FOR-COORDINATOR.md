# Sweep 8 — coordinator handoff summary (stop point, 2026-12-16)

Base: `d3aeaf3` (Wave 7 prep on `4d230fe`). All work via `bash scripts/agent_job.sh` in WSL; **no verify.ps1, no `--verdict`, no push**. Sibling `E:\bendbsv-wallet` @ `0c2ba70` untouched (verified clean status).

## Committed slices (local, newest first)

| Commit | Slice | Verified evidence |
|---|---|---|
| `76dd15e` | S14 | 12 laws landed: `bsv_w6e_bump_`×8 (6 quantified rejects `{==}` + merge-empty + 2 shape-gate congruence via `Equal.cong`) proof-prefix PASS; `bsv_w6e_tree_`×4 PASS. Sketch promoted to `conformance/core-wave-6/E/W6-E07.jsonl`: E checker 138/138 PASS (E07 17/17) + altered control rejected. Ledger rows added. OPEN preserved: quantified dup/order, JSON folds, E05(1)/(2) stuck goals (`S14/NOTES.md` §5). |
| `7be09c7` | S17 | Fresh consumer build from clean `f37918e` (manifest `41ce288e…`, source_status []). **P08 resolved: sibling installed `@bendbsv/core` was STALE** (wallet.mjs `d2ae6b37…` vs fresh `cf3ebd5a…`). Isolated copy `.scratch/s8-sibling` @0c2ba70 + local file: install (symlink → fresh js, sha256 verified before tests): `test_address_bend OK`, `run_all WALLET_KIT_JS_OK`. Final-build reruns S08/S12/S13 JS + S08/S12 C all PASS. |
| `f37918e` | S13 | Offline split→discard→reconstruct→seed→`m/0'/0'` identity equals **independent non-Bend BIP32 expectation** `xprv9xFk…d5e` (JS+C identical); mutant-identity fails on ID. Initial mismatch was in my expectation (hash160 vs sha256[:4] fingerprint) — Bend was correct. |
| `5e0e771` | S11/S12 | OP_HD subops 7–11 (`bridge.bend` + `worker.c` gates; subop 6 preserved), C/JS entrypoints (+session). Pinned-vector tests JS=C: dealer split exact, permuted reconstruct, too-few/corrupt/wrong-tag typed failures with no secret payload, BRC-157 entropy/mnemonic w+fallback, seed-from-shares == direct seed (`878386ef…`). |
| `60acc1a` | S09 | Receive→spend public example: allocate→internalize→discover×2→one-write persist→adopt→restart (pending 7000), dup/replay no double credit, spend+verify PASS, final 4000; mutant-balance detected. Host atomic-persist contract in `S09/NOTES.md`. |
| `1961c9e` | S07/S08 | `OP_WALLET_RECEIVE_*` 57–60 (RCV1 codec) Bend+C+JS+worker; disposable-store traces JS=C byte-identical final blob; mutants (premature seen, wrong balance) detected on intended IDs. (Amended once to fix CRLF flip of `wallet_bridge.bend`; diff vs parent minimal +276.) |
| `fbb470e` | S05 | 163 capability fingerprints refreshed **after** reruns (interface100 391 rows OK, batch-v CLI OK, permissions proof prefix PASS): 139+22 fixture hashes + 2 law hashes (+statement_bytes). Validator exit 0, `--self-test` OK. Remaining stale: **0**. Law citations retained at partial scope (origin component only). |
| `34f1843` | S04 | Triage table: 159 formatting-only, 4 semantic, 0 missing (`S04-EVIDENCE.md`). |
| `3675e62` | S02/S03 | `check_core_wave6.py`: track H via prepared artifact + Linux Node per fixture (was Python-parsing-JS), scoped receipts rejecting substring/stale/copied evidence, 49 self-tests. Track H lane PASS on clean tree (altered control fails exact H01 ID). **Tracks A–G lane executions not yet run** (receipts for A–G outstanding). |
| `abfb212` | S06 | `library.bend` flat `receive_discovery_*` wrappers (Bend cannot resolve nested `Library.ReceiveDiscovery.*`) + 5 example pins (cap 1010 pre-existing); compiled trace 13/13, altered controls on-ID, G regression + graph audit PASS. |
| `add00d1` | S15 | Checked `serialize_v1` (mirrors V2; syntax encoder renamed `encode_v1`) + 10 oracle F cases + 2 laws. F core 50/50, CLI 19/19, wire suite PASS, `w6f_beef_` prefix PASS, altered F02-15 on-ID. |
| `1e97da9` | S01 | Doctor/deadline/F controls PASS; evidence baseline 163. **J09 fixed**: BRC-95 pin names no Trailing attribution; parse-lane `Trailing` pinned by law `w6f_beef_atomic_parse_trailing`/F03-07/CLI (generator+fixture corrected, 13/13 + altered on-ID). |

S10 audit commit `caef052`; S16 design commit `e28d805`; S14 audit `ba08075` are report-only parents of the above.

## Uncommitted worktree state (S16 Phase 2 — IN PROGRESS, do not lose)

Modified: `pkgs/protocols/overlay_sessions.bend` (+3: `PacketBrc38{}` strict-integer dialect), `conformance/core-wave-8/S16/s16_runner.bend`, `S16/driver.mjs`. Untracked: `pkgs/protocols/brc38_document.bend` (new, ~1400 lines), `conformance/core-wave-8/S18-BEADS-AUDIT.md`. Ignore `.scratch/*` (builds out/out2/final, stores, logs `s8-*.log`).

S16 executed state (all via agent_job, logs in `.scratch/s8-s16-*.log`):
- Phase 1 (existing symbols): **48 PASS** after driver tuple-shape fix (Bend triple is right-nested `Tuple(fst, Tuple(fst,snd))`; all E-lane counting-KDF rows semantically correct: invalid headers `calls=0`, valid `calls=1`, hostile 0xFFFFFFFF never dispatched; E27 pins `Unavailable`).
- J04 fraction/exponent rows now PASS via PacketBrc38 dialect (runner canonical lane switched to it, documented in runner).
- Oracles rerun OK in WSL; fixture regen byte-stable. Oracle bug noted by Worker F: `jcs_oracle.py` `\u000a` vs `\n` (RFC8785 correction in fixture J02) — **oracle itself not fixed**.
- Phase 2 module `brc38_document.bend` + runner wrappers compile (`ALL PROOFS CHECK`); full suite **54 PASS / 5 FAIL**:
  - `d01/d09 DanglingReference` (want ok) and `d05 DuplicateIdentity` (want Fail, got ok): root cause isolated to primary-key equality/membership (`br38_pk_eq`/`br38_pk_in` apparently always false) — NOT yet root-caused. Debug started: `.scratch/s8-dbg-runner.bend` (itself currently failing check-only: computed-match at line 8 — needs param-helper restructure) + `.scratch/s8-dbg-call.mjs`. Likely suspects: `br38_pk_eq` component conjunction (has2/has_cert/second/cert), `Common.u64_eq` usage, or `table_pks` returning wrong list. Debug runner was the next step.
  - `d01c/d03 canonical MissingTable`: root cause **identified** — `br38_replace_member.go` False branch substitutes `br38_member_value(t, name)` (target lookup in tail) instead of preserving the current member's original value, corrupting earlier tables. Fix: carry original value in the False branch pattern.
  - Passing D rows already: d02 UnsortedTable, d04 Dangling (correctly), d06 BadTimestamp, d07 SecretLikeField, d08 MissingTable, d10 UnknownTable.
- Decision needed: finish Phase 2 (fix the 2 bugs, rerun → expect 59/59) or defer Phase 2 as remaining obligation (Phase 1 + dialect + counting-KDF seam are landed evidence either way; Argon2id/NFC remain `Unavailable`/host duties — no sealer claim).

## S18 remaining (not started)

1. **Beads**: audit done (`S18-BEADS-AUDIT.md`, subagent read-only): **0 of 8 closeable** under strict scope — all APPEND-remaining (`bsv-av1e.33/.34/.35/.37`, `bsv-h1wa.10`, `bsv-j64p.266/.265/.268`; overlaps `bsv-j64p.267`, `bsv-c8yt.4.5` report-only). Exact `bd note … --stdin` commands are in the audit file; **no bead has been modified yet**. Wave-7 C/D closures must not be repeated.
2. **Final gate** (once, clean tree): `bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave3.py --execution-only` — require final success + exactly `{W3-J03: SPEC_CONFLICT}` exception set. J09 fix landed, so execution-only should now pass J09 (13/13 verified standalone). Note: S14 laws + S16 dialect/module landed **after** the S17 build — if Phase 2 lands, rebuild consumer once more and rerun S17 sibling tests + S08/S12/S13 callers before the gate; S17 evidence otherwise stands for `f37918e`.
3. Track A–G Wave-6 lane receipts (`check_core_wave6.py --track A|B|…|G` on clean tree, then `--aggregate-only`) — optional per sweep S18 wording ("changed runner self-tests, validators, graph audit, affected suites"); H already done. Each track is a serialized 600s job.
4. Write `conformance/core-wave-8/REPORT.md` + finalize `REGISTER.md` (S16 row, law-change summary: S15 +2 ADDED, S14 +12 ADDED with ledger rows; S01-J09 fixture correction not a law change), apply bead notes, final clean-status check. User runs `verify.ps1` — agents must not.

## Hazards / notes for the next operator

- `LAWS.bend`/`PROOF.bend` are mixed CRLF/LF: normalize only newly added lines to LF (`git diff --check` clean); serialize edits to these files.
- Worker batches used: 3+3 subagents (S02–03, S04–05, S06; S10, S14, S16) + 1 beads audit — all completed; heavy queue was coordinator-serialized throughout (one `agent_job` at a time; no 123/124/125 except one expected 120s probe timeout on full `LAWS.bend --check-only`, superseded by proof-prefix runs).
- Evidence tiers: contractors/vectors/general-proof as recorded per slice in `REGISTER.md`; **no kernel claims anywhere** (`--verdict` never run).

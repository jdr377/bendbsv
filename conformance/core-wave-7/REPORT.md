# Wave 7 report — resumable (2026-12-16)

Base `ae6a280` → tested `307da16` (this report committed on top; tree clean except
ignored `.scratch/`). Sibling wallet `E:\bendbsv-wallet` untouched (`0c2ba70`).
All Bend/proof/build work ran in the default WSL distro under
`scripts/agent_deadline.py` (`probe` 120 s / `job` 600 s) wrapping
`scripts/run_bounded.py` defaults. **verify.ps1 and `--verdict` were NOT run.
Nothing pushed.** First-wave subagents (6) died on free-usage limits before
writing; second wave (3 audits) completed into `P03-P07/NOTES.md`,
`P09-P12/NOTES.md`, `P13-P14/NOTES.md`.

## Law-change summary (ledger: planning/LEGACY-LAW-SCOPE.md)

- **Added (9):** 7 pending `bsv_w6b_*` (CHIRP×3, dest 19/21, BRC-56 minimal×2);
  `bsv_w6c_brc12_frame_header_44`, `bsv_w6c_brc12_frame_encode_length` (quantified).
- **Moved to fixtures (4):** `..._peerpay_canonical`, `..._peerpay_zero_unspecified`,
  `..._did_key_ok`, `..._grant_case_b_fixture` — exact parity executed first
  (below); grant runner strengthened to field-exact payload + ts-mismatch control.
- **Corrected / strengthened / retired:** none. Neighbouring laws byte-preserved
  (verified by diff: only the 4 target deletions).

## Package disposition

| ID | Verdict | Evidence (exact) |
|---|---|---|
| P01 | DONE | Suites PASS: inscriptions 20/20, pay-identifiers 28/28, identity-discovery 86/86 (stock harness, interpreter); altered grant expectation → exit 1 on that ID. Laws+proofs removed; capability grant ref → fixture. |
| P02 | DONE | Pending lines LF-normalised on changed lines only (`diff --check` clean). `proof_groups --check-prefix` PASS: `bsv_w6b_` g70 92.6 s, pay_identifiers g70 87.5 s, identity_discovery g80/g81, inscriptions g48/g49. |
| P03 | PARTIAL | C laws landed (above, PASS g01 45–49 s). D/E/G/H proposals remain unlanded tractable items; E05 odd-tail/merge stays open (stuck goals quoted in P03-P07 NOTES). w3-i12-15 correction confirmed landed (`9f94d9f`). |
| P04 | DONE | `conformance/check_core_wave6.py`: 48-package registry, `--validate` ok, `--self-test` 12/12 PASS, `--aggregate-only` fails closed on missing receipts, `--track/--package` via deadline fence in WSL (BLOCKED on Windows by design). |
| P05 | DONE (frame) / PARTIAL (B parsers consumer) | OP_TX_FRAME=30 production C+JS (below). Library caps 37/1009/1011 landed, `library.bend --check-only` PASS, `audit_library_graph` PASS (99 modules). PeerPay/DID consumer ops still absent. |
| P06 | PARTIAL | BRC-155 library cap 1010 landed; `wallet_bridge` consumer ops + host save-then-adopt NOT landed. BRC-29 half already production-reachable. |
| P07 | AUDIT DONE | Findings in P03-P07 NOTES (A freeze trace PASS rerun this wave; F V1 serialize unchecked noted; H docs corrections unapplied). |
| P08 | DONE (checkpoint) | Fresh consumer build PASS twice (deadline `job`, incl. clang worker builds); JS smoke hash256 == Node double-SHA256, testnet zero address correct. Sibling-wallet fresh-install rerun NOT run (next action). |
| P09 | RED/GAP | Bend: no JCS codec/document type (header triple + §5.1 shape + §7.7 subset only). Oracle `jcs_oracle.py` executed (UTF-16 key order, dup-key reject). |
| P10 | ORACLE DONE, Bend absent | `brc38_oracle.py` PASS: §§8–9 checks, permutation-stable export→import→export, 5 rejection classes leave destination unchanged (oracle model). |
| P11 | PARTIAL/BLOCKED | Bend header parser exists (§11 pre-derivation) and outpoint lane 71 PASS incl. `iterations-u32max`/`memory-below-8x-par` controls. NFC absent in Bend (oracle only). Argon2id = `Unavailable{}`. Counting-KDF Bend test designed, not implemented. |
| P12 | PARTIAL/BLOCKED | Supplied-key AES-256-GCM open PASS (lane above, altered rejected). Seal path is Node crypto in harness (`createCipheriv`); Bend has no sealer/header serializer. |
| P13 | AUDIT DONE + library | recovery lane 52 PASS + altered rejected; library cap 38. C/JS split/reconstruct ops + native-c BRC-157 still absent. |
| P14 | AUDIT DONE + library | TKQR1 lane 23 PASS (100/102 totals, collector, both altered controls rejected); library cap 39. Vector D bytes unpublished in pin (SPEC_GAP). |
| P15 | PARTIAL (honest trace) | `restore_demo.py` RESULT ok: legs 1/2/6 executed, 3/4 demo-oracle (pure-python EC), 5 BLOCKED (Argon2id). Not a full-restore claim. |
| P16 | DONE (this report/runner) | `conformance/check_core_wave7.py` validate/self-test/`--all` executed; Wave-3 baseline below; beads reconciled individually. |

## Key executed commands (all exit codes as recorded)

- `proof_groups.py --check-prefix bsv_w6b_` / `bsv_plan_cat_pay_identifiers_` /
  `bsv_plan_cat_identity_discovery_` / `bsv_plan_cat_inscriptions_` / `bsv_w6c_` — PASS (times §P02/P03).
- `conformance.py` interpreter suites: inscriptions 20/20, pay-identifiers 28/28,
  identity-discovery 86/86, airgap contract 20/20, recovery contract 21/21.
- `check_receipts_and_positions.mjs` per-suite (WSL-prepared ESM artifacts, Windows Node):
  airgap/TKQR1 23 PASS + 2 altered rejected; recovery 52 PASS + altered rejected;
  outpoint_metadata 71 PASS + altered rejected.
- `adapters/consumer/build.py --out .scratch/w7-consumer-out{,2}` — PASS (exit 0).
  JS frame smoke: encode 106 B `e3e1f3e8…02bf`, decodeExact TXID+payload match,
  stream leftover `0909`, errors invalid-format/frame-bad-magic/frame-truncated-header.
  C caller (`P05/tx_frame_caller.c`): encode/decode status 0, bad-magic 46.
- `check_core_wave6.py --validate/--self-test` PASS; `check_core_wave7.py` PASS (light lanes).
- `check_core_wave3.py --validate/--self-test` PASS. `--execution-only` (600 s fence,
  exit 1): G/I/A12-zero lanes PASS; most other lanes exit 127 = **no Node in WSL**
  (HOST_ONLY/BLOCKED, not protocol failures); exactly-one pinned `W3-J03 SPEC_CONFLICT`
  preserved. Combined Wave-3 status: **INCOMPLETE (host)**.

## TIMEBOXED / BLOCKED / resource notes

- No 124 (deadline) hits. No 123 (swap guard). F `--self-test` BLOCKED (node absent in WSL).
- `check_capability_evidence.py` still fails with ~160 pre-existing stale fingerprints
  (Wave-6 interface100/batch-v fixture drift + A-law restatements); **zero** problems
  remain for the four P01 laws (grant ref removed, uppercase fingerprint recomputed).
  Recomputing the pre-existing set is a separate reconciliation, not done here.
- Windows-native Node lanes were run only for pure-JS checkers against WSL-prepared
  artifacts (no WSL children), each well under the 600 s fence.

## Beads (11 reconciled individually; 2 closed)

Closed: `bsv-av1e.29` (C frame), `bsv-av1e.30` (D address) — reasons on the beads cite
commits `e63ea8d`/`307da16` + Wave-6 `f280f1b`. Kept open with appended subrequirement
notes: `bsv-j64p.265`, `bsv-j64p.268`, `bsv-j64p.266`, `bsv-av1e.33`, `bsv-av1e.34`,
`bsv-av1e.35`, `bsv-av1e.37`, `bsv-h1wa.10`, `bsv-h1wa.6`. **Beads closed this wave: 2.**

## Precise next actions (resumable)

1. P06: implement `OP_WALLET_RECEIVE_*` in `wallet_bridge.bend` + host save-then-adopt; run G corpus through production JS/C.
2. P13: add consumer split/reconstruct/recover ops (OP_HD subops 7–11 per P13-P14 NOTES proposal); native-c BRC-157 in sibling.
3. P11/P12: Bend NFC password path + counting-KDF runner test; Argon2id port decision (audited dependency vs defer) before any sealer claim.
4. P09/P10 production: Bend JCS codec + BRC-38 document type against `brc38_oracle.py` bytes.
5. P03: land D closed laws + E odd-tail lifts; keep E05/radix induction open with stuck goals.
6. P08: fresh isolated sibling install rerun (`test_address_bend`, `run_all.mjs`) against a post-`307da16` consumer build; settle stale-core question.
7. Wave-3 baseline: rerun `--execution-only` on a host with Node in WSL (or Windows host end-to-end) on the final clean revision.
8. User runs full `verify.ps1` (never run by agents this wave).

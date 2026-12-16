# Wave 7 package register (coordinator)

Base: `ae6a280` (BendBSV), sibling `E:\bendbsv-wallet` @ `0c2ba70` (per EMBER-SWEEP-7 intake).
Deadline fence: `scripts/agent_deadline.py` in default WSL distro — `probe`=120s, `job`=600s.
Pins verified 2026-12-16: BRC-12 `51d6ee22…`, 16 `25e263ba…`, 38 `57371dab…`, 39 `2461f304…`,
56 `d48bd578…`, 117 `ae6b939e…`, 125 `3a169ed1…`, 140 `bc0140ee…`, 155 `ca71bc3b…`,
157 `72a519f7…`, 167 `9376d384…`, 202 `cf87965a…`, 225 `6e456748…`, 370 `8f606805…` — all match
`planning/brc-coverage.json`.

| ID | Owner | Package | Dependencies | Verdict (2026-12-16) | Next independent action |
|---|---|---|---|---|---|
| P01 | coordinator | MOVE-TO-FIXTURE ×4 laws | — | DONE (parity executed; laws migrated; ledger+capability updated) | none |
| P02 | coordinator | 7 pending `bsv_w6b_` laws + group 70 | P01 | IN PROGRESS (proof job running) | namespace proof runs |
| P03 | subagent + coordinator | integrate proposals C/D/E/G/H | P02 | PARTIAL (C laws landed PASS; D/E/G/H open) | land D/E tractable laws |
| P04 | coordinator | `check_core_wave6.py` runner | P03 registry | DONE (validate+12 self-tests PASS) | run track lanes in WSL+node host |
| P05 | subagent + coordinator | B/C/D production exposure | — | DONE frame+library (OP30 C/JS PASS); B consumer ops absent | PeerPay/DID consumer ops |
| P06 | subagent + coordinator | G BRC-155 exposure | — | PARTIAL (library 1010; consumer ops open) | OP_WALLET_RECEIVE_* |
| P07 | subagent + coordinator | signer/payment audit | — | AUDIT DONE (in P03-P07 NOTES) | write disposition |
| P08 | coordinator | combined builds + checkpoint | P02–P07 | DONE checkpoint (fresh build PASS ×2); sibling rerun pending | isolated sibling install |
| P09 | subagent | BRC-38 canonical doc | — | RED/GAP + oracle executed | Bend JCS codec |
| P10 | subagent + coordinator | export closure/import integrity | P09 | ORACLE DONE (Bend absent) | production Bend import |
| P11 | subagent | BRC-39 password/header | — | PARTIAL/BLOCKED | counting-KDF Bend test; NFC in Bend |
| P12 | subagent | BRC-39 authenticated round trip | P09–P11 | PARTIAL (open lane PASS; no sealer) | Argon2id port decision |
| P13 | subagent | BRC-140/157 shares+mnemonic exposure | — | PARTIAL (lane 52 PASS; library 38; consumer ops open) | OP_HD subops 7-11 |
| P14 | subagent | BRC-225 TKQR1 | — | DONE lane (23 PASS); D SPEC_GAP; library 39 | consumer TKQR1 op |
| P15 | coordinator | offline restore demo | P09–P14 | PARTIAL trace executed (RESULT ok) | production legs when P09-P13 land |
| P16 | coordinator | final evidence + Beads + report | all | DONE (report + wave7 runner; 2 beads closed, 9 noted) | user verify.ps1 |

Worker files: `P09-P12/NOTES.md`, `P13-P14/NOTES.md`, `P03-P07/NOTES.md` (subagents, static audits).
First-wave subagents (6) all died on free-usage limits before writing; second wave (3) completed.
Final: see REPORT.md (tested 307da16 + report commit). Beads closed: bsv-av1e.29, bsv-av1e.30.

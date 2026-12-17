# Lane B report - allocation (op 59) and recovery (op 65)

Probe (WSL): node v22.23.5 via wrapper, `cc` present, `bend guide`/`bend base`
ran. Bend rule applied: `U64.U64` words stay words (no `Nat` for counters);
`Nat` is used only for the structural recovery count, and the module's
recursion shrinks that count first.

## Dispatch and subdomains (verified before cases)

- Bend `wallet_eval`: `RSV`+59 -> `op_receive_allocate` (state); `RSV`+65 ->
  `op_receive_recover` (state, 1-byte force, exact 8-byte counter, exact
  4-byte count).
- Public JS: `receiveAllocate(state)`, `receiveRecover({state, force,
  counter, count})`.
- C: `bendbsv_wallet_receive_allocate`, `bendbsv_wallet_receive_recover`.
- Replies: allocate `[0]` exhausted / `[1] u64le index enc_blob(state)`;
  recover `[0]` refused / `[1] enc_blob(state)`; malformed input is a bridge
  status (JS `bad-argument`, C `BENDBSV_BAD_ARGUMENT`).

## Corpus and results (14 cases, hand-derived from lines 65/71)

Compiled Bend 12/12 applicable, public JS 14/14, independent C 14/14 on the
verified build `1824326`. One-field mutants rejected exactly on
`b-alloc-existing` (alloc) and `b-recover-forced` (recover) in all three
lanes. Historical W14 JS export lane reruns green. Marker `W15_B_EXPORT_OK`.

Absent: malformed RCV1 on the pure Bend lane (decoded state, no byte
boundary). Implementation limits: `recover` needs `count == counter` and
counter < 2^32; allocation stops at the 2^64-1 sentinel. Funding flags, gap
scanning, progress, derivation and chain facts are host inputs, separated in
`corpus.json`.

No real mismatch was found; no fix proposal is required.

First unmet criterion: counter-less gap-scan recovery is a host scan loop and
is not exercised as a pure transition.

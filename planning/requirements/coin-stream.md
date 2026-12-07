# BRC-221 PRNG stream and fixed-width draw — requirements ledger

Bead: `bsv-plan-coin-stream` (Batch XI, main lane, fixture `bsv-plan-coin-stream`) and
`bsv-plan-coin-stream-read-bounds` (Batch XII, main lane).
Module: `pkgs/wallet/coin_random.bend`. Fixture suite:
`conformance/fixtures/coin-stream/contract_fixtures.jsonl` (25 retained lanes;
runner `conformance/coin_stream_contract_runner.bend`) — **25/25 PASS under the
interpreter backend and 25/25 PASS under the native backend**
(`bend 2.0.40`; exit 0; Batch XII re-verification, `.scratch/conformance_cs.json` /
`.scratch/conformance_cs_native.json`).

**Coverage statement.** Clause coverage limited exactly to BRC-221 §§4.3, 4.4
and the transitively-relevant R4 (a secret input reaches the HMAC keys), R7's
fixed-draw precondition. **This is not whole-BRC conformance. Solid coverage
is limited to the listed clauses.** Every normative item below is assigned to
exactly one of: IMPLEMENTED / DEPENDENCY / ADAPTER / GAP / AMBIGUITY.

## Law evidence

`bsv_plan_coin_stream_span_one_width_law`,
`bsv_plan_coin_stream_span_256_width_law`,
`bsv_plan_coin_stream_span_257_width_law`,
`bsv_plan_coin_stream_span_65536_width_law`,
`bsv_plan_coin_stream_span_65537_width_law`,
`bsv_plan_coin_stream_span_16777217_width_law`,
`bsv_plan_coin_stream_span_max_width_law`,
`bsv_plan_coin_stream_seed_dst_bytes` (replaces length-only `bsv_plan_coin_stream_seed_dst_len_law` with exact BRC-221 ASCII `"bsv/coin-selection/v1/seed"` octets),
`bsv_plan_coin_stream_stream_dst_bytes` (replaces length-only `bsv_plan_coin_stream_stream_dst_len_law` with exact BRC-221 ASCII `"bsv/coin-selection/v1/stream"` octets),
`bsv_plan_coin_stream_read_bounds_zero_not_too_large`,
`bsv_plan_coin_stream_read_bounds_32_not_too_large`,
`bsv_plan_coin_stream_read_bounds_33_too_large`,
`bsv_plan_coin_stream_read_bounds_max_too_large`,
`bsv_plan_coin_stream_read_bounds_error_tag`,
`bsv_plan_coin_stream_read_bounds_zero_read_exact`,
`bsv_plan_coin_stream_read_bounds_33_rejected`,
`bsv_plan_coin_stream_read_bounds_max_rejected`,
`bsv_plan_coin_stream_read_bounds_counter_wrapped`,
`bsv_plan_coin_stream_read_bounds_draw_equal_interval`,
`bsv_plan_coin_stream_read_bounds_draw_reversed_interval`
(`{==}` reflexivity; targeted group probes ALL PROOFS CHECK;
1933 laws / 1933 proofs total after the Batch XII bead; emission 79 groups,
union_covered=1933). Module itself: ALL PROOFS CHECK under --check-only.
Gates decide closure; kernel_checked = 0.

## Batch XII amendment (bsv-plan-coin-stream-read-bounds, 2026-11-20)

- The `U32` read request is checked against the pinned profile (0..32 bytes)
  BEFORE any block generation and before any unary Nat conversion; larger
  requests return typed `ReadTooLarge{}` (`read-too-large`). The former silent
  short-read path is unreachable: any request ≤ 32 bytes is always satisfiable
  with at most one pooled 32-byte ensure_loaded step.
- Retained lanes added: `coin-stream-read0` (empty read, nothing consumed),
  `coin-stream-read32` / `coin-stream-read32-pos` (last supported size;
  position advances by exactly 32), `coin-stream-read33` (first unsupported
  size) and `coin-stream-readmax` (maximal U32, 4294967295),
  `coin-stream-draw-equal` / `coin-stream-draw-reversed` (equal and reversed
  intervals: typed `BadInterval{}`), `coin-stream-counter-exhaustion`
  (synthetic state with counter = 2^64 - 1 and an empty block: typed
  `CounterWrapped{}` before block generation).
- Read profile semantics unchanged for 0..32 (block reuse and position
  advance by exactly the bytes consumed; cross-block vector preserved).
- Kernel evidence: kernel_checked = 0. No existing law altered.

## BRC-221 §§4.3/4.4 — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| §4.3 DST_stream = ASCII "bsv/coin-selection/v1/stream" | IMPLEMENTED | `dst_stream` builds the exact 28 ASCII bytes (`[98, 115, 118, ..., 109]`); `block_msg` prefixes HMAC input with it. Pinned law `bsv_plan_coin_stream_stream_dst_bytes`. |
| §4.3 DST_seed = ASCII "bsv/coin-selection/v1/seed" | IMPLEMENTED | `dst_seed` builds the exact 26 ASCII bytes (`[98, 115, 118, ..., 100]`) for the seed key derivation. Pinned law `bsv_plan_coin_stream_seed_dst_bytes`. |
| §4.3 `block[i] = HMAC-SHA256(K, DST_stream \|\| LE64(i))` | IMPLEMENTED | `gen_block` via `Hmac.hmac_sha256`; `le64` = `U64.to_le_bytes`; counter is `U64.U64`. |
| §4.3 counter checked; wrap is a typed error | IMPLEMENTED | `u64_add_succeeds` wraps the checked `U64.add`; on ±2^64 wrap the loader returns `CounterWrapped{}`. |
| §4.3 reads join seamlessly across blocks | IMPLEMENTED (scope) | One-shot `stream_read` serves 0..32 bytes across block edges (`coin-stream-wrap-read`, `coin-stream-read32`) and rejects `n > 32` as `ReadTooLarge{}` (`coin-stream-read33`, `coin-stream-readmax`). Multi-block reads beyond 32 bytes use the separate caller-bounded `stream_read_bounded` path, evidenced by retained `coin-search` lanes `coin-search-multiblock-33` (33 bytes), `coin-search-multiblock-65` (65 bytes), and `coin-search-multiblock-over-budget` (`read-too-large`). |
| §4.3 unused block bytes kept for the next read | IMPLEMENTED | The remaining bytes live in `Stream.block` and are consumed first by the next read. |
| §4.3 position advances by exact bytes consumed | IMPLEMENTED | `Stream.position: U64.U64`, checked add; pinned by lanes `coin-stream-read0-4`, `coin-stream-pos-after-read4`, `coin-stream-draw-129-o4-pos`. |
| §4.3 draw over `[a, b)`, b > a, width = least w with 256^w ≥ span | IMPLEMENTED | `draw` / `draw_gate`; `span_width` returns 0,1,2,3,4 for span edges; pinned by lanes and width laws (`span_one` … `span_max`). |
| §4.3 d is the big-endian uint of the next width bytes | IMPLEMENTED | `be_value` (4-byte ceiling; lawful for ≤ 4-byte slices only). |
| §4.3 return `a + (d mod span)`; no modulo bias | IMPLEMENTED | `u32_mod`: 32-bit shift-subtract over `U64` limbs; keeps `rem < span`; returns `U32`; `span ≥ 1`. |
| §4.3 span == 1 consumes 0 bytes, returns `a` | IMPLEMENTED | width 0; lane `coin-stream-span-one` pins `draw(5, 6) = 5`. |
| §4.3 invalid interval (`a ≥ b`) is rejected | IMPLEMENTED | `BadInterval{}` from `draw_gate`; pinned by lanes `coin-stream-draw-equal` (a == b) and `coin-stream-draw-reversed` (a > b) (Batch XII). |
| §4.3 MAY-instantiate-HMAC_DRBG alternative | GAP | Counter form is the minimal conformant form; the `MAY` is not taken. |
| §4.4 K = HMAC-SHA256(w, DST_seed \|\| B) | IMPLEMENTED | `seed_key`; `canonical_serialisations` sorts by canonical `ser(o)`; `B` = concatenation with no separators; matches published vector `K` (lane `coin-stream-seed-spec`). |
| §4.4 wallet secret is an explicit input; no public seed | IMPLEMENTED | `seed_key` takes `secret` explicitly; never materialised here from a constant. |
| §4.4 enumeration order does not influence the seed | IMPLEMENTED | `append_serialisations` runs over `List.sort(Candidate, le_candidate, ...)`; lanes pin identical K for spec/reversed/shifted orderings. |
| §4.4 secret entropy ≥ 256 bits | ADAPTER / GAP | Module enforces *non-empty*; bit-strength is caller territory (§4.4: "implementations must enforce…" is enforced only structurally in this module). |
| §4.4 initial state | IMPLEMENTED | `new_stream(K)` — counter 0, empty buffer, position 0. |
| R4 secret cannot be empty | IMPLEMENTED | `seed_key` fails with `EmptySecret{}`; lane pinned. |
| R7 fixed draw sequence from canonical index | GAP | §4.5 search (objective, ranking, tie-break) is downstream (`bsv-plan-coin-search`); this module exports the draw primitive only. |
| Whole-BRC conformance | NO | Not claimed; this is the PRNG/persistence boundary only. |

## Known scope limits and gaps (explicit, not hidden)

1. **One-shot `stream_read` vs. caller-bounded `stream_read_bounded` (updated 2026-11-28 in `bsv-plan-law-apply-wallet`).**
   - One-shot `stream_read` enforces a 0..32-byte limit and rejects `n > 32` as `ReadTooLarge{}` before block generation or Nat conversion (pinned by `coin-stream-read32`, `coin-stream-read33`, `coin-stream-readmax`, and `bsv_plan_coin_stream_read_bounds_*`).
   - Multi-block reads beyond 32 bytes are supported through the separate caller-bounded `stream_read_bounded` API, where the caller supplies an explicit byte budget; requests exceeding the caller's budget fail with `ReadTooLarge{}`. Retained compiled lanes in `conformance/fixtures/coin-search/contract_fixtures.jsonl` exercise 33-byte (`coin-search-multiblock-33`), 65-byte (`coin-search-multiblock-65`), and over-budget (`coin-search-multiblock-over-budget`) reads.
2. **Typed `ReadTooLarge{}` error.** `ReadTooLarge{}` (`read-too-large`) is returned for one-shot `stream_read` requests above 32 bytes and for `stream_read_bounded` requests exceeding the caller's budget, checked in `U32` before `Nat` conversion.
3. **`be_value` is only lawful on ≤ 4-byte slices.** `be_value_go` accumulates with `U32.mul(acc, 256)` with no width guard; `draw` passes only `span_width` in `0..4`.
4. **Block-index counter equality is exact.** `next = counter + 1` is generated only after the previous block is pooled; `gen_block` is called with the OLD `counter`, so `block[0]` is always generated first (pinned by lanes `coin-stream-block0/1`).
5. **No kernel/`--verdict` claim.** Normal `bend` proof checks and compiled conformance suites only; `kernel_checked = 0`.
6. **Bad-interval draw (`draw` with `a >= b`)** is implemented (`BadInterval{}`) and pinned by retained lanes `coin-stream-draw-equal` and `coin-stream-draw-reversed` plus laws `bsv_plan_coin_stream_read_bounds_draw_{equal,reversed}_interval`.

## Remaining assumptions

1. The wallet-secret test-vector secret is the SHA-256 of the spec's ASCII
   pin ("deterministic coin selection test vector: wallet secret"); the second
   synthetic secret pins independence between streams, not a BRC-221 invariant.
2. `maximal` streams do not reuse positions after wrapping; checked adds make
   that failure loud, not silent.
3. This bead provides the draw primitive; §4.5's objective-function search,
   §4.6 tie-breaking, change construction and the wallet-software battery of
   BRC-221 §6/§7 remain downstream (`bsv-plan-coin-search`).

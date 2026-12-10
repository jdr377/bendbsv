# BRC-109: (PCW-1) Peer Cash Wallet Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0109.md`
  (2048 lines; pinned SHA-256 in `planning/brc-coverage.json`:
  `deab4045d7fe4f0310db7138d17c1302516c9d324ad8e56f6d18164771d17d42`)
- **Normative dependencies read:** BRC-42-style derivations as specified
  internally (§§4/7), BRC-100 host port (execution delegation).
- **Bend modules reviewed:** `pkgs/protocols/pcw.bend`
  (`decide_pcw :505`, `pcw_execution_availability :302`,
  `policy_digest :523`, `verify_signed_policy :564` — verified).
  Not in public `library.bend` (verified: no matches).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**shape contract only; §§4–13 core protocol unimplemented; added crypto non-canonical + non-spec HTLC code parked in module**).

## 1. What the BRC requires

Two parties settle total `T` as `N≥2` independent P2PKH notes,
`aᵢ∈[vmin,vmax]`, `Σaᵢ=T`, feasible iff `⌈T/vmax⌉≤N≤⌊T/vmin⌋` (97–101).
Scope `{Z,Hᴵ}`, `Z=ECDH(kₐ,Pᵦ)` X-coord, `Hᴵ=SHA256(canonical_json(invoice))`
(89–93). Invariants I1–I8: identity/anchor separation, per-invoice
scoping, note independence, disjoint inputs, determinism, non-overlapping
change, finality-by-depth, `N≥2` (125–132). Canonical JSON rules
(160–178); `NoteID=H(Hᴵ∥LE32(i))` (156). Policy (§3.3: anchor,
`vmin/vmax/per_address_cap/feerate_floor`, expiry, signature over
canonical bytes) + invoice (§3.4). Recipient keys `tᵢ=int(SHA256(Z∥Hᴵ∥
"recv"∥LE32(i))) mod n`, `Pᴮ,ᵢ=B+tᵢ·G` (§4, 306–322). Bounded split:
seeded PRNG, interior-biased N, rejection sampling, Fisher–Yates
permutation decorrelating index/size (§5). Disjoint coin selection with
reservations/fan-out cap (§6); change via `"snd"` labels never re-funding
same invoice (§7); deterministic tx formation legacy SIGHASH_ALL low-S
(§8); paced broadcast schedules + reissue/cancel (§9); leaf-Merkle
receipts `Lᵢ=SHA256("leaf"∥LE32(i)∥txid∥amountLE64∥ver∥h160)` with
selective proofs (§10); per-note/invoice state machines (§11);
prev-hash-chained signed logs (§13). §14 minimal frames conflict with
§3 (omit `per_address_cap/sig_key/sig_alg`). §17 demands property tests
P1–P7, negatives N1–N8, golden invoices byte-for-byte.

## 2. Bend implementation map

Module header fences itself honestly (`pcw.bend:7-27`): selector +
shape bounds, "No cryptographic verification… No transaction
construction/broadcast… No canonical-JSON emission".

| Spec area | Bend disposition | Notes |
|---|---|---|
| Policy/invoice/note/receipt/log shapes | Implemented as validators (`:347-452` per research): anchor 33B/02-03, `vmin≥1≤vmax`, feerate≥1, 32B hashes, nonempty sigs | `PolicyRecord` lacks `per_address_cap/sig_key/sig_alg` (`:181-185` — matching §14 minimal frame, not §3.3) |
| Operation selector | `decide_pcw :505` (verified) dispatch + unknown-op | Closed five families |
| Execution | **Unavailable port** `pcw_execution_availability :302` (verified) → host BRC-100 | |
| Canonical digests/signatures | **Non-spec invention:** `policy_digest :523` = SHA256(raw fields∥LE64s) (verified), `invoice_digest` likewise (`:523-539`); `verify_signed_policy :564`/invoice/log do real DER-ECDSA over them — but **`decide_pcw` never calls them** (`:505-508`) | Contradicts canonical-JSON preimages (160–178,229,263); fixtures oracle builds same invented digest |
| §4 recv/snd ECDH derivations, §5 split/permutation, §6 coin selection/reservations, §7 change/fee math, §8 tx build/sign, §9 pacing/broadcast, §10 leaf/Merkle/proofs, §11 state machines, §13 log chaining | **Absent** (grep-verified absence; only disclaimer comment matches) | Entire protocol core |
| HTLC channel code | `verify_channel_state_update` (`:592-638`) + law/fixtures | **No basis in BRC-109** (spec has no HTLC); generic swaps wiring parked here — mis-credit risk |

## 3. Correctness argument

Shape dispatch correctly enforces field widths/bounds as far as they go,
and the invented-digest ECDSA checks are internally consistent — but
they verify signatures over preimages the spec does not define, on a
path the main decision never invokes. None of the load-bearing
equalites (recipient-key derivation, exact-sum split, disjointness,
permutation decorrelation, Merkle receipt folding) exist as code, so
I1–I8 are unenforced. Ledger and module header admit this; capability
assumption ("byte-level verification not claimed") is now stale vs the
added signature port (`signature_verify_availability=Available`).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed records + closed errors + unavailable execution port | No canonical-JSON/derivation/split representation |
| Vectors | 20 contract shape lanes; real-crypto lanes exist but oracle = invented digest (generator `:278,284`), HTLC lanes oracle generic payments | No §17 property/golden vectors; cited lane is shape-only |
| General proof | 4 closed `{==}` vectors + availability tautology; quantified HTLC checkpoint (non-spec code) | No PCW-1 quantified law |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause ("five families only accepted ops; malformed
fields typed errors", `delivered-bounded`) accurate; assumption text
stale (sig verification now partly wired, ledger internally split
`pcw.md:30` vs `:54-57`).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Core protocol unimplemented** (main finding): §§4–13, §17 absent.
2. **Non-canonical crypto:** invented digests diverge from spec preimages; unwired into `decide_pcw`.
3. **Non-spec HTLC code** in module/law/fixtures — must never be credited to PCW-1 (naming traps: "Peer Cash Channels" in generator).
4. **§14-vs-§3 conflict inherited:** record matches minimal frame, not full §3.3 policy.
5. Host: ECDH/key custody, canonical JSON, UTXO snapshot/reservations, tx build/sign/broadcast, depth/reorg monitoring, clocks, append-only log storage.

## 6. Verdict

**Shape contract only — do not credit beyond delivered-bounded frame
shapes.** §§4–13/§17 core (derivations, split, reservations, txs,
receipts, lifecycle) unimplemented; the "real ECDSA" addition uses
non-spec digests on an unwired path, and HTLC code has no spec basis.
Module header fences honestly; capability/ledger assumption text needs
refresh to match wired-vs-unwired reality.

## 7. Suggested follow-ups (separate tasks, not done here)

- Move HTLC channel code to payments/swaps module or relabel provenance; refresh stale assumption texts.
- If PCW-1 required: canonical-JSON digests first, then derivations/split/coin-selection with §17 property+golden vectors.

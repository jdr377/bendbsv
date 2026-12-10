# BRC-60: Simplifying State Machine Event Chains (Hash Chains) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/state-machines/0060.md`
  (47 lines, discussion proposal — no MUSTs, no field layout, no hash
  algorithm named, no genesis constant; pinned SHA-256 in
  `planning/brc-coverage.json`:
  `31d4fbe917e5cb80c35ff800a9639cedffd9606c0080a2e3f0d04398fe4cb81d`)
- **Normative dependencies read:** none stated; Bend invents a local
  profile (acknowledged in `state-machines.md:26-29`).
- **Bend modules reviewed:** BRC-60 section of
  `pkgs/protocols/state_machines.bend` (same file also holds BRC-171/172 —
  not credited here). Outside public `library.bend` graph.
- **Review date / mode:** 2026-12-09; inspection only (verifier
  re-verified directly at `:177-213`). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**bounded local profile;
  clause "state transition records" overstates**).

## 1. What the BRC requires

Abstract model only: single non-final transaction holds whole chain
instead of dependent-tx UTXO chain (lines 8, 15, 31); each event hash
contains predecessor hash so tampering forces recomputation (24);
hash-linking with incremented sequence + previous-event hash (8, 31);
first event in an output, final output carries final event + previous
hash (31); holder validates correct event set, "only one transaction
registered on-chain" (33); auditability by tracing history (41).
Unspecified: field names/widths/encoding, hash algorithm, sequence
start/step, genesis value, tx/script/merkle binding, payload semantics,
authorship, state names/transitions.

## 2. Bend implementation map (`state_machines.bend` BRC-60 section)

| Spec idea | Bend definition (`file:line`) | Notes |
|---|---|---|
| Event record with prev-hash | `StateEvent{event_id, prev_hash, payload_hash, sequence:U64}`; chain `{events, head_hash}` (`:79-91`) | No txid/outpoint/script/state fields — on-chain model unbound (§5.1) |
| Per-event validity | Nonempty id, both hashes exactly 32B, sequence > 0 (`event_valid`, `:177-184`, verified) | Local profile |
| Hash-linking | `event_hash = SHA256d(id ‖ LE64(seq) ‖ prev ‖ payload)` (`:186-189`, verified) | **Invented profile** (spec names no hash/encoding) |
| Ordering | `digest == prev_hash && sequence > prev_seq` strict-increase (`:204-208`, verified) | Any increase, not +1; gaps accepted (fixture seq 4294967297) |
| Head/final check | Final digest byte-equals `head_hash`; entry requires 32B predecessor+head, `prev_seq` starts 0 (`:202-213`, verified) | Caller-supplied anchor/head only |
| Genesis/root | **No constant** — caller `predecessor` parameter, shape-checked only | Host-authenticated (§5.4) |

Exposure: module outside public graph (`library.bend:64-75` imports end
before it; triage scope_limit confirms).

## 3. Correctness argument

Within one batch, validation is exactly local-profile consistency:
each event's digest must equal the next event's `prev_hash`, sequences
strictly increase, final digest equals claimed head, both endpoints
32-byte shaped. Tamper evidence is real (any field change breaks the
chain, lanes pin id/sequence/payload changes with recomputed heads).
But consistency is relative to caller-supplied endpoints: any
self-consistent chain from any seed validates, batches restart at
`prev_seq=0` (cross-batch continuity is caller's), and payloads are
opaque hashes never recomputed from preimages. There is no state
machine semantics at all — no states, transitions, authors, or payloads.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed event/chain records + `event_valid` gate | No tx/script binding representation |
| Vectors | 15 compiled lanes vs independent Node SHA256d+LE64 oracle: single/two-event, empty-at-seed, bad-head/malformed, payload-as-head, id/seq/payload-changed, wrong-anchor, payload-as-previous, equal-seq, zero-seq, nonbyte rejects (`event_chain.mjs:27-41`) | `equal/zero-sequence` lanes isolate strict-> with recomputed heads — good. **Not bound in capability evidence** (see below) |
| General proof | Closed laws only: sample event ok/reject, empty-hash boundary, sample chain reject (`LAWS.bend:10715-10848`); manifest `quantified: false` | Positive chain law moved to fixture (legacy ledger); no ∀ tamper/ordering theorem |
| Kernel | Reflexivity proofs; manifest `kernel_checked: false` | Inspection-level verdict only |

Repo cross-check (traceability defect): clause
`60/hash-chain-state-event-validation` cites **only the 4 closed laws,
zero fixtures** — the gate-wired 15-lane compiled suite exists but is
not bound by fixture id, despite the assumption text referencing it.
Clause phrase "state transition records" is not evidenced by any code
(no state fields exist).

## 5. Gaps, divergences, and adapter-delegated parts

1. **On-chain anchoring absent:** no txid/outpoint/script/merkle fields;
   single-transaction model (spec S1/S4/S5) unbound. Ledger: "On-chain
   transaction binding is open."
2. **No state-transition/payload semantics:** records carry opaque
   payload hashes (preimage never recomputed), no states/actions/
   authors/signatures; capability clause's "state transition records"
   overstates (§4).
3. **Ordering incomplete:** strict increase within batch only; +1 not
   required (local policy); cross-batch restart at seq 0 possible;
   truncation/fork by endpoint choice undetectable (empty batch valid
   iff head==predecessor, local policy).
4. **Genesis unauthenticated:** caller predecessor shape-checked only;
   both endpoints must be host-authenticated (ledger `:29-31`).
5. **Invented profile:** SHA256d encoding, 32B widths, seq>0 — spec
   leaves all to application; interop with any other profile impossible
   to claim.
6. Uniqueness of `event_id` unchecked across chain.

## 6. Verdict

**Bounded pass for the local hash-linkage + strict-sequence core; not
complete BRC-60 conformance.** Caller-anchored off-chain event-chain
validation (digest linkage, strict sequence, head equality) is
implemented and mutation-lane-evidenced. On-chain anchoring, genesis
authentication, cross-batch continuity, and any state-transition/
payload semantics remain host/open — and the capability clause's
"state transition records" wording plus fixture under-citation should
be corrected to match what exists.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind the 15 compiled lanes in clause 60 evidence; reword clause to
  "event-chain linkage" (drop "state transition records").
- If tx-anchored chains are ever required, add outpoint/script binding
  as a separate reviewed layer.

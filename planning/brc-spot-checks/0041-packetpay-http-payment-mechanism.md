# BRC-41: PacketPay HTTP Payment Mechanism — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0041.md`
  (pinned SHA-256 in `planning/brc-coverage.json`: `4ce9278b0d9d491310c6d4b1d3909dc1d6316cc3451fbc8f5b4e1cfb3ac95dc3`.
  Historical per its status note line 15 — current authenticated HTTP
  monetization is BRC-105; PacketPay JS packages deprecated.)
- **Normative dependencies read:** BRC-29 (payment payload + recipient
  validation duty, 0029.md lines 147, 181), BRC-31 (Authrite stage 1),
  BRC-105 (contrast: everything PacketPay lacks).
- **Bend modules reviewed:** `pkgs/protocols/http_payments.bend`
  (PacketPay slice + separate BRC-105 verifier in same file),
  `pkgs/protocols/http402.bend` (BRC-120/121/166 — *not* BRC-41),
  `pkgs/protocols/private_remittance.bend` (BRC-105 verifier core).
- **Review date / mode:** 2026-12-09; inspection only (packet decisions
  re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**legacy header shapes only;
  no transport, JSON, BRC-29 verification, or settlement on this path;
  capability clause text overstates**).

## 1. What the BRC requires

Entire normative content is three headers (0041.md lines 23–25):
`x-bsv-payment-satoshis-required` (402, provider→consumer),
`x-bsv-payment` (consumer→provider, "a JSON stringified object
representing a BRC-29 payment"), `x-bsv-payment-satoshis-paid`
(provider→consumer on success). Five-stage flow (lines 31–35):
BRC-31 authentication → 402 + required header → consumer constructs
BRC-29 payment for the required amount → provider "verifies the payment
using BRC-29, and processes the request if the payment is valid" →
paid header acknowledges. Duties restated lines 41–45 rely on BRC-29 +
BRC-31 implementations. BRC-41 specifies **no** derivation-prefix
header, nonce, address, version, identity-key header, transaction
encoding (base64 vs numeric array), error codes, replay rule, or
amount-comparison rule beyond "for the required amount" — all delegated
to the BRC-29 payload (and reputation: BRC-29 lines 93–94, 181: malformed
byte representations MUST be rejected before wallet submission; decoding
alone establishes nothing).

## 2. Bend implementation map (`pkgs/protocols/http_payments.bend` only)

Banner scopes BRC-41 to "challenge/paid satoshis headers (decimal,
u64-checked) and the `x-bsv-payment` presence check" (`:38-39`), with
"WHAT THIS MODULE IS NOT: No HTTP, no JSON parsing, no wallet …
No 402 server" (`:42-47`).

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `…-satoshis-required` decimal | `packet_challenge_decision = satoshis_header_decision` (`http_payments.bend:529-530`, verified) → decimal/u64-checked parser (`:383-448`) | Stricter than spec's bare "number" (local policy) |
| `…-satoshis-paid` decimal | `packet_paid_decision` identical function (`:532-533`, verified) | **Never compared** to required amount or any verified output — independent string checks |
| `x-bsv-payment` BRC-29 JSON | `packet_payment_decision` = `string_nonempty` only (`:360-361`, verified); comment `:535-536`: "its structure is not pinned here. Presence is checked" | Any non-empty garbage `"accepted"` — no JSON parse, no prefix/suffix/sender fields, no encoding check, no verify |
| 402→pay→verify→paid flow; BRC-31 stage | **Absent** (ledger ADAPTER rows) | No HTTP anywhere in adapters/cli for PacketPay (searched) |
| Real verifier in same file | `verify_brc105_payment` (`:595-627`): binding gate → base64 decode → BRC-29 derivation check → `verify_atomic_p2pkh_output` (SPV + exact script + ≥ required, single output) | **BRC-105 only, unreachable from `packet_*`** — must not be credited to BRC-41 |

`http402.bend` implements BRC-120/121/166 with different headers; its
only touch is reusing `decimal_header`. No combined PacketPay decision
exists (no challenge+paid+payment gate, no paid==required check).

## 3. Correctness argument

The packet slice proves exactly three shape predicates: satoshis
headers are canonical decimal u64 strings, payment header is nonempty.
That is correct as far as it goes — the module and ledger say so
("IMPLEMENTED (presence only)", `http-payments.md:42`). Everything the
spec's flow actually asserts (Authrite session, BRC-29 construction,
provider verification, amount relation, acknowledgment semantics) has
no Bend counterpart on this path. The BRC-105 verifier's correctness
(BRC-29 derivation + SPV + script + ≥amount on one output, anti-replay
prefix binding) is real but belongs to BRC-105's document — including
its base64-only transaction demand, which would *reject* legitimate
legacy/PeerPay numeric-array or multi-transaction BRC-29 forms that
BRC-41's payload could carry.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Three one-line decision functions (`http_payments.bend:529-536`) | No JSON/amount/binding representation |
| Vectors | 4 packet lanes: challenge ok/bad, payment ok (literal JSON string, never parsed)/empty (`conformance/fixtures/http-payments/contract_fixtures.jsonl:1-4`) | **No `packet-paid` lane exists** — paid-header check is fixture-less. payments-swaps-real `http-pay-brc105-*` lanes exercise none of `packet_*` |
| General proof | **No BRC-41 law exists** (packet search in `LAWS.bend` hits only unrelated overlay laws; file's seven laws are BRC-105/118) | Quantified BRC-105 fail-closed gate law exists (`:15455-15468`) — BRC-105 scope |
| Kernel | Manifest: `validated: false, quantified: false, kernel_checked: false`, `fully_conformant: false` | Inspection-level verdict only |

Repo cross-check: clause `41/cl-041-packet-payment` is
`delivered-bounded` but its text — "address and nonce binding …
all three fields satisfy the exact profile" — describes **BRC-105**
(`binding_decision`), not BRC-41 (no address/nonce exists in the spec)
and not the `packet_*` code (two independent decimal checks + presence).
Its assumption "the port is typed unavailable" is also stale vs
`HttpPaymentAvailable{}` (which is BRC-105's availability switch).

## 5. Gaps, divergences, and adapter-delegated parts

1. **No transport/flow:** no 402 server/client, no header emission/
   reading over HTTP, no JSON parsing anywhere shipped.
2. **No BRC-31 Authrite** (stage 1): payments bind to no authenticated
   session; replay unchecked at this layer.
3. **Payload verification absent:** malformed JSON/garbage accepted by
   presence check, contra BRC-29 line 181's MUST-reject for malformed
   representations (host must reject before claiming acceptance).
4. **Encoding variants unhandled:** base64 vs numeric-array vs legacy
   BRC-8 `transactions[]` — packet path accepts all indiscriminately;
   the only real verifier demands BRC-105 base64 + suffix + prefix-match,
   rejecting legitimate legacy forms. No adapter between them exists.
5. **Amount semantics absent:** required/paid/output amounts never
   related on packet path; exact-vs-at-least unresolved (BRC-105 path
   implements at-least, single-output only — multi-output BRC-29
   payments unverifiable there).
6. **Evidence holes + clause defects** (§4): no paid lane, no packet
   law, clause text conflates BRC-105 binding into BRC-41.

## 6. Verdict

**Partial/bounded-legacy-shape only — not an end-to-end BRC-41
implementation.** Decimal satoshis headers + payment-presence check are
implemented exactly as far as the module's own banner scopes them, with
4 shape fixtures (and a fixture-less paid check). The BRC-29
derivation/SPV verifier, binding laws, and real-crypto fixtures in the
same module/suite are BRC-105's and must not be credited here. The
capability clause text should be rewritten (address/nonce binding is
not BRC-41) and its stale availability assumption refreshed.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add a `packet-paid` fixture lane; correct clause `41` text/assumption.
- If PacketPay interop is ever required, it needs a host HTTP adapter +
  JSON/BRC-29 payload parser + verifier composition (new work, with
  encoding-variant fixtures) — none of which exists today.

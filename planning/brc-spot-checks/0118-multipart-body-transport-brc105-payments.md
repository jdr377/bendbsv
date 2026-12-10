# BRC-118: Multipart Body Transport for BRC-105 Payments — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0118.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `02be19d8b8ee7ce89bf5129d74380b4e6f2a0fe84ceb161f1f29a8e12fcd3cbb`)
- **Normative dependencies read:** BRC-105 (semantics unchanged, doc 0105),
  BRC-103/104 (auth-before-extraction), RFC 7578 (multipart — host parsing).
- **Bend modules reviewed:** transport section of
  `pkgs/protocols/http_payments.bend` (`transports_decision :497` —
  verified; multipart/boundary decisions `:515-519` per research).
  No HTTP machinery in `cli/`/`adapters/`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**BOUNDED/PARTIAL: record decisions over host-supplied parts; detection/parsing/reconstruction/selection/auth-order adapter duties; absent-header default missing in code**).

## 1. What the BRC requires

Transport-only: BRC-105 semantics unmodified, only payment-byte location
differs (41–43). Negotiation: server advertises
`x-bsv-payment-transports: header,multipart` (49–53); names
header/multipart (55–56); **absent ⇒ MUST assume header-only** (57);
servers SHOULD include on all 402s (58). Client: header if fits SHOULD
(64); MUST multipart if oversize+advertised (65); SHOULD attempt header
if oversize+unadvertised (66); 8KB threshold recommended (68). Body:
`x-bsv-payment` part (application/json, required) + `body` part
(optional) (72–77); identical payment JSON (79–87); body may omit if
none (89); other headers unchanged (91). Server: Content-Type
`multipart/form-data` ⇒ extract else header (139–144); both → identical
§6.4 pipeline (144); MUST reconstruct handler-visible body+CT only,
MUST NOT expose wrapper/payment (146). Boundary SHOULD random,
`----BsvPayment{16 hex}` (148–156). Security: BRC-103/104 auth MUST
verify **before** multipart extraction on full raw request (170–171);
replay via prefix unchanged (176–177).

## 2. Bend implementation map

Module self-scopes negation+shape+boundary, explicitly not
HTTP/JSON/wallet/internalize (`http_payments.bend:33-46`). BRC-105
records in same file must not be credited here.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Transport enumeration | Only `header`/`multipart` admitted (`:291-292`); comma-split/trim fold (`:376-381`); `transports_decision :497` (verified) requires ≥1 entry | |
| Absent⇒header-only (57) | **Not in code:** empty string rejected (fixture `:23`); host must default before calling | Contradicts ledger IMPLEMENTED claim (`http-payments.md:75`) |
| Multipart part shape | Record `{name,content_type,payload_bytes:Nat}` opaque payload (`:67-68,227`); only payment/body known; duplicates bad; payment CT exactly `application/json` (`:233-418`) | No RFC7578 byte parsing (host supplies parts) |
| Boundary shape | `----BsvPayment` prefix + exactly 16 hex (`:518-590`) | Shape only, no generation entropy |
| Server detection/reconstruction (139–146), client selection/8KB (64–68), auth-before-extraction (170) | **Absent** (adapter rows) | No Content-Type dispatch in Bend |
| Envelope identity | Reuses 105 `ParsedPayment` + prefix binding (`:57-58,322-325`) | Correct reuse, not 118-specific evidence |

## 3. Correctness argument

Record-level decisions are fail-closed and shape-correct (known names
only, duplicate rejection, exact CT, boundary length/charset). But the
spec's behavioral core — detection, reconstruction invisibility,
auth-ordering, selection policy, absent-header default — lives entirely
in host code that doesn't exist here; Bend receives already-extracted
part records, so extraction correctness is untestable in this layer.
Real 105 verifier fixtures exercise `ParsedPayment`, not multipart feed.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed transport/part/boundary decisions | Payload opaque (`Nat` size only) |
| Vectors | 10 lanes: transports ok/single/bad/empty, multipart ok/missing/unknown/bad-CT, boundary ok/bad, per-section oracles (`http-payments/...:20-29`); recorded 30/30 suite | Record predicates; empty-transports lane pins the §2 default gap |
| General proof | Closed vectors only (`LAWS.bend:8642-8671` "no universal claim"); quantified law nearby is BRC-105's | No quantified 118 law |
| Kernel | `kernel_refs:0` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `118/…` ("negotiation enumerated; part shape
enforced; envelopes typed binding", `delivered-bounded`; assumptions:
HTTP adapter, token-matched CT, RFC7578 excluded) accurate. Ledger
absent-header IMPLEMENTED claim stale vs code/fixture.

## 5. Gaps, divergences, and adapter-delegated parts

1. **End-to-end absent** (main finding): RFC7578 parsing, detection, reconstruction, auth-ordering, selection — all adapter.
2. **Absent-header default missing in code** (§2) — host must pre-default.
3. Exact-string CT only (no parameters/casing) — labelled assumption.
4. Host: HTTP server/client, boundary generation entropy, 105 pipeline invocation, replay store.

## 6. Verdict

**BOUNDED/PARTIAL.** Delivered-bounded transport-record decisions over
host-supplied parts; not BRC-118-conformant end-to-end. `fully_conformant:false`
correct. Fix ledger absent-header claim or implement default in decision fn.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement absent⇒header-only default inside `transports_decision` (or correct ledger to ADAPTER).
- If transport required: adapter multipart parser + detection/reconstruction lanes feeding 105 verifier.

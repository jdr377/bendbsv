# BRC-27: Direct Payment Protocol (DPP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/payments/0027.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `15375f0fff3237b6dce0d1803b84c80f3a30c91e758843f3a1bf7d79b4556d62`;
  status caveat lines 17–19: standalone/external legacy protocol, not
  part of the ts-sdk BRC-100 surface)
- **Normative dependencies read:** BRC-54 (HybridPaymentMode), BRC-55
  (HTTPS transport) as referenced at 0027.md line 167.
- **Bend modules reviewed:** `pkgs/protocols/dpp.bend` (sole DPP module),
  `conformance/dpp_contract_runner.bend`, payments-swaps-real addendum
  lanes.
- **Review date / mode:** 2026-12-09; inspection only (typed records and
  decision wildcards re-verified directly). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**record-shape contract only;
  no JSON, transport, mode semantics, or cross-message binding**).

## 1. What the BRC requires

Three JSON messages (line 65; JSON is the wire format, line 29):

- **PaymentTerms:** `network` required (production `"bitcoin-sv"`),
  `version` required, `creationTimestamp` required, `paymentUrl`
  required https, `modes` required map; optional `outputs` (deprecated),
  `expirationTimestamp`, `memo` (≤50 chars), `beneficiary`, `policies`
  (lines 73–82).
- **Payment:** `modeId` + `mode` object required; optional `originator`,
  deprecated hex `transaction`, `memo` (lines 90–94).
- **PaymentACK:** `modeId` + `mode` required; optional `peerChannel`,
  `redirectUrl` (lines 102–105).
- Components: Mode = `modeId`+`description`+`requirements` all required
  (lines 117–119); Beneficiary name/email/address/paymentReference
  required (127–132); Originator `name` required (148–153); PeerChannel
  host/token/channel_id required (161–163); `policies.requiredOriginatorFields`
  (140). DPP proposes only HybridPaymentMode (BRC-54, line 113);
  transport is BRC-55 (line 167).

## 2. Bend implementation map (`pkgs/protocols/dpp.bend`)

Typed records, no JSON parsing (header `:21-52`; records `:59-102`,
verified — note `PaymentMode{mode_id, description}` at `:83-84` has
**no `requirements` field**, and `Payment.mode_payload` is an opaque
`String` where the spec has a `mode` object):

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| `network == "bitcoin-sv"` | `payment_terms_decision` (`dpp.bend:609-612`, verified) | Stricter than spec "should" — fail-closed, ledger-recorded |
| `version` nonempty; memo ≤50 | version nonempty-only; memo ≤50 **UTF-8 bytes** | Bytes stricter than spec's 50 *characters* for multibyte text |
| `paymentUrl` https | `"https://"` prefix only (`:167-168, 508-513` per research) | No host/path/TLS check |
| Modes ≥1 | Count-only (`:241-242, 448-453`) | Empty mode_id/description and duplicate ids pass; `requirements` unmodelled |
| Beneficiary all-four | Nonempty checks when present (`:297-300, 385-390`) | `avatar/extendedData` dropped |
| Timestamps/policies | **Wildcarded** (`PaymentTerms{…, _, _, memo, …, _}` at `:611`, verified) | No ordering/expiry; policies never consulted |
| Payment/ACK decisions | mode_id + payload nonempty; originator.name if present; peerChannel all-three if present (`:515-523`) | No `modeId ∈` Terms.modes binding; ACK `redirect_url` unchecked; Payment `memo` ignored |
| Hybrid mode (BRC-54) | NativeOutput hex-script + description ≤100B; options ≥1 nonempty id (ids list, not id→transactions map); hybrid payment = optionId + ≥1 hex-valid tx strings; hybrid ACK = ≥1 64-hex id (`:320-578` per research) | Option *contents*, STAS/token outputs, inputs, policies, ancestors: recorded GAPs; non-transaction hex passes as a "transaction" |
| Transport/wallet | `DppUnavailable{}` ports (`:185-196`) | BRC-55 routes/codes/size limits/TLS all host |

Later addendum (not in decisions): `verify_dpp_remittance_signature`
(ECDSA over a locally-defined `SHA256(sender|reference|payload)` preimage
— **not in BRC-27/28 text**) and `verify_dpp_beef_spv` delegating to
`SpvPackage` (`:629-657`); neither is called by `payment_decision`. The
module header still claims "BEEF SPV is not performed" (`:51-52`) — stale
relative to `:646-657`.

## 3. Correctness argument

What is proved is per-record field shape: correct network string,
nonempty version/mode bindings, https prefix, memo bound, beneficiary/
originator/peerChannel completeness-when-present, and hybrid-mode
surface shapes (hex scripts, ≤100-byte descriptions, 64-hex ACK ids).
There is deliberately no cross-record semantics: mode satisfaction,
amount-vs-invoice, required-originator-fields enforcement, and JSON
round-tripping cannot be expressed over these records, so no correctness
argument beyond the decision predicates exists — nor does the capability
ledger claim one.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed records + closed decision strings (`"rejected:network"` etc.) | `mode` object collapsed to opaque string (runner proves `"{}"` passes) |
| Vectors | 33-lane DPP contract suite (terms/payment/ack/hybrid/ports; ledger-recorded 33/33, not re-run here); payments-swaps-real real-crypto lanes for the addendum functions (`dpp-remit-sig-{valid,forged}`, `dpp-beef-spv-valid`) | Runner constructs Bend records — no JSON bytes ever parsed |
| General proof | Closed laws: terms ok/bad-url, hybrid ack/native-output, three unavailable-port pins (`LAWS.bend:8614-8639`); quantified only for addendum's bad-BEEF-domain gate (`:15500-15507`) | No law pins `payment_decision`/`payment_ack_decision` directly |
| Kernel | Reflexivity proofs for closed laws; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `27/cl-027-payment-terms` is
`delivered-bounded` with assumptions "DNS, HTTPS and wallet execution
are adapters; this boundary decides the records only" and "Terms
negotiation end-to-end is out of scope". Accurate. (Neighbouring
capability rows conflate BRC-54/55 titles — the "55" row's clause text
overstates transport coverage; transport is adapter-only.)

## 5. Gaps, divergences, and adapter-delegated parts

1. **No JSON layer:** parsing/serialization, duplicate/unknown-field
   handling are host duties; fixtures exercise records, not wire bytes.
   Deprecated `outputs`/`transaction` fields are dropped from records.
2. **Mode semantics absent:** `requirements` unmodelled; no
   `modeId`-in-Terms binding; policies carried but never enforced;
   hybrid option contents unchecked (hex-validity only).
3. **Timestamps/expiry unchecked** (wildcarded) — an expired
   PaymentTerms is accepted by the decision function.
4. **BRC-55 transport absent:** routes, status codes, 10MB limits, TLS —
   all host. Memo bound is bytes-vs-chars stricter; network check
   stricter than spec "should".
5. **Stale header:** "BEEF SPV is not performed" (`:51-52`) vs
   `verify_dpp_beef_spv` at `:646-657`.
6. Module is outside the public `library.bend` graph.

## 6. Verdict

**Delivered-bounded record-shape contract only; not whole-BRC
conformance.** The strict field checks (network, https prefix, memo,
beneficiary/originator/peerChannel completeness, hybrid surface shapes)
are implemented and fixture/law-evidenced exactly as the capability
clause scopes them. JSON, HTTPS/BRC-55, wallet execution, mode
semantics, and cross-message binding do not exist in Bend. Any
end-to-end DPP claim would be false.

## 7. Suggested follow-ups (separate tasks, not done here)

- Fix the stale header line; consider checking `modeId` membership and
  `requiredOriginatorFields` in the decision layer (small, contained).
- Correct the neighbouring BRC-55 capability clause title/text conflation.

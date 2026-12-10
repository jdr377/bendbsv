# BRC-211: Signed On-Chain Reachability Manifest — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0211.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `cfc66c076324ccf33d5b8bfa674f6d6c4f11106aed285a904df8bdb0f6ba5696`)
- **Normative dependencies read:** BRC-194 shared canonical JSON
  renderer (token path shares reader/renderer, ledger `:396-397`).
- **Bend modules reviewed:** verifier in `pkgs/protocols/live_services.bend`
  (`verify_manifest :2831` — verified; ranks/order/floor `:1259-1599`
  per research). Shared suite via `check_receipts...:17,123`.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PARTIAL delivered-bounded: verifier/selection/ordering/pin decision real; publishing/retrieval/probing absent**).

## 1. What the BRC requires

Signed manifest, pinned issuer key, highest seq ≥ stored floor, endpoints
tried in order (7). Payload v/service/seq/updated_at/endpoints; endpoint
kind/url/priority(default100) (81–99); signer MUST reject non-integer and
>2⁵³−1 (101). Signer MUST NOT emit kinds outside six; verifier ranks unknown
99 (109,120). Token `B64URL_NOPAD(wire_json) "." DER_SIG_HEX` split last
dot (128–138). Canonicalization recursive sort/no-whitespace/UTF-8
(144–154); verifier MUST canonicalize same decoded object it reads (156).
Domain `bsv-reachability-v1`, `SHA256(DOMAIN‖0x00‖canonical)`, low-S DER
(160–170). 7-step verification signature(step3) before semantics, MUST NOT
throw (185–195). Floor only rises, equal passes, select greatest valid seq
(201–205). On-chain carrier TKRM1/ordinal forms marker TKRMREG1+scripthash
(211–251); client MUST NOT trust "found on chain" (260). Ordering
(priority,rank,url), filter before probe, FallbackResolver probe semantics
(266–277). Build-pin authoritative conflict=refuse dev-only override
(283–300); offline custody (304). HTTP token `GET <base>/reachability`
(319–321).

## 2. Bend implementation map

| Requirement | Bend disposition (`live_services.bend`) | Notes |
|---|---|---|
| Kinds/ranks/order | `rank_of_kind` six 0–5 unknown99 (`:1259-1261`); `endpoints_ordered` (`:1334-1341`) | Exact |
| Payload profiles/floor | Signer/verifier profiles (`:1429-1436`); `floor_ge` (`:1438-1441`); `select_current_manifest` (`:2854-2861`) | Equal-passes/greatest-valid |
| Token split | Last-dot `token_split` (`:1568-1569`), `candidate_ok` (`:1597-1599`) | ✓ |
| Signature verify (real) | Preimage domain‖0x00‖canonical via shared renderer + `verify_der_ecdsa(True)` low-S (`:2793-2800`); `verify_manifest :2831` (verified) step order | Canonical bytes via 194 renderer (shared reader/renderer) |
| Issuer/pin resolution | `resolve_issuer_key` §11 rule (`:1539-1545`); pin match/conflict laws | Decision present |
| Signer production | **Absent adapter:** low-S signing, monotonic seq, onion warn (ledger `:475,493,550`) | Issuance host-side |
| Carrier emission/extraction | **Absent:** TKRM1/ordinal emission not implemented; tx extraction GAP except candidate filter (ledger `:500-508`) | Publishing missing |
| FallbackResolver/probe/HTTP source/bootstrap | **Absent adapter** (ledger `:520-541`) | Client runtime host-side |
| Pinship/ceremony/floor persistence | Host duties (ledger `:491,528,533`) | Durable state external |

## 3. Correctness argument

Verification equalities hold: last-dot token split, canonical-object
identity (same decoded object rendered for preimage — no reserialization
drift by construction), domain/NUL preimage, low-S enforcement, floor
monotonicity, ordering tuple, pin conflict refusal. Floor/pin *persistence*
and probe behavior are caller/state duties; verifier proves manifest
authenticity+selection, not reachability liveness.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed manifest/endpoint/pin records | No signer/carrier types |
| Vectors | Vectors A–F: digest, rollback reject, tampering, select-latest, additive-D, min-reader-E, version-F (`verified_manifest.mjs:41-81` spec-oracle) | Verifier-side complete |
| General proof | Closed laws marker/rank-unknown/floor/pin/order/last-dot (`LAWS.bend:8206-8243`); no quantified manifest law (quantified neighbors are 199's) | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `211/…` ("service@version→URL, priority ordering,
sort/pin stability, unknown-kind/empty-URL refusal", `delivered-bounded`;
assumption probing adapter) accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Publishing/retrieval absent** (main bound, §2): signer, TKRM1/ordinal carrier emission, extraction, HTTP fetch, probe fallback.
2. Host: floor persistence, pinship ceremony, offline key custody, endpoint probing/ordering execution.
3. Shared-renderer coupling: 194 canonical bugs would propagate — note in ledger.

## 6. Verdict

**PARTIAL (delivered-bounded).** Verifier + selection + ordering +
build-pin decision genuinely implemented and fixture-backed (Vectors
A–F); on-chain publishing, retrieval, client probing not implemented.
Not whole-BRC conformant.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement signer + carrier emission/extraction adapter-side with A–F vectors round-tripped.

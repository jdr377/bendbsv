# BRC-170: Locked Content Header (LCH) — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/apps/0170.md` (1545 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `2328a2ce6d205dfe9f89dc0f1abea4a4c4da0fc09fa94f68be0a00d52c8d153e`)
- **Normative dependencies read:** BRC-77 anyone signatures, BRC-78 CEK
  grants, BRC-105 payments (105 core), ODRL 2.2 (adopted profile).
- **Bend modules reviewed:** `pkgs/protocols/licensed_content.bend`
  (`parse_lch_file :441`, `verify_lch_signed_object :550`,
  `verify_raw_cek_grant :754` — verified). Traps: first block (`:64-147`)
  is not LCH wire; §198 packet code (`:786-850`) is **BRC-198**, not 170.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE (bounded): real pure crypto core inside explicitly bounded claim; licensing/payment/composition majority unimplemented**).

## 1. What the BRC requires

Framing `4c434801` + u64be header length + deterministic CBOR; trailing
ciphertext length/SHA-256 match or ≥1 locator (124–133). Deterministic
CBOR: text-only keys, no dup/indefinite/tags/floats, NFC, reject ≠
re-encoding (143–150). IDs `SHA256("LCH/"‖T‖"/1"‖0x00‖CBOR(B))` over 17
object types (200–215); BRC-77 anyone sigs, signer=role (228–232).
ODRL 2.2 profile IRI, `invalid` conflict only (394–402); fail-closed
8-step policy (505–516). Authority chains ≤16 links, cycle/widening
reject, revocation freshness ≤86400s via chain-status (371–388).
Pricing arithmetic checked overflow (634–663); segmented AES-256-GCM,
one CEK/period, partition+AAD (693–738). Full core = BRC-105+BRC-78+
segmented GCM (852–886); multipay signed readiness, per-payee delivery,
`#receipt-complete-v1` mandatory (951–1043); `#authorized-output-v1`
fallback (1093–1157); deterministic-CBOR HTTP binding (1202–1210);
C2PA composition (1232–1293).

## 2. Bend implementation map

Module scopes itself (`licensed_content.bend:190-194`): framing,
preimages/IDs, BRC-77, validity, segmented AES-GCM decryption, CEK grants.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Framing/lengths | `parse_lch_file :441` (verified) magic split (`:403-442`); CT len/digest + locator rule `verify_lch_container_ciphertext :474` (`:454-475`) | Exact-shape |
| IDs/signatures | Preimage/ID (`:501-516`); `verify_lch_signed_object :550` (verified) anyone-verifier + role check (`:528-551`) | Body opaque bytes (below) |
| Periods/segments/grants | Half-open interval (`:554-567`), descriptor/period (`:601-636`), segment open KeyID+AAD (`:660-729`), raw/BRC-78 CEK grants version `42421033` (`:754-780`, verified) | Real crypto core |
| Deterministic CBOR | **Absent:** no decoder/re-encoder in `pkgs/`; `cbor_body` opaque (`:510-516`) | Canonicality unverifiable in Bend |
| ODRL policy | **Absent:** zero `ODRL` hits in `pkgs/` — no parse/conflict/permission/duty evaluation | Licensing core missing |
| Authority chains/revocation, body schemas (Header/Asset/Offer/License), Quote/Demand/Readiness/Delivery/Receipt construction | **Absent** (type names only `:234,490`) | Composition host-side |
| Multipay fallbacks, HTTP binding, C2PA, endpoints/SSRF | Absent | Transport/host duties |

## 3. Correctness argument

Delivered crypto equalities (frame digest/length, ID preimage, anyone
signature + role equality, half-open period arithmetic, AAD-bound
segment open, KeyID-committed CEK grants) are sound pure verifications.
Licensing semantics — the spec's center of gravity (ODRL evaluation,
authority/revocation, offer/license schemas, multipay receipts) — have
no representation, so "locked content" policy outcomes are unevidenced.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed frame/object/grant records | No ODRL/CBOR/policy types |
| Vectors | `verified_lch.mjs` compiled suite (recorded) | Not re-run here; BRC-190 gates suite adjacent-not-170 |
| General proof | Narrow quantified: empty-periods reject ∀seg_count, detached-no-locator reject (`LAWS.bend:10686-10695`) | Gate laws only |
| Kernel | No gate re-run in this review; none bound beyond recorded | Inspection-level verdict only |

Repo cross-check: clause `lch-envelope-and-period-validation`
(`delivered-bounded`; assumption fenced to envelope/header + host
adapters) accurate. Module self-scope (`:190-194`) matches.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Licensing majority absent** (main bound, §2): ODRL, CBOR canonicality, authority/revocation, schemas, multipay construction, C2PA, HTTP.
2. Host: HTTPS/DNS, BRC-100 wallet, payee/issuer servers, UHRP/CHIRP storage, DRM playback.
3. Traps: pre-LCH hash-shape block + BRC-198 packet code in same file — never credit to 170.

## 6. Verdict

**FENCE (bounded), not full.** Real pure verification core (framing,
IDs, signatures, AES-GCM segments, CEK grants) inside explicitly bounded
claim; licensing/payment/composition majority unimplemented or
adapter-resident. Cite core lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- If LCH required: deterministic-CBOR codec first (unlocks canonicality), then ODRL evaluator + authority verification as scoped work.

# BRC-179: Signed Capability Manifest for Wallet and Tool-Server Method Exposure — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/wallet/0179.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `4e2fd46b3925e932a4fd6766ee2534f8847c312f4430eb7d26d220bd127eb07a`)
- **Normative dependencies read:** BRC-100 methods (exposed surface),
  BRC-116 permissions (gate adjacency — distinct, §2).
- **Bend modules reviewed:** `pkgs/protocols/features.bend`
  (`effective_enabled :274` — verified; header `:14-30` self-scope).
  Not in `library.bend` v2 imports.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE narrowest of batch: record-shape validator only; fingerprint/pin/gate machinery — the spec's core — absent/adapter**).

## 1. What the BRC requires

DOMAIN `bsv-capability-manifest/v1` byte-equal else reject (35–41).
Capability fields/trust projection (47–58); `id=product.surface.method`
MUST byte-equal join, printable ASCII only, unique/manifest (62–68).
Eight tiers in order (72–76); default-on iff READ|VERIFY (89–95);
unknown tier MUST reject (95). Manifest format/required fields (99–109);
fingerprint over `{id,tier,enabled}` only (117–130), allow non-bool/null
MUST reject (134); canonicalization+SHA256 (138–152); covered/excluded
fields (156–157). Load-time integrity (165–168); build pin MUST embed,
refuse construction mismatch, null pin testing-only (172–177); surfaces
without enforcer non-conformant (185–193). Decisions ALLOW/DENY_UNKNOWN/
DENY_TIER_DEFAULT/DENY_OPERATOR, no unknown=allow (201–219); gate MUST
pre-run before work/BRC-100/103 (223–231); overlay MUST fail loud
undeclared (235); error taxonomy structural/pin/decision (239–243);
internals MUST NOT list (256). Vectors 1–5 fingerprints f99054…/5f1cbe…/
058a0c… pin refusal (282–345).

## 2. Bend implementation map

Header self-scopes grammar/tiers/defaults/effective only; fingerprint +
signature typed UNAVAILABLE (`features.bend:14-30`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Tier taxonomy/defaults | Closed 8-tier type (`:142-150`), wire names (`:152-169`), default READ\|VERIFY (`:176-180`), `effective_enabled :274` (verified) | Exact |
| Record grammar | `CapabilityRecord{product,surface,method,tier,allow}` separate lists, no `id` field/description/grounded_in (`:182-183`); nonempty/printable/no-interior-dot per component (`:251-284`); schema equality (`:220-227`) | Join/uniqueness not constructed/checked (ledger GAP duplicate `:23`) |
| Fingerprint/pin/canonicalization | **Absent:** ports Unavailable (`:487-494`); spec Vectors 1–3 fingerprints zero repo hits (search-proven) | Load-bearing integrity missing |
| Four-valued gate + pre-work ordering + overlay fail-loud | **Absent:** no DENY_* decision type in pkgs/ (grep); effective_enabled is Bool only | Enforcement machinery missing |
| JSON manifest parse/load | Absent (ledger JSON ADAPTER `:25`) | Document layer host-side |
| Spec tension | §4 ASCII (68) vs §7.2 aside (152); Bend follows §4 | Recorded interpretation |

## 3. Correctness argument

Grammar/tier/default predicates are correct pure record logic.
Everything making manifest *signed/enforced* — fingerprint binding,
build-pin refusal, duplicate rejection, fail-closed gate decisions,
pre-dispatch ordering — is ported/absent, so Bend-valid records are
consistent with totally unenforced manifests.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed tier/record/effective predicates | No gate/manifest types |
| Vectors | 6 lanes (valid/schema ok/mismatch…) spec-oracles; capability cites 1 | Shape predicates |
| General proof | Closed laws only (`LAWS.bend:7729-7740`); no quantified law | Single-input pins |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `179/cl-179-capability` ("id grammar, taxonomy,
default-exposure; operator overlay", `delivered-bounded`; assumption
fingerprint preimage out of scope) accurate — assumption carries the gap.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Enforcement absent** (main finding, §2): fingerprint compute/verify, pin, duplicate rejection, gate decisions, overlay application, JSON load.
2. Host: manifest serving/signing, enforcer wiring into BRC-100 dispatch, operator overlay storage.
3. Spec §4/§7.2 ASCII tension — Bend choice recorded here.

## 6. Verdict

**FENCE (narrowest of batch).** Correct record-shape validator for
grammar/tier/default; spec's load-bearing machinery absent/adapter.
Cite shape lanes only, never manifest enforcement conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement fingerprint (canonical projection+SHA256) with Vectors 1–5 lanes + duplicate rejection before any gate claim.

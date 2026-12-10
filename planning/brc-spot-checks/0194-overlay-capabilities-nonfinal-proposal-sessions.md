# BRC-194: Overlay Capabilities and Non-Final Proposal Sessions — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0194.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `46bb8d9f658711410210e0cb271438d0cc5b90dff287ee28cce115ef11ce8a69`)
- **Normative dependencies read:** BRC-193 live lookup (§7 query base),
  BRC-104 peer match, BRC-196 steak-potatoes profile (matrix row).
- **Bend modules reviewed:** `pkgs/protocols/overlay_sessions.bend`
  (`capabilities_ok :2313`, `canonical_base_ok :1283`,
  `proposal_body_ok :2484`, `proposal_transition_ok :2682` — verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**PASS-bounded, strongest manifest/proposal guards in batch; §7 channel query absent, runtime stores host-side**).

## 1. What the BRC requires

Discovery: signed Capabilities at `GET /overlay/v1/capabilities`, sig
identity=identity, canonical HTTPS baseURL, BRC-104 match (13–33);
local-HTTP only by config (35); reject dup (kind,name)/profile IDs,
expired, wrong chain, issuedAt>expiresAt (37); digest + capability/
profile headers, no silent downgrade/payment (39–41). Profile matrix
lookup-live/proposal-v1/private-publish/paid-lookup/steak-potatoes/
eviction with auth/payment/params (45–56). Proposal: policy validator,
ProposalBody, sorted recipients/anchors, next=prev+1 naming
`digest("proposal",prevBody)`, provider CAS local only (62–80).
Endpoints put/get/finalize, distinct non-final namespace, exclusive
expiry+fences, explicit finalize only (84–90); conformance incl actual
domain policy (98). §6 closed matrix, canonical bases, retained
selection, ProposalState union, finalize CAS/idempotency,
author-document-v1 policy, non-final≠spend (102–131). §7 private
current-channel query under 193: exact query/rules, one head/channel
snapshot, indivisible groups, auth intersection/reset, durable journal
(135–233); client rules (235–255); conformance (257–272).

## 2. Bend implementation map

Header scope manifest/canonical/proposal/transitions; caller duties
certified time/scope, packet verification/settlement (`:45-85`).

| Requirement | Bend disposition (`overlay_sessions.bend`) | Notes |
|---|---|---|
| Capabilities record | `capabilities_ok :2313` (verified): dup/expired/chain/issued≤expires gates | Data only, "not authorization" (clause assumption) |
| Canonical base | `canonical_base_ok :1283` (verified) HTTPS/local-config | Exact |
| Proposal body/state/transitions | `proposal_body_ok :2484` (verified) sorting/revision naming; `proposal_state_ok` (`:2621`); `proposal_transition_ok :2682` (verified) | Envelope/state machine pure |
| Document policy | Finalize/commitment/anchor guards (`:4171-4193`), roles (`:5227`), authenticate (`:5471`), profile lookup (`:6039`) per research | Real guards, author-document specific |
| Quantified guards | Anyone-reject ∀ (§8355), document commitment/anchor/finalize-head, zero-wire-budget (`LAWS:8281-8379` narrow) | No quantified capabilities_ok/body_ok |
| §7 channel query | **Absent:** no proposal-channel-heads impl (ledger DEPENDENCY/GAP `:538`) | Live-query layer missing |
| HTTP discovery/selection persistence/stores/CAS heads/fences/clocks/finalize admission | Host duties (spec 84–90,102–126) | Runtime absent |

## 3. Correctness argument

Record-level guards are exact: canonical-base grammar, capability
dup/expiry/chain/time ordering, proposal sorting + prev+1 digest naming,
transition legality, document finalize commitment/anchor binding —
closed-law + verified-harness pinned (271 cases incl pinned-signature/
IPv6-base/document-finalization-SP V controls). Session *behavior*
(CAS heads, fences, expiry timers, finalize admission linkage) is
provider implementation beyond pure transitions.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed Capabilities/ProposalBody/State + guards | No store/session types |
| Vectors | 184 shared contract cases (194 subset incl capabilities-ok/kind-mismatch §6 oracles) + 271-case verified harness controls | Recorded, not re-run here |
| General proof | Closed core laws (`LAWS.bend:8021-8071` "no universal claim") + narrow quantified guards (`:8281-8379`) | No quantified capabilities/body theorem |
| Kernel | `kernel_refs:0` recorded (group-67 history for sessions module); not re-run here | Inspection-level verdict only |

Repo cross-check: clauses `194/cl-194-capabilities` + `cl-194-ordering-repair`
(`delivered-bounded`; assumption file-is-data, closed-vector scope) accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **§7 absent** (main bound, §2): current-channel head snapshot/query/log + client rules host/other work.
2. Host runtime: HTTP discovery, selection persistence, session/channel stores, CAS, fences, clocks, policy validators beyond author-document.
3. Capabilities-as-data: authorization decisions remain caller/gate layers (cf. 179 gate absent).

## 6. Verdict

**PASS-bounded (strongest on manifest/canonical-base/proposal-envelope +
document-finalize guards); full BRC-194 OPEN, §7 absent.** Cite guard
lanes/laws by name; never session-behavior claims.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement §7 query layer on live_services substrate if private channels required; add quantified capabilities_ok law.

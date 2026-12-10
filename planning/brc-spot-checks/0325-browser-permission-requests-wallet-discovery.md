# BRC-325: User-Initiated Browser Permission Requests for Wallet Discovery — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0325.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `62e4e2028ceebe303af373e611cdbf3407d07089c1a1f10c3d3af533528dce08`.
  Conformance by state table, no test vectors, 239.)
- **Normative dependencies read:** BRC-185 discovery (probe consumer),
  Permissions API names loopback-network/local-network-access.
- **Bend modules reviewed:** permission slice of
  `pkgs/protocols/wallet_discovery.bend` (states `:284-291`, mapping
  `:310-319,386-429` per research; ports `:329-339`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded decision slice only; browser query/primer/probe/recovery entirely adapter-side, exempt/unsupported collapsed**).

## 1. What the BRC requires

MUST call `navigator.permissions.query({name:"loopback-network"})` (retry
`local-network-access`) before first probe; MUST NOT probe-to-learn, infer
from probe failure, substitute stored flags (245–250). Five states/behaviours
unsupported/exempt/granted probe immediately; prompt→primer then eliciting
request; denied→no probe recovery surface (254–260). Non-prompting adapters
first; satisfying selection MUST NOT show primer/spend permission (284–287);
no activation in prompt MUST NOT probe coverage blocked/permission-required
(293–296). Eliciting exactly one same activation no 1000ms deadline (395–399);
dismissal MUST NOT retry/decline coverage blocked/permission-declined
(408–419). Denied MUST NOT probe recovery names browser settings path as
labelled alternatives primary repair detected w/o reload (484–496). Reporting
blocked causes permission-required/-not-requested/-declined/-denied;
DISCOVERY_BLOCKED + delivery not-sent (602–623).

## 2. Bend implementation map

| Requirement | Bend disposition (`wallet_discovery.bend`) | Notes |
|---|---|---|
| State decision mapping | `BrowserPermissionState{Granted,Prompt,Denied,Unknown}` (`:284-291`); granted→ProbeAllowed prompt→PrimerRequired denied→BlockedReport unknown→UnsupportedPermission (`:310-319`), origin-wrapped (`:386-429`) | 3-state faithful; **unsupported/exempt collapsed into Unknown** (§§264–272 split unmodeled) |
| Query-before-probe / no-infer / no stored flags | Absent: no Permissions API call in Bend (ports Unavailable `:329-339`) | Browser duty |
| Non-prompting-first / activation rules | Absent (selection policy record in 185 doc, no probe gating composition) | Adapter sequencing |
| Eliciting request (one, no deadline, dismissal) | Absent: primer-required decision only | UI/browser duty |
| Denied recovery surface | BlockedReport decision only; settings path/labels absent | UX host-side |
| Reporting causes incl not-requested/declined distinction | Partial: blocked-report generic; declined/not-requested causes unmodeled | Taxonomy gap |
| Probe execution (185 scan) | Absent ports (see 0185 doc) | Discovery runtime missing |

## 3. Correctness argument

Decision mapping equalities exact for granted/prompt/denied (probe/primer/
blocked) and fail-closed unknown→unsupported (never probe). Collapsed
unsupported/exempt loses spec's §3.3/§3.4 distinction (unsupported⇒probe
immediately vs exempt⇒probe) — actually both probe, so behavior converges,
but reporting/coverage semantics differ observably. All temporal/activation
invariants are caller sequencing.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed state/decision records | No browser API types |
| Vectors | Single cited fixture wd-browser-prompt (primer-required) | Thinnest lane set |
| General proof | 2 closed laws prompt→primer, denied→blocked (`LAWS.bend:7719-7723`); no quantified state law | Single-input pins |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `325/cl-325-browser-permission` (`delivered-bounded`,
1 fixture + 1 law cited) accurate for decision slice.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Browser behavior absent** (main bound, §2): Permissions query, primer content/timing/forms (§5,§9), eliciting request, waiting state, recovery surface, change-event watching, mobile/frame/worker (§11) — spec defines conformance by state table, no vectors (239).
2. Exempt/unsupported collapse (§2).
3. Host: browser API, discovery probe (185 ports), UX.

## 6. Verdict

**Delivered-bounded decision slice only.** Granted/prompt/denied decision
faithfully mapped + fixture/law backed; everything making BRC-325 a browser
standard (query, primer, eliciting request, recovery) adapter-side unverified
in Bend.

## 7. Suggested follow-ups (separate tasks, not done here)

- Split Unknown into Unsupported/Exempt states for reporting fidelity.
- Add granted/unknown lanes + state-table quantified law if budget allows.

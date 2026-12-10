# BRC-219: Wallet Permission Prompt Liveness Contract — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0219.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8b92d51f632486a4dd8287ff280c0922a5d252b211e558dc617883daf9ec09e7`.
  Lowercase RFC-style "must" throughout.)
- **Normative dependencies read:** BRC-116 permissions (PromptNeeded
  decisions — distinct module, §2), BRC-326 retry classes (Bend-invented
  terminals A4/A5, §2 trap).
- **Bend modules reviewed:** `pkgs/protocols/prompt_errors.bend`
  (phase table `:92-191`, terminals `:248-267` per research). **Not**
  `permissions.bend` (returns PromptNeeded only `:198,396-542`).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded transition model delivered; wallet conformance overclaim risk — UI/clock/transport/probe dispatch host-side**).

## 1. What the BRC requires

Interactive wallet MUST present prompt + keep pending until grant/deny OR
immediately error cannot-request; MUST NOT accept+fail-present+hang
(36–41). MUST NOT abort solely elapsed wall-clock; connected+active may
pend while undecided; apps SHOULD NOT impose permission timeouts (43–47).
Pending⇒prompt available: desktop attention, mobile native/in-app surface,
identify origin/capability/one-time-vs-persistent where available (51–57).
Grant MUST complete success; deny permission-denied; MUST NOT require
polling/retry/inference (61–65). Non-interactive MUST NOT hang: policy/
pre-grant satisfy OR clear permission/policy error; liveness interactive-only
(69–74). No-permission MUST NOT prompt; status/readiness/network/version/
auth probes MUST NOT prompt (78–80). Mobile preserve background/switch/lock/
suspension/orientation/navigation; resume keep/restore equivalent prompt or
lifecycle error; MUST NOT lose while pending (84–92). Termination/restart/tab
need not preserve, fail clearly when possible (96–98). Fixed-timeout wallets
SHOULD remove/limit transport/session failure (130).

## 2. Bend implementation map

Self-scope pure caller-event model, no clock/UI/transport (`prompt_errors.bend:5-17`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Phases/events/total table | Closed sums Idle/PendingUnprompted/PendingPrompt/Granted/Denied/Blocked/Cannot/Disconnected/PromptLost ×10 events (`:92-113`); illegal→BadEvent (`:119-120`) | Total table |
| No-timeout liveness | PendingPrompt×TimeElapsed→PendingPrompt (`:167-170`); PendingUnprompted×Elapsed→same (`:146-147`); terminals absorb except TimeElapsed no resurrection (`:184-191`) | Core invariant ✓ |
| Prompt-owed/Cannot terminals | Only post-accept (`:136-139`); immediate CannotPrompt/PolicyDenied (`:125-145`) | Accept-or-error-now modeled |
| Continuity | PromptRestored→PendingPrompt (`:161-162`); PromptLost→LostPhase (`:171-172`) | Caller-supplied events only |
| Grant/deny completion | Transitions (`:163-166`); terminals classified denied/blocked/cannot/disconnected/lost (`:248-267`) | **Trap:** Cannot/Lost retry classes are BRC-326 A4/A5 decisions, not pinned by 219 (ledger `:121-122`) |
| Prompt context (origin/capability/duration) | **Absent:** phase/event records carry no context fields (`:92-113`) | §51–57 unmodeled |
| Ports | Surface/clock/transport Unavailable; UI result MissingDependency (`:589-603`) | Runtime host-side |
| Probe/seekPermission suppression | Absent in model (dispatch duties, ledger `:56-57`) | Wallet wiring missing |

## 3. Correctness argument

Transition invariants hold by total-table construction: elapsed time is
identity on pending phases, terminals absorbing, out-of-order grant
refused (BadEvent), restore re-enters prompt. Totality is fixture-sampled
not quantified-proved (closed laws only). Observable wallet properties
(visible prompt, attention, mobile lifecycle mechanics, probe dispatch)
are event *suppositions* — Bend cannot distinguish real prompt from
claimed event sequence.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed phase/event/terminal records | No UI/context types |
| Vectors | Grant-flow, triple-elapsed-stays, unprompted-stays, policy-blocked, restored, out-of-order, lost-prompt lanes (219+326 oracles) | Recorded, not re-run here |
| General proof | Closed elapsed-pending + out-of-order laws (`LAWS.bend:5794-5845` "no universal claim"); no quantified ∀events law | Single-input pins |
| Kernel | `kernel_refs:0` recorded (interpreter-only history, native overflow noted ledger); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `219/…` ("transitions enforce pending/terminal,
continuity restoration, out-of-order refusal", `delivered-bounded`;
assumption UI/clocks host adapters) accurate at model scope.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wallet behavior absent** (main bound, §2): prompt rendering/context, seekPermission handling, probe suppression, deployment timeout removal ADAPTER; OS loss/restoration GAP G4, presentation/focus/ARIA GAP G5 (ledger `:111-112`).
2. Host: clocks, transport, mobile lifecycle, policy store.
3. BRC-326 terminal invention (§2) — label provenance, never cite as 219 pinned.

## 6. Verdict

**Bounded transition model delivered, not wallet conformance.** No-wall-clock-
timeout invariant + distinct terminals (denial≠blocked≠cannot≠disconnected≠lost)
faithfully modeled + fixture-covered. Everything observable — visible prompt,
clock, transport, mobile lifecycle, probe/seekPermission dispatch — host-adapter
by design; calling this BRC-219 conformance would overclaim.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add quantified total-table law (∀phase/event illegal→BadEvent) if budget allows.
- Label BRC-326 A4/A5 provenance in ledger/claim text.

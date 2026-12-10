# BRC-110: Zero-Friction, Mobile-First Onboarding for MetaNet-Enabled Apps — No-Claim Classification

- **BRC text:** `ReferenceRepos/BRCs/opinions/0110.md` (84 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `310c2ce63962fc20b35248e22f63b4256d65dd3445efd4c8a5590fbe81970594`;
  disposition `deferred`, reason "Non-executable opinion/operating
  guidance; retain as design context")
- **Review date / mode:** 2026-12-09; inspection only (absence greps re-verified).
- **Status:** classified (**registry note suffices; no claim exists or is supportable**).

## What the text is

UX/operating guidance in MUST clothing: temporary keys async ≤0.5s else
placeholder (18–20); core features without signup (23–26); mobile-first
responsive (29–30); dismissible banner + "What is this?" drawer (33–42);
export screen/wallet list (45–49); benefit-first copy ≤2 lines (52–56);
cross-app real-time comms with presence/mute/opt-out (60–63); guideline
bullets (67–73); UX-research references (77–84). Every MUST binds an
app/wallet/UI operator. No bytes, wire format, key encoding, or protocol
state machine is defined. Timing/layout/copy/presence are host/UI duties
by construction — not pure-Bend library contracts.

## No-claim verification (three ways)

- `capabilities.json`: `delivered_by:[]`, all evidence flags false,
  gap "No implementation evidence exists or is claimed."
- `capability-evidence.json`: no `"110"` entry (grep-verified).
- Code: no BRC-110 module/logic in `pkgs/`; `library.bend` has no
  110/onboarding/temporary-key entry (verified: no matches for
  `proof_tokens|pcw|onboarding` pattern set in this review's grep).

## Adjacency fences (do not credit)

- `pkgs/protocols/onboarding.bend` implements **BRC-210/227/300**
  (header `:16`) — different numbers, already fenced in BREADTH-REVIEW.
- `/trolltoll` command verb (`commands.bend:851`) is chat vocabulary,
  not §7 presence/mute/opt-out semantics.
- BRC-137 device-login similarly adjacent, not 110.

## Disposition

Deferred correctly. No code, evidence row, or descriptor should be
created for 110's sake. Registry note + this fence suffice; revisit only
if the text is promoted to a normative protocol.

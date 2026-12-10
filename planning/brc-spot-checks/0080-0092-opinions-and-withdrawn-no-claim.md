# BRC-80 / 89 / 90 / 91 / 92: Opinions & Withdrawn — No-Claim Classification

Combined spot-check note for five deferred texts. Reviewed 2026-12-09
by inspection. **Verdict for all five: no Bend conformance claim exists
or is supportable; correctly recorded `deferred` with no capability
evidence, no `library.bend` descriptor, and no law/fixture citation.**
Two of them (80, 92) additionally need explicit fencing because large
delivered suites sit adjacent under related names.

Common facts: `planning/brc-coverage.json` marks each `deferred`
(80:944–952, 89:1050–1058, 90:1060–1068, 91:1070–1078, 92:1080–1088);
`capabilities.json` gives each `delivered_by: []`, all evidence flags
false; zero uppercase RFC-2119 MUST/SHOULD/MAY in any of the five
(verified per text below). Pinned SHA-256 (`planning/brc-coverage.json`):
80 `593610c26ce1abca7c1789c1c23afc56536cc4f18c7df822e5f1d636805d0882`,
89 `5bdd59746e88b69e6450f98d7499f41373d14e1c7a0f9e68d25deab202619304`,
90 `9e579e3481ec68558184436f7bb191681613c815c996cf5a31e8cbd0f76b1532`,
91 `8f2ff103987d3e5eb2fb851fcc2b4d43b0933b6ce9169c6d80f91ffc0f7737c3`,
92 `6eb96241ef29830d69eee5e3c7877ae1e03ee69eda4a43caf8b6a039d4bc42d0`.

## BRC-80 — Improving on MLD for BSV Multicast Services (`opinions/0080.md`, 134 lines)

Opinion proposing ground rules for a hypothetical successor IPv6
multicast protocol (abstract line 7; hypothetical list lines 119–128 in
lowercase must/should). Concrete-looking artefacts — address scheme
`2602:f9f8:0000:…` with version bits + TXID bits (53–57), `/48`
subscriptions (62), updates scheme (81–88), ISP payment negotiation
(103–115) — are explorations ("a scheme like the following"), not a
pinned wire format.
**No claim:** grep `BRC-80` in `pkgs/`/`library.bend` finds nothing
(only `0x80` amount false positives); the `f9f8` prefix appears nowhere.
**Fence-off (why this note exists):** the delivered multicast suite
(BRC-82/124–149, e.g. `multicast_control.bend:9-15`) is large and
adjacent. Its headers cite only their own numbers; BRC-82 itself is
treated inside the suite as background with "none of which has a wire
form" and joins explicitly a host/MLD duty (`multicast_control.bend:57-67`).
Credit belongs to 82/124–149 under their own numbers — never to 80's
address scheme, block subscriptions, or ISP-payment negotiation.

## BRC-89 — Web 3.0 Standard (at a high level) (`opinions/0089.md`, 56 lines)

Vision umbrella delegating entirely to BRC-22/24/26/31/33/41/56
(lines 13–56); imperative fragments address hypothetical future
browsers. No format/API/testable clause of its own. No claims anywhere.
Component modules exist under their own numbers; crediting any as
"BRC-89 Web 3.0" would be wrong. Registry note suffices (existing
deferred reason + breadth review already say this).

## BRC-90 — Thoughts on the Mandala Network (`opinions/0090.md`, 29 lines)

Narrative architecture essay (three layers: transaction processors,
overlay services, transacting parties; optional intermediate PoW
signaling line 21). No format, API, or testable clause; grep for modal
verbs finds nothing normative. No claims anywhere; "Mandala" appears
nowhere in `pkgs/`. Adjacent SPV/overlay/script work is credited under
BRC-9/22/24/16 etc., not 90. Registry note suffices.

## BRC-91 — Outputs, Overlays, and Scripts in the Mandala Network (`opinions/0091.md`, 35 lines)

Architectural essay building on 90 (outputs as declarations 11–13,
overlays as context curators 17–21, scripts as interaction logic
25–29). Sole modal sentence is lowercase illustrative ("a script
**could** specify…", line 29). No claims anywhere. Topic-word overlap
with delivered script/overlay suites is not conformance. Registry note suffices.

## BRC-92 — Mandala Token Protocol (Withdrawn) (`tokens/0092.md`, 15 lines)

Tombstone: "**Status:** Withdrawn by the author" (line 5); "normative
content removed" (9). Dead format summary only: `!`-prefixed outputs
with genesis-outpoint assetId + amount dropped before locking script.
Withdrawal rationale (11): successor is BRC-162 (1Color, BSV-21 model,
push-drop prefix retained); "New fungible tokens SHOULD be issued under
BRC-162" — the document's only SHOULD points *away* from itself.
Formats explicitly on-chain incompatible (13); BRC-107 builds on the old
format historically (15).
**No claim — explicitly excluded in code:** the only `pkgs/` hits are
disclaimers (`identity_tokens.bend:23-24` "Withdrawn BRC-92 behavior is
NOT imported"; `onecolor.bend:47-48`); capability evidence's sole
mention is BRC-107's exclusion assumption.
**Fence-off:** `identity_tokens.bend` (BRC-107/108) and `onecolor.bend`
(BRC-162) + BSV-21 are delivered suites under their own numbers and
must never be credited to 92 — same-name confusion is the risk this
note exists to prevent.

## Disposition

No code changes, evidence rows, or descriptors should ever be created
for these five numbers' sake. If any text is promoted from
opinion/withdrawn status, it re-enters the queue as a fresh spot-check.
Until then: deferred, correctly unclaimed — with 80 and 92 fenced by
this note against adjacency mis-credit.

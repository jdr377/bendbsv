# BRC-218: Chat-Native Command Grammar for the Metanet — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0218.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `79b8e4519f7d2663339be9ee4f72b056a479646dae3a4686bb4067741a526901`)
- **Normative dependencies read:** BRC-169 resolution/delegation/oracle
  (§§6.2/8.2/9 execution — adapter), BRC-100 wallet substrate.
- **Bend modules reviewed:** parser in `pkgs/protocols/commands.bend`
  (grammar `:126-961`, dispatch stub `:926-936` per research).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded-delivered parser slice only, accurately claimed; execution/confirmation/oracle/delegation/custom-verbs adapter-side**).

## 1. What the BRC requires

Slash grammar identical every conforming client, no new crypto/wire
(7–11). ABNF command `/` verb *(1*SP arg), verb 1–32 + recipient/amount/
duration/period/quoted/word rules (38–55). `//` literal chat; verbs
case-insensitive normalized lower; free-text tail EOL; received MUST NOT
parse/execute; unknown MUST report unsupported never reassign; parse no
side effects; boundaries whitespace not `@` (57–64). Fiat MUST BRC-169 §6.2
oracle at send time display sats reject unconvertible/finer-2dp (68–73);
token only known symbol list confirmation token-not-BSV fiat indicative
(77–87). Value/cert/policy MUST structured confirmation (verb, fully-qualified
recipient, both amounts, effect); non-moving MUST NOT require; resolution/
key-change failures block; non-interactive agent MUST hold 169 §9 delegation
(91–98). Global verbs §§5.1–5.21 parse identically; `/trolltoll [<recipient>]
(amount|"off")` sets 169 §8.2 toll (105–213); reserved /bounty,/poll,/gate,
/contract MUST unsupported (372–381); precedence/non-shadowing (385–387);
ecosystem custom via manifest descriptors typed args/fallback untrusted-as-data
(391–423); local responses MUST NOT transmit + labelled (429–435).

## 2. Bend implementation map

Header parser-only: resolution/confirmation/delegation/effects dispatch
adapter (`commands.bend:7-9`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Grammar primitives | Verb 1–32 alnum+internal-hyphen ending alnum (`:126-148`); word printable ≤64 (`:150-162`); fiat ≤2dp 3-upper (`:214-254`); token ≤12 known-list (`:263-289`); sats checked U64 overflow typed (`:291-310`); 169 recipient leading-@ (`:374-464`) | Exact shapes |
| Origin/literal/lowercase | LiteralInput verbatim, LocalComposer `//`→chat `/`→command (`:913-924`); verb lowercased pre-dispatch (`:897-901`) | ✓ |
| Unknown/reserved | Unsupported (`:880-885`); binding required tip/refund/cancel (`:834-835`) | ✓ |
| Global verbs | All 21 slot specs, trolltoll `[MaybeRecipient,Toll]` amount-or-off (`:630-635,840-862` verified at `:851`); period day/week/month (`:637-646`), tails (`:748-780`) | Parse-identical wiring |
| UTF-8 boundary | `parse_utf8` non-byte reject pre-grammar (`:938-961`) | ✓ |
| Confirmation/oracle/resolution/delegation/custom registry | **Absent:** stub MissingDependency dispatch adapter (`:926-936`); custom unimplemented→Unsupported (ledger `:28`); `parse_quoted` standalone never called by slot path (`:188-193`) | Execution host-side |
| Aggregate side-effects on parse | None by construction (pure parser) | MUST honored vacuously |

## 3. Correctness argument

Parser equalities hold: origin discrimination, lowercase normalization,
slot-typed arguments with overflow/bounds, unknown/reserved fail-closed
unsupported (never reassigned), unexecuted received text (no dispatch in
parse path). Client MUSTs (confirmation content, oracle conversion,
delegation holding, local-response labelling, custom-descriptor trust)
are dispatch/UI duties with only typed stub.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed verb/slot/arg records | No execution/UI types |
| Vectors | Per-verb compiled vectors incl trolltoll set/off, reserved + 8-case UTF-8 suite — **fixtures_cited:[]** in capabilities (uncited) | Recorded, not re-run here |
| General proof | Exactly one quantified law non-byte reject ∀x (`LAWS.bend:15589-15592`); no whole-grammar ∀ law (ledger `:85-86`) | Boundary pocket |
| Kernel | `kernel_checked:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `218/…` ("grammar enforces UTF-8 + structured parsing",
`delivered-bounded`; assumption execution host adapter) accurate. Bind
compiled vectors under clause (currently empty).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Execution absent** (main bound, §2): confirmation UI, 169 resolution/payment/envelope, fiat oracle, delegation verification/disclosure, autocomplete/local-response rendering.
2. Custom-descriptor registry unimplemented (§2) — ecosystem verbs fall to Unsupported (spec-compliant fail-closed, but feature missing).
3. Quoted-arg slot wiring gap (§2).

## 6. Verdict

**Bounded-delivered (parser slice only).** Claim accurate at parser scope;
full-client MUSTs unevidenced. Classification dependency (remaining MUSTs/
custom verbs) + adapter (execution/UI). Cite parser lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind compiled command vectors under clause 218; wire parse_quoted into slot dispatch.

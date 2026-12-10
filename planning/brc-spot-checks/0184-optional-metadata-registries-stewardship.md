# BRC-184: Optional Metadata Registries and Their Stewardship — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0184.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `bb0ad5d54412a18acd029e7c6ddad27c4b39fcbd3469dc181ef0810882b42ddd`)
- **Normative dependencies read:** BRC-100 (unchanged, 15), BRC-187
  opinion neighbour (fenced in combined doc — stewardship word collision).
- **Bend modules reviewed:** `pkgs/protocols/features.bend`
  (`decide_registry :609` — verified). Search: ProtoMap/BasketMap/CertMap
  exist only here.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**shape-only PASS; §3.1/3.2 firewall realized only as non-use invariant, no wallet behavior evidenced**).

## 1. What the BRC requires

Core MUST: registry metadata optional; wallet MUST NOT condition
otherwise-supported protocol on inclusion/omission/opinion/availability
(7–9); MUSTs bind only claimants (13); no BRC-100/wire change (15).
§2 Identities: ProtoMap=level+protocol `tm/ls_protomap`; BasketMap=basket
`tm/ls_basketmap`; CertMap=type bytes b64 `tm/ls_certmap` (40–44);
identity incl network+publisher, two publishers≠overwrite, levels not
collapsed (46); cert type≠trust, description≠access, literal≠wildcard
(48–50). §3.1 Firewall MUST: registry outside availability decision;
MUST NOT block/hide/disable/confirm solely for missing/withdrawn/
disputed/unselected/unfetchable; MUST NOT require BRC number/approval/
payment/relationship (64); presence/wording/icon/score MUST NOT grant
permissions or certifier trust; strings MUST NOT execute as policy (66);
normal checks still apply own reasons (68). §3.2 Fallback MUST retain
usable exact-identifier path on failure, no indefinite delay, show exact
tuple + friendly text, attribute conflicts separately (72–76). §3.3
Source choice MAY defaults SHOULD replace/disable w/o disabling
protocols; MUST NOT infer publisher=acceptable issuer (80–82).
§§4–5 operator stewardship MUST NOT condition listing on commerce/
endorsement, SHOULD publish reasons, dispute steps (101–126) — process.
§7 Consumer SHOULD authenticate, scope caches, bound lookup/parse,
treat text untrusted, no cert/counterparty leak (142).

## 2. Bend implementation map

Header: shape only, explicitly not signature verification, "metadata must
never feed permission decisions; only record validation, never policy"
(`features.bend:25-32`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Registry kinds | Closed `RegistryKind{ProtoMap,BasketMap,CertMap}` (`:442-445`); `RegistryRecord{kind,identity,publisher}` opaque bytes (`:447-448`) | No level/protocol parsing, basket grammar, cert b64/descriptors, network/publisher-key identity, topics |
| Record decision | `decide_registry :609` (verified): empty identity/publisher or non-byte reject (`:559-612`); every kind arm Valid | Octet-domain only (ledger `:93`) |
| §3.1 firewall | **Structural non-use only:** no decision table reads RegistryRecord (ledger `:33` calls IMPLEMENTED(structural)) | Absence invariant, not wallet-flow test |
| Auth/freshness/cache/bounds/sanitize/fallback/source-choice | **Absent:** ports Unavailable (`:487-491`); ledger ADAPTER fallback/source (`features.md:31-36`) | Consumer profile host-side |
| Stewardship workflows (§§4–5) | Operator process, unimplementable in validators | Docs duties |

## 3. Correctness argument

Shape predicate (nonempty identity/publisher, byte-valid, three kinds)
is sound as far as it goes. Spec's load-bearing MUSTs are *behavioral
non-actions* by wallets — Bend evidences them only by never consuming
records in any decision path (grep-level invariant), which is
necessary but not sufficient evidence of wallet UX compliance
(fallback prompt, cache scoping, text sanitization all untested).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed registry record + closed decision | No lookup/cache/prompt types |
| Vectors | valid/empty-identity/empty-publisher lanes (ProtoMap constructors only), §2 oracles | Shape predicates |
| General proof | Single closed empty-publisher law (`LAWS.bend:7745-7746`), uncited by clause | Weak pin |
| Kernel | `kernel_refs:0`, `validated:false` recorded (odd beside cited fixture); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `184/…` ("record shape/identification; never grant
permission", `delivered-bounded`; assumption shape-only, stewardship
adapter) accurate. Fix validated flag inconsistency in capabilities record.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Wallet consumption absent** (main bound, §2): authenticated bounded lookup, cache scoping (network/publisher/type/id), freshness, conflict attribution, exact-ID fallback UI, publisher selection/disable, inert rendering, privacy fetches.
2. Operator stewardship/dispute/builder workflows are process duties.
3. Kind-specific identity grammars (level+protocol, basket, cert-type b64) unparsed — opaque bytes only.

## 6. Verdict

**Bounded shape-only PASS; BRC-184 conformance NOT delivered.** §3.1/§3.2
realized only as structural non-use invariant + ledger assertion; no
executable wallet behavior evidences them. Cite shape lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Bind empty-publisher law under clause 184; fix validated flag.
- If registry consumption required: adapter lookup/cache/fallback implementation with §3 scenarios as lanes.

# BRC-23: Confederacy Host Interconnect Protocol (CHIP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0023.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `dd9848c4403a03affd282d96975443a815afed870250fb1f021f59c8d6b3d9ef`.
  Historical — status note lines 19–29: current discovery is BRC-88 SHIP;
  spec itself states "no known implementations" at lines 142–144.)
- **Normative dependencies read:** BRC-48 (PushDrop tokens), BRC-42/43
  (identity linkage), BRC-24 (lookup service), BRC-22 (contact).
- **Bend modules reviewed:** `pkgs/protocols/overlay_adverts.bend`
  (shared advert module; no dedicated `chip.bend` exists).
- **Review date / mode:** 2026-12-09; inspection only (token validators
  and unavailable ports re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**record grammar only;
  interconnect/admission entirely host ports**).

## 1. What the BRC requires

Peer-discovery overlay tracking topic-hosting operators (line 7). Token:
single-satoshi BRC-48 output with ordered fields (1) `CHIP`, (2) BRC-31
identity key, (3) HTTPS domain, (4) hosted topic name (lines 33–40).
Creation (lines 44–56): BRC-48 locking key MUST be linked to the identity
key via BRC-42/43 (identity = sender private, `anyone` = counterparty,
level 2, protocol `CHIP`, keyID `1`); sign fields; submit to all known
nodes. Admission (lines 62–72): nodes MUST validate the
identity→signature link before admitting — extract fields → discriminant
check → re-derive pubkey and match locking key → verify signature →
admit into `CHIP` topic; invalid tokens rejected. Lookup: BRC-24
provider `CHIP`, JSON query `{topic?, advertiser?}` with AND stipulation
(lines 76–128). Discovery flow: query via known node → contact servers
via BRC-22 → verify advertiser identity matches server auth key
(lines 132–140). There is no handshake/wire protocol beyond that contact
+ identity check. Status note supersedes all of it with BRC-88 SHIP.

## 2. Bend implementation map (`pkgs/protocols/overlay_adverts.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Token record shape: discriminant + identity key + domain + topic | `AdvertToken{discriminant, identity_key, domain, name}` (`:384-385`); `chip_token_ok = advert_token_go(t,"CHIP",True)` (`:431-433`, verified) | Caller-supplied typed fields — nothing parsed from a locking script |
| Identity key shape | 33B, prefix 02/03 (`:354-378`); **curve membership is a port, never checked** | Shape only (`:354-378` comment) |
| Domain | Nonempty only (`:387-398`) | "BRC pins no further domain-name grammar" |
| Topic name | BRC-87 `tm_` namespace rules (`:296-306, 400-405`) | From status note, stricter than historical field 4 ("topic name") |
| Query shape `{topic?, advertiser?}` | `ChipQuery` + field validation; empty query rejected `BadQuery` (spec leaves all-absent unspecified) (`:443-499`) | AND *execution* is a port |
| Identity link (derived pubkey == locking key) | **Port:** `identity_link_availability() = AdvertUnavailable{}` (`:789-791`, verified) | Steps 3–4 crypto absent |
| Signature verification | **Port:** `signature_verify_availability()` (`:793-795`) | Absent |
| Admission, lookup execution, contact/auth | **Ports:** `chip_query_execute_availability` (`:797-800`), reachability/trust (`:777-787`); no HTTP client (`:62-69`) | Entire interconnect half is host |
| Successor (not CHIP) | BRC-88 SHIP/SLAP `verify_discovery_advert` (PushDrop parse + BRC-43 + ECDSA) in same file (`:807-976`) | Must not be credited to CHIP |

## 3. Correctness argument

What exists is a record grammar: exact discriminant, key shape
(length/prefix), nonempty domain, `tm_` topic grammar, query field
shapes. Those predicates are simple equalities/length checks and are
correct as far as they go. Every cryptographic and protocol step the
spec actually mandates (linkage re-derivation match, signature verify,
admission, AND-query execution, BRC-22 contact + auth-key match) is a
typed unavailable port — by the module's own header (`:30-36`: "BRC-48
signature-linkage and topic admission NOT performed here").

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `AdvertToken`/`ChipQuery` + closed validators | No script-byte representation exists |
| Vectors | Overlay-adverts lanes: `chip-ok`, discriminant/key-length/key-prefix/domain-empty/topic-char rejects, query ok/rejects, three `port-* → unavailable` lanes (`conformance/fixtures/overlay-adverts/contract_fixtures.txt:15-20,39-41,48-50`) | Canned records; ports pinned as unavailable (honest) |
| General proof | Closed laws: `chip_ok`, reject-discriminant, `chip_query_ok` (`LAWS.bend:7795-7832`) | Single-input pins; no linkage/admission law possible (ports) |
| Kernel | Reflexivity stubs (`PROOF.bend:5773-5801`); not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `23/cl-23-chip` is `delivered-bounded`
(assumption: settlement is adapter duty; records+decision only). Its
prose ("payee-owned CHIP derived ID, canonical topic name derivation")
overstates even the bound evidence (one fixture + one law; no derived-ID
function exists in the module).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Interconnect absent:** creation derivation+signing, submission,
   link/signature validation, admission, lookup execution, contact and
   identity authentication — all host ports.
2. **No script parsing:** `AdvertToken` fields are caller-supplied; no
   code extracts them from a BRC-48 locking script (grep-verified).
3. **Curve membership unchecked** on the identity key (length/prefix only).
4. **Clause prose overstates bound evidence** (§4): derived-ID and
   canonical-derivation claims have no corresponding functions/evidence.
5. `tm_` topic strictness comes from the successor status note, not the
   historical token format — recorded divergence by design.

## 6. Verdict

**Partial — record-validator only, honestly scoped.** Discriminant/key-
shape/domain/topic grammar and query-field validation are delivered
boundedly, appropriate for a historical spec superseded by BRC-88 SHIP
(which *is* implemented with real verification in the same file). The
CHIP protocol proper — linked creation, admission validation, lookup
execution, discovery contact — is entirely host ports. Credit
`verify_discovery_advert` to SHIP/SLAP, never to CHIP.

## 7. Suggested follow-ups (separate tasks, not done here)

- Tighten clause `23/cl-23-chip` prose to match bound evidence
  (grammar + query shapes), or bind lanes for the named behaviours.

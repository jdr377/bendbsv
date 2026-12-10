# BRC-25: Confederacy Lookup Availability Protocol (CLAP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0025.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8d976cc478797ce3917bef0e10b8ffe53785daf9310e42caff6c1168da7cbe6f`.
  Historical — status note lines 19–29: current discovery is BRC-88 SLAP;
  "no known implementations", lines 142–144.)
- **Normative dependencies read:** BRC-23 CHIP (token/admission pattern
  CLAP mirrors), BRC-24 (provider lookup), BRC-42/43 + BRC-48 (linkage).
- **Bend modules reviewed:** `pkgs/protocols/overlay_adverts.bend`
  (shared with CHIP; `clap_token_ok` at `:435-437`).
- **Review date / mode:** 2026-12-09; inspection only (validators and
  ports re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**record grammar only;
  availability protocol entirely host ports**). Parallel to BRC-23 doc.

## 1. What the BRC requires

CLAP advertises **lookup-service availability** instead of topics
(lines 7, 11), mirroring CHIP: single-satoshi BRC-48 token with fields
(1) `CLAP`, (2) BRC-31 identity key, (3) HTTPS domain, (4) service name =
BRC-24 provider ID (lines 33–40); creation links locking key via
BRC-42/43 protocol `CLAP` (anyone counterparty, level 2, keyID 1), signs,
submits to all nodes (lines 44–56); validation MUST reject invalid/
unlinkable tokens — extract → `CLAP` check → derivation match →
signature verify → admit into `CLAP` topic (lines 62–72); lookup service
provider `CLAP`, JSON query `{service?, advertiser?}` AND stipulation
(lines 76–128); discovery: query CLAP → contact server via BRC-24 →
verify advertiser identity matches server auth during lookup
(lines 132–140).

## 2. Bend implementation map (`pkgs/protocols/overlay_adverts.bend`)

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Token grammar: `CLAP` + key + domain + service | `clap_token_ok = advert_token_go(t,"CLAP",False)` (`:435-437`, verified); shared checks: 33B 02/03 key (`:354-378`), nonempty domain (`:387-398`), `ls_` BRC-87 service (`:308-318`) | Caller-supplied records; no script parsing |
| Query shape `{service?, advertiser?}` | `ClapQuery` + present-field validation, empty rejected (`:446-507`) | AND execution is a port |
| Identity link / signature verify | Shared unavailable ports (`:789-795`) | Steps 3–4 crypto absent |
| Query execution / admission / contact | `clap_query_execute_availability() = Unavailable` (`:802-805`) | Service duty |
| Successor (not CLAP) | BRC-88 SLAP verification in same file (`verify_discovery_advert`, `:807-976`) | Must not be credited to CLAP |

Stricter-than-historical: field 4 historically is any BRC-24 provider ID
(line 40); Bend requires BRC-87 `ls_` per the status note (line 25).

## 3. Correctness argument

Identical structure to CHIP: a record grammar (discriminant equality,
key length/prefix, nonempty domain, `ls_` grammar, query field shapes)
with every cryptographic/protocol step as a typed unavailable port. The
predicates are simple and correct as shape checks; nothing here
advertises, discovers, or verifies availability.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `AdvertToken`/`ClapQuery` + shared validators | No script-byte representation |
| Vectors | `clap-ok`, discriminant/namespace/service-char rejects, query ok/reject-service, `port-clap-query-execute → unavailable` (`conformance/fixtures/overlay-adverts/contract_fixtures.txt:21-24,42-43,51`) | Canned records |
| General proof | Closed laws: `clap_ok`, reject-namespace (`LAWS.bend:7803-7808`) | **No CLAP-query law** (grep-verified absence) — query coverage is fixture-only; no quantified laws |
| Kernel | Reflexivity stubs; not re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `25/cl-25-clap` is `delivered-bounded`
(assumption: registration/lookup execution are adapter duties; records
only). Its "known-scope discipline" phrase has no corresponding function
in the `clap_token_ok` chain — bound evidence (one fixture + one law)
is narrower than the clause prose.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Protocol absent:** linked creation, Steps 3–4 validation, topic
   admission, AND-query execution, BRC-24 contact + identity check — all
   host ports.
2. **No script parsing** into `AdvertToken` (grep-verified: type +
   validators only).
3. **Curve membership unchecked** on identity key (length/prefix only).
4. **Thinner law coverage than CHIP:** no query law at all.
5. `ls_` strictness is successor-derived, not historical-text-derived.

## 6. Verdict

**Partial — record-validator only, parallel to CHIP and honestly
scoped.** Service-name grammar, discriminant restraint, and query field
shapes are delivered boundedly. Everything that makes CLAP an
availability-discovery protocol is absent/port-only. Acceptable as
historical-record scope; not an implementation of the protocol.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add the missing `clap_query_ok` closed law (parity with CHIP) or record
  fixture-only coverage explicitly.
- Align clause prose ("known-scope discipline") with bound evidence.

# BRC-180: Overlay Service Discovery at an Internet Domain — Spot Check (Fence)

- **BRC text:** `ReferenceRepos/BRCs/overlays/0180.md` (40 lines; location
  `/manifest.json`, **not** `/.well-known/` — trap §5)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `2ebbed5dc45d4bdff0ebf05e534b73988ad534623bf04843c2360ee6cd22a268`)
- **Normative dependencies read:** BRC-87 name grammar (entry keys),
  BRC-88 discovery consumers (SHIP/SLAP hosts).
- **Bend modules reviewed:** manifest slice of
  `pkgs/protocols/overlay_adverts.bend` (`manifest_lookup :761` — verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**FENCE closest to complete, still bounded: producer-stricter typed records; fetch/JSON/trust entirely host-side**).

## 1. What the BRC requires

Domain publishes `metanet.overlays` in `/manifest.json` (19–31); keys =
BRC-22/24 names exactly as used in requests (33); values base URLs, routes
MUST NOT respecified (34); MAY name foreign hosts (35); client MUST ignore
unrecognised keys (36). Client fetches `https://<domain>/manifest.json`;
absent document/object/entry ⇒ not offered; MUST NOT probe hostnames or
contact unnamed hosts (38); MUST NOT infer trust (40).

## 2. Bend implementation map

Header: typed records, producer validation, consumer ignores non-sought
keys; "Not an HTTP client… Not a trust decision" (`:46-69` per research).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Entry record | `ManifestEntry`/`OverlaysManifest` (`:658-662`); entry = BRC-87 namespace + base-URL (`:671-676`) | Stricter producer side |
| Duplicate rejection | (`:688-697,730-736`) | Spec client-ignore vs producer-reject fork (ledger `:127-138` AMBIGUITY) |
| Lookup (no probe/no trust) | `manifest_lookup :761` (verified) sought URL or None (`:738-767`) | Matches 38/40 consumer invariants |
| Fetch/JSON parse/domain control/trust | **Absent:** ports Unavailable (`:781-787`); ledger fetch/JSON/trust ADAPTER (`overlay-adverts.md:125-133`) | Discovery runtime host-side |
| Location trap | `.well-known` zero hits in module ✓ correct (`/manifest.json`); paymail well-known elsewhere unrelated | Never cite paymail lanes |

## 3. Correctness argument

Typed lookup semantics (exact sought-key search, None≠probe, no trust
construction) correctly implement consumer invariants. Producer
validation is intentionally stricter than spec client-ignore (bad keys/
URLs/duplicates rejected at write time) — safe direction, but a
spec-conforming *foreign* publisher's sloppy manifest would be rejected
by Bend producer checks while spec clients must ignore-and-continue:
scope claims to producer-validated manifests.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed manifest/entry + lookup | No fetch/JSON types |
| Vectors | 8 manifest lanes (capability cites ok only) | Shape predicates |
| General proof | 1 closed lookup-hit law exists (`LAWS.bend:7819-7820`) **uncited** by clause (`law_refs:[]`) | Binding lag |
| Kernel | `validated:false, quantified:false` recorded (inconsistent w/ cited fixture); not re-run here | Inspection-level verdict only |

Repo cross-check: clause `180/cl-180-overlays-domain` ("service→base URL,
duplicate rejection, namespaced hostnames", `delivered-bounded`) accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Discovery runtime absent** (main bound, §2): HTTPS fetch, JSON parse, domain-control verification, trust establishment — all host duties.
2. Producer-strictness fork (§3) — label in ledger (already AMBIGUITY rows).
3. Host: DNS/TLS, manifest hosting, cache/freshness policy.

## 6. Verdict

**FENCE (closest to complete, still bounded).** Lookup invariants correct;
fetch/parse/trust entirely host. Bind lookup law + fix validated flag
inconsistency.

## 7. Suggested follow-ups (separate tasks, not done here)

- Cite `manifest_lookup_hit` law under clause 180; correct validated flag.

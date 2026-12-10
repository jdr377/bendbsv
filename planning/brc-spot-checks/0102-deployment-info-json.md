# BRC-102: deployment-info.json Specification — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/apps/0102.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `6aa23bf4e03ae05d12db3066d3a980958e93ceadb59bb3f856c257aced3f40d5`)
- **Normative dependencies read:** BRC-87 naming (tm_/ls_ rules reused),
  BRC-88 (topic/lookup consumers).
- **Bend modules reviewed:** `pkgs/protocols/app_provenance.bend`
  (`validate_deployment :142`, `deployment_unavailable :156` —
  verified). No JSON parser anywhere (`pkgs`/`adapters`/`cli` searched).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**typed-record validator only; no JSON parser, no LARS/CARS behaviour; clause word "parsing" overstates**).

## 1. What the BRC requires

`deployment-info.json` for LARS/CARS tooling (7,11): `schema` required
`"bsv-app"` (66–68); `schemaVersion` required e.g. `"1.0"` (72–74);
`topicManagers` optional name→relative `.ts` path (78–81);
`lookupServices` optional, `serviceFactory` required, `hydrateWith` ∈
{mongo,knex} (91,103–106); `frontend`/`contracts` optional, sCrypt may
compile (110,126,140); `configs` required array (may empty, ≤1 LARS by
convention), each `name+provider` required, `network` optional
(144–156); LARS `run` optional (161); CARS requires `CARSCloudURL`,
`projectID`, `deploy` (173–175), `frontendHostingMethod` ∈
{HTTPS,UHRP} (176–178). Unknown fields should be ignored by primary
tooling (221); LARS/CARS load/compile/deploy from file (203–211).

## 2. Bend implementation map

Typed records only (`app_provenance.bend:13-49`): Network/Storage enums,
TopicManager/LookupService, Frontend/Contracts, `Config=LARS|CARS`,
DeploymentInfo.

| Requirement | Bend disposition | Notes |
|---|---|---|
| schema/version gate | `=="bsv-app"` else Invalid; `=="1.0"` else Unsupported (`:40-49,142-146`) | Stricter: future versions rejected (spec 219 future handling) |
| TM/LS maps | `tm_`/`ls_` prefix + uniqueness + `.ts` relative path (`:51-80`); wired `topics_ok && lookups_ok && config_array_ok :142-146` (verified) | Stricter than bare schema, aligned 81/103 |
| Config rules | LARS w/o network rejected; CARS `cloud_uri_ok` http/https+printable exact-match (`:96-153`) | LARS-network-required stricter than spec optional (156) |
| frontend/contracts contents, hostingMethod, run/deploy bodies, config name | **Unvalidated free strings / ignored** (`:144` discards fields) | Typed variants only |
| JSON ingress (types/missing/dup-keys/unknown-tolerance 221) | **Absent** — no parser; adapter column per ledger (`app-provenance.md:24`) | Clause "parsing" overstates |
| LARS/CARS runtime (load/compile/connect/deploy) | **Absent:** `deployment_unavailable :156` (verified) → `MissingDependency` stub | Host tooling entirely |

## 3. Correctness argument

Record-level gates are sound: schema/version exactness, name uniqueness,
relative `.ts` paths, provider-specific requirements, exact cloud-URI
matching — all fail-closed on typed input. But the spec's object is a
JSON file consumed by external tooling; with no ingress, Bend cannot
accept/reject any actual `deployment-info.json`, and two strictness
points (version pin, LARS network) reject spec-tolerated files.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed records + closed errors | No JSON/text representation |
| Vectors | Internal Bend cases building spec example as records (bad-schema/unsupported-version/URI lanes) | No JSONL/JSON-text oracle; `fixtures_cited:[]` |
| General proof | 3 closed laws (`LAWS.bend:10388-10395`) | Single-input pins |
| Kernel | `quantified:false, kernel_checked:false`; not re-run here. Ledger doc cites stale SHA (`fa9e72…` vs pinned `6aa23b…`) | Inspection-level verdict only |

Repo cross-check: clause `102/deployment-info-validation` ("parsing
validates schema fields and exact cloud URI matching", `delivered-bounded`)
— "parsing" misdescribes typed-record validation; rest accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No JSON layer** (main finding): types, missing keys, duplicates, unknown-field tolerance all host ingress.
2. **No LARS/CARS runtime:** module resolution, Mongo/Knex supply, sCrypt compile, config selection, credentials, deploy — adapter/`MissingDependency`.
3. Stricter-than-spec: version `"1.0"`-only; LARS network required.
4. Stale SHA in requirements doc.

## 6. Verdict

**Bounded typed-record contract; no deployment-info.json parser and no
LARS/CARS behaviour in Bend.** Do not read as JSON-schema or deployment
conformance. Fix clause wording ("validates typed records") and stale SHA.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add JSON ingress in adapter layer with text fixtures if file conformance required.
- Record version-pin + LARS-network strictness as labelled local policy.

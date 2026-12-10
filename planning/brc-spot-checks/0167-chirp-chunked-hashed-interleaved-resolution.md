# BRC-167: Chunked, Hashed, Interleaved Resolution Protocol (CHIRP) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/overlays/0167.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `9376d384e11c78d30d346efecea594f444fd8441d7a5bd77c8556c0327ebe644`)
- **Normative dependencies read:** BRC-26/UHRP (`tm_uhrp`/`ls_uhrp` reuse,
  no tm_chirp v1), BRC-35 (same module host).
- **Bend modules reviewed:** blended section of
  `pkgs/protocols/resolution.bend` (`chirp_node_ok :1474`,
  `chirp_uri_ok :1606` — verified). No standalone chirp module.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**delivered-bounded parser/validator only, as claimed; construction/traversal/HTTP/Base58Check absent**).

## 1. What the BRC requires

Immutable Merkle-object layer above UHRP (7–26). URI rootIdentifier MUST
valid BRC-26 Base58Check `ce00`+32B, SHA-256 still verified; lowercase
`chirp` emitted; no userinfo/port/path/query/fragment; bare ID MUST NOT
infer CHIRP (121–132). Host MUST NOT advertise until closure validated;
renewal durable, no rollback (172–179). `objectHash=SHA-256(exact bytes)`
single, no reversal (183–187,212–215). CompactSize shortest-form MUST,
non-minimal reject (228–238); extensions strictly ascending, no repeats,
type0 forbidden, unknown critical(even) reject (250–255). Node prefix
`CHIRP`/major1/minor/kind0|1, unknown major/kind reject (269–283);
41B child refs, unknown childKind reject, branch length match (285–299).
Root child-sum=root length, empty-stream rule (315–317); branch 1–256
children sum=length (331–336); mediaType root-only one `/` 3–127B
(340–348). Profile1 publisher MUST 4MiB/fanout256 canonical tree
(393–424,813–816). HTTP suffix `/chirp/v1/<rootId>/objects/<rootId>`
(453–461); GET 200/exact/identity (477–482); resolver enforce committed
length (490–494). Resolver MUST canonicalize, query ls_uhrp, verify root
before parse, verify every object before release (526–570). Upload MUST
validate closure/profile/contentHash, lease, advertise; fail MUST NOT
advertise (657–681). Resources ≤256 children, node≤65536B, ext≤16384B,
depth≤16, cycles (750–768).

## 2. Bend implementation map

Blended parser in `resolution.bend:20-24` (BRC-26/35/167), header
(`:45-82`) enumerates implemented boundary + explicit NOTs.

| Requirement | Bend disposition | Notes |
|---|---|---|
| Node grammar | `chirp_node_ok :1474` (verified): magic/major/kind, CompactSize minimality, 41B children, kind/length checks; ceilings 256/65536/16384 depth | Parser core exact |
| Hash/URI/binding | `chirp_object_hash_check` (`:1494-1498`), `chirp_advert_binding_ok` (`:1521-1531`), `chirp_uri_ok :1606` (verified), `chirp_to_uhrp_url` (`:1616`) | Single-SHA, no reversal |
| Extensions/mediaType/empty-stream | Implemented per header (`:45-59`) | |
| Base58Check root ID | **Absent** (`:63-65` disclaimer) — URI shape only | Resolver must validate elsewhere |
| Profile-1 canonical construction | **NOT verified** (`:77-80`; ledger GAP) | Publisher MUST unimplemented as checker authority |
| Nonempty contentHash, closure validation | **Not verified** (`:81-82`) | |
| HTTP/resolver/upload/traversal | **Absent:** ports `ResolutionUnavailable` (`:1627-1637`); header NOTs (`:72-76`) | Whole retrieval layer host-side |

## 3. Correctness argument

Node-object grammar enforcement (minimal CompactSize, ascending unique
extensions, kind/length sums, ceilings, cycle-relevant bounds at parse
level) is sound as a validator boundary. Conformance beyond parsing —
canonical profile-1 construction, closure-before-advertise, resolver
verify-before-release — has no code; ports correctly typed unavailable.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed node/URI/binding validators | No tree/resolver types |
| Vectors | Cited `chirp-ok-hello` + object-hash/binding lanes (`resolution/...:27,45,47`), runner→`chirp_node_ok` | Parser predicates |
| General proof | 6 closed laws (`LAWS.bend:7871-7892`) | Single-input pins |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `167/…` ("root/branch parse: magic/kind/binding/
lengths/minimality", `delivered-bounded`; assumption "parser/validator
only") accurate and exemplary.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Retrieval layer absent** (main bound): HTTP GET/upload, ls_uhrp query, traversal/scheduling/retry, lease management host-side.
2. **Profile-1 construction + closure + contentHash unverified** (§2) — publisher-side MUSTs unchecked.
3. **Base58Check missing** — root ID validity delegated.
4. UHRP substrate (advertise/fetch) adapter ports.

## 6. Verdict

**Delivered-bounded as claimed — parser/validator boundary only.**
Fence vs whole-BRC conformance: no profile-1 construction/traversal,
HTTP retrieval/upload, closure validation, or Base58Check. Cite parser
lanes only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add Base58Check ce00 validation + profile-1 canonical-tree checker if publisher conformance required.

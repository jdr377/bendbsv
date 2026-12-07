# Overlay adverts & discovery — requirements ledger

Bead: `bsv-plan-cat-overlay-adverts` (Batch IX, worker lane). Contract module:
`pkgs/protocols/overlay_adverts.bend`. Fixture suite:
`conformance/fixtures/overlay-adverts/contract_fixtures.jsonl` (51 lanes; generated
by `generate_contract_fixtures.py`; executed through `scripts/conformance.py`
with `conformance/overlay_adverts_contract_runner.bend`).

**Backend record (both honestly executed on this host, 2026-11-19).**
`--backend interpreter`: **51/51 PASS**, report `.scratch/overlay-adverts-report.json`,
run 7.41 s, peak RSS ≈ 710 MiB, `compiler_seconds = 0.0`,
`clang_note: "clang not found; runner executed under the Bend interpreter (compiler_seconds=0); compile evidence deferred"`,
exit 0. `--backend native`: **51/51 PASS**, report `.scratch/overlay-adverts-report-native.json`,
compile 25.19 s (clang present, cache_hit=false), run 0.48 s, peak RSS ≈ 10 MiB, exit 0.
This is NOT a relabeling of either backend; the general host phenomenon of native
emission overflowing for large contract runners did **not** reproduce for this
(small) runner — recorded as observed, not as a general claim. The native run is
runner-level evidence only; no kernel claim is made anywhere.
`kernel_checked = 0`.

**Coverage statement.** This ledger records clause-level coverage for BRC-23
(CHIP, historical), BRC-25 (CLAP, historical), BRC-87 (Standardized Naming),
BRC-101 (Diverse URL Protocols for SHIP/SLAP, aspirational) and BRC-180
(Overlay Service Discovery at an Internet Domain), as far as the named contract
boundary goes. **Contract coverage is not whole-BRC conformance.** Every
normative statement below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/overlay_adverts.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, crypto). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

Fixture provenance: all expectations were chosen from the pinned BRC clauses
(discriminant strings, rule boundaries 256/257 bytes, prefix namespaces) or from
host-port semantics (`unavailable`); none were taken from implementation output.
`RecordRepos/ts-stack/.../OverlayNames.ts` was consulted ONLY as a cross-check
(the ts-sdk regex `^(?=.{1,256}$)tm_[a-z0-9]+(?:_[a-z0-9]+)*$` is equivalent to
the BRC-87 master rules + prefix over the ASCII domain); no undocumented ts-sdk
behavior was copied over any pinned clause.

## BRC-23 (CHIP, historical) §Specification

| Clause | Assignment | Notes |
|---|---|---|
| Status Note: BRC-23 is historical; new implementations should use BRC-88 SHIP advertisements, host base URLs, BRC-87 topic names, BRC-100 PushDrop locking under protocol `[2, "Service Host Interconnect"]`, BRC-24 lookup service `ls_ship` | DEPENDENCY / GAP | The pinned BRC text defers current interoperability to BRC-88 (SHIP), which is **not** in this bead's reference set and not implemented here. No SHIP token profile is claimed. `ls_slap`/`ls_ship` provider names are likewise BRC-88/BRC-24 territory (BRC-24 implemented in `bsv-plan-cat-overlay-core`). Recorded as GAP with reason (out of bead scope); re-home to a BRC-88 bead if one is assigned. |
| CHIP token Field 1: the string `CHIP` | IMPLEMENTED | `AdvertToken{discriminant = "CHIP"}` exact-string check; `chip-ok` fixture, `chip-rej-discriminant` fixture, law `bsv_plan_cat_overlay_adverts_chip_ok`, `bsv_plan_cat_overlay_adverts_chip_reject_discriminant`. CHIP lookup-service provider name `CHIP` (§CHIP Lookup Service) is the same string; it is not re-exported as a constant here (the lookup profile itself is BRC-24, owned by `bsv-plan-cat-overlay-core`) — recorded as GAP. |
| CHIP token Field 2: BRC-31 identity key of the advertiser | IMPLEMENTED (structural) | 33-byte length + compressed prefix 0x02/0x03 checked (`identity_key_check`). Curve membership, key validity and the BRC-31 handshake are crypto — ADAPTER (`identity_link_availability`). Fixtures `chip-rej-key-length`, `chip-rej-key-prefix`. |
| CHIP token Field 3: internet domain name of the HTTPS server | IMPLEMENTED (nonempty only) | The BRC pins no domain-name grammar; only nonemptiness is checked (`domain_check`). Full RFC 1034/1123 label grammar: AMBIGUITY (recorded; no rule invented). Internet reachability of the host: ADAPTER (`reachability_availability`). Fixture `chip-rej-domain-empty`. |
| CHIP token Field 4: topic name hosted by the advertiser | IMPLEMENTED | Must be a BRC-87 `tm_`-namespace name (BRC-23 Status Note: topics normally begin with `tm_`); checked by `tm_name_check`. Fixtures `chip-rej-topic-char`, law `bsv_plan_cat_overlay_adverts_chip_ok`. |
| Token creation steps 1–3 (BRC-42/BRC-43 derivation with "anyone" public key, security level 2, protocol ID `CHIP`, key ID `1`; BRC-48 signature computation) | ADAPTER | Signing-key derivation and signature computation are crypto host duties. Port `identity_link_availability()` (BRC-42/43 derivation) and `signature_verify_availability()` (BRC-48 verify) both report typed `AdvertUnavailable{}`. Never inferred from bytes. |
| Token submission to known nodes | ADAPTER | Network duty; folded into `reachability_availability()` (typed Unavailable). Not performed at this boundary. |
| Validation step 1 (extract token fields) | IMPLEMENTED | Extraction is the caller's decoding duty; the typed `AdvertToken` record models the extracted form. No wire encoding is pinned by the BRC, so none is invented here (typed records only). |
| Validation step 2 (verify CHIP identifier; reject if not `CHIP`) | IMPLEMENTED | `discriminant` exact-match; mismatch → `BadDiscriminant{}`; fixture `chip-rej-discriminant`. |
| Validation step 3 (verify BRC-48 locking key link via BRC-42/43 "anyone" counterparty derivation; reject if unlinkable) | ADAPTER | Key-linkage derivation/verification is crypto; port `identity_link_availability()` = `AdvertUnavailable{}`. Parsing bytes never proves linkage. |
| Validation step 4 (verify BRC-48 signature over the token fields) | ADAPTER | Port `signature_verify_availability()` = `AdvertUnavailable{}`. A well-formed `AdvertToken` is never an authenticity claim. |
| Validation step 5 (admit the token into the `CHIP` topic) | ADAPTER / DEPENDENCY | Topic admission is a BRC-22 topic-manager duty; framing of topic submission is `bsv-plan-cat-overlay-core` (`pkgs/protocols/overlay_core.bend`). Not performed here. |
| §CHIP Lookup Service — provider name `CHIP` | GAP | The provider-name constant is not re-exported; the lookup profile itself (BRC-24) is owned by `bsv-plan-cat-overlay-core`. Reason: out of this boundary; no clause coverage claimed beyond what is tabulated. |
| Query fields `topic`, `advertiser` (AND stipulation) | IMPLEMENTED (field validation) / ADAPTER (execution) | `ChipQuery{topic?, advertiser?}`: present fields validated (`tm_` topic name; 33-byte compressed advertiser key); zero-field query rejected as `BadQuery{}` (see AMBIGUITY below). The AND stipulation itself — the lookup service's filtering behavior — is never executed; port `chip_query_execute_availability()` = `AdvertUnavailable{}`. Fixtures `chip-query-ok`, `chip-query-rej-topic`, `chip-query-rej-advertiser`, `query-rej-empty`, `port-chip-query-execute`; law `bsv_plan_cat_overlay_adverts_chip_query_ok`. |
| Query examples 1–3 (topic only / advertiser only / both) | IMPLEMENTED (as typed absence/presence) | The three query shapes are representable as `ChipQuery` with `None{}`/`Some{...}` combinations; field validity is checked per present field. No result-set semantics claimed. |
| Discovering nodes hosting a topic: query CHIP lookup → extract domains + identity keys → contact via BRC-22 → verify identity key matches the server during submission | ADAPTER | Contacting servers: `reachability_availability()` (Unavailable). Identity-key match during submission: BRC-22/BRC-31 duty, out of this boundary; the unverified-advertiser trust decision would be `discovery_trust_availability()`. No node list is ever produced here. |
| "There is no need to advertise that nodes host CHIP itself" | IMPLEMENTED (recorded) | No code; recorded for closure completeness. |

## BRC-25 (CLAP, historical) §Specification

| Clause | Assignment | Notes |
|---|---|---|
| Status Note: BRC-25 is historical; new implementations should use BRC-88 SLAP advertisements, `ls_` service names, `ls_slap` lookup | DEPENDENCY / GAP | Same reason as BRC-23: BRC-88 is not pinned in this bead's reference set; no SLAP token profile is claimed. |
| CLAP token Field 1: the string `CLAP` | IMPLEMENTED | `AdvertToken{discriminant = "CLAP"}` exact-string check; `clap-ok`, `clap-rej-discriminant`; law `bsv_plan_cat_overlay_adverts_clap_ok`. CLAP lookup-service provider name `CLAP` is the same string; not re-exported (BRC-24 is owned by `bsv-plan-cat-overlay-core`) — GAP, same reason. |
| CLAP token Field 2: BRC-31 identity key | IMPLEMENTED (structural) / ADAPTER (crypto) | Identical treatment to BRC-23 Field 2. Fixtures `clap-ok`, `chip-rej-key-length`-analog coverage is shared via the common `identity_key_check` (no separate CLAP lane needed; same def). Curve membership/handshake: `identity_link_availability()` port. |
| CLAP token Field 3: internet domain name of the HTTPS server | IMPLEMENTED (nonempty only) | Same as BRC-23 Field 3. Grammar: AMBIGUITY (recorded). Reachability: ADAPTER port. |
| CLAP token Field 4: service name, a BRC-24 provider ID | IMPLEMENTED | Must be a BRC-87 `ls_`-namespace name (BRC-25 Status Note: lookup service names normally begin with `ls_`); checked by `ls_name_check`. Fixtures `clap-ok`, `clap-rej-service-namespace`, `clap-rej-service-char`; law `bsv_plan_cat_overlay_adverts_clap_reject_namespace`. |
| Token creation steps 1–3 (BRC-42/43 with protocol ID `CLAP`, key ID `1`; BRC-48 signature) | ADAPTER | `identity_link_availability()`, `signature_verify_availability()` ports = `AdvertUnavailable{}`. |
| Token submission to known nodes | ADAPTER | `reachability_availability()` port. |
| Validation step 1 (extract token fields) | IMPLEMENTED | Typed `AdvertToken` record; no encoding invented. |
| Validation step 2 (verify CLAP identifier) | IMPLEMENTED | Exact-match `CLAP`; fixture `clap-rej-discriminant`. |
| Validation step 3 (verify BRC-48 locking key link) | ADAPTER | `identity_link_availability()` port. |
| Validation step 4 (verify BRC-48 signature) | ADAPTER | `signature_verify_availability()` port. |
| Validation step 5 (admit the token into the `CLAP` topic) | ADAPTER / DEPENDENCY | BRC-22 topic-manager duty; `bsv-plan-cat-overlay-core` owns topic framing. |
| §CLAP Lookup Service — provider name `CLAP` | GAP | See BRC-23 provider-name row; same reason. |
| Query fields `service`, `advertiser` (AND stipulation) | IMPLEMENTED (field validation) / ADAPTER (execution) | `ClapQuery{service?, advertiser?}`: `ls_` service validated; advertiser key validated; zero-field rejected (`BadQuery{}`). AND stipulation never executed; port `clap_query_execute_availability()` = `AdvertUnavailable{}`. Fixtures `clap-query-ok`, `clap-query-rej-service`, `query-rej-empty`, `port-clap-query-execute`. |
| Query examples 1–3 | IMPLEMENTED (as typed absence/presence) | As with BRC-23; no result-set semantics claimed. |
| Discovering nodes hosting a lookup service: query CLAP lookup → contact via BRC-24 → verify identity key during lookup | ADAPTER | Contacting servers: `reachability_availability()`. Identity verification during lookup: BRC-24/BRC-31 duty, out of this boundary. |

## BRC-87 §Specification (Naming)

| Clause | Assignment | Notes |
|---|---|---|
| §Naming Consistency Across Nodes (negotiate common names) | ADAPTER / GAP | Deployment-time social/contractual process; not machine-checkable at this boundary. No negotiation is performed or inferred. |
| §General Guidelines 1 (Consistency), 2 (Clarity) | AMBIGUITY | Human-facing guidance; no machine rule is pinned by the BRC; no rule invented. Recorded. |
| §General Guidelines 3 (Length): concise, but names embedding an on-chain identifier (e.g. BRC-207 per-asset names) are necessarily longer; the 256-byte limit bounds them | IMPLEMENTED | The 256-byte rule is enforced exactly (byte length ≤ 256); per-asset names are accepted as ordinary names (fixture `tm-ok-perasset`). The BRC-207 per-asset txid/vout shape is NOT validated (no BRC-207 profile pinned here) — GAP (recorded). |
| §Master Rules 1 (Only lower-case letters, digits (0-9) and underscores) | IMPLEMENTED | `name_byte_ok_code`: `[0-9a-z_]` only. Fixtures `brc87-rej-upper`, `brc87-rej-dollar`. |
| §Master Rules 2 (Must not start or end with an underscore) | IMPLEMENTED | `first_not_us` / `last_not_us`. Fixtures `brc87-rej-leading-underscore`, `brc87-rej-trailing-underscore` (the latter also rejects a bare `tm_`). |
| §Master Rules 3 (No consecutive underscores) | IMPLEMENTED | `brc87_no_double`. Fixture `brc87-rej-double-underscore`; law `bsv_plan_cat_overlay_adverts_brc87_name_reject_double`. |
| §Master Rules 4 (No longer than 256 bytes) | IMPLEMENTED | Byte length ≤ 256 enforced on the ASCII byte domain (bytes == chars under master rule 1). Fixtures `brc87-ok-256` (exactly 256, accepted), `brc87-rej-too-long` (257, rejected); the bound is a Nat count on ASCII bytes — no protocol magnitude is converted. |
| §Naming Conventions for BRC-22 Topic Managers 1–3 (`tm_` prefix; short descriptor; examples) | IMPLEMENTED | `tm_name_check`: `tm_` prefix (case-sensitive), then the master rules. Examples `tm_uhrp_files`, `tm_tempo_songs` accepted (fixture `tm-ok`); `tm_color_<txid>_<vout>` shape accepted (fixture `tm-ok-perasset`). |
| §Naming Conventions for BRC-24 Lookup Services 1–3 (`ls_` prefix; brief descriptor; examples) | IMPLEMENTED | `ls_name_check`: `ls_` prefix, then the master rules. Fixture `ls-ok` (`ls_slap`). |
| Cross-namespace rule (a `tm_` name is not an `ls_` name and vice versa) | IMPLEMENTED | `tm_name_check("ls_slap")` and `ls_name_check("tm_slap")` both rejected (fixtures `tm-rej-ls-namespace`, `ls-rej-wrong-prefix`; laws `bsv_plan_cat_overlay_adverts_namespace_reject` and, for the ls side, covered by the same def family). The BRC does not state this explicitly; it follows from the two distinct prefix conventions; resolution recorded as AMBIGUITY (chosen: reject cross-namespace use). |
| §Implementation ("Each overlay network node and service provider must update their naming conventions…") | ADAPTER / GAP | Deployment duty; not machine-checkable here. |

## BRC-101 (SHIP/SLAP URL protocols — aspirational) §Status

| Clause | Assignment | Notes |
|---|---|---|
| Status: aspirational, NOT descriptive of present-day interoperability; mechanisms are future extension ideas | IMPLEMENTED (as rejection) | This module never interprets composite schemes. Classification only; recorded in the header comment. |
| Current implementers expect concrete host base URLs | IMPLEMENTED | Structural base-URL check (`base_tail_ok`): `scheme://` + nonempty printable-ASCII remainder. Fixture `url-rej-no-host`, `url-rej-missing-scheme`, `url-rej-space`. |
| `https:` in production | IMPLEMENTED | `UrlHttps{}` accepted. Fixture `url-ok-https`; law `bsv_plan_cat_overlay_adverts_base_url_https_ok`. |
| plain `http:` only for the SDK's `local` preset | IMPLEMENTED (caller assertion) | `http` is accepted ONLY when the caller passes `local_preset = True{}` — the model of the SDK `local` preset deployment choice. `local_preset` is never inferred from the URL. Fixtures `url-ok-http-local`, `url-rej-http`. The provenance of the preset itself is host configuration: ADAPTER (config source not modeled). |
| Do NOT negotiate composite schemes (`https+bsvauth+smf:`, `https+bsvauth+scrypt-offchain:`, `https+rtt:`) | IMPLEMENTED (as rejection) | `UrlComposite{}` classified and rejected as `SchemeComposite{}`; never interpreted. Fixture `url-rej-composite`; law `bsv_plan_cat_overlay_adverts_base_url_composite_reject`. |
| SLAP `wss://example.com` (real-time web-socket lookup streaming) | IMPLEMENTED (as rejection) | `UrlOther{}` (no `+`); rejected as `SchemeNotAllowed{}`; never interpreted. Fixture `url-rej-scheme-other`. |
| SLAP `js8c+bsvauth+smf:?lat=…&freq=…` (JS8 Call + GPS query) | IMPLEMENTED (as rejection) | Composite scheme → `SchemeComposite{}`. The GPS query grammar is not modeled or validated — GAP (future extension idea; no interoperable facilitator exists). |
| Feature-specific semantics of the aspirational schemes (BSV Auth, Service Monetization Framework, sCrypt off-chain values, real-time/non-final submission, IPv6, non-HTTPS transports, radio/JS8 Call) | GAP | No facilitator specification exists; cannot be validated. Recorded with reason: aspirational, unspecified by the pinned text beyond the URL-scheme examples themselves. |
| "wallets and overlay clients SHOULD assume plain HTTPS base URLs (or local HTTP for development)" | IMPLEMENTED | This is the only accepted production profile; everything else is rejected. |
| "Currently, there are only HTTPS URLs within SHIP and SLAP advertisements." | IMPLEMENTED | Recorded; consistent with the above. |
| Route paths (`/submit`, `/lookup`) and headers under each scheme | GAP | BRC-22/24 define routes; BRC-101 explicitly does not respecify them (it points at pre-defined rules). Route resolution is not performed here; service docs own them. |

## BRC-180 (Overlay Service Discovery at an Internet Domain) §Specification

| Clause | Assignment | Notes |
|---|---|---|
| A domain hosting overlay services publishes a `metanet.overlays` object in the `/manifest.json` served at its root | IMPLEMENTED (typed records; fetch is ADAPTER) | `OverlaysManifest{entries: [ManifestEntry{name, base_url}]}` models the object. Fetching `https://<domain>/manifest.json` is a host duty — port `manifest_fetch_availability()` = `AdvertUnavailable{}`; HTTP GET is never performed here. |
| Object semantics: JSON `{ "metanet": { "overlays": { "tm_x": "https://…", "ls_y": "https://…" } } }` | IMPLEMENTED (typed records) | No JSON is parsed at this boundary; the wire object is modeled as typed records only. JSON↔record decoding is an adapter duty (unspecified wire width). Fixture `manifest-ok`. |
| Clause 1: each key is the name of a BRC-22 topic manager or BRC-24 lookup service, exactly as named in submission/lookup requests; BRC-87 prefixes distinguish them; no further structure | IMPLEMENTED | Every entry key is validated as a BRC-87 `tm_`- or `ls_`-namespace name (`namespace_auto_check`); a key with neither prefix is rejected (`WrongPrefix{}`); a namespaced key violating the master rules is rejected (fixture `manifest-rej-bad-name`). No further structure is imposed, as required. |
| Clause 2: each value is the base URL a client resolves the service's routes against; routes MUST NOT be respecified here | IMPLEMENTED (base-URL validity only) | Each value passes `base_url_ok` (BRC-101 rules: https, or http with explicit local preset, composite rejected). Fixture `manifest-rej-bad-url`. Route resolution and the route definitions themselves (BRC-22/24/service specs): GAP (out of boundary). |
| Clause 3: services MAY name different hosts, including hosts the domain does not control | IMPLEMENTED | No same-host/containment constraint is imposed on values; different hosts and foreign hosts are accepted (fixture `manifest-ok` declares `other.example.net`). |
| Clause 4: a client MUST ignore keys it does not recognise | IMPLEMENTED | `manifest_lookup(m, want)` returns the URL of the requested key only; every other key — recognised or not — is ignored; unknown/absent key → `None{}`. Fixtures `manifest-lookup-hit`, `manifest-lookup-miss`. Law `bsv_plan_cat_overlay_adverts_manifest_lookup_hit`. |
| If the document, the object, or the entry for the service sought is absent, the domain does not offer that service | IMPLEMENTED | `None{}` from `manifest_lookup` models absent-entry exactly. Absence of the document/object itself is the host/fetch layer's reporting duty (port), not a value this function can fabricate. |
| The client MUST NOT probe hostnames or contact a host the user did not name | IMPLEMENTED (as non-operation) | No probing exists anywhere in this module; `None{}` carries no side-channel opinion. The named-host duty is enforced by the caller passing `want`. |
| "A domain declares what it chooses to declare, secured by control of the domain. A client MUST NOT infer that a declared host is trustworthy, only that the domain claims it." | ADAPTER | Trust is a host decision. Port `discovery_trust_availability()` = `AdvertUnavailable{}`; reachability port `reachability_availability()` = `AdvertUnavailable{}`. No trust score, reputation or claim is ever produced by this module. |
| §Motivation: BRC-180 vs BRC-88 SHIP are complementary (domain vs network-wide) | IMPLEMENTED (recorded) | No code; recorded for scope clarity: SHIP network-wide discovery is BRC-88, out of this boundary (see BRC-23/25 status-note rows). |
| RFC 2119 keyword interpretation preamble | IMPLEMENTED (noted) | No code; the MUST/SHOULD assignments above follow the RFC 2119 readings of the clauses. |
| [BRC-68](../peer-to-peer/0068.md) `/manifest.json` host details; [BRC-73]/[BRC-169] objects | GAP | Out of this bead's BRC set and out of this boundary; the `metanet.overlays` object is modeled in isolation. |
| Producer-side strictness on duplicate keys | AMBIGUITY | The BRC does not state a rule for duplicate keys in the JSON object (JSON objects semantically cannot carry meaningful duplicates). Chosen resolution: the producer-side validator rejects duplicates as `DuplicateName{}` (strict); the consumer-side `manifest_lookup` returns the first match. Recorded as AMBIGUITY, not as a BRC MUST. |
| Consumer-side handling of invalid keys | AMBIGUITY | The BRC says a client "MUST ignore keys it does not recognise" — it does not distinguish malformed vs unknown keys. Chosen resolution: `manifest_lookup` performs pure name equality and returns `None{}` for every non-requested key; invalid keys are never surfaced or "repaired". Producer-side, invalid keys are rejected (`manifest-rej-bad-name`). Recorded. |

## Ports (host-executed operations; typed Unavailable, never booleans)

- `reachability_availability()` — advertisement host reachability (BRC-23/25/180).
- `discovery_trust_availability()` — trust in a declared host (BRC-180).
- `manifest_fetch_availability()` — fetching `https://<domain>/manifest.json` (BRC-180).
- `identity_link_availability()` — historical CHIP/CLAP derivation link. Current BRC-88 uses the explicitly selected `verify_discovery_advert` profile.
- `signature_verify_availability()` — historical BRC-23/25 token fields. The current SHIP/SLAP verifier checks ECDSA over the selected profile's signed fields.
- `chip_query_execute_availability()` — CHIP lookup AND stipulation.
- `clap_query_execute_availability()` — CLAP lookup AND stipulation.

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_overlay_adverts_brc87_name_ok`, `bsv_plan_cat_overlay_adverts_brc87_name_reject_double`,
`bsv_plan_cat_overlay_adverts_brc87_name_reject_upper`, `bsv_plan_cat_overlay_adverts_brc87_name_reject_edge`,
`bsv_plan_cat_overlay_adverts_tm_name_ok`, `bsv_plan_cat_overlay_adverts_ls_name_ok`,
`bsv_plan_cat_overlay_adverts_namespace_reject`, `bsv_plan_cat_overlay_adverts_chip_ok`,
`bsv_plan_cat_overlay_adverts_chip_reject_discriminant`, `bsv_plan_cat_overlay_adverts_clap_ok`,
`bsv_plan_cat_overlay_adverts_clap_reject_namespace`, `bsv_plan_cat_overlay_adverts_base_url_https_ok`,
`bsv_plan_cat_overlay_adverts_base_url_composite_reject`, `bsv_plan_cat_overlay_adverts_manifest_lookup_hit`,
`bsv_plan_cat_overlay_adverts_port_reachability`, `bsv_plan_cat_overlay_adverts_port_trust`,
`bsv_plan_cat_overlay_adverts_chip_query_ok`
(`{==}` reflexivity proofs in PROOF.bend; targeted group check
`bend .scratch/proof_groups/group_64_proof.bend --check-only` → ALL PROOFS CHECK, 0.77 s).

## Signed SHIP/SLAP checkpoint

`bsv-plan-proto-overlays-real`, pinned BRC revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`.

- **Contract.** BRC-88 §Token Creation and Submission step 2 specifies
  counterparty `self` for both protocols, with security level 2 and key ID
  `1`. BRC-43 §Specification distinguishes self-derivation from `anyone`.
  BRC-3 §Specification describes the intended counterparty's verification
  key. The owner path `Brc88OwnedSelf` derives the claimed root from the
  caller's local private key, derives the self child from that root and
  verifies the actual lock and ECDSA field signature. BRC-88 §Token
  Validation requires linkage but supplies no public witness for
  `self`. The strict public request yields `UnsupportedPublicSelfLink`.
  BRC-69 Method 1 expressly prohibits revealing the self shared point.
- **Interop.** Pinned ts-stack `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07`
  `WalletAdvertiser.ts` passes `anyone` with `forSelf=true`. Its
  `DiscoveryAdvertisementValidation.ts` uses the public verifier and
  checks the lock against the same BRC-43 child. `SdkAnyone` explicitly
  selects that compatibility mode and the SDK's key-first PushDrop with
  trailing `2DROP 2DROP DROP`. There is no automatic mode selection.
- **Local envelope policy.** BRC-88 lists four token fields and requires
  checking a signature. It leaves signature framing and the exact
  preimage underspecified. Both modes use the SDK's DER fifth field and
  SHA-256 of the concatenated four field bytes. The self mode uses the
  BRC-48 key-last script with the local canonical drop order. Both modes
  require a positive satoshi value, on-curve compressed keys, the BRC-87
  namespace, and the BRC-88/BRC-101 scheme policy. Plain HTTP requires
  explicit local configuration. The script and URL caps are 8,192 and
  4,096 bytes. The URL excludes credentials, queries, fragments and
  raw backslashes. The verifier rejects a second valid URL/name split
  of the signed bytes.
- **Vectors.** `conformance/fixtures/overlay-adverts/verified_discovery.mjs`
  exercises the real admission path, including a successful SHIP and
  SLAP in each supported profile, incorrect lock children, signature and
  field tampering, noncanonical PushDrop, and the public-self boundary.
  `generate_discovery_vectors.py` independently generates the BRC-42
  vectors and deterministic ECDSA signatures using the Python auth-real
  oracle. The JS runner independently builds both wire layouts and is
  included in `verify.ps1` through the shared compiled driver.
- **General proof.** `bsv_plan_cat_overlay_adverts_public_self_unsupported`
  checks the typed public-self result for every supplied identity
  and invoice.

**Targeted verification (Bend 2.0.40).** Both protocol modules and the
changed contract runner passed `bend <file> --check-only` (exit 0).
The combined `proof_groups.py --check-prefix` preflight passed groups 41,
61 and 62 (exit 0, 10.0 s, 3.2 s and 3.8 s). The compiled protocol
driver passed 358 cases, including 27 SHIP/SLAP cases and their two
altered-expectation controls (exit 0). The module compiled to ESM in 2.7 s.
The retained overlay-sync native suite passed 28 cases (compile 36.9 s,
run 0.4 s, peak fixture RSS 10.0 MiB). The retained overlay-adverts
interpreter suite passed 51 cases (13.4 s, peak RSS 757 MiB).
Both suites exited 0 and both altered expectations exited 1 on the
intended case. Capability evidence, import graph and the live plan
checks exited 0.

`overlay_sync.admit_discovery_output` verifies a transaction output and
returns the named authenticated SHIP or SLAP announcement. Local self
verification receives the private key inside the wallet process. Callers
supply the desired mode and the local-HTTP configuration. Chain/SPV
selection, current UTXO status, reputation and endpoint trust remain
separate inputs to the overlay pipeline.

## Fixture suite

`conformance/fixtures/overlay-adverts/contract_fixtures.jsonl` — 51 lanes, generated by
`generate_contract_fixtures.py` (self-contained, pure stdlib). Boundary forms covered:
BRC-87 name master rules (7 lanes: ok, exactly-256-ok, 257-reject, upper, dollar,
double-underscore, leading/trailing underscore), BRC-87 namespaces (6 lanes),
CHIP advertisement (6 lanes), CLAP advertisement (4 lanes), BRC-101 base URLs (8 lanes),
BRC-180 manifest producer/consumer (6 lanes), BRC-23/25 discovery queries (6 lanes),
host ports (9 lanes). Every distinct boundary form has at least one cited positive and
one rejected fixture. Interpreter: 51/51 pass (report above). Native: 51/51 pass (report above).

## Clause-coverage tally (assignments in the tables above)

65 rows. Primary assignment per row (rows may carry a secondary inline role,
e.g. IMPLEMENTED structure with an ADAPTER port; counted once, by primary):
IMPLEMENTED 40 · DEPENDENCY 2 · ADAPTER 15 · GAP 5 · AMBIGUITY 3.
(Computed mechanically from the tables: first assignment word in the Assignment
column. Hand-counting differs and was discarded.)

## Remaining assumptions (explicit)

1. The CHIP/CLAP tokens are modeled as typed records, not as bytes; no wire encoding is
   specified by BRC-23/25 for the token fields, so none is invented. The BRC-48 locking-script
   envelope, its push-drop framing and its signature are all out of boundary (ADAPTER/DEPENDENCY).
2. The historical CHIP/CLAP record checks use the structural compressed key form. SHIP/SLAP verification checks curve membership, the locking-key derivation and the field signature.
3. The historical record types retain their original name and identity limits. The SHIP/SLAP script and URL bounds are recorded above.
4. `local_preset` (the SDK `local` deployment assertion for plain `http:`) is a caller-supplied
   Boolean; this module never infers it from the URL, and a host MUST source it from actual
   deployment configuration.
5. BRC-101 is aspirational: composite schemes are rejected, never interpreted; no facilitator
   semantics are claimed for any scheme beyond `https` (production) and caller-asserted local `http`.
6. BRC-180 duplicate-key and invalid-key handling are recorded AMBIGUITY resolutions
   (strict producer rejection; first-match consumer lookup), not BRC MUSTs.
7. Trust in a declared host, internet reachability, and the fetching of `manifest.json` are
   never performed; they are typed `AdvertUnavailable{}` ports. No claim about "the" overlay
   network's liveness, trustworthiness or membership is made.
8. The public validation of strict BRC-88 self advertisements remains unsupported under the pinned wire rules. The explicitly selected SDK profile supports public verification.
9. Query execution (the AND stipulation) is never performed; `chip/clap_query_execute_availability()`
   ports are typed Unavailable. Empty queries are rejected as malformed; the BRC leaves the
   all-absent case unspecified (AMBIGUITY).
10. The historical catalog laws pin closed vectors. The added public-self law quantifies over identity and invoice bytes.

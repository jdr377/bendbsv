# Protocol/basket/label registry boundaries — requirements ledger

Bead: `bsv-plan-cat-modules` (Batch VII, main lane). Contract module:
`pkgs/protocols/modules.bend`. Fixture suite:
`conformance/fixtures/modules/contract_fixtures.jsonl` (26 lanes; generated
by `generate_contract_fixtures.py`; executed through
`conformance/modules_contract_runner.bend` — **26/26 PASS under the
interpreter backend** (rc=0). The native backend deterministically fails on
this host ("the machine stack overflowed (a deep recursion, or a literal too
large to expand)", same Bend 2.0.40 class as the overlay-core/auth modules;
disclosed, NOT relabeled native evidence).

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-98 (P Protocols), BRC-99 (P Baskets), BRC-111 (P Labels) and BRC-123
(Basket permission scheme registry) as an extensible-registry boundary.
**Contract coverage is not whole-BRC conformance.** Every normative statement
below is assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/modules.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (network, storage,
  clock, UI, crypto). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

## BRC-98 — P Protocols (wallet protocol permission schemes)

| Clause | Assignment | Notes |
|---|---|---|
| Protocol IDs beginning with `p ` (lowercase "p" + space) are reserved for future use; wallets must reject operations involving such IDs unless they support the scheme | IMPLEMENTED | `parse_protocol_id` rejects with typed errors unless the caller supplies a supporting registry lookup; presence of a syntactically valid scheme id is never proof of support. |
| Scheme IDs cannot contain spaces | IMPLEMENTED | Rejected: `SchemeBadChar` for uppercase/apostrophes/spaces inside the token; the token splits at the first space. |
| `p <scheme ID> <rest of the ID>` parsing with a space separating the scheme ID | IMPLEMENTED | `split_p` over bytes: prefix `p ` (0x70 0x20), scheme token with no 0x20, one space, nonempty payload; boundary fixtures `protocol-ok-registered`, `protocol-rej-empty-scheme`, `protocol-rej-double-space`. |
| `p 222 xxxxx` style numeric scheme IDs (e.g., invoice invoice `2-p 222 xxxxx-kkkkk`) | IMPLEMENTED (shape only) | Numeric scheme IDs pass the letter-digit grammar; nothing in this boundary evaluates the remainder as a key derivation (that is BRC-43's vocabulary, not this module's). |
| Scheme length rules (BRC-98 gives none; boundary applies 1..30) | AMBIGUITY | Recorded; the BRC gives no explicit length so the boundary bound (1..30 chars) is an implementation choice, documented here, not normative text. |
| Wallets may apply per-scheme rules (execution conditions, counterparty requirements) | ADAPTER | Caller-supplied via the supplied registry; the ports below report `ModuleUnavailable{}`; behavior is the caller's. |
| Registry conservation: schemes (color, 1sat, bntft, bntnft, iptft, iptnft, app per BRC-123 §4) remain reserved | IMPLEMENTED (basket registry only) | The pinned basket registry constants do not hold for protocols (no registry in the BRC; supplied by callers). |

## BRC-99 — P Baskets (wallet basket permission schemes)

| Clause | Assignment | Notes |
|---|---|---|
| Basket IDs beginning with `p ` reserved; wallets must reject operations on them unless they support the scheme | IMPLEMENTED | `parse_basket_id` + `registry_lookup` / `handle_basket_scheme`. |
| Format `p <scheme ID> <basket identifier>`; scheme ID cannot contain spaces; a space separates the scheme ID from the rest | IMPLEMENTED | Divided at first space; fixtures `basket-rej-unknown`, `basket-rej-decimal-scheme`, `basket-ok-num-scheme-registered`. |
| Registered basket scheme ids (BRC-207 color; BRC-165 1sat) | IMPLEMENTED | Constants `registry_color`, `registry_1sat`, uint 1; fixtures `basket-ok-registered-color`, `basket-ok-registered-1sat`. |
| Draft registered ids (BRC-255 bntft/bntnft; BRC-253 iptft/iptnft) | IMPLEMENTED (supplied registry constants) | Constants `registry_bntft`, `registry_bntnft`, `registry_iptft`, `registry_iptnft`; all classified as AssetScheme (informational only). |
| Reserved id `app` (BRC-123 §4 category 3) | IMPLEMENTED | `registry_app` classification `ReservedScheme{}`; fixture `basket-ok-reserved-app`. |
| "The maximum USD 10 per month" example (BRC-99) | GAP | Example semantics belong to the consuming protocol; recorded. |
| Wallet rejects unless scheme supported (BRC-99) | IMPLEMENTED (supplied registry) | Unsupported ids → `UnknownScheme{}`; fixture `basket-rej-unknown`. |
| Namespace isolation — basket ids never route to protocol scheme rules | IMPLEMENTED | `namespace_eq` enforces the namespace tag in registry entries; fixture pattern in laws. |

## BRC-111 — P Labels (wallet action label permission schemes)

| Clause | Assignment | Notes |
|---|---|---|
| Labels beginning with `p ` must be module-defined; wallets must reject unless the module ID is supported | IMPLEMENTED (supplied registry path) | `parse_label` + registry lookup as supplied input; unspecified label semantics never inferred from bytes. |
| Format `p <module ID> <label>` with the module ID free of spaces and ≥ 1 char | IMPLEMENTED | Empty module token → `EmptyScheme{}` (fixture `label-rej-no-scheme`). |
| Single space immediately follows the module ID; payload ≥ 1 char | IMPLEMENTED | `label-rej-empty-payload`; fixture bytes `p invoicing`. |
| All labels must comply with BRC-100 (length limits) | GAP | No general label rule exists in this repo yet (no BRC-100 label law yet); kept as GAP pending the BRC-100-wide label boundary. |
| Module IDs `1..30` chars, `[a-z0-9]` (mirroring BRC-99 §3.1 since the BRC gives no charset) | AMBIGUITY | BRC-111 says "module IDs cannot contain spaces" and ≥1 char with no charset restriction; the boundary applies the BRC-123 charset for uniformity and documents the mismatch. |
| Module may apply permission checks and query transformations before returning results | ADAPTER | Ports `remote_registry_lookup_availability()` / `registry_sync_availability()` = `ModuleUnavailable{}`. |

## BRC-123 — Basket Permission Scheme Registry and Governance

| Clause | Assignment | Notes |
|---|---|---|
| §3.1 Scheme ID rules: `[a-z0-9]+`, min 2, max 30, no spaces, unique | IMPLEMENTED | `basket_scheme_ok`; fixtures `basket-rej-single-letter`, `basket-rej-uppercase`, `basket-rej-oversize`; single letters rejected as too short. |
| §3.2 Required documentation (basket namespace, category, format, capability, semantics) | GAP / ADAPTER | Documentation is a host process, never performed here. |
| §3.3 Registration by defining BRC merged into the repo | ADAPTER | Governance is out of scope. |
| §4 Registered scheme IDs (color, 1sat, bntft/bntnft, iptft/iptnft, app reserved) | IMPLEMENTED (constants) | `pinned_basket_registry()` contains exactly the §4 rows (seven entries; `app` reserved); each row is unit-ok/class-verified by laws and fixtures. |
| §4 Category taxonomy (1 Asset, 2 Infrastructure, 3 Reserved) | IMPLEMENTED (informational constants only) | `AssetScheme{}`, `InfrastructureScheme{}`, `ReservedScheme{}`; categories are recorded data, never used to route or reject. |
| §4 Reserved application-scoped id `app` (no defining BRC) | IMPLEMENTED | Classified `Reserved{}`; fixture `basket-ok-reserved-app`. |
| §5 Module lookup: registered module routes, unknown rejects (BRC-99/BRC-116) | IMPLEMENTED (supplied registry) | `handle_basket_scheme` over the supplied registry; unknown → reject. |
| §6 Consolidated reservation reference (`default`, `admin *`, `balance *`, `* basket`) | GAP | Recorded as reference only; enforcement of those reservations lives in BRC-100/BRC-112/BRC-44 and is out of this boundary. |
| IP note (§"Footnote 1: BRC-116 `permissionModules`") | AMBIGUITY | BRC-116 isn't a BRC in the repo's `ReferenceRepos/BRCs` tree at read time; the suffix was `Permission modules, not a wallet protocol` — recorded as an assumption, not a dependency lane. |

## Ports (host-executed operations; typed Unavailable, never booleans)

- `remote_registry_lookup_availability()` — `ModuleUnavailable{}`
- `registry_sync_availability()` — `ModuleUnavailable{}`

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_modules_registry_color_registered`,
`bsv_plan_cat_modules_registry_app_reserved`,
`bsv_plan_cat_modules_registry_unknown`,
`bsv_plan_cat_modules_registry_namespaces_distinct`,
`bsv_plan_cat_modules_registry_protocol_unknown`,
`bsv_plan_cat_modules_parse_empty_scheme`,
`bsv_plan_cat_modules_parse_too_long`,
`bsv_plan_cat_modules_parse_label_ok`,
`bsv_plan_cat_modules_port_remote` (`{==}` reflexivity proofs in PROOF.bend).

## Remaining assumptions (explicit)

1. The pinned basket-registry constants encode BRC-123 §4 rows at read time;
   new BRCs registered after that read time require regeneration of this
   module's constants — the law set locks the current rows only.
2. Supplied registries are the addressing authority; the constants are a
   convenience floor that callers MAY override by supplying their own lists.
3. Character sets are ASCII; Unicode/other encodings are outside the boundary.
4. Categories in the registry are informational; this module never acts on them.
5. `balance ` prefix handling for BRC-112 virtual queries is a different
   boundary (`bsv-plan-cat-baskets`); this module never interprets it.

## Wallet input evidence

Extension scheme identifiers retain their namespace grammar, and `parse_extension` checks the octet domain of the opaque payload. Registry queries reject out-of-domain identifiers. The local `byte_boundaries.mjs` vectors exercise a BRC-99 basket extension with payload values 255 and 256. Registry network lookup and synchronization use `ModulePortAvailability`.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.

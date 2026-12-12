# Permissions & counterparty trust — requirements ledger

Bead: `bsv-plan-cat-permissions` (Batch VII, main lane). Contract module:
`pkgs/protocols/permissions.bend`. Fixture suite:
`conformance/fixtures/permissions/contract_fixtures.jsonl` (23 lanes; generated
by `generate_contract_fixtures.py`; executed through
`conformance/permissions_contract_runner.bend` — **23/23 PASS under the
interpreter backend** (rc=0). The native backend deterministically fails on
this host ("the machine stack overflowed"); disclosed, NOT relabeled.

**Coverage statement.** This ledger records exact clause-level coverage for
BRC-73 (Group Permissions) and BRC-116 (Wallet Permissions and Counterparty
Trust — normative) as far as the named contract boundary goes. **Contract
coverage is not whole-BRC conformance.** Every normative statement below is
assigned to exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/permissions.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim is made.
- **DEPENDENCY** — a named bead/module owns the backing.
- **ADAPTER** — an external operation performed by a host (UI, network, disk,
  crypto). Modeled as a typed port; never a Boolean a caller controls.
- **GAP** — known unimplemented gap; recorded with its reason. Not silently
  skipped.
- **AMBIGUITY** — the BRC text is ambiguous or underspecified; recorded with
  the resolution chosen.

## BRC-73 §Specification — grouped-permission declaration shape

| Clause | Assignment | Notes |
|---|---|---|
| `metanet.groupPermissions` canonical namespace; `babbage.groupPermissions` deprecated fallback | GAP / ADAPTER | JSON refused by this boundary; the namespaces are a host/manifest concern. |
| `description`, `protocolPermissions`, `spendingAuthorization`, `basketAccess`, `certificateAccess` keys | DEPENDENCY / ADAPTER | Grouped manifest parsing is a host duty; typed records model the *shape* only. |
| Invocation of a grouped permission covers all four permission types in one prompt | IMPLEMENTED (decision only) | The `{is_admin, seeking_disabled, tokens, whitelist, pact_set}` decide over a single request kind; grouping per se is not a runtime concept here. |
| Privileged operations remain one-off permission decisions, never included in grouped flows | GAP / AMBIGUITY | Privileged-request tagging (`privileged: true`) is not part of this boundary's `AskInput`; recorded. |
| `protocolPermissions` entries with `protocolID: [level, name]`, `counterparty` (L2), `description` | IMPLEMENTED (shape) | Typed `ProtocolId{level, name}`; `counterparty` carried as typed `Counterparty`. |
| `spendingAuthorization` with `amount` (monthly satoshis) | IMPLEMENTED (shape) | Typed `SpendingToken{authorized_satoshis}`; amount carried as `U64.U64`. |
| `basketAccess` with `basket` (BRC-46 name) | IMPLEMENTED (shape) | Typed `BasketToken{basket}`; no label-level semantic in this bead. |
| `certificateAccess` with `type`, `fields`, `verifierPublicKey` | IMPLEMENTED (shape) | Typed `CertificateFieldsToken{cert_type, verifier, granted_fields}` for scoped grants (2026-11-18 repair, this ledger's §4.4 core); the legacy fieldless `CertificateToken{cert_type, verifier}` remains for backwards compatibility. |
| BRC-100 envelope: a well-formed action definition MAY carry label/spending metadata | GAP / ADAPTER | Action envelope handling is `bsv-plan-cat-labels` (Batch VII main-lane order 3). |

## BRC-116 §3.4 — Deterministic permission evaluation

| Clause | Assignment | Notes |
|---|---|---|
| Decisions from canonical permission state; caches are never authoritative | IMPLEMENTED | `AskInput.tokens` is the only state; no cache exists in this boundary. |
| If token lookup and on-chain state disagree, on-chain state wins | DEPENDENCY / ADAPTER | On-chain lookup is a host duty; this boundary consumes whatever state the host supplies. |
| Revocation/renewal/spend MUST invalidate affected cache entries immediately | ADAPTER / GAP | Cache invalidation is out of scope. |

## BRC-116 §4 — Permission types

### §4.1 Protocol permissions
| Clause | Assignment | Notes |
|---|---|---|
| Level 1 app scope and Level 2 peer scope | IMPLEMENTED | Both token matchers use origin, level and name. Only Level 2 binds the counterparty. |
| `counterparty` REQUIRED for L2; `self`/`anyone`/33B key | IMPLEMENTED | Typed `Counterparty`; `CpKey{key}` compared bytewise (`bytes_eq`). |
| Level 0 open usage | IMPLEMENTED | No protocol token required. Reserved namespaces remain protected. |
| Grants should be non-expiring; finite expiry is opt-in | AMBIGUITY | Expiry is compared against supplied `now`; `expiry == 0` means never. |
| DPACP tokens MUST NOT be created for Level 0 | ADAPTER | Token creation is a host duty; recorded. |

### §4.2 Spending permissions
| Clause | Assignment | Notes |
|---|---|---|
| Standing spending limit | IMPLEMENTED | The standalone token matcher takes the cumulative amount. The wallet engine computes the total from the requested debit and prior ledger with checked U64 addition. |
| DSAP tokens never expire | IMPLEMENTED | A standing spending token with nonzero expiry cannot authorize a spend. |
| Calendar-month tracking | ADAPTER and BEND | Host supplies the current month's ledger. Bend totals the originator's entries and records successful signing. |

### §4.3 Basket permissions
| Clause | Assignment | Notes |
|---|---|---|
| Basket permissions scoped by basket name | IMPLEMENTED | `BasketToken`/`BasketRequest`; exact bytes comparison. |
| Distinct prompt policy per operation type | ADAPTER / GAP | Not modeled per-operation; recorded. |

### §4.4 Certificate permissions
| Clause | Assignment | Notes |
|---|---|---|
| `certType`, `verifierPublicKey`, `fields`; field matching is SUBSET semantics | IMPLEMENTED | Repaired 2026-11-18 (`bsv-plan-cert-grant-field-scope`): scoped `CertificateFieldsToken` grants only when EVERY requested field is a byte-exact member of `granted_fields` (subset rule over the actual token lookup); granted-set order is irrelevant. |
| certType and verifierPublicKey MUST match exactly | IMPLEMENTED | `scope_level_eq.certificate` compares both. |
| Fields match as a subset (requested ⊆ granted) | IMPLEMENTED | `field_member`/`fields_covered` over `granted_fields`; a fieldless legacy `CertificateToken` cannot authorize a field-bearing request (fields absent ⇒ not a match); empty requested field set matches any scoped or legacy token of matching type+verifier. |

## BRC-116 §5 — Counterparty trust (PACT)

| Clause | Assignment | Notes |
|---|---|---|
| PACT applies exclusively to Level 2 protocols | IMPLEMENTED | `pact_set` is consulted only for `ProtocolRequest{level == 2, …}`; Level 1 short-circuits to `individual`. |
| PACT operates per (originator, counterparty) pair; no cross-app transfer | IMPLEMENTED | Token matching includes originator + counterparty; whitelist is scoped by pair. |
| Manifest `metanet.counterpartyPermissions` declares the relevant L2 set | IMPLEMENTED (shape) | `AskInput.pact_set` carries exactly this set as supplied data; manifest JSON refused. |
| Full supplied PACT set | IMPLEMENTED | The covered external peer needs all applicable Level 2 grants. An incomplete set routes to a PACT prompt unless an explicit trusted exception applies. |
| Counterparty denial | IMPLEMENTED | `PactDeny` refuses external Level 2 requests before token matching. It does not override unrelated Level 1 grants. |
| `self`/`anyone` are not whitelist targets | IMPLEMENTED | `WhitelistEntry{counterparty}` is caller-tagged; the `self`/`anyone` distinction lives in the typed record. |

## BRC-116 §6 — Permission request flow

| Clause | Assignment | Notes |
|---|---|---|
| Admin originator is allowed unconditionally | IMPLEMENTED | `decide_admin` short-circuit. |
| Non-admin originators denied admin-reserved identifiers | IMPLEMENTED | `admin_reserved_request` / `admin_reserved_protocol`; `admin` prefix and `p ` prefix deny. |
| Policy MAY disable prompt seeking | IMPLEMENTED | `seeking_disabled: true` → `granted:seeking_disabled`. |
| Whitelist may allow without prompting | IMPLEMENTED | `whitelist_name_of` + `whitelisted` arm. |
| Canonical evaluation otherwise; token wins if present and valid | IMPLEMENTED | `has_token_fold` over `(originator, scope, validity)`. |
| Missing permission → wallet obtains explicit decision | IMPLEMENTED | `PromptNeeded{pact_needed | individual | grouped}`. |
| `ERR_PERMISSION_DENIED` for denied operations | ADAPTER | The error code materializes at the runtime host, not here. |
| Concurrency determinism | ADAPTER / GAP | Out of scope for this boundary. |

## BRC-116 §7 — Tokens (persistence)

| Clause | Assignment | Notes |
|---|---|---|
| `expiry === 0` never expires; `expiry > 0` expires when now exceeds it | IMPLEMENTED | `token_expired` compares against supplied `now`; `expiry == 0` short-circuits valid. |
| Expired tokens trigger renewal | IMPLEMENTED (decision-level) | Expired token ⇒ invisible to `has_token_fold`; the flow falls through to the prompt arm. |
| Ephemeral grants never create tokens | ADAPTER / GAP | `ephemeral` flag absent; recorded. |
| Revocation spends the token UTXO | ADAPTER | Admin basket writes are host duty; port `admin_basket_availability()` = `PermissionUnavailable{}`. |

## Ports (host-executed operations; typed Unavailable, never booleans)

- `admin_basket_availability()` — `PermissionUnavailable{}`
- `manifest_fetch_availability()` — `PermissionUnavailable{}`
- `pact_write_availability()` — `PermissionUnavailable{}`
- `prompt_availability()` — `PermissionUnavailable{}`

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_permissions_granted_admin`,
`bsv_plan_cat_permissions_granted_token`,
`bsv_plan_cat_permissions_granted_whitelisted`,
`bsv_plan_cat_permissions_denied_reserved`,
`bsv_plan_cat_permissions_denied_pact_deny`,
`bsv_plan_cat_permissions_prompt_pact`,
`bsv_plan_cat_permissions_prompt_level1`,
`bsv_plan_cat_permissions_port_pact_unavailable`,
`bsv_plan_cat_permissions_port_manifest_unavailable`
(`{==}` reflexivity proofs in PROOF.bend).

## Remaining assumptions (explicit)

1. Originator normalization is supplied; this module never parses DNS/ESLDs.
2. The whitelist is originator-scoped by construction (`WhitelistEntry{counterparty, protocol_name}`); cross-originator pairs are the caller's responsibility.
3. `pact_set` is the caller's snapshot of the manifest's `counterpartyPermissions` at request time; live reconciliation is out of scope.
4. Certificate subset-field semantics repaired 2026-11-18; label-binding semantics remain deferred (GAP, caller-side filter semantics). Legacy fieldless tokens cannot grant field-bearing requests; type+verifier alone is not field evidence.
5. `expiry` is a `Nat` in seconds; no 2038-wrap handling is applied (the Option to use U64 differs from BRC-100's authoring but is recorded here as-is).


## Batch VIII repair record (2026-11-18) — certificate field scope

Bead: `bsv-plan-cert-grant-field-scope`. Target: the BRC-116 token lookup inside the
Batch VII `permissions.bend` decision boundary.

**Repaired, not widened.** Before this repair the boundary certified type+verifier equality only; any
field-bearing request against a matching legacy `CertificateToken` would be authorized, ignoring the
requested field set. The boundary now carries an explicit scoped token
`CertificateFieldsToken{cert_type, verifier, granted_fields}`:

- Type and verifier MUST match exactly (unchanged behavior).
- Every requested field (as byte strings) MUST occur in `granted_fields`
  (byte-exact membership; subset rule, order-independent).
- A fieldless legacy `CertificateToken` cannot authorize a field-bearing request (evidence absent ⇒ no match).
- Preserved behavior: no matching token falls through to the existing grouped-prompt path
  (`prm-prompt-cert-missing` et al.); grouped manifest equality (PACT/manifest statements) is unchanged;
  no new decision outcome kinds introduced; admin-reserved and PACT logic untouched.
- Test lanes: `prm-cert-fields-subset-grant`, `prm-cert-fields-reordered-grant`,
  `prm-cert-fields-extra-field`, `prm-cert-fields-wrong-verifier`,
  `prm-cert-legacy-missing-scope` (retained permissions suite: 28/28 interpreter PASS).
- Laws: `bsv_plan_cat_permissions_cert_fields_subset_grant`,
  `bsv_plan_cat_permissions_cert_fields_reordered_grant`,
  `bsv_plan_cat_permissions_cert_fields_extra_field_reject`,
  `bsv_plan_cat_permissions_cert_fields_wrong_verifier`,
  `bsv_plan_cat_permissions_cert_legacy_missing_scope` (`{==}` proofs; isolated group check ALL PROOFS CHECK).
- Remaining assumptions: granted-field bytes are caller-credentialed (no on-chain cross-check);
  certificate revocation/permission-token expiry handling is unchanged (as before).

Grouped manifest equality remains outside this repair.

## Wallet input evidence

BRC-116 evaluation rejects malformed originator, basket, protocol, counterparty and certificate field octets before evaluating grant precedence. Certificate token matching checks the granted field list. The local `byte_boundaries.mjs` vectors exercise malformed input with administrative policy selected. The host supplies authenticated originator and policy state. Manifest fetch, token persistence and prompting use `PermissionPortAvailability`.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.

# Wallet discovery — requirements ledger

Bead: `bsv-plan-cat-wallet-discovery` (Batch IX, main lane). Contract module:
`pkgs/protocols/wallet_discovery.bend`. Fixture suite:
`conformance/fixtures/wallet-discovery/contract_fixtures.jsonl` (23 lanes; runner
`conformance/wallet_discovery_contract_runner.bend`) — **23/23 PASS under the interpreter
backend** (native emission stack-overflows on this host; never relabeled).

**Coverage statement.** Exact clause-level coverage for BRC-185 (Wallet substrate discovery,
selection and encrypted mobile connections) and BRC-325 (browser permission requests for wallet
discovery). **Contract coverage is not whole-BRC conformance** — the full BRC-185 substrate
surface (relays, mobile QR pairing, storage, UI) is out of scope. Normative clauses below are
assigned to exactly one of: **IMPLEMENTED** / **DEPENDENCY** / **ADAPTER** / **GAP** / **AMBIGUITY**.

## BRC-185 — provider descriptor, selection and handshake

| Clause | Assignment | Notes |
|---|---|---|
| §3 `version` is `1` exactly | IMPLEMENTED | `wd-handshake-version-2` → Incompatible{"incompatible version"} (no attempt at negotiation). |
| §3 `instanceId` is lowercase UUIDv4, 16 bytes, version nibble 4, variant 0b10 | IMPLEMENTED | `is_v4_uuid` (version/variant/length checks); lanes `wd-handshake-instance-not-v4`, `-bad-variant`, `-short`. |
| §3 `name` plain text 1–80 UTF-8 bytes | IMPLEMENTED | ≥1 and ≤80 bytes; `wd-handshake-name-empty`. |
| §3 `instanceLabel` 0–80 UTF-8 bytes | IMPLEMENTED | ≤80 bytes enforced. |
| §3 `vendor` lowercase reverse-domain, 1–253 ASCII bytes | IMPLEMENTED (shape) | All-lower ASCII/digits/dot/hyphen; ≥2 dot-separated labels; ≤63 per label implied by 253/≥2; `wd-handshake-vendor-bad-char` (uppercase rejected). True dot structure enforced by `has_dot` plus `all_lower`. |
| §3 `continuityKey` base64url of 32-byte Ed25519 public key | IMPLEMENTED (shape) | Decoded 32 bytes only; the base64url decoding and the Ed25519 signature verification are separate boundaries. |
| §3 `endpoints` 1–32 records; ids match `[A-Za-z0-9._-]+` 1–64; address ≤2048 bytes; type closed | IMPLEMENTED | `wd-handshake-endpoints-empty`, `-endpoint-id`, `-endpoint-type`, `-endpoint-address-long`. |
| §3.1 `brc185-icon` attribute (HTTPS / uhrp / chirp) | GAP / DEPENDENCY | Icon metadata is advisory; not validated here; a separate optional dependency. |
| §3 JCS canonicalization + Ed25519 verify of the descriptor transcript | ADAPTER / typed UNAVAILABLE | `signature_verify_availability()` port, never performs verification; host supplies determinate result. |
| §3 challenge 32 bytes; verified as part of the describe exchange | IMPLEMENTED | `challenge` must decode to 32 bytes (`wd-handshake-*`); relayed or not by the adapter. |
| §3 continuity prove/rotate/reset; identity binding decisions | DEPENDENCY / ADAPTER | Storage and wallet-side record management are host duties; never done in this boundary. |
| §6 pairing/pair URIs and epoch minted at binding | IMPLEMENTED (shape) | `epoch` must be a v4 UUID (16 bytes); epoch-vs-instance identity separation is the host's duty. |
| §6 binding close semantics | ADAPTER | Closing a binding is host/adapter behaviour; out of scope. |
| §2 ConnectionRequest (`mode`, `applicationContext`, `originator`, `explicitProvider`) | IMPLEMENTED | `decide_selection`; automatic/ask/explicit; explicit requires a named nonempty provider; lanes `wd-selection-*`. |
| §2 Full BRC-100 core contract mandatory; no method negotiation | IMPLEMENTED (structural) | This module has no method-negotiation surface at all; missing methods are nonconforming elsewhere (interface100). |
| §1 loopback discovery addresses (`http://localhost:3301/3321`, `https://localhost:2121`) | ADAPTER | Reachability is a host duty; `reachability_availability()` port returns Unavailable. |
| §3 legacy/unverified providers | AMBIGUITY / GAP | Legacy providers require user confirmation and no invented continuity; recorded, not implemented (would need UI-side state). |
| §2 `providerId` must not be wallet identity | DEPENDENCY | Host-side binding invariant; not enforceable here without an identity model. |

## BRC-325 — browser permission requests

| Clause | Assignment | Notes |
|---|---|---|
| §3.1 query before probing with `navigator.permissions.query` | ADAPTER | The permission READ is a host/browser duty; this module consumes the record. |
| §5.2 primer must precede any probe, only in `prompt` state | IMPLEMENTED | `PermissionPrompt → PrimerRequired`; no probe decisions exist in `grant` state without explicit grant. |
| §5 primer on a deliberate user action | ADAPTER | UI behaviour; out of scope. |
| §3.1 `denied` → no probe; report `blocked` timing coverage | IMPLEMENTED | `PermissionDenied → BlockedReport`; never yields a probe decision; `wd-browser-denied`. |
| §3.1 unrecognized/unknown browser permission state | IMPLEMENTED | Fail closed: `UnsupportedPermission`; `wd-browser-unknown`. |
| §6 illustration/recovery panel; §9 backdrop proximity | ADAPTER | UI concerns; out of scope. |
| Empty origin rejected | IMPLEMENTED | `BrowserPerm{origin}` requires nonempty origin bytes. |

## Laws (small, closed vectors; quantified scope)

`bsv_plan_cat_wallet_discovery_matched`,
`bsv_plan_cat_wallet_discovery_version_reject`,
`bsv_plan_cat_wallet_discovery_instance_not_v4_reject`,
`bsv_plan_cat_wallet_discovery_browser_prompt_needs_primer`,
`bsv_plan_cat_wallet_discovery_browser_denied_reported_blocked`,
`bsv_plan_cat_wallet_discovery_explicit_missing_provider_reject`
(`{==}` reflexivity; isolated `group_64` ALL PROOFS CHECK).

## Remaining assumptions (explicit)

1. Origin serialization is an adapter duty (WHATWG parsing + canonical serialization); this module treats origin bytes as opaque and only checks nonemptiness.
2. `handshake-matched` proves only structural validity of the supplied record bytes, not liveness, authenticity, or user consent — those are the adapter's and the chooser's duties.
3. `endpoints_ok` rejects unknown endpoint types; a new type in a BRC-185 revision requires a new `EndpointType` constructor, never a pass-through.
4. Only one endpoint count limit pair (1..32) is enforced; per-endpoint unit costs are an adapter concern.
5. `wd-browser-unknown` models the state bucket `unrecognised`; the browser's own vocabulary is wider — unknown handling stays fail-closed by design.

## Wallet input evidence

BRC-185 descriptor and selection checks validate octets in identifiers, challenges, keys, supplementary text and addresses. BRC-325 permission decisions reject malformed origins. The local `byte_boundaries.mjs` vectors cover a valid descriptor and malformed UUID, challenge, endpoint address, explicit provider and browser origin records. Reachability, permission reads, storage and descriptor signature verification use `WalletDiscoveryPortAvailability`.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.

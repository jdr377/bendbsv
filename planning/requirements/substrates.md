# Wallet substrates — requirements ledger

Bead: `bsv-plan-cat-substrates` (Batch XI, main lane). Contract module:
`pkgs/protocols/substrates.bend`. Fixture suite:
`conformance/fixtures/substrates/contract_fixtures.jsonl` (20 retained lanes;
runner `conformance/substrates_contract_runner.bend`) — **20/20 PASS under the
interpreter backend** (`bend 2.0.40`; exit 0; ~760 MB peak RSS; ~7.9 s;
`.scratch/substrates-1.json`); native not run and never relabeled.

**Coverage statement.** Exact clause coverage for the substrate boundary:
envelope shapes and validators, the pinned 29-name interoperable method
table, the shared `status:"error"` JSON error form, correlation (message id)
bindings and origin/session binding for each substrate. **Contract coverage
is not whole-BRC conformance** and is never claimed. Browser I/O, delivery
mechanics, crypto, permissions and authentication stay in host adapters.
Module proves nothing about authentication. Every clause below is assigned to
exactly one of IMPLEMENTED / DEPENDENCY / ADAPTER / GAP / AMBIGUITY.

## Law evidence

`bsv_plan_cat_substrates_binding_ok`,
`bsv_plan_cat_substrates_binding_id_mismatch`,
`bsv_plan_cat_substrates_cwi_type_ok`,
`bsv_plan_cat_substrates_error_record_description_required`,
`bsv_plan_cat_substrates_legacy_alias_rejected`,
`bsv_plan_cat_substrates_method_name_create_action`
(`{==}` reflexivity; isolated group_73 ALL PROOFS CHECK; 1812 laws / 1812
proofs after this bead). Module itself: ALL PROOFS CHECK under --check-only.
kernel_checked = 0.

## BRC-5 (HTTP substrate) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| Substrate 1 (binary wallet wire): `http://localhost:3301`, POST, octet-stream, Origin header carries originator | IMPLEMENTED / ADAPTER | `HttpRequestRecord` + `http_request_validate(SubstrateHttpBinary{}, …)`: POST + `application/octet-stream` + pinned route name. The transport, localhost binding and Origin header attachment stay in adapters (`SubstrateHttpBinary{}`). |
| Substrate 2 (JSON wallet API): `http://localhost:3321`, secure dev `https://localhost:2121`, POST, JSON | IMPLEMENTED / ADAPTER | Same validator with `SubstrateHttpJson{}`; content type must be exactly `application/json`. Ports and TLS are adapters. |
| Standard route table (29 published routes; method name per row) | IMPLEMENTED | `call_name_valid` — the exact BRC-5 table names; wrong route rejected (lane `sub-http-unknown-route`). |
| No `/v1/…` prefix on current routes; legacy mixed GET/POST table deprecated | IMPLEMENTED | `/v1/createAction` is NOT in the table → rejected (`sub-http-versioned-route`). |
| Originator conveyed via the HTTP `Origin` header when available | IMPLEMENTED / ADAPTER | `OriginBinding{origin, present}`; presence validation `origin_binding_present`; conveyance and browser-managed Origin policy stay in adapters (browser; Node may set Origin/Originator headers — adapter knob). |
| Method/arg/result semantics and call codes = BRC-100 normative set | DEPENDENCY | BRC-100 is not this bead's write set; shape checks here carry no payload decode. |
| Port `SubstrateIoAvailability/Unavailable` for the localhost wire | ADAPTER | `SubstrateIoAvailability{SubstrateIoUnavailable{}, SubstrateIoAvailable{}}` typed port; no network code in this module. |
| HTTP transport status codes for errors | AMBIGUITY / GAP | BRC-5 does not specify HTTP-status-code handling for method-level failures; adapters must decide mapping to the shared error body. Recorded as explicit gap, no invented semantics. |

## BRC-6 (XDM substrate) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| Every message carries `type` = `CWI` (requests, responses, errors) | IMPLEMENTED | `cwi_type_ok` = exact "CWI"; lane `sub-xdm-binding-type-wrong` pins the rejection. |
| Application generates a random message `id`; wallet echoes the same id back | IMPLEMENTED | Correlation by byte-equality via `s_eq`; lanes `sub-xdm-binding-ok`, `sub-xdm-binding-id-mismatch`. |
| Application drops responses whose `id` does not match | IMPLEMENTED | `BindingIdMismatch{}` → `id-mismatch` lane. |
| Application drops events where `isTrusted` != true | IMPLEMENTED | `BindingUntrusted{}` → `untrusted` lane; isTrusted is an event-level field (not payload); module models it on `XdmResponse` for binder checking. |
| Application drops events carrying the `isInvocation` flag (outgoing echo) | IMPLEMENTED | `BindingInvocationEcho{}` → `echo` lane. |
| Outgoing message sets `isInvocation` true; `call` = method name; `params` field treated opaque | IMPLEMENTED | `xdm_invocation_ok`: type CWI + invocation true + non-empty id + pinned call name. |
| Response carries either `result` or `status:"error"`, never both | IMPLEMENTED | `XdmResponse.result_present` XOR `status == "error"`; `BindingExclusive{}` when malformed. |
| Wallet replies to `e.origin` via `e.source.postMessage(…, e.origin)` | ADAPTER | Message-port routing, window object, delivery mechanics stay in adapters. |
| Parent wallet page pops permission popups; user-interactive auth | ADAPTER | Permissions/UI is host territory; no claim here. |
| `call` values correspond to the message pairs (BRC-1/2/3/53/56) | DEPENDENCY / ADAPTER | Names table pinned current; arg schemas are by-reference BRCs (handled in crypto/certificate beads). |
| Legacy alias `ninja.findCertificates`; deprecated names | IMPLEMENTED (rejected) | `call_name_valid` rejects them (pinned `bsv_plan_cat_substrates_legacy_alias_rejected`). |
| Historical table (BRC-56 calls) superseded by BRC-100 set | AMBIGUITY (documented) | BRC-6 §Status Note retained for back-compat; the current interoperable set is what is pinned. |
| Error form `{status, code, description}` for failure replies | IMPLEMENTED | Shared `CwiErrorRecord` + `error_record_ok`; lanes on the shared shape. |

## BRC-7 (window.CWI substrate) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| `window.CWI` object exposed only after browser verifies authentication | ADAPTER / GAP | Authenticated-session binding is browser-side; not verifiable here. Typed port for it belongs to the adapter. |
| `window.CWI.<functionName>(…)`; current BRC-100-named functions | IMPLEMENTED | `window_cwi_name_ok` (shared 29-name table); lanes `sub-window-function-known`, `sub-window-legacy-alias`. |
| Required parameters supplied in an object argument | ADAPTER | Parameter-object syntax is signature-level; adapter reference. |
| Legacy aliases deprecated (`createCertificate`, `findCertificates`) | IMPLEMENTED (rejected) | Pinned by lane and law. |
| CWI object injection mechanics, removal, timing | ADAPTER | window lifecycle events; not in this module. |
| Signature/prove workflows through window CWI | DEPENDENCY | Normative content lives in BRC-3/53/100 beads. |

## BRC-56 (unified messaging layer) — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| HMAC request/response fields (`protocolID`, `keyID`, `counterparty`, `hmac`) | DEPENDENCY | Operational semantics live in key-derivation/HMAC beads; this module does not derive keys or compute HMACs. |
| HMAC key = minimal-length unsigned big-endian X coordinate, per established encoding | DEPENDENCY | Encoded exactly there; no alternate-encoding relaxation is wired here. |
| HMAC encoding conversion-and-storage (BRC-42/43 chain) | DEPENDENCY | Referenced BRCs; see key-derivation module family. |
| Public Key request fields (`forSelf` default false, `identityKey` overrides) | DEPENDENCY | BRC-43 invoice / BRC-42 derivation are elsewhere; semantics not claimed here. |
| Certificate List fields (`certifiers`, `types` true-or-array-of-fields) | DEPENDENCY | Certificates bead (certificates_real). |
| Version request; version strings not constrained to 0.3.x | AMBIGUITY / GAP | Version handling belongs to adapters; no constraint enforced here. |
| Network request; `getNetwork` returns `mainnet`\|`testnet` (current) | DEPENDENCY | Value set is wallet-side; not pinned in this bead. |
| Authentication Status / Async Authentication (waits for auth) | ADAPTER | Session ping/wait is host-side; typed availability port only. |
| Shared JSON error form: object `status:"error"`, machine-readable `code`, human-readable `description`; example `ERR_PERMISSION_DENIED` | IMPLEMENTED | `CwiErrorRecord` + `error_record_ok` / `error_check` with discriminants; lanes `sub-error-form-ok`, `missing-description`, `bad-status`; law `..._error_record_description_required`. |
| Codes are strings; extension-defined new codes may be added | IMPLEMENTED (boundary) | Module pins the *shape*; new codes are strings and pass without whitelist — documented. |
| HTTP 402 / payment interplays | DEPENDENCY / GAP | `bsv-plan-cat-http402` territory. |
| Whole-BRC conformance | NO | Not claimed; this is the substrate envelope boundary only. |

## Ports and adapters (explicit duties, not implemented here)

- `SubstrateIoAvailability{SubstrateIoUnavailable{}, SubstrateIoAvailable{}}` —
  typed port for the localhost HTTP wires (host listens on 3301/3321).
- XDM message-port adapter for `postMessage`/`message` event plumbing,
  isTrusted from the DOM event, and marshalling to/from Bend values.
- Window.CWI adapter for injection timing, authentication state and removal.
- Origin binding honesty: the module cannot attest a browser origin; the
  adapter must pass the origin through unchanged. The wallet server MUST
  enforce origin-based permissions; this module does not.

## Laws, proofs and gates

1812 laws / 1812 proofs after this bead; isolated group_73 ALL PROOFS CHECK;
`pkgs/protocols/substrates.bend` ALL PROOFS CHECK (--check-only); suite
20/20 PASS (interpreter). Native not run; native never relabeled.
kernel_checked = 0. No whole-BRC claims.

## Remaining assumptions

1. Secret-passing XDM cannot happen; only derived material flows. This
   module does not itself carry crypto secret-material or guarantee the
   Origin security property of the browser.
2. This bead's dispatch explicitly limits scope to the HTTP/XDM/window
   envelope boundary; whole protocol semantics are other beads' write
   sets (`bsv-plan-cat-wallet-registration`, key-derivation, certificate
   and payment beads).
3. The response `isTrusted` field is modeled as envelope data for Binder
   checking; in production it comes from the DOM event (`e.isTrusted`),
   which the adapter must populate honestly.
4. This bead depends on `bsv-plan-contract-base` only; it imports no
   other module beyond Base.

## Wallet input evidence

The BRC-6 XDM request and response surfaces and shared BRC-5/BRC-7 error shapes check Unicode scalar values where they consume decoded text. The local `byte_boundaries.mjs` vectors cover a supplementary-plane character and an isolated surrogate in a response description or matching ID. The host decodes HTTP bodies and DOM messages, supplies trusted event metadata and enforces origin permissions. External I/O uses `SubstrateIoAvailability`.

The compiled fixture suite runs through the protocol evidence driver with an altered-expectation control.

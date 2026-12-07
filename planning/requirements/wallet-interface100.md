# BRC-100 Wallet Interface & Engine Requirement Ledger (`bsv-plan-wallet-brc100-engine`)

**Subject module:** [`pkgs/wallet/interface100.bend`](../../pkgs/wallet/interface100.bend) (with cycle-breaking zero-field enums extracted to [`pkgs/wallet/method_types.bend`](../../pkgs/wallet/method_types.bend))
**Pinned BRC revision:** `ReferenceRepos/BRCs` @ `99ee33ea5980313a5c2b01a02a1e42569d981fd6`
- [`ReferenceRepos/BRCs/wallet/0100.md`](../../ReferenceRepos/BRCs/wallet/0100.md)
- [`ReferenceRepos/BRCs/wallet/0002.md`](../../ReferenceRepos/BRCs/wallet/0002.md)
- [`ReferenceRepos/BRCs/wallet/0003.md`](../../ReferenceRepos/BRCs/wallet/0003.md)
- [`ReferenceRepos/BRCs/wallet/0073.md`](../../ReferenceRepos/BRCs/wallet/0073.md)
- [`ReferenceRepos/BRCs/wallet/0098.md`](../../ReferenceRepos/BRCs/wallet/0098.md)
- [`ReferenceRepos/BRCs/wallet/0099.md`](../../ReferenceRepos/BRCs/wallet/0099.md)
- [`ReferenceRepos/BRCs/wallet/0112.md`](../../ReferenceRepos/BRCs/wallet/0112.md)
- [`ReferenceRepos/BRCs/key-derivation/0043.md`](../../ReferenceRepos/BRCs/key-derivation/0043.md)

## Clause Coverage

| Clause / Requirement | Implementation | Quantified / Boundary Law(s) | Compiled Fixture(s) |
|---|---|---|---|
| BRC-100 HTTPS URL validation (`certifierUrl` / `acquisitionProtocol` issuance): `https://` (8-char prefix), valid DNS host labels (no empty labels, no leading/trailing `-`, >= 2 labels, alphanumeric/hyphen, ASCII URL chars), local policy rejects userinfo `@`, explicit port `:`, query `?`, fragment `#` | `https_url_ok`, `authority_of(s, 8n)`, `labels_ok`, `label_ok`, `ascii_url_chars`, `has_query_or_frag` | `bsv_plan_wallet_brc100_engine_https_{short_host_ok,leading_hyphen_rejected,trailing_hyphen_rejected,double_dot_rejected,single_label_rejected,credentials_rejected,port_rejected,query_rejected}` | `engine-https-{short-host-valid,leading-hyphen-reject,trailing-hyphen-reject,double-dot-reject,port-reject,query-reject}` |
| BRC-43 `protocolID` & `keyID` reuse: reuse `Brc43.make_protocol_name` (5..400 ordinary, 5..430 for `"specific linkage revelation "`, lowercase ASCII/digits/spaces, no double spaces, no trailing `" protocol"`, no reserved `"p "` or `"admin"` prefixes) and `Brc43.make_key_id` (1..800 bytes) with `Validated.bytes_ok` guard | `wp_ok`, `protocol_name_wire`, `key_id_valid`, `Brc43.make_protocol_name`, `Brc43.make_key_id` | `bsv_plan_wallet_brc100_engine_protocol_{specific_linkage_ok,p_prefix_rejected,admin_prefix_rejected,trailing_protocol_rejected,bad_byte_aux,bad_byte_rejected}` (quantified) | `engine-brc43-{specific-linkage-415-valid,ordinary-401-reject,p-prefix-reject,admin-prefix-reject,trailing-protocol-reject,double-space-reject}` |
| BRC-100 UTF-8 identifiers (`basket`, `label`, `tag`, `description`, `reason`, etc.): accept valid multibyte non-control Unicode scalar values (reject C0 `0..31`, DEL `127`, C1 `128..159`, surrogates `0xD800..0xDFFF`, `> 0x10FFFF`); enforce trimmed edges (no leading/trailing ASCII space) on `ident_in` | `ident_in`, `printable`, `no_controls`, `is_control_cp`, `is_surrogate_cp`, `is_trimmed` | `bsv_plan_wallet_brc100_engine_ident_{multibyte_latin_ok,multibyte_cjk_ok,leading_space_rejected,trailing_space_rejected,control_c0_rejected,control_c1_rejected}` | `engine-utf8-{multibyte-basket-valid,untrimmed-leading-reject,untrimmed-trailing-reject,control-c0-reject,control-c1-reject}` |
| BRC-100 `abortAction` response: `aborted` MUST be `true` (typed error otherwise) | `abort_action_result_ok`, `validate_response` (`RespAbortAction`) | `bsv_plan_wallet_brc100_engine_abort_response_{true_ok,false_rejected}` | `engine-abort-response-{true-valid,false-reject}` |
| BRC-100 / BRC-2 byte payload shape guards: all byte arrays (`plaintext`, `ciphertext`, `data`, `hmac`, `signature`, `hashToDirectlySign`, `hashToDirectlyVerify`, linkage proofs) enforce `Validated.bytes_ok` (`0..255`); BRC-2 `ciphertext` requires `>= 48` bytes (32-byte IV + 16-byte GCM tag) | `encrypt_args_ok`, `decrypt_args_ok`, `create_hmac_args_ok`, `verify_hmac_args_ok`, `create_sig_args_ok`, `verify_sig_args_ok`, `validate_response` (`RespEncrypt`, `RespDecrypt`) | `bsv_plan_wallet_brc100_engine_{ciphertext_bad_byte_rejected,encrypt_response_short_rejected,decrypt_response_bad_byte_rejected}` (quantified `ciphertext_bad_byte_rejected`) | `engine-{encrypt-bad-byte-256-reject,decrypt-short-ct-reject,encrypt-resp-short-reject,decrypt-resp-bad-byte-reject}` |
| BRC-100 `execute_engine` validation gate: every request passes `validate_request` before engine dispatch; invalid requests always return `EngineErr` | `execute_engine`, `execute_engine.validated` | `bsv_plan_wallet_brc100_engine_invalid_request_returns_error` (quantified over all `ctx`, `req`, `msg`) | all validation negative fixtures + engine suite |
| BRC-2 & BRC-3 pure wallet crypto dispatch through `interface100`: `getPublicKey` (`identityKey` and `forSelf`), `encrypt`/`decrypt` (BRC-2 child ECDH big-endian X-coord AES-256-GCM), `createHmac`/`verifyHmac` (BRC-2 HMAC-SHA256), `createSignature`/`verifySignature` (BRC-3 ECDSA over `SHA256(data)` or direct 32-byte hash, preserving `forSelf` and default counterparty `Anyone` on `createSignature`, `Self` elsewhere) | `execute_engine`, `exec_get_public_key`, `exec_encrypt`, `exec_decrypt`, `exec_create_hmac`, `exec_verify_hmac`, `exec_create_signature`, `exec_verify_signature` -> `Brc43`, `AesGcm`, `Hmac`, `EcdsaLimb`, `Der`, `Hash` | Compositional via `execute_engine.validated` + `brc43_contract` / `ecdsa_limb` / `aes_gcm` / `hmac` structural laws | `engine-brc2-{official-decrypt-vector,official-verify-hmac-vector,tampered-hmac-reject,encrypt-decrypt-roundtrip,decrypt-tampered-reject}`, `engine-brc3-{official-verify-vector,sign-verify-counterparty-ok,verify-forself-true-ok,verify-forself-false-reject,verify-tampered-msg-reject,direct-hash-roundtrip}`, `engine-getpublickey-{identity,forself-false,forself-true}` |
| BRC-100 pure action lifecycle dispatch through `interface100`: `createAction`, `signAction`, `abortAction`, `internalizeAction` delegate directly to `Actions100` (real reservation conflicts, abort release, Script/SPV sign verification, BRC-29/46 Atomic BEEF internalization) | `exec_create_action`, `exec_sign_action`, `exec_abort_action`, `exec_internalize_action` -> `Actions100` | Covered by `bsv_plan_wallet_brc100_actions_*` (30 quantified laws) + `execute_engine.validated` | `engine-actions-{conflict-rejected,abort-resign-verified,sign-tampered-rejected}`, `engine-internalize-{brc29-atomic-ok,brc29-bad-suffix-reject,untrusted-anchor-reject}` |
| BRC-100 / BRC-112 / BRC-73 pure query dispatch through `interface100`: `listOutputs` (ordinary spendable-only & BRC-112 `balance <basket>`) and `listActions` delegate directly to `WQ` (`queries100.bend`) gated by `WP.WalletDecision` | `exec_list_outputs`, `exec_list_actions` -> `WQ`, `WP` | Covered by `bsv_plan_wallet_brc100_queries_*` (25 quantified + 2 boundary) & `bsv_plan_wallet_brc100_permissions_*` (23 quantified + 9 boundary) | `engine-queries-{list-outputs-spendable-only,brc112-balance-spendable-only,list-outputs-denied,list-actions-filtered}` |
| Host-only methods (`getHeight`, `getHeaderForHeight`, `getNetwork`, `getVersion`, `isAuthenticated`, `waitForAuthentication`, certificate/linkage/relinquish/discovery host storage methods) return typed `RespUnsupported` / `Unsupported` | `execute_engine.dispatch` | `bsv_plan_wallet_methods_host_call_unsupported` | `host-call-is-unsupported`, `engine-host-only-getheight-unsupported` |

## Malformed byte proofs

The BRC-43 protocol name boundary rejects a leading U32 value of `256`
for every tail and security level. The BRC-2 ciphertext and BRC-100
decrypt-response validators reject that same leading value for every tail.
The proofs use `ByteProofs.bytes_ok_step` to establish that the leading
value makes the octet guard false. The protocol name and ciphertext proofs
substitute that result into their interface checks. The existing quantified
statements are recorded in the clause table. This proof repair is tracked
by `bsv-vc3q`.

Compiled Interface100 probes use the request shape of
`engine-encrypt-bad-byte-256-reject` with payload `[1, 2, 3]`. The name
`hello world` succeeds. The names `[256]` and `[256, ...ASCII("hello world")]`
produce `fail:Invalid`. The driver rejects the deliberately altered
success expectation for the second malformed name.

Compiled response probes accept 48 zero octets as ciphertext and `[0, 1, 2]`
as decrypt-response plaintext. Replacing the first value of either array
with `256` produces `fail:Invalid`. The driver rejects the deliberately
altered success expectation for the malformed ciphertext of exactly
48 elements.

## Explicit Adapter Boundaries

- Root private key, optional 32-byte encryption IV (entropy), permission decision (`WP.WalletDecision`), trusted chain view (`Spv.ChainView`), package policy (`SpvPackage.PackagePolicy`), current wallet state (`Actions100.WalletActionState`), and pre-assembled action draft inputs (`ActionDraftContext`) are supplied by the caller/host adapter via `WalletEngineContext`.
- Host-only network, authentication, header lookup, and certificate storage methods remain outside the pure engine and return `RespUnsupported` rather than performing IO.
- Zero-field enums `Method` and `ActionStatus` live in `pkgs/wallet/method_types.bend` to prevent a Bend import cycle between `interface100.bend`, `permissions.bend`, and `queries100.bend`.

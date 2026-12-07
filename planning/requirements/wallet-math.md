# Rabin (BRC-206) & ECPM (BRC-229) wallet math — requirements ledger

The wallet-math module validates decoded BRC-206 and BRC-229 requests. It verifies public Rabin transcripts and executes ECPM with an authorized wallet root. The gate runs the 38 contract fixtures as compiled ESM. [Contract vectors](../../conformance/fixtures/wallet-math/contract_fixtures.jsonl)

## BRC-206 — Wallet-Native Rabin Signatures

| Clause | Assignment | Notes |
|---|---|---|
| Scheme ID `rabin` under BRC-98; carried only by `encrypt` | IMPLEMENTED | `rabin_request_ok` rejects any other method (`MethodMismatch{}`); schema reserves `p rabin ` prefix; envelope grammar host duty (ADAPTER — ledger §HOST). |
| Operation `key` / `sign` | IMPLEMENTED | `rabin_operation_ok`; unknown operation → `BadOperation{}`. |
| `bits` ∈ {2048, 3072, 4096} | IMPLEMENTED | `rabin_bits_ok`; law `bsv_plan_cat_wallet_math_rabin_bits_active/_reject`; fixture `rabin-rej-bits`. |
| Canonical seed/BRC-42 derivation tuple | DEPENDENCY | `protocolID = [s, "p rabin "+L]` — never performed here; arithmetic port (ADAPTER binding in wallet host). |
| Key generation, prime search, Miller–Rabin | GAP | Not performed in this module; arithmetic port `rabin_arithmetic_availability()` returns `WalletMathUnavailable{}`; `rabin-arithmetic-unavailable` fixture pins that. |
| Signing / deterministic `(sig, padding)` | GAP | Out of scope for this bead; arithmetic port; retry loop seed-dependent. |
| Verification equation | IMPLEMENTED | Off-chain verification computes over public `(M, sig, padding, n)`; see the public verifier below. |
| `plaintext` for `key` MUST be empty | IMPLEMENTED | `rabin_plaintext_gate`; fixture `rabin-rej-key-plaintext`; laws are operation-targeted. |
| `sign` plaintext ≤ 1 MiB | IMPLEMENTED | `Rabin.message_length` checks the byte domain and cap. The native suite covers 1 MiB and 1 MiB plus one. |
| Logical protocol ID grammar (5–272, charset, no leading/trailing/double spaces, not ending ` protocol`) | IMPLEMENTED | `rabin_logical_id_ok`; law `bsv_plan_cat_wallet_math_rabin_logical_id_double_space`; check function is the ledger's. |
| Key ID 1–800 bytes UTF-8 (bytes counted) | IMPLEMENTED | `key_id_ok`; byte count enforced, `List<U32>` never re-interpreted as chars. |
| Outer `p rabin` envelope ≤ 290 chars | IMPLEMENTED | `route_rabin` bounds and parses the reserved envelope. |
| `counterparty` = self / anyone / canonical compressed pubkey | IMPLEMENTED | `counterparty_ok` (+ SEC-1 check path `sec1_point_bytes_ok`); fixture coverage via shared set. |
| Plaintext empty for `key`; empty plaintext is valid for `sign` | IMPLEMENTED | The bounded scanner accepts zero bytes. |
| Result encoding (`shard length prefix, fields, minimal-Script-number values) | IMPLEMENTED / ADAPTER | `field_len_le` builds the 2-byte LE prefix (law `bsv_plan_cat_wallet_math_field_len_le_300`); minimal-Script-number value bytes are produced by the arithmetic backend (ADAPTER). |
| Message size bound (1 MiB) | IMPLEMENTED (bounds only) | as above. |
| Privileged keys (`privileged=true` → `privilegedReason` 5–50 bytes; ordinary/privileged grant MUST NOT satisfy each other) | IMPLEMENTED (labels) | `permission_label_ok` / `privileged_reason_ok`; ordinary vs privileged dispatch is distinct typed `PermissionLabel`; the *grant machinery* (prompts, caches) is the wallet host's duty (ADAPTER). |
| Permissions (level 0/1/2 semantics) | ADAPTER | Permission middleware belongs to the trusted host; this contract validates the label/reason pair only. |
| Baskets/labels beginning with `p rabin` rejected | IMPLEMENTED (predicate) | `reserved_math_tag_ok` returns False for a `p rabin`-prefixed tag; the host MUST wire it into basket middleware (see ledger §HOST). |
| Counterparty SEC-1 canonical validation | IMPLEMENTED | width, 02/03 prefix, x<p BEFORE reducing parser (fixture `ecpm-rej-point-width/-prefix/-x` share the point checks; `counterparty` shares `KeyPeer`). |
| Full compressed counterparty point validation | IMPLEMENTED | Both request types call the canonical SEC decoder. BRC-229 vector 5 uses x=5, for which no curve point exists. |
| Miller-Rabin determinism, seed expansion | GAP | Out of scope of this bead (port). |

## BRC-229 — Wallet-Native ECPM

| Clause | Assignment | Notes |
|---|---|---|
| Scheme ID `ecpm` under BRC-98; carried only by `getPublicKey` | IMPLEMENTED | `ecpm_request_ok` rejects any other method (`MethodMismatch{}`); fixture `ecpm-rej-method`. |
| Operation `apply` / `remove` | IMPLEMENTED | `execute_ecpm` multiplies the point by the derived scalar or by its inverse modulo the secp256k1 group order. |
| `pointHex` lowercase 66-hex-char SEC-1 compressed encoding | ADAPTER | Hex string parse/allocate is `@bsv/sdk`-side (ts-stack `Utils.toArray`); the byte-list form is checked here: width, prefix, x<p. The hex-string width is ADAPTER. |
| Logical protocol ID grammar (5–273) | IMPLEMENTED | `ecpm_logical_id_ok`; ceiling differs from Rabin by one byte. |
| Canonical scalar derivation tuple | IMPLEMENTED | The BRC-43 invoice contains the security level, the prefixed logical ID and the key ID. BRC-42 derives a nonzero child private key for the selected counterparty. |
| Point validation (width, prefix, x range, curve, finiteness) | IMPLEMENTED | Checks the byte domain and field range before accepting a decoded compressed secp256k1 point. |
| `counterparty` as public key gets the same canonical validation | IMPLEMENTED | `counterparty_ok` → `sec1_point_bytes_ok`. |
| `identityKey: true` prohibited; `forSelf` MUST be absent/false | IMPLEMENTED | `ecpm_gate_identity` / `ecpm_gate_for_self` — both reject before any derivation; fixtures `ecpm-rej-identity-key`, `ecpm-rej-for-self`. |
| Result `{ publicKey }` lowercase compressed hex | IMPLEMENTED / ADAPTER | The operation returns the compressed SEC bytes. The host formats the BRC-100 response. |
| Infinity result | IMPLEMENTED | The normalized result must be finite before SEC encoding. |
| Permissions (level 0/1/2, BRC-43 semantics) | ADAPTER | host middleware, as BRC-206. |
| Ordinary vs privileged grant exclusivity | IMPLEMENTED (labels) | `permission_label_ok`; the exclusion of cross-substitution is enforced by construction (distinct typed roots in the host). |
| Grouped authorization (BRC-116), ProtoMap metadata lookup | GAP / DEPENDENCY | Out of scope of this bead (grouped-grant machinery, separate BEEF-signing flows). |
| Round-trip point encoding | VECTORS | Published vector 1 produces the exact masked point supplied in vector 2. Removing the mask returns the original 33 bytes. |
| BRC-116 group matching against canonical `[s, "p", "ecp…"]` namespaces | GAP | Out of scope of this bead (BEEF-side grant machinery). |

## HOST / adapter duties (explicit)

1. Parse the outer BRC-100 call. Send the Rabin protocol name to `route_rabin` with the existing carrier arguments and the installed signer state. The host retains originator identity, prompt handling, and `seekPermission`. ECPM dispatch remains a host responsibility.
2. Enforce basket/label namespace reservation in `createAction`, `internalizeAction`, `listActions`, `listOutputs`, `relinquishOutput` (this contract exposes `reserved_math_tag_ok` as the predicate used by that middleware).
3. Run the permission middleware with BRC-43 semantics, including exclusivity of ordinary/privileged grants and cache lifecycle clearing; this contract only checks the `privileged` flag/`privilegedReason` pair.
4. Supply private Rabin key generation and signing through the host adapter. For ECPM, authorize the request and supply its matching labeled root.
5. Encode/parse the 66-character pointHex ASCII into bytes before calling; enforce the 33-byte SEC-1 width through this contract, NOT through a reducing curve parser (BRC-229 requires the x<p check first).
6. Return the `encrypt`/`getPublicKey` result shapes with the envelope layout decisions here (`field_len_le`) but value bytes from the backend.

## Quantified scope (honest)

- The original 20 lanes cover the historical contract. The current 38-case gate includes canonical SEC and byte rejection and full-width ECPM results.
- Laws: `bsv_plan_cat_wallet_math_rabin_bits_active`, `_reject`, `field_len_le_300`, `rabin_logical_id_ok`, `rabin_logical_id_double_space`, `privileged_reason_min` — all closed-vector reflexivity.
- This historical contract fixture count covers the request schema. The public Rabin conformance additions are recorded below.
- No signed byte parsing claims authentication; reserved-tag predicates decide byte properties, not trust decisions.

## BRC-206 public verification and BRC-98 carrier routing

The pinned BRC revision and clause identifiers 206-A through 206-F and 98-A
are defined in [RABIN-DESIGN.md](../RABIN-DESIGN.md). The checked application
entry points are `Rabin.verify` and `Rabin.verify_transcript` in
[pkgs/crypto/rabin.bend](../../pkgs/crypto/rabin.bend). The wallet-math module
exposes the same public verifier as `verify_rabin` and
`verify_rabin_transcript`. `route_rabin` handles the carrier separately.

| Clause | Assignment | Evidence |
|---|---|---|
| 206-A / 98-A, scheme, method, and reserved structure | IMPLEMENTED | Only `encrypt` carries `key` or `sign` at widths 2048, 3072 or 4096. An unknown `p ` module, malformed reserved name, unsupported operation or absent signer gives a typed failure. An installed host can receive a `ForwardRabin` request; ordinary protocol names use the standard wallet route. |
| 206-B, modulus | IMPLEMENTED / ADAPTER | Public checks enforce exact width and `n mod 4 = 1`. The caller binds the public modulus to the expected wallet and derivation identity. Private prime structure belongs to provisioning. |
| 206-C, public verification | IMPLEMENTED | An MSB-first modular square uses bounded 16-bit limbs, followed by modular addition of the padding. The result is compared with the unsigned little-endian single SHA-256 digest. The verifier adopts the off-chain `sig < n` recommendation. Public verification evaluates the equation for alternate in-range roots. |
| 206-D, result field framing | IMPLEMENTED | Exact field counts and two-octet little-endian prefixes precede minimal non-negative Script-number decoding. Framing, width, padding, sign-byte, minimality and signature-range failures are typed. |
| 206-D, short minimal signature | AMBIGUITY | The transcript adapter returns `Unsupported(ShortSignatureEncoding)` when a minimal field uses fewer than `b/8` bytes. The numeric constructor accepts short unsigned magnitudes and pads its internal limb storage. |
| 206-E, message size | IMPLEMENTED / LOCAL POLICY | The signer input and standalone public verifier use the same inclusive 1 MiB cap. The verifier checks message bytes and size before squaring. Streaming SHA-256 retains one 64-byte working block and encodes the bounded byte count in the final bit-length field. |
| 206-F, authorization and signing | ADAPTER | The host preserves BRC-100 argument/result shape and enforces privilege, grants, basket/label reservations, scheduling, cache rules, derivation and key identity. The module checks the counterparty point. `ForwardRabin` reports a route decision. The external signer authorizes and executes any key or sign operation. |

The retained [public_vectors.jsonl](../../conformance/fixtures/rabin/public_vectors.jsonl)
suite executes through [rabin_runner.bend](../../conformance/rabin_runner.bend).
Provenance is recorded per row. All K1–K3/S1–S7 inputs are from the pinned
BRC, with field parsing and expected results independently verified using
CPython arbitrary-precision arithmetic and `hashlib.sha256`. The fixture
corpus includes external public 4096-bit operands from ephemeral OpenSSL
test primes, including a transcript over an exactly 1 MiB repeated-byte
message. It also covers changed message, key, signature and padding,
numeric and framing bounds, the BRC padding table, deterministic carry
and residue cases at each width, SHA-256 padding boundaries and routing
outcomes. The same native runner rejects a deliberately changed S1
expectation.

The six `bsv_plan_rabin_verify_` laws cover an oversized key-length prefix,
unsupported width, the first byte above the message cap, an unknown module,
the rejected `verify` carrier token, and the unavailable external signer.
The arithmetic loop invariant and complexity argument are recorded in the
design. The current law set covers rejection boundaries. The compiled
corpus exercises the arithmetic and digest implementations on independent
public vectors.

## Wallet point execution (2026-12-03)

The BRC-229 vectors exercise ordinary apply, remove, both orders of two masks and explicit counterparty separation. The privileged-root result uses wallet B's published scalar and an independent Node OpenSSL multiplication of the vector base point (5G). Opposite authorization labels, absent roots, a zero root, security level 3 and the published off-curve point all reject. Key IDs and privileged reasons are checked as byte sequences and UTF-8. The host still owns authorization, key custody and textual encoding.

The retained PowerShell wallet-math stage runs `scripts/conformance.py --backend esm --esm-line-driver` against `conformance/wallet_math_contract_runner.bend`. The complete compiled fixture run exited 0 (6.67 s compile and 0.38 s execution). The gate changes the expected outcome of published vector 1 to Invalid and requires the named failure and runner exit 1.

Both the module and runner passed `bend --check-only`. The wallet-math, Rabin and new wallet law prefixes passed groups 67, 107 and 132 in 2.1, 13.7 and 54.5 s. Their highest group RSS was 2,330,984 KiB. The capability-evidence, import-graph and live-roadmap checks each exited 0.

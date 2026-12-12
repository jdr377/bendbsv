# Bend wallet conformance follow-up

The following changes address the December spot checks. The reference clauses
come from the pinned BRC corpus. SDK files supply interoperable test vectors.

## BRC-32 paths and BIP32 keys

`Hd.parse_path` checks ASCII digits against a prefix of 214748364 and a final
digit of at most 7 before arithmetic. The apostrophe is handled separately.
The proof `bsv_plan_cat_hd_reject_wrap_suffix` covers the decimal prefix
4294967296 followed by any suffix. It does not establish a theorem about
every possible decimal input.

The native HD runner checks xprv and xpub at all six nodes of each BIP32
vector below. Values are pinned in `conformance/fixtures/hd/runtime_fixtures.jsonl`
from the BIP32 examples retained in ts-stack `compat/__tests/HD.test.ts`.

- Vector 1 uses m, 0', 1, 2', 2 and 1000000000 in sequence.
- Vector 2 uses m, 0, 2147483647', 1, 2147483646' and 2 in sequence.

Mutations cover a nonzero root child, nonzero root fingerprint, private
scalar zero and curve order, wrong private prefix and unknown version.
Additional controls cover checksum, invalid point, hardened public derivation
and overflow in a multi-component path. The profile uses mainnet xprv/xpub.
The downstream numeric child API does not parse decimal paths.

## BRC-155 discover and unsee

`pkgs/protocols/receive_discovery.bend` is an internal pure transition over
a receipt projection. The compiled ESM boundary cases check failed verification,
failed persistence, retry, stale completion, duplicate, detachment and re-entry.
The failure laws quantify over every supplied snapshot. A separate local event
cursor never substitutes for nextIndex. See the receive-discovery requirements
ledger for the host obligations. There is no claim that the native scanner
or wallet-kit has switched to this reducer.

## BRC-100, BRC-73 and BRC-116

`Interface100.execute_engine` validates the request and enforces the trusted
per-call decision for every protected operation. The caller preference
`seekPermission=false` converts a missing grant into an error without a prompt.
A host policy disabling permission checks for a category in the standalone
BRC-116 model is a distinct input. The refusal law covers arbitrary engine
contexts and requests at dispatch.

Use `Interface100.execute_with_policy` to derive the scope from the request.
The host authenticates and normalizes the origin, isolates draft ownership
and supplies the outer per-call decision for identity access, privileged
operations and methods without a standing grant type. It supplies only the
fresh prompt outcomes for this call, canonical tokens and revocations, the
relevant peer manifest set, time and the current calendar month's ledger.
It must serialize calls and atomically commit the resulting wallet and ledger
before releasing events. Prompt results require a new authorized invocation.

Level 1 grants are origin-wide. For a covered external Level 2 peer, all
applicable protocol tokens must be valid for that origin and peer. Label
grants distinguish listing from application and honor the legacy broad grant.
The fixture driver checks a granted certificate field set reaches the host
boundary and an ungranted field cannot reach it. Certificate execution itself
remains unsupported. The pure create path reserves a draft. Signing rechecks
the bound and charges only on success. The local conservative debit bound
counts all resolved inputs, including fees and change. The standalone token
matcher takes a cumulative amount, while the wallet policy computes it with
checked U64 addition.

The policy examples run on compiled Bend ESM via `interface100_driver.mjs`.
Lower-level C and JS transaction primitives accept trusted adapter inputs.
The native BRC-5 server and the JS wallet runtime do not automatically inherit
this dispatcher. Manifest parsing, grouped prompt UI, session lifecycle,
concurrent PACT coordination and on-chain token creation, indexing and
revocation are host responsibilities beyond these checks.

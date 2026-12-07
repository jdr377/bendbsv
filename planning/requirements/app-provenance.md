# BRC-102 and BRC-145 deployment and provenance boundary

The normative inputs are [BRC-102](../../ReferenceRepos/BRCs/apps/0102.md)
and [BRC-145](../../ReferenceRepos/BRCs/apps/0145.md) at BRCs revision
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`. The TS application tree at
`52d36a5ab1ae7cb9e3243ff4147558bcccde3c07` is an interoperability reference
only. The retained cases and published digests come from the BRCs.

**BRC CLAUSE** Source file SHA-256 values at the pinned revision:

- BRC-102: `fa9e72fd93c906cdd8467d1343016fad07d820a7213d4ca0532b9b39f1fd752d`.
- BRC-145: `6624b440c96591b550b369d6a863171f4593d2b9d335753e0437582551aa9362`.

**LOCAL POLICY** The deployed-schema profile is `1.0`; URI shape checks cover
the HTTP/HTTPS examples and byte-exact binding; the code version profile is
`ik1`; fingerprint versions are narrowed to U32. Adaptation requirements appear
in the clause ledger.

**TS-STACK INTEROP** No expected outputs depend on TS behavior.


| Clause | Bend boundary | Adapter obligation or gap |
|---|---|---|
| BRC-102 Fields, `schema` and `schemaVersion` | Exact `bsv-app` required. `1.0` is the implemented profile. Other schema versions return `Unsupported`. | Ingress checks JSON types, missing required keys, and duplicate keys before projection. JSON handling keeps the documented member spellings and branches on the documented provider strings. |
| BRC-102 Fields, `topicManagers` and `lookupServices` | Optional lists retain each map name and module path or factory and storage kind. Duplicate keys fail. The name prefixes consume the BRC-87 naming dependency. The path check recognizes .ts modules and rejects absolute slash and backslash starts. `mongo` and `knex` are the two storage alternatives. | Full relative-path resolution, module containment and loadability, default exports, interface checks and supplying database connections are deployment adapter duties. |
| BRC-102 Fields, `frontend`, `contracts` | Optional records carry original language and directory strings. No restriction is inferred from language examples. | Project-root path resolution, build and sCrypt compilation belong to the adapter. |
| BRC-102 Fields, `configs` | The required ordered array may be empty. `LARS` retains name, required testnet/mainnet selection and optional run array. `CARS` retains name, optional network, required service URL, project ID and deploy array, plus optional hosting method. URI comparison is exact and the shape check accepts the HTTP/HTTPS authority profile used in examples. | Complete URL grammar, service discovery, host allow-lists, component availability and the HTTPS default are adapter responsibilities. Multiple LARS records remain valid because a single LARS record is a convention. Unknown extension keys stay at ingress. |
| BRC-102 Integration and compatibility | `deployment_unavailable` exposes the adapter dependency. | Config choice, target deployment, credentials and builds stay external. |
| BRC-145 §§1–2 and §8 anchor recomputation | `anchor_octets` checks a UTF-8 kind of 0–255 bytes and literal data octets. The hash preimage includes the fixed domain, exact one-byte length, kind and verbatim payload. | For callers using arbitrary Unicode, NFC and the matching Unicode Character Database check are prerequisites. The text adapter must reject unassigned code points except the 66 specified noncharacters, report its Unicode version and normalize human text before supplying octets. |
| BRC-145 §§3 and 9 codes | `parse_code` version-checks `ik1`, requires 16 or 64 lowercase hex digits and preserves short and full codes as distinct alternatives. `check_build` requires a full code. | Short code display needs no authorization and conveys no trust. Unknown versions require additive support. |
| BRC-145 §§4–5 open kinds and presentation | The digest commits to exact normalized kind bytes. No tier or seal state is used in the anchor. | Reserved-kind resolution, namespaces and original UTF-8 presentation inputs, canonical Seal v3 tables, PNG encoding and allowed chunks, independent decode, exact RGB comparison and uniform upscale blocks are explicit renderer and decoder work. |
| BRC-145 §6 tamper fingerprint | Validated UTF-8 adopter bytes exclude controls and the `nkan/` prefix and use an exact one-byte count. The fixed suffix has canonical decimal version then NUL before the raw payload. This API represents positive versions through U32 and rejects zero. | NFC, the assigned-code-point check and larger positive integer versions need adapter support. Defaulting to version 1 is a caller choice. |
| BRC-145 §7.1 signed output | `verify_signed_output` checks the standalone `OP_RETURN` and four exact pushes through `parse_signed_envelope`, then authenticates the contents. | Output discovery and transaction inclusion stay external. |
| BRC-145 §§7.2–7.3 signed statement and §8 verification | `verify_signed_record` validates the v1 field schema, safe unsigned sequence and height, and canonical UTF-8 JSON. It requires a compressed SEC point and strict DER, verifies low-S secp256k1 ECDSA over one SHA-256, validates Gregorian UTC, and checks both inclusive freshness bounds. `verify_signed_record_hex` also applies the exact detached text alphabet and edge-whitespace rules. | The caller supplies trusted UTC time and the maximum age in days. Authenticating the operator or corroborating the signed chain tip requires trusted inputs outside the record. |
| BRC-145 §7.4 release provenance | `build_anchor` hashes file bytes, then anchors lowercase file hash text under kind `code`. `check_build` checks all 32 anchor bytes. `fingerprint_octets` produces the independent digest. | PNG tags are hints and §5 pixel verification still applies. 1Sat inscription and custody, on-chain retrieval, authenticity and fingerprint publication remain external. |
| BRC-145 §§7.5, 8–9 and security considerations | The signed statement distinguishes malformed, unsupported, invalid, stale and OK. Parsing budget exhaustion has a typed resource error. | Wallet funding, broadcasting, network selection, operator key custody, chain corroboration, warning policy, presentation version and PNG privacy require their respective adapters. |

## Signed record evidence

The [compiled suite](../../conformance/fixtures/app-provenance/signed_canary.mjs)
reconstructs the pinned TV7 bytes and verifies the published SHA-256 before
passing the transcript to Bend. It replays the published low-S and high-S
signatures. Node/OpenSSL signs the additional canonical and malformed records;
the independent cases normalize S and encode it in DER. They exercise the
Gregorian calendar bounds, Unicode scalar values and canonical escaping, duplicate
keys, malformed compressed points and signatures, and both freshness boundaries.

`CanaryClock` takes UTC seconds since `0001-01-01T00:00:00Z` in the proleptic
Gregorian calendar so the full supported record-date range uses unsigned U64
arithmetic. The BRC-145 dialect preserves the distinction between an integer and malformed
number syntax even beyond the safe-integer range. It discards the excess magnitude
without rounding it. A wide version is unsupported, and a wide sequence or height
is malformed. The executable cases exercise all three fields and illegal leading
zeros and fractional syntax.

## Retained evidence

The BRC-102 top-level and CARS examples retain the schema, map, storage, path
and config fields. Mutations change the schema/version, remove LARS network
context, empty the CARS authority, or supply a different URI. BRC-145 TV1
supplies the typed anchor; TV6 supplies the separate fingerprint; TV7 supplies
the exact canonical payload, signature, public key and Script encoding; TV8
supplies the build octets and complete code. Mutations supply invalid UTF-8,
an unknown code prefix, a short code in a trust check, a wrong full digest,
a disallowed adopter prefix, a zero fingerprint version, a wrong marker or a
truncated push. The fixture runner calls the actual Bend validators and codecs.

Run `python3 conformance/fixtures/app-provenance/check.py` in WSL. It checks
nine closed laws against the matching proof block under a 60-second / 2 GiB
RSS limit, builds and runs the native fixture entry point under 120-second /
1 GiB limits, checks all exact test outcomes and changes one expectation to
exercise failure detection. These are closed examples. Broader theorem and
kernel certification are separate evidence.

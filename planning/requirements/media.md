# BRC-224 block media contract

Bead `bsv-plan-cat-media` implements BMF v0 timeline, source resolution,
container membership and component range checks in
[`media.bend`](../../pkgs/protocols/media.bend).

**BRC CLAUSE** source revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`,
[`ReferenceRepos/BRCs/apps/0224.md`](../../ReferenceRepos/BRCs/apps/0224.md),
SHA-256 `1737ad5a2b1a8ca992c34d360fbbce70371339693ee0e940e77087b0c2a34acd`.

| Clause | Boundary and remaining work |
|---|---|
| Specification 1, `.bmf` and `.bmc` | `check_bundle` requires one BMF manifest in the supplied archive inventory and an exact member name for every local reference. ZIP parsing, extension classification, duplicate entries, extraction safety, byte budgets and archive authenticity belong to the archive adapter. A chain reference is outside the ZIP membership check. |
| Specification 2.A, cue form | `parse_cue_line` checks the literal two-digit `[mm:ss.cc]<name>` layout, converts the time exactly to whole seconds and a billionth fraction, and keeps the supplied name. `validate_cue` handles the projection of the optional `# bmf:`, `# audio:` and `# tempo:` headers and validates each cue in order. The document adapter owns line boundaries, UTF-8, header parsing and unknown header policy. |
| Specification 2.B and 3, JSON form and fields | `JsonManifest` and `Cue` carry the exact meanings of `bmf`, `audio`, `tempo`, `scenes[]`, `t`, `tx`, and `name` after JSON decoding. `validate_json` checks v0, resolves the audio and scene references and requires nondecreasing scene times. The fixture uses the two distinct labels on the same chain transaction in the published JSON. JSON tokenization, field presence and primitive types, exact decimal conversion and any further wire roundtrip claims belong to an adapter. The specification's SHOULD to accept both forms applies to a complete player. |
| Specification 4 and 5.3, playback | The accepted timeline retains cue order and the exact start time; switching at the cue, restarting loops from frame zero, holding until the next cue and playing audio are player duties. |
| Specification 5.1–2, resolution | `resolve_reference` chooses the chain target whenever `tx` is present, preserving the optional member name, and chooses the local name when `tx` is absent. `component_unavailable` distinguishes missing chain extraction from missing container or folder extraction. The actual lookup, raw transaction parsing, extraction, codec inspection and trust checks remain adapter duties. The proposal names outpoints without specifying a textual grammar, so `ChainReference` carries a typed optional U32 output index after adapter decoding. |
| Specification 6, media | The candidate component carries the WebP, FLAC or MP3 codec tag. Bitstream validation, universal decodability, animated WebP and variable frame timing remain codec adapter duties. The validator compares supplied reference and byte observations. |
| Specification 7, MIME | The informational `application/x.bmf`, `application/vnd.blockmedia+json`, `application/x.bmc` and `application/vnd.blockmedia+zip` values belong to the delivery adapter. |
| Implementations 4, named members | Chain sources carry both transaction and member name, so `power-low` and `power-high` stay distinct. The published identifiers are fixture inputs. No network lookup or claim about current mainnet payloads is part of the evidence. |

**LOCAL POLICY**

- The caller supplies valid Unicode names. Matching is exact and case-sensitive.
  Empty names and references with neither a transaction nor a name are invalid.
  Hexadecimal txids use the shared byte decoder, require 32 decoded bytes, and
  normalize to lowercase without changing their bytes.
- The pinned version is 0. Other integers return `Unsupported`. Omitted cue-form
  version and audio headers are allowed by the optional header form. A cue
  manifest without an audio header supplies no master track.
- Cue-form seconds range from 00 through 59. Equal scene times preserve source
  order. JSON seconds and BPM use a pair with an unsigned 32-bit whole part and
  a fraction of billionths below one billion. An adapter must handle lexical
  syntax and return a typed unsupported or resource result for values that exceed
  this profile, without rounding to fit.
- The standard defines no independent frame or chunk record grammar, IDs,
  header fields or declared lengths. `Component` and `MediaRange` are local
  adapter records. `check_range` validates the exact member and optional output
  index, equality between claimed and supplied byte lengths, and a checked
  unsigned 64-bit `offset + length` inside the supplied component length.
  These checks use observations supplied by a caller and imply no payload hash,
  frame decoding, ownership, or authentication.

**TS-STACK INTEROP** The pinned TypeScript tree
`52d36a5ab1ae7cb9e3243ff4147558bcccde3c07` provides no BMF comparator used by
this contract. Expected outcomes come from the pinned BRC and identified local
policy.

## Evidence

The [fixture set](../../conformance/fixtures/media/contract_fixtures.jsonl)
records the provenance of each input and expectation. The actual Bend entry
points run through the repository's native fixture harness. The
[negative control](../../conformance/fixtures/media/negative_control.jsonl)
replaces the expected successful range result with a false claim.

The canonical laws are closed equalities over these concrete inputs
(`bsv_plan_cat_media_` prefix).

| Boundary | Laws |
|---|---|
| Cue form | `cue_manifest`, `bad_cue_seconds` |
| JSON form | `json_manifest`, `descending_cues` |
| Chain references | `chain_precedence`, `invalid_chain_has_no_local_fallback` |
| Bundle membership | `complete_bundle`, `missing_bundle_member` |
| Supplied component ranges | `exact_range`, `range_member_mismatch`, `range_length_mismatch` |

Run the following in the repository's WSL checkout.

```sh
python3 conformance/fixtures/media/check_laws.py
python3 scripts/conformance.py --backend native \
  --runner conformance/fixtures/media/runner.bend \
  --fixtures conformance/fixtures/media/contract_fixtures.jsonl \
  --report .scratch/media-report.json
python3 scripts/conformance.py --backend native \
  --runner conformance/fixtures/media/runner.bend \
  --fixtures conformance/fixtures/media/negative_control.jsonl \
  --report .scratch/media-negative.json
```

The positive run should exit 0. The negative-control invocation should exit 1
and report exactly `media-range-exact` as failed. The laws make no quantified
claims and have no separate kernel evidence.


## Verified checks & byte-domain hardening (`bsv-plan-protocol-p2p-wire`)

- Hardened `checked_chain` with `Validated.bytes_ok` alongside `Validated.exactly_32` and added `verify_component_bytes_range` enforcing `Validated.bytes_ok` and exact chunk-byte length vs `MediaRange` bounds.
- Compiled verification suite: `conformance/fixtures/media/verified_media.mjs` (8 cases, 2 altered controls) registered in `conformance/check_receipts_and_positions.mjs`.
- Quantified law added: `bsv_plan_cat_media_component_bytes_rejects_nonbyte`.
- Genuine host/adapter ports unchanged (`Common.MissingDependency`): `component_unavailable` ("on-chain media extraction" and "container or folder media extraction").

# Protocol law assessment B

- Bead bsv-plan-law-assess-protocols-b
- Source revision fc06755d5a505150372e569ff0476726be6ede8f
- BRC corpus revision 99ee33ea5980313a5c2b01a02a1e42569d981fd6
- [Per-law dispositions](protocols-b.jsonl)

All 362 inventory assignments are present. The fixed boundaries after
identity_tokens.bend through outpoint_metadata.bend include eight additional
strict-prefix or unequal-length laws across labels (2), live services (2)
and permission modules (4). The assessment covers 370 laws in 22 modules,
including eight quantified laws and 362 fixed cases. A subject-resolution
exception named only transaction modules and fell outside this shard.

| Disposition | Total | First batch | Deferred |
|---|---:|---:|---:|
| KEEP | 341 | 0 | 0 |
| MOVE-TO-FIXTURE | 10 | 2 | 8 |
| RETIRE | 17 | 13 | 4 |
| REPLACE-STUB | 2 | 2 | 0 |

## First implementation batch

bsv-plan-law-apply-protocols-b owns 17 listed laws and corrections to the
ordinal and inscription evidence. The active BEEF proof holds the shared
root-law write set. Serialize root edits and capability-evidence updates with
the other apply beads.

- The eight legacy record guards and the synthetic provenance summary test
  shaped data and caller-supplied outcomes. The maintained checks parse
  actual inscriptions, verify authors and check supplied path continuity.
  Keep the checked empty-body case. Empty BRC-160 bodies are allowed and
  author signatures belong to a different boundary.
- The old chain-end case passes 1,001 satoshis of input and 1,500 of
  output to the historical classifier. The checked runtime distinguishes
  valid larger-output termination from overspending. Preserve
  path-chain-end and interval-output-exceeds-input as distinct cases.
  Other retained cases preserve the exact output index, offset, fee burn
  and wrong-prevout rejection.
- Replace the Boolean-shaped issuer check and stale recovery availability
  law identified in [the law-change ledger](../LEGACY-LAW-SCOPE.md#L104)
  with native BRC-217 author verification evidence. Keep
  the legacy issuer veto while the compatibility helper remains exported.
  Stage exact BRC-217 Case A/B digest moves only after the native suite
  passes with the signed range, digest, recovered key and signing address
  still covered.
- Rebind BRC-159 evidence to both normalized outpoint forms and the
  checked forward trace with caller-supplied origin and validated
  transaction view. Independently proving the initial origin by walking
  backward, chain inclusion and Script validity are separate obligations.
- Bind BRC-217 author verification to the existing native positive and
  negative fixtures. The catalog clause still describes recovery as
  unavailable. Preserve the independent transcript layout rejection.
  BRC-370 grant parsing checks field shapes, strict DER and BIE1 framing.
  The canonical signed bytes are evidence for serialization. BRC-370
  §5 still requires verification of the owner's signature, opening and
  binding the key, and authenticating the content. Keep this gap in the
  catalog review and limit the delivered slice to demonstrated framing
  and serialization.

## Deferred work and ownership

- For the eight deferred moves, keep the exact assertions until a
  compiled lane checks all their asserted fields. Current inscription
  catalog outcomes include interpreter success tags, which can hide
  changed fields. The four sealed-reveal examples and the BRC-217
  transcript example stay in place pending mapping of their full result.
  Track the evidence coverage in bsv-plan-catalog-review.
- The BRC-61/71 full wire examples belong with legacy Merkle handling in
  bsv-plan-proto-p2p-wallet-surfaces. The BRC-39 encrypted envelope
  example belongs with bsv-plan-proto-state-docs-compute-real. Keep
  the format and resource bounds, and qualify actual decryption and
  authentication separately.
- Defer four generic MissingDependency laws to the existing owners of
  the legacy Merkle, 1Color, native assets and outpoint metadata work.
  Replace generic markers only after specific dependency/refusal behavior
  is identified. Native assets' shape checker and its checked verifier
  are separate surfaces.
- Preserve BRC-162's rejection of 36-byte identifiers with vout zero,
  minimal amounts and the overflow-aware wider accumulator. The BSV-21
  native suite already covers binary transfers and binary authority mint.
  The current capability sentence conflates wire amount bounds and
  accumulator width. The ledger gives the identity/markets upgrade the
  scope distinction for its OneColor work.
- BRC-174 name syntax and key-ID/proof record validation precede verified
  key linkage and validated uniqueness history. Reuse the identity/markets
  and key-linkage beads for each missing checked boundary. BRC-175/256
  bundle/offer data and exact arithmetic precede custody, funding and
  settlement evidence. Reuse the payments/swaps upgrade. Retain the eight
  quantified byte-equality laws until the respective call sites have
  equivalent checked coverage, including the longer-left case.
- Live service statuses, multicast frame records, and Authrite transcript
  shapes are local boundary evidence. Replay persistence, proof verification,
  and delivery remain with the existing live service and P2P owner lanes.

## Validation

The assessment records the pinned statements, subject locations, proof
dependencies, group membership and evidence references. Static checks matched
the two published native author fixtures to their exact signed bytes and
expected digests, computed the digests independently, and matched the
legacy overspend contrast to the two checked cases. The native gate runs in
the apply bead before any law removal. The assessment changes planning only.

The earlier ordinal requirements ledger still describes keeping the old
shape validators to preserve the laws. Its live behavior and evidence entries
need the bounded updates in the apply bead under AGENTS.md sections 3 and 5.

# Protocol law assessment C

- Bead bsv-plan-law-assess-protocols-c
- Source revision 2f08752299d03277f98016c43265f8a1f335ba30
- Pinned BRC corpus 99ee33ea5980313a5c2b01a02a1e42569d981fd6
- [Per-law ledger](protocols-c.jsonl)

The fixed inventory boundary after outpoint_metadata.bend includes 393 laws
in 29 modules. The original 373 names remain in scope. The 20 additions
cover byte-equality properties. The snapshot has 21
quantified and 372 closed statements. Three unresolved subject assignments
reference transactions and Merkle code only, outside this shard.

| Disposition | Count | Existing apply owner | Deferred |
| --- | ---: | ---: | ---: |
| KEEP | 386 | 0 | 0 |
| MOVE-TO-FIXTURE | 4 | 2 | 2 |
| RETIRE | 2 | 2 | 0 |
| REPLACE-STUB | 1 | 1 | 0 |

## Existing implementation owners

### Payment evidence and output knowledge

bsv-plan-proto-state-docs-compute-real already owns the two modules,
their conformance runners and the corresponding requirements.
Use the following checklist when it reaches those sections.

- Correct the BRC-158 and BRC-233 capability bindings. BRC-158 is Outpoint
  BEEF with prefix 16a7beef and the exact txid/vout pair. BRC-233 is
  Subject BEEF with prefix 5709beef and a named transaction in a BEEF V2
  body. Keep the exact binding and rejection laws, preserving version
  requirements and each profile's allowance for extra records.
  Prefix recognition and record matching do not establish that the named
  transaction exists in a valid graph. The checked BRC-176 token packet
  path is evidence for its own scoped profile.
- Fix the BRC-237 mined-payment path. Sections 2.2 and 5 require both
  distances to be zero when the payment is itself the single anchor.
  anchored_b.by_anchor requires that form, then distance_rules rejects
  both zeros under its generic positive-distance requirements. The
  public canonical statement entrypoint returned BadDistance for a
  single-anchor mined statement at height 0 and tip 1 with depth 2,
  empty unconfirmed/validated/unresolved arrays and both distances zero.
  Apply the zero case only to the anchored payment. Retain positive
  distance bounds for paths with unconfirmed transactions, exclusive
  anchor binding, exact depth and wrong-status rejection. Add a positive
  exact canonical mined case and a wrong-depth control based on it.
- Qualify the BRC-237 §4 integer range independently of distance checks.
  The same entrypoint returned NonCanonicalInteger for the existing S1
  structure with only madeAt changed to 4294967296. The pinned range
  extends to 9007199254740991. Preserve full-width values in canonical
  decimal, with compiled controls at 2^32, 2^53−1 and 2^53. Include
  status.depth in the numeric audit. Its serializer currently uses a
  fallback that emits 4294967295 for a high limb, and the main width
  gate does not inspect depth. The current zero-distance failure masks
  this on the mined entry path. Keep numeric formatting, record
  consistency, statement signature and source-proof validation as
  distinct evidence.
- Move the S1 and S6 complete canonical output laws only when the
  exact existing byte comparisons run in a compiled gate. They currently
  run in the retained interpreter suite. The Subject and Outpoint
  roundtrip laws start from explicitly supplied fields. Their retained
  runner cases begin by parsing the expected wire input. Preserve the
  exact starting operation with direct serializer cases before removing
  those two deferred laws.
- Retire the two named generic MissingDependency laws only when the
  respective checked paths cover their actual dependency failures.
  Output knowledge source replay, publication, dedup and equivocation
  have separate exact cases. Keep those state checks and cite them
  separately under BRC-192. The state-machine output does not authenticate
  the source or establish chain inclusion.

### Wallet, overlays and keyed release

- bsv-plan-proto-p2p-wallet-surfaces owns the legacy wallet-crypto
  adapter. Replace its unavailable encryption checkpoint when that
  caller actually routes to the checked implementation, with exact native
  encrypted/decrypted results and a modified-ciphertext refusal. Preserve
  the distinction between checked public Rabin verification and private
  signer authorization. Permission catalog successes take a supplied
  trusted is_admin bit or grant records. Limit BRC-73/116 claims to
  those branch checks and the maintained wallet rules. The consumer
  must establish authenticated origin, approval and durable spend state.
- bsv-plan-proto-overlays-real owns proof admission and synchronization.
  Preserve first-difference order and both prefix directions where
  present. Check exact event/proof/subject binding; a session record,
  advertised capability or supplied release evidence alone does not
  authorize admission or delivery.
- The existing state/documents task owns BRC-216 release boundaries and
  BRC-177/181/204 spend policy. Keep typed unavailable for genuinely
  external publication, trusted time and custody. Preserve exact
  unsigned boundaries and validate state, signature and commitment inputs
  before treating an outcome as permission to release. Per-originator
  counters need persistence and must reflect the same authorized spend.
- Keep the remaining relay, transport, legacy envelope, discovery, vault,
  token-market and recovery shape laws at their local scope. The
  corresponding catalog tasks already own checked dependency upgrades.

## Validation

Compared all pinned statements and proofs with the original inventory,
recorded the capability citations and reverse proof references, and checked
the replacement fixture IDs. The independent BRC-237 assessment probe
ran under the pinned WSL Bend 2.0.40 interpreter and returned BadDistance
and NonCanonicalInteger from the listed cases (exit 0, 7.04 s, 424,256 KiB
peak group RSS). The probe was diagnostic. The owner must add those
properties and the listed positive and negative cases to the retained gate
when applying the corrections.

This closes the final assessment shard. Law and runtime changes remain
with the existing implementation owners. No extra apply bead is needed.

[Outpoint BEEF](../../ReferenceRepos/BRCs/transactions/0158.md#specification)
[Subject BEEF](../../ReferenceRepos/BRCs/transactions/0233.md#specification)
[Payment evidence](../../ReferenceRepos/BRCs/transactions/0237.md#4-canonical-form)
[Evidence bindings](../capability-evidence.json)

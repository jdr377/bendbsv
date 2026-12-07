# Protocol law assessment A

- Assessment bead: bsv-plan-law-assess-protocols-a
- Source: 8af1dbc8997814060877833085676ea92074e5e4
- Pinned standards: ReferenceRepos/BRCs at 99ee33ea5980313a5c2b01a02a1e42569d981fd6
- Ledger: [protocols-a.jsonl](protocols-a.jsonl)

The inventory assigned 375 laws to the original 23 modules. The fixed shard
boundary through identity_tokens.bend also picks up 54 new laws across four
module families: actions (2), asset permissions (2), checked auth (26) and
checked BSV-21 (24). All 375 original names still exist in the shard. The live
snapshot covers 429 laws across 25 modules, including 41 quantified laws and
388 closed examples. One ambiguous new BEEF subject had only transaction
modules as candidates and was outside this shard.

| Disposition | Total | First batch | Deferred |
|---|---:|---:|---:|
| KEEP | 370 | 0 | 0 |
| MOVE-TO-FIXTURE | 56 | 37 | 19 |
| RETIRE | 3 | 1 | 2 |

## First apply batch

bsv-plan-law-apply-protocols-a owns the 38 exact entries named in the
ledger. It waits for bsv-plan-proof-beef because both edit the root proof
files. The existing catalog tasks retain their runtime responsibilities.

1. BRC-218. The 32 root equalities call the same expectation functions as
   the 32 named compiled ESM lanes, plus the runner's own altered-expectation
   control. Remove the root-block extraction from the command checker as
   part of the move. Keep the ordered positive results, the negative control
   and the status marker consumed by verify.ps1.
2. BRC-103/BRC-138. Move the exact nonce-echo failure and both canonical
   single-use proof preimages (without and with a CompactSize-prefixed
   payload). The auth contract runner already compares the exact error
   or bytes. Its success-tag and header-name cases need richer comparisons
   before their own law moves.
3. BRC-176. Keep both legacy prefix acceptance cases until the catalog runner
   checks the exact Subject/V2 txid and Outpoint/V1 txid/vout values. The
   current runner returns the same "ok" tag for either constructor. Retire
   the unconditional MissingDependency law. Update the requirements and
   capability evidence so the prefix classifier covers framing, and
   Bsv21Validate covers packet decoding and subject-bound validity from
   caller-supplied chain context. Keep the quantified Atomic BEEF rejection
   and bare indexer-claim rejection.

The legacy BRC-176 positive inputs end immediately after the inner BEEF version
marker. They exercise prefix scope and version classification. The checked
runner exercises complete Subject/V2, Outpoint/V2 and Bare/V1 packets and a
negative Atomic BEEF packet. Only the tested variants and scopes are supported
by these citations. Issuer Sigma verification remains a separate obligation.

## Deferred dispositions and coverage

- **BRC-103/104 and BRC-138.** Keep the quantified nonce, identity, time,
  certificate and signature branch guards. Native checked auth fixtures
  cover transition reachability and actual verification cases. Atomic
  persistence of returned replay state and freshness policy still belong
  to the host. The BRC-138 signature port is a different boundary from the
  checked BRC-103/104 flow. Its typed refusal remains relevant until a
  single-use proof verifier owns that obligation. Reuse
  bsv-plan-proto-p2p-wallet-surfaces for applicable legacy transcript cleanup.
- **BRC-173 and BRC-15/106.** Map the deferred published BASIC and ASM
  vectors to equivalent compiled cases before moving them. The BASIC
  checker still extracts its root law block. The existing P2P wallet
  surfaces bead includes both grammar modules.
- **BRC-141/225.** Move the four named wire cases with
  bsv-plan-proto-payments-swaps-real after confirming exact bytes and fields.
  The named BRC-141 encoded-part lane needs to be added. Fountain repair
  and externally delivered payment/settlement still have their own
  obligations. DPP and HTTP settlement records currently depend on the
  checked evidence furnished by the caller.
- **BRC-145, BRC-220/222 and BRC-107/108.** Keep one copy of each exact
  duplicate consent and identity proof proposition with the binding-named
  checkpoint. The existing state/documents/compute and identity/markets
  beads own those module lanes. Move the three BRC-145 published vectors
  once their exact compiled outcomes are mapped. Opaque signatures,
  attestations, hashes and supplied chain status need independent verification.
- **BRC-32/75.** Keep the two named example laws until the compiled HD
  cases preserve every output field. Catalog evidence checks record and
  mnemonic shapes, with BIP32 derivation and BIP39 seed evidence in the
  existing runtime suite and the public JS smoke test. The generated
  capability map still omits these BRCs as delivered slices. Review those
  bindings under the existing catalog review.
- **Shared helpers and host boundaries.** Preserve the strict-prefix
  rejection and their accumulator lemmas. Any helper consolidation belongs
  with bsv-plan-proto-common-primitives. Common's exact identifier bounds
  include local SDK validation rules. For modules whose catalog contracts
  still expose typed unavailable outcomes, keep the internal refusal
  evidence scoped to the boundary. Their existing upgrade tasks own
  replacement when checked behavior is available.

## Verification and shared checkout

The assessment records the exact statement, proof location and referenced
laws from the source snapshot. It checks the exact compiled command case
mapping, two canonical auth preimages and the legacy versus checked BSV-21
fixture boundaries statically. Compiled gates run in the apply batch before
any removal. This assessment changes planning only.

The command checker currently passes timeout and RSS overrides in
conformance/fixtures/commands/check.py:39, contrary to AGENTS.md section 8.
The apply batch already owns that checker and can use the wrapper defaults
while removing the redundant proof extraction. The earlier measured limits
remain evidence about those historical runs.

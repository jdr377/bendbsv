# Core law assessment

This is the per-law assessment for `bsv-plan-law-assess-core`. It covers
primitives, transactions, and Merkle at
`8057d047eceee48cd8adc2bfe5bdadb91bfb845b` and uses the BRC corpus pinned at
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`.
[Core ledger](core.jsonl) records the exact statements, source and proof
locations, proof dependencies, evidence citations, and dispositions.

The [original inventory](inventory.json) assigned 608 core laws at
`c2001d51a64cb2bb90c6a76e1000962b023773ee`. All 608 remain in the assessment
scope. The pinned revision adds 44 quantified laws, including the U64
and raw codec compositions and BUMP checks. The 652 rows comprise 445
closed and 207 quantified statements. Later BEEF resolver work uses the same
checkout and has its own acceptance and proof evidence. BEEF changes that
land after the pinned revision must be checked when applying a disposition.

| Disposition | Rows |
|---|---:|
| KEEP | 518 |
| RETIRE | 98 |
| MOVE-TO-FIXTURE | 35 |
| CORRECT | 1 |
| STRENGTHEN | 0 |
| REPLACE-STUB | 0 |

## Integrity findings

- **Raw amounts.** `bsv_tx_bytes_satoshi_preserved` checks length 19. A change to
  an amount octet leaves that length unchanged. The proposed replacement
  compares the full output serialization for the same 256-satoshi amount,
  including the zero-length script prefix. Keep the existing arbitrary
  structured roundtrip and the decoder’s field-span witness.
  [Amount law](../../LAWS.bend#L1287)
- **Current-code evidence.** BRC-12 `raw-roundtrip` still cites the quarantined
  Nat codec and lists the raw composition bead as open. BRC-9, BRC-74 and
  BRC-119 still cite simplified BUMP or STUMP models, including one-octet hash
  payloads. Current evidence is available on `TxBytes`, `BumpValidate`,
  `Spv`, and `StumpWire`. The retirement tasks own each displaced citation.
  [Capability evidence](../capability-evidence.json)
- **SPV claims.** The script terminal equation only translates
  `Interpreter.Verified` to success. The compiled package suite checks real
  Script, parent-output binding, anchor failure and Merkle rejection on named
  inputs. It should supply those citations. The chain adapter supplies
  network difficulty policy, accumulated work and best-chain selection.
  [SPV source contract](../../pkgs/merkle/spv.bend#L24)
  [Package fixtures](../../conformance/fixtures/spv-package/fixtures.jsonl)
- **BRC-67 profile.** BRC-67 requires input value strictly above output
  value. BRC-9 allows equality in its amount check and separately applies a
  sufficient-fee policy. The shared package branch accepts a fee equal to
  the caller’s minimum. The offline CLI defaults that minimum to zero.
  Determine which
  exported callers enforce the strict profile and how invoice-specific
  locktime and sequence requirements are supplied before changing behavior.
  [BRC-67 Verification Steps](../../ReferenceRepos/BRCs/transactions/0067.md#verification-steps)
  [BRC-9 Specification](../../ReferenceRepos/BRCs/transactions/0009.md#specification)
  [Fee evaluation](../../pkgs/merkle/spv_package.bend#L254)
  [CLI fee input](../../cli/verify.mjs#L258)
- **Tagged CompactSize.** The raw roundtrip covers `U64{lo, 0}`. The U64
  codecs cover fixed-width bytes, and the decoder proof has a tag-255
  dispatch lemma. Boundary examples cover standalone canonical nine-byte
  values and rejection of nonminimal spellings. A quantified inverse for
  the tagged nine-byte encoder and decoder, plus rejection of every
  complete low-word-only spelling of that form, is still missing. The
  bounded raw reader rejects canonical wide counts and script lengths as
  `TooLong` by design.
  [Raw proof report](../evidence/2026-11-27-proof-raw.md)
- **Merkle and BEEF proof limits.** Structural tree reduction, local path
  steps, marked-node retention, and root-slot checks have separate quantified
  scopes. The proof that extracted paths fold to the actual tree root belongs
  to `bsv-plan-proof-merkle`. BEEF has fixed ordering and range controls and
  local fold lemmas. `bsv-plan-beef-resolution-proof` owns arbitrary local
  source/spent-set witnesses, and `bsv-plan-proof-beef` owns composition over
  the accepted prefix. Txid-only agreement has a distinct assumed status.
- **TSC zero-step paths.** The law named `empty_path_unsupported` pins the
  block-hash-only conversion with no available root. The checked matching-root
  singleton law is also retained. Neither establishes that a target named by
  an untrusted caller has been authenticated. The public conversion and its
  supported profile belong to the TSC and chain-context owners.
  [Singleton conversion](../../pkgs/merkle/tsc_wire.bend#L641)
- **Historical check records.** The raw proof report’s remaining assumptions
  credit the U64 codec for the tagged nine-byte branch too broadly. Its
  law-change report also credits law preservation. The amount correction bead
  covers those lines. The digest vector comment in `conformance/vectors.bend`
  says the 1000-byte RIPEMD-160 sample was retired, while its single-underscore
  spelling is active. The RIPEMD fixture bead owns that reconciliation.
  [Raw proof report](../evidence/2026-11-27-proof-raw.md)
  [Vector comment](../../conformance/vectors.bend#L25)

## Follow-up beads

The [reviewed backlog](../backlog.json) and [per-law ledger](core.jsonl)
retain the individual checkpoints. The three active apply beads below own
all actionable rows. The previous ten task IDs were superseded by these
batches. Each verified section can land in its own commit.

| Apply bead | Scope |
|---|---|
| `bsv-plan-law-apply-core-raw-amount` | One raw amount correction and 57 independent retirements across raw/CompactSize, EF and toy fields |
| `bsv-plan-law-apply-core-legacy-merkle` | 34 Merkle and helper retirements, plus 25 BUMP, TSC, STUMP and digest fixture moves |
| `bsv-plan-law-apply-core-legacy-beef` | Seven toy BEEF retirements and ten BEEF/SPV fixture moves after accepted-prefix proof work |

A move requires an exact compiled replacement. Existing roundtrip or root
fixtures may need to observe more parsed fields to preserve the original
assertion. Update live evidence and ledger bindings as each section lands.

Three separate obligations retain their current owners.

| Bead | Scope |
|---|---|
| `bsv-plan-proof-compactsize-wide` | Prove the standalone nine-byte codec and its minimality rejection |
| `bsv-plan-core-spv-evidence-boundary` | Bind BRC-9/67 claims to matching proof and fixture scopes |
| `bsv-plan-core-spv-fee-profile` | Resolve strict fee and invoice finality acceptance per public caller |

The assessment changes no implementation. The retirements and moves remain
pending until the corresponding apply work lands.

## Verification

The static validation compares every row against the pinned canonical
statement and proof, checks the old-to-pinned inventory delta, confirms
per-law apply ownership, and checks dependency and fixture references.
The 35 move rows identify 15 existing candidate fixture IDs and 20 proposed
IDs. The apply tasks own exact-equivalence verification for the existing cases
and execution of each new case. An independent Python oracle confirmed 17
literal SHA-256, RIPEMD-160, HASH160 and HASH256 digest expectations and
confirmed the corrected output bytes for 256 satoshis.

Roadmap validation uses `python scripts/plan_beads.py --check --check-live`.
The assessment changes planning files only.

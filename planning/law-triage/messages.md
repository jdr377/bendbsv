# Message and certificate law assessment

Assessment bead `bsv-plan-law-assess-messages` reviewed all 52 entries assigned
by the inventory, including BRC-85 and BRC-369 laws whose subject is
`messages.bend`. The [per-law ledger](messages.jsonl) pins the repository at
`9dc09bb12881dbafcc2f152f395786a8554aa461` and BRC text at
`99ee33ea5980313a5c2b01a02a1e42569d981fd6`. The `LAWS.bend` and
`PROOF.bend` SHA-256 hashes match the inventory. SDK evidence refers to the
pinned ts-stack `52d36a5ab1ae7cb9e3243ff4147558bcccde3c07` and retained
`@bsv/sdk@4.0.1` fixtures where identified. Each row records its proof and
clause or local-policy source. The eight quantified rows retain their present
preconditions and scope.

| Disposition | Laws |
|---|---:|
| KEEP | 26 |
| MOVE-TO-FIXTURE | 22 |
| CORRECT | 1 |
| STRENGTHEN | 1 |
| RETIRE | 2 |

## Findings and apply sequence

| Apply task | Scope |
|---|---|
| `bsv-plan-law-apply-messages` | Four direct BRC-77/78 parser and serializer cases from the original SDK samples. The gate already runs interop cases, but the matching named roundtrips use different wire bytes. |
| `bsv-plan-law-apply-message-contracts` | Nine published contract examples. Eight stored byte examples match the existing vectors. The payee case needs the original handles, since the current runner supplies generic values. Put the compiled contract suite in the gate first. |
| `bsv-plan-law-apply-certificate-contracts` | Two large certificate shape examples, one corrected signature shape boundary, one strengthened keyring coverage rejection and two constant MissingDependency scaffold laws. This task follows the message-contract task because both edit gate registration. |
| `bsv-plan-law-apply-certificate-transcripts` | Seven SDK-backed transcript or reveal examples. Preimage, key ID and signing invoice match existing gate vectors exactly. Add direct cases for both field-encryption invoices and preserve the two original negative caller tuples. |

The four slow message laws assert two direct parse results and two direct
serializer outputs. Neither original wire byte sequence appears in the retained
message JSONL suites. A roundtrip can succeed even when both directions make
compatible mistakes. The parse fixtures must assert all result fields, and the
serializer fixtures must construct records from independently supplied fields.
The timing extract identifies group 47 at 3,215.05 seconds in the retained
Batch B run. Measure the affected groups after moving the cases. The assessment
does not estimate the new runtime.

The signature shape law called 72 copies of `0x30` a DER signature. The legacy
helper checks octets and length, so the correction explicitly labels the
assertion as local width policy. The two certificate scaffold laws test
constant MissingDependency outcomes. Native cases already exercise the real
transcript and verification paths, including rejected unsigned and invalid
core signatures. Their retirement preserves the external revocation, trust and
authorization boundaries.

The targeted laws have no direct capability-evidence bindings in the retained
manifest. Existing requirements-ledger citations and related gate evidence are
listed in the affected rows. The apply tasks own any citation changes for moved
or replaced evidence.

## Coverage gaps and owners

- **Message codec layout and field binding.** The existing fixed wire examples
  and narrow rejection proofs leaves general parser success and field-boundary
  guarantees open. `bsv-plan-law-design-message-codec-proofs` owns statement
  design. The BRC-78 textual word, published example bytes and SDK word need
  distinct treatment. The moves keep the observed version lanes. Selecting a
  canonical fresh emission word requires a separate owner decision.
- **Certificate signed-prefix binding.** The SDK sample exercises one complete
  ordered record. Isolated UTF-8 vectors and unsigned-reveal rejection leave the
  general parsed-value/signed-prefix relation, mixed-name ordering coverage
  and generalized verification-before-revelation obligation open.
  `bsv-plan-law-design-certificate-prefix-proof` owns statement and evidence
  design. BRC-52's issuer order and byte preservation conditions stay intact.
- **Keyed message contracts.** Published BRC-369 vectors pin distinct domains,
  digest and segment-counter framing, and one payee fold. They leave the
  general pure operations open. `bsv-plan-law-design-keyed-message-contract-proofs`
  owns their proof design. Descriptor canonicalization, entropy, payee identity
  resolution and payment construction remain separate concerns.
- **PIKE.** BRC-85 describes a random-hash flow. The retained law exercises
  a local 32-byte representation. This assessment leaves the interactive
  flow with the adapter obligations in the messages requirements ledger.

The earlier candidate at `planning/LEGACY-LAW-SCOPE.md:66` says that retained
message fixtures already exercise the envelopes. The exact-byte and
direct-field gaps above control the apply task. The BRC-52 requirement rows
that describe missing real crypto belong to the original contract slice.
Current `certificates_real.bend` and the retained Batch B gate evidence
establish the real path.

## Verification scope

Assessment used source inspection, exact fixture argument and expected-byte
comparisons, and the existing Batch B gate evidence. No new Bend checks or
fixture runs were needed for this planning bead. No laws, proofs, packages or
fixtures were edited. The apply tasks must execute their replacement cases
and negative controls before retiring any law.


- Independent ledger check, exit 0 in 0.42 seconds. Checked ordered inventory
  coverage, exact declaration and proof positions, source pins, fixture IDs,
  and a single apply owner for every actionable row.
- `python scripts/plan_beads.py --check --render --sync --check-live` exited 0.
  Synced six new tasks and eighteen dependency edges after updating the
  existing message apply task from the reviewed source.
- `git diff --check` exited 0.

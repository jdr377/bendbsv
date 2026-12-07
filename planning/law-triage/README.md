# Law corpus triage

> Rules live in [AGENTS.md](../../AGENTS.md). Owner decision 4 (2026-11-26) created
> this track. The disposition classes are defined in
> [LEGACY-LAW-SCOPE.md](../LEGACY-LAW-SCOPE.md).

## Why

`LAWS.bend` contained about 2,535 laws in the November 2026 audit. About 2,314
were closed equalities with no `for` binder. Among them are SDK sample transcripts, stub outcomes
(`Unavailable{}` / `MissingDependency{}`), toy-model assertions, bug-pinning
vectors and self-equalities. They cost normalizer time on every cold gate, and
their names often claim more than they show. The assessment records the scope and source of every law. Apply tasks
use those dispositions to improve the evidence.

## Pipeline

```mermaid
flowchart LR
    I["bsv-plan-law-triage-inventory<br/>(tooling)"] --> A["bsv-plan-law-assess-AREA<br/>(high-reasoning, no Bend edits)"]
    A --> L["law-triage/AREA.jsonl + AREA.md"]
    L --> P["bsv-plan-law-apply-AREA<br/>(implementation, follows the ledger)"]
```

1. **Inventory** (`bsv-plan-law-triage-inventory`) extends
   `scripts/inventory_laws.py` to write `planning/law-triage/inventory.json`.
   For each law it records:
   - name, area and shard, and `closed` vs `quantified` scope;
   - the subject module and function;
   - toy/real backend classification;
   - stub markers, an SDK/fixture naming hint and literal byte volume;
   - the cold cost of its proof group, from `.scratch/proof-group-report.jsonl`
     when that file is present;
   - citations from `capability-evidence.json` and `law-evidence.json`.
2. **Assessment** (`bsv-plan-law-assess-<area>`, labelled `high-reasoning`). The
   assessor reads each law, its proof, its subject code and the pinned BRC, and
   writes one disposition per law. These beads **make no Bend edits.**
3. **Apply**. Follow the per-law checklist under the law-change procedure.
   Reuse work already assigned to an existing bead if its scope and acceptance
   cover the change. Otherwise, register the next ready apply batch in
   `backlog.json`. Keep related fixture and proof checks in one bead and commit
   verified sections independently. An independent implementation handoff
   can justify a second bead. Keep other dispositions in the ledger with the
   reason they are deferred and the existing blocker or owner.

## Areas

Assign one area per law using its subject module. The inventory records every
referenced module and flags mixed, helper-only, or unresolved subjects for manual
assignment before the inventory is accepted. The inventory covers closed,
quantified, and helper laws, including statements without a module-qualified
left-hand side.

| Area | Subject modules | Assessment bead |
|---|---|---|
| `messages` | `pkgs/protocols/messages*.bend`, `pkgs/protocols/certificates*.bend` (BRC-52/77/78) | `bsv-plan-law-assess-messages` (first) |
| `core` | `pkgs/primitives/`, `pkgs/transactions/`, `pkgs/merkle/` | `bsv-plan-law-assess-core` |
| `script` | `pkgs/script/` | `bsv-plan-law-assess-script` |
| `crypto` | `pkgs/crypto/` | `bsv-plan-law-assess-crypto` |
| `wallet` | `pkgs/wallet/` | `bsv-plan-law-assess-wallet` |
| `protocols-a/b/c` | All remaining `pkgs/protocols/` modules, sorted by file name and cut into three contiguous shards of roughly equal law count. The inventory records the cut points | `bsv-plan-law-assess-protocols-a`, `-b`, `-c` |

## Ledger format

Each area gets two files: `planning/law-triage/<area>.jsonl`, with one object per
law, and `planning/law-triage/<area>.md`, a short summary. The summary records
disposition counts, pending batches, work already assigned, and owner questions.
For a deferred actionable row, leave `apply_bead` null and record the reason and
any known blocker or owner.

```json
{"law": "bsv_plan_messages_real_parse_signed_designated_sdk_fixture",
 "area": "messages",
 "scope": "closed",
 "subject": "MessagesReal.parse_signed",
 "source": "TS-STACK INTEROP: @bsv/sdk ... (no BRC clause states this exact vector)",
 "brc_clause": "ReferenceRepos/BRCs/peer-to-peer/0077.md §Serialization",
 "disposition": "MOVE-TO-FIXTURE",
 "rationale": "SDK sample transcript; covered by messages-interop fixture id ...; general parse soundness belongs in a quantified law",
 "replacement": {"law": null, "fixture_suite": "messages-interop", "fixture_ids": ["..."]},
 "evidence_refs": [],
 "confidence": "high",
 "apply_bead": "bsv-plan-law-apply-messages"}
```

`disposition` is one of `KEEP`, `STRENGTHEN`, `CORRECT`, `MOVE-TO-FIXTURE`,
`RETIRE` or `REPLACE-STUB`. For `STRENGTHEN` and `CORRECT`, `replacement.law`
holds the proposed statement in Bend syntax, plus a proof sketch in
`rationale`.

## Questions the assessor answers for every law

1. **Source.** Which pinned BRC clause, labelled local policy or supporting
   mathematical fact does it express? Trace a missing citation before choosing
   a disposition. Keep the proof obligation for genuine guarantees and for
   lemmas that other proofs still need.
2. **Truth.** Does the expected value agree with the clause, independently of
   the current implementation and of ts-stack? If not: CORRECT.
3. **Form.** Is it a concrete heavy vector (full-width crypto, SDK transcript,
   multi-block wire or Script, bulk regression)? Then MOVE-TO-FIXTURE.
4. **Purpose.** Does it pin a bug, a toy model, a stub superseded by a real
   implementation, or a self-equality? Then RETIRE or REPLACE-STUB.
5. **Strength.** Do this law and its siblings stand in for a general property
   that should be one quantified theorem? Then STRENGTHEN, and propose the
   statement.
6. **Name.** Does the name claim more than the statement shows (`sound`,
   `roundtrip`, `deterministic` on a single input)? Note it. The apply bead
   renames when it touches the law.
7. **Dependents.** Is it cited by capability evidence, requirement ledgers or
   other proofs? List the citations so the apply bead updates them.
8. **Coverage gap.** Does the BRC clause lack any law or fixture at all? Record
   a gap item in the summary. Don't invent a law in the assessment.

## Assessment prompt template

```text
You are assigned assessment bead [BEAD_ID] (area [AREA]). You are a high-reasoning reviewer.
Read AGENTS.md, then planning/LEGACY-LAW-SCOPE.md, then this README.
Inputs: planning/law-triage/inventory.json (your area's laws), LAWS.bend, PROOF.bend,
the subject modules, and the pinned BRC clauses.
For EVERY law in your area, answer the eight questions and write one JSONL row to
planning/law-triage/[AREA].jsonl. Then write planning/law-triage/[AREA].md with the
counts, the gaps, and the ownership of ready and deferred changes.
Reuse an existing bead when the scope and acceptance match. Otherwise, register
one ready apply batch by default in planning/backlog.json under the 2026-11-26
policy. Give it the exact law list, write set, and overlap dependencies. Record
later work and nonblocking gaps in the ledger so they can be picked up with the
next related change. Update an existing definition in both the reviewed backlog
and live Beads. Sync only installs missing definitions and edges.
Run python scripts/plan_beads.py --check --render --sync --check-live.
Make no edits to LAWS.bend, PROOF.bend, pkgs/ or conformance/.
Mark low-confidence rows and owner questions explicitly. Never guess.
```

## Order

`messages` comes first, because it holds the 53-minute cold group and the clearest
MOVE-TO-FIXTURE case. The other assessments follow the messages assessment. Wallet assessment also
waits for `bsv-plan-wallet-brc100-engine`. Inventory and assessment records cite
their source revision. Before applying a disposition, check that the law, proof,
and relevant subject behavior still match the assessment. If they changed,
record the discrepancy and send that row back for reassessment. Apply beads
wait for identified overlapping feature work.

# Sweep 20 | Codec proof pilot | On hold until owner starts it

Bead `bsv-av1e.46` is parked at intake. Owner release and the coordinator's exact theorem and mutation contract are prerequisites.

## Prompt A

**Goal.** Find out whether Bend can prove a production variable-length codec at reasonable cost. Follow [core assurance](../CORE-ASSURANCE.md#proof-adequacy) and [AGENTS.md](../../AGENTS.md).

1. Reuse [U32 little-endian](../../LAWS.bend#L12974) and [cursor suffix](../../LAWS.bend#L13267) proofs. Isolate the first missing lemma for a bounded u16 read/write preserving the suffix. Prove the conversion bound. U32 by itself is insufficient.
2. Apply the lemma to a pure production GAP1 counted field. Attempt induction on its hit list. Show where the actual op 69 decoder uses the proved code. Keep C framing opaque.
3. Test roundtrip and canonicality against the independent W19 corpus. Introduce one type-correct decoder mutation in a disposable copy. Identify the exact law or fixture that rejects it.

**Exit.** Deliver reusable production lemmas and exact proven scope, or a minimal reproducible blocked theorem with checker output, measured cost and next decision. A blocker is a valid feasibility result. No generator, new wallet feature, ABI change or follow-on sweep.

~~~bash
bash scripts/agent_job.sh doctor
bash scripts/agent_job.sh probe -- bash -c 'bend guide && bend base'
bash scripts/agent_job.sh job -- python3 -B scripts/run_bounded.py --label gap -- python3 -B conformance/core-wave-19/check_gap_tags.py "$BUILD"
~~~

Use a freshly verified consumer build for BUILD. No full gate, kernel run, push, network or sibling edits.

## Prompt B

Preserve the first SHA. Challenge the domain, arbitrary suffix, oversized count and production call path. Show what survived mutation. Repair achievable gaps, replay from clean inputs and commit corrections separately. Report actual proof boundaries, costs and blockers. Stop after this pilot.

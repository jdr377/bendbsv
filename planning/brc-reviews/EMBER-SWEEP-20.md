# Sweep 20 — one reusable codec, one independent review

## Prompt A — implementation lead

Read [the coordinator decision](../CORE-ASSURANCE.md) and AGENTS.md. Start at a checked descendant of dcbc110. The goal is to prevent another GAP1-class mistake across formats. No new receipt feature, wallet patch, catalogue BRC, generic framework or bulk log commit. Timebox the pilot to this assignment. If something remains unproved, preserve the strongest valid parts and state the missing lemma.

Use WSL at the repo root. Each worker runs the probe and records the relevant Bend rule. Use job (600 s) for heavy tasks, standard guards, one heavy job at a time. No verify.ps1, --verdict, pushes, external services, live wallets or sibling edits. Lead owns shared laws, ledger, builds and scoped commits.

~~~bash
bash scripts/agent_job.sh doctor
bash scripts/agent_job.sh probe -- bash -c 'bend guide && bend base'
python3 -B scripts/inventory_laws.py --scope-prefix=
~~~

### Pilot design

1. Trace production op 69 from JS and C to wallet_bridge.bend. Read W19 REPORT.md and check_gap_tags.py, and BRC-155 line 71 against the pin. Separate the local GAP1 wire contract from the protocol transition. Preserve the public API, op numbers, W19 size budgets and existing controls. Record field widths, endianness, valid tags, field relations, counts, exact-end behaviour and error mapping in one authoritative, checked representation.
2. Extract the actual byte codec into a pure, proof-visible Bend module with no IO or adapter imports. Use existing byte, cursor and fixed-width helpers. Call it from production. Remove the duplicate rule at its source. Preserve host framing and typed public failures. Internal Maybe is fine for a single absence case. Keep resource, malformed and dependency failures distinct where they have different public meanings.
3. Make the representation reusable. Prefer generating field tables, masks, widths, declarations and repetitive reader/writer structure or forwarding to a single implementation. C currently transports an opaque blob. Do not add another C decoder merely to generate one. Keep independent handwritten expected bytes. Show a second application on an existing counted field in RCV1 or another small tagged frame. Automate drift rejection with a deliberately stale generated artifact. If generation creates more implementations, document the tradeoff and demonstrate reuse of the production primitive instead.

### What counts as proof

- Define a valid frame domain independently of decoder success. Constrain true byte inputs, representable lengths, legal field values and any canonical ordering that the format actually specifies. Distinguish wire bounds from the stricter operation reply budget. Do not assume a decoded state was produced by honest scans.
- Prove decode(encode(x)) returns x over that domain. For cursor parsers, include preservation of an arbitrary untouched suffix. Prove the reverse over every successfully decoded complete byte string, encode(x) equals the original bytes. If the format permits multiple encodings, restrict to the documented canonical profile or use a justified normalization theorem.
- Prioritize quantified rejection of every unknown tag, canonical stopped fields and the count/payload relationship. Avoid an assumption equivalent to the desired result. If the variable-length proof is blocked, complete a real production subcodec in both directions, state exactly which outer obligation is missing and give a minimal blocker. Do not claim full coverage. No goal based on number of laws, binder count or avoiding {==}.
- Put helpers in pure proof modules. Apply AGENTS.md ledger, module, affected prefix, evidence and conformance checks. A separate reviewer checks that premises are reachable, theorem statements imply the claimed property and production actually uses the proved functions.

### Integration and stopping rule

Use one fresh ignored run directory. Deliver one command that can rebuild or accept a verified build, check generated drift, run W19 shared controls and independently mutate tag, count and trailing bytes through raw Bend, JS and C. Require exact ID sets and markers plus exit checks. Recheck affected wallet tests if executable behaviour changes. Demonstrate a failing control with the old nonzero-tag rule in a disposable copy. Retain a compact JSON receipt, hashes, replay command, minimal negative vectors and short decision. Keep machine paths and intermediate logs out of Git.

Record how the approach transfers to RCV1 or another format, the trusted assumptions, actual advantage and build cost. Stop after this pilot. Recommend adopt, revise or reject against evidence. Do not schedule another receipt sweep by default. Subsequent work returns to BRC-100 authorization and spend intent. Keep installed-wallet acceptance on a separate track.

## Prompt B — challenge, repair, reverify

Preserve the initial submission revision. Re-read the original contract independently of the schema and examples. Try an unrecognized tag on structurally valid bytes, inconsistent stopped fields, a count mismatch and an unchanged valid suffix. Can the production path bypass the proved codec? Could an impossible premise, silent truncation or synchronized error in the generator and oracle pass? Distinguish a rejection theorem from a successful roundtrip. Show the first uncovered input class.

Reproduce the one command without the author's scratch directory. Confirm the before-control fails for the intended reason. Repair achievable omissions now, rerun affected checks and commit corrections separately. Report original and tested SHAs, exact theorem domains and exclusions, independent caller results, residuals and both repository statuses. Only the final evidence is frozen.

# BRC-186 / 187 / 191: Thoughts (Deferred Opinions) — No-Claim Classification

Combined spot-check note for three `deferred` opinion essays. Reviewed
2026-12-09 by inspection. **Verdict for all three: no Bend conformance
claim exists or is supportable; correctly recorded `deferred`.** 186 and
191 additionally need explicit fencing (later-formalized successors /
synthesis + BRC-69 critique); 187 registry note suffices but is bundled
here for one durable record. Common: zero uppercase MUST/SHOULD/MAY in
any of the three (grep-verified); `capabilities.json` `delivered_by:[]`,
all flags false; no `capability-evidence.json` entry; no `library.bend`
descriptor. Pinned SHA-256 (`planning/brc-coverage.json`):
186 `89aacbf6b97bcb2e3bf1ae3ea982d7c3af5e35d8445b7259a6ab87c8063ad0f8`,
187 `c3948a29b1956da05925cf5250b987664e36b129e0a5cd3031552f955cb737c3`,
191 `62aac8c1aabd4e5552e3acb9ed966a0111c5ae848cc29f6391ff615ab6dfaea0`.

## BRC-186 — Thoughts on UTXO-Driven Applications and Private Overlays (`opinions/0186.md`, 107 lines)

Conceptual proposal, self-disclaimed: "does not introduce a wire format…
or claim the complete system is already implemented" (15); decisions
left open (55,105); lowercase must/should binds hypothetical future
runtime/operator subjects only. **Fence (highest risk of three):** essay
coins POTATOES/STEAK + purchase covenant later formalized by delivered
BRC-81/195 (private overlays/paid lookup), **BRC-196 STEAK with POTATOES**
(typed purchase records `overlay_sessions.bend:62-72`), BRC-197 listings,
BRC-198 LCH acquisition — all executable credit stays with those numbers
(and 22/24 for submission/lookup per 0186:21 itself). Fence runs both
ways: 186:59 itself says BRC-81 "is not the definition of this broader
capability."

## BRC-187 — Thoughts on Declarative Stewardship (`opinions/0187.md`, 341 lines)

Governance philosophy essay ("less a scheme to impose… than a way to
understand", 335); lowercase must binds people/institutions, never
software; nearest technical passage addresses definition authors, defines
no format/state/testable clause. No coined protocol term to double-count.
**Fence:** sole neighbour BRC-184 (metadata registries) — its clause
already fences semantics to adapters ("never grant permission") and the
only `stewardship` code hit is an unavailable port (`modules.bend:578-589`).
Registry note suffices; bundled here at 3-line depth.

## BRC-191 — Thoughts on Identity, Privacy and Recovery on the Metanet (`opinions/0191.md`, 427 lines)

Synthesis essay drawing on 52/53 (123–127), 42/43 (73–79), 69/72/94
(323–341), 100/116/38–40 (261–275), 140/154/157/188 (301–305); lowercase
must/should binds wallets/systems as hypothetical implementers; disclaims
implementation status of sources (107). **Fence (three risks):** (1) credit
to 169/174/189 bounded suites would overclaim — underlying BRCs keep their
own numbers (169/174 vector-only, 189 bounded slice); (2) 52/53 machinery
credit stays 52/53; (3) essay's cryptographic dispute of BRC-69 assurance
(329–339, root-linkage disclosure reconstructing BRC-2 keys) is presented
by the text itself as requiring independent review (339) — quarantine as
unreviewed essay argument, neither delivered fix nor evidence finding
against 69/94. Compliance-shaped checklists (353–407) create suite-shaped
misreading risk addressed by this fence.

## Disposition

Deferred correctly. No code/evidence/descriptors for these numbers' sake.
186/191 fenced above; 187 registry-sufficient. Revisit only on promotion
to normative protocol text.

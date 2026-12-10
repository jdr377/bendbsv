# BRC-49 / 51 / 57 / 59: Opinions — No-Claim Classification

Combined spot-check note for four `opinions/` texts. Reviewed 2026-12-09
by inspection. **Verdict for all four: non-normative opinion/essay —
no Bend conformance claim exists or is possible; correctly recorded as
`deferred` with no capability evidence, no `library.bend` descriptor,
and no law/fixture citation (grep-verified).** This document exists so
the catalogue-order sweep records *why* there is no per-BRC code review,
and to fence off adjacent real implementations that must not be
mistaken for conformance to these texts.

Common facts: all four live in `ReferenceRepos/BRCs/opinions/` whose
index states these "do not necessarily constitute a specific technical
standard or protocol specification" (`opinions/README.md:3`);
`planning/brc-coverage.json` marks each `disposition: "deferred"`,
reason "Non-executable opinion/operating guidance; retain as design
context"; `planning/capability-evidence.json` contains no keys
`49/51/57/59` ("Unimplemented, deferred … bind nothing", line 5);
`library.bend` declares "`fully_conformant` is not claimed anywhere.
Every feature not listed is UNSUPPORTED." (`:102-104`) and lists none of
the four. Zero uppercase MUST/SHOULD/MAY in any of the four texts.

Pinned SHA-256 (`planning/brc-coverage.json`): 49
`ef58f32e616aaad676a7e3cf632ee38e993532e7ab198ea27dba6444405b6aa4` ·
51 `ee6656e48cfa944515a3020cce139f3c6077e7e9a9063a1788be3bf46222d90e` ·
57 `3e46597afd4b69ec5aa042f05e64709e978379498c8243cdb10be369e276a6a7` ·
59 `d977ff024f00366eda13bf1dbb38ce2d588d2edd60dc95877fcaf526df65801c`.

## BRC-49 — "Users should never see an address" (`opinions/0049.md`, 81 lines)

UX essay: addresses were temporary, should be hidden from users and
Paymail replaced by P2P invoicing/identity (lines 19, 29, 69, 79–81).
No specification, format, or testable clause — and a pure Bend library
has no UI to conform with anyway.
**Adjacency (not conformance):** BRC-16 locking-script templates build
scripts from a 20-byte hash with no address presentation (and no
Base58 address codec — see 0016 doc §5.1); omission is spirit-consistent
but unclaimed. Paymail strings in `pkgs/` belong to BRC-70/235 boundaries.

## BRC-51 — "The list of relevant user experiences" (`opinions/0051.md`, 63 lines)

Curated wishlist of user-experience scenarios (payment journeys,
P2P identity exchange; lines 7, 29–59), self-described reference list
with `## References: None`. Nothing testable.
**Adjacency:** "invoice" in `pkgs/` is the BRC-42/43 derivation byte
string (unrelated); BRC-52 certificates are real but a different BRC.

## BRC-57 — "Legitimate Uses for mAPI" (`opinions/0057.md`, 31 lines)

Advocacy essay: merkle-proof notification, miner-ID signed endorsements,
and double-spend notifications "must be part of any suitable replacement"
for mAPI (line 7; restated 23, 27, 31) — addressed to hypothetical
replacements, not implementers of this text. Despite a `## Specification`
heading (line 13), content is argument; no format/endpoints/schemas.
**Adjacency that must not be credited:** BRC-8 envelope module carries
mAPI attachments as opaque payloads with 32-byte txid shape checks and
(verified path) txid equality only; mAPI evaluation is a typed
`EnvelopeUnavailable` port (`tx_envelopes.bend:43-48, 735-736`), and
`library.bend` BRC-9 note leaves "BRC-8/mAPI" to host adapters. Miner-ID
endorsement verification, proof notification, and double-spend
notification services do not exist in this repo. A short note (this
section) rather than a full document is the proportionate record.

## BRC-59 — "Security and Scalability Benefits of UTXO-based Overlay Networks" (`opinions/0059.md`, 29 lines)

Pure architecture argument (indexer-trust critique; double-spend
prevention, sync, reduced processing as consequences, lines 11–29).
No protocol, topics, wire format, or admission rules.
**Adjacency:** real overlay boundaries claim BRC-22/24/64/88/136 etc.
(`overlay_core.bend:17-20`) and stop at host ports for admission/
lookup/delivery (`:47-51, 681-688`); consensus/SPV double-spend
protection is BRC-9/62/67 verification work, not a BRC-59 claim.

## Disposition

No code changes, no evidence rows, no `library.bend` descriptors should
ever be created for these four numbers' sake. If any text is later
promoted from `opinions/` to a normative BRC, it re-enters the queue as
a fresh spot-check. Until then: deferred, correctly unclaimed.

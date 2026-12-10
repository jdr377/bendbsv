# BRC-234: A Shared Schedule for Reducing Free Blockchain Index Coverage — No-Claim Classification

- **BRC text:** `ReferenceRepos/BRCs/opinions/0234.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `55d3f9c671cf72b190606ad5863733b75ef166dcb03ca22f01c5efa54f1c174c`;
  disposition `deferred`,
  "Non-executable opinion/operating guidance; retain as design context")
- **Review date / mode:** 2026-12-09; inspection only (absence greps verified by research).
- **Status:** classified (**correctly deferred/no-claim: conditional provider profile, no Bend implementation exists or is claimed**).

## What the text is (conditional MUSTs, provider subjects)

Header fences itself: "Proposed specification… Provider adoption is
voluntary… not evidence providers adopted / savings measured" (5);
§8 preamble MUSTs bind only services voluntarily claiming conformance
for identified free offerings; paid/broader services outside unless
elected (21,155,157). Owner/application guidance adds no validity/query
rule (155); no wire format prescribed (402).

Normative core (all provider-service duties): keys/predicates canonical
P2KH validate, scriptkey RIPEMD160(SHA256), pseudocode matchers, stage-13
version==1 prefix rule (167–195); Appendix A.1 normative filter table
stage0 all, final `1ChickenNugget`/13×`9` TXIDs/script 75 leading bits
(203,460–491); volume V(B) non-coinbase H0+1..B never reset reorg recounts,
no overflow, disclose provenance complete all-version counts bound hashes,
candidate needs MTP-calendar + volume same accepted view (207–234);
notice round freeze target/trigger/deadline MTP+1,209,600s, same tip⇒same
round, activation following block trigger keeps old, reorg recompute
(238–272); accepted chain sole authority undo/replay, coherent checkpoints,
departure publish, must-not-destroy recovery data (280–288); coverage every
qualifying in scope, documented caps, full accounting while eligible,
complete index MAY retain (306–314); ledger baseline identical across
providers, enhanced distinguished, filtered≠unspent (318–356); availability
free in scope, no fabricated gaps, publish completeness/watermarks/gap
backfill, explicit consumer selection post-stage12, cease undelivered claims
(384–410); transition 30-day notice/export SHOULD only departing doesn't
prevent conformance (414–418); historical lookup non-normative (420–422).

## No-claim verification (three ways)

1. `capabilities.json`: deferred, `delivered_by:[]`, bindings empty, all
   flags false, wholesale-deferral gap, `fully_conformant:false`.
2. `capability-evidence.json`: no `"234"` key (grep; neighbours 233/237 exist).
3. Code: `BRC-234|ChickenNugget|filtered ledger` zero hits in pkgs/
   conformance/LAWS.bend (naive `0234` hits are hex false positives).

## Adjacency fences (spec refuses credit itself)

"No implementation of this contraction profile… asserted by describing
existing migration infrastructure" (448); synthetic vectors/meta verifier
"do[es] not certify a deployed indexer" (450–452); scalar stage calc alone
≠ service conformance (454); references don't certify implementation (541);
BRC-80/83 transport bindings "still unfinished work" not deployed profile
transport (568–570). Adjacent delivery/SPV/multicast/wallet-retention
building blocks therefore cannot count toward 234. Private records/overlays/
paid services retain own contracts, outside contraction (193,314).

## Disposition

Deferred correctly. Everything normative is provider-service duty:
accepted-chain authority, all-version volume counting, qualifying-stream
ingestion/watermarks/gaps, durable recovery/rollback, documentation +
consumer selection. Undeferring requires host indexer service + chain/feed
adapters, not a pkgs/ module. Keep fenced; revisit only on promotion with
deployed-profile evidence.

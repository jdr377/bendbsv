# BRC-144: Block Frame Format (Bare Push Object) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0144.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `4a849e7577faf5562e6dcab5945b12fbcce70f05f5fa3095c0f071967a9760d1`.
  **Distinct from 131 envelope and 135 header-only slice** — §1.)
- **Normative dependencies read:** BRC-131 (envelope whose payload *is*
  this object verbatim), BRC-135 (header subset), BRC-143 sibling.
- **Bend modules reviewed:** `pkgs/protocols/block_frames.bend`
  (`parse_block_frame :516`, `verify_brc144_block_frame :1308` —
  verified). Same-named `parse_block_frame` in fragments is the 131
  envelope parser — trap noted §5. Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded bare-object codec + opt-in verified layer, distinct from 131/135; BEEF-tag law misfiles, stale header**).

## 1. What the BRC requires

Bare push block object: 80B header ∥ TxCount ∥ SizeInBytes ∥
SubtreeCount (u64BE each) ∥ SubtreeHashes ∥ full coinbase
(self-delimiting, no length prefix) ∥ Height ∥ CoinbaseBUMPLen ∥ BUMP;
104B fixed prefix (38–65). Header LE (67–84); BlockHash=SHA256d(header),
no separate ID field (98–102). **131** is multicast envelope FrameVer
`0x04` whose payload is this object verbatim; revision retires lean
grammar → treat as 144 (0131:183–192). **135** is header-only subset
(172B datagram / bare 80B stream). Three objects: body/envelope/slice.

## 2. Bend implementation map

| Requirement | Bend disposition (`block_frames.bend`) | Notes |
|---|---|---|
| Bare parse | Header (`:17-36`); `parse_block_frame :516` (verified), decision `bc144_block_decision:960-961` | Self-delimiting coinbase via TxBytes prefix parse |
| Verified layer | Section (`:974`): BUMP validation height/root/coinbase-mark (`:1148-1154`); `verify_brc144_block_frame :1308` (verified) optional PoW | Header NOT-list "no PoW/merkle" (`:54-57`) **stale** |
| Derived caps | SubtreeCount<2²¹ (`:459`), CoinbaseBUMPLen<2²⁴ (`:397`) | Spec sets neither — local DoS bounds |
| Framing decision | Parse only — PoW/Merkle/BUMP opt-in | Split must be named |
| Assembly/fetch/chain policy | Host duties (`:55-60`) | |

## 3. Correctness argument

Bare-object bounded parsing (fixed prefix, counts, self-delimiting
coinbase, exact BUMP consumption) and opt-in BUMP/PoW verification are
correct when invoked. Framing alone proves neither root nor work.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed bare block + verified entry | No assembly types |
| Vectors | 12 `bc144-*` lanes capability cites 3; verified runner 5 incl genesis-PoW valid/rejected uncited | Spec-section oracles |
| General proof | Cited `beef_version_tag_*` laws are **BRC-148/149 evidence misfiled** (`block_frames.bend:630`, `LAWS.bend:9180-9187`); no quantified 144 law | Rebind citations |
| Kernel | Not re-run here | Inspection-level verdict only |

Repo cross-check: clause `144/…` (title "Block Hash Plane", `delivered-bounded`;
assumption header-hash-vs-chain host sync) accurate; law citations wrong-BRC.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Assembly/chain policy host-side** (main bound): subtree assembly, announce/pull fetch, PoW policy.
2. Derived caps local (§2) — label provenance.
3. Same-name parser trap (144 bare vs 131 envelope in fragments) — disambiguate in ledger/call sites.
4. Stale header vs verified layer.

## 6. Verdict

**Bounded bare-object codec + opt-in verified layer delivered, distinct
from 131/135.** Fix capability law citations (drop BEEF-tag laws),
credit verified lanes, refresh stale header.

## 7. Suggested follow-ups (separate tasks, not done here)

- Rebind clause 144 to bc144 lanes + verified genesis-PoW lane.

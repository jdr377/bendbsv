# BRC-135: Multicast Block Header Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0135.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `66261c51e31508dd6cb3578485534b24fc4708ef8a537fe3bacd3463d018ee0f`)
- **Normative dependencies read:** BRC-131 (emitter splits announce
  `[0:80]`), BRC-9 SPV header machinery (verified layer).
- **Bend modules reviewed:** `pkgs/protocols/multicast_anchors.bend`
  (`parse_block_header :659`, `verify_block_header_frame :895` —
  verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**BOUNDED-DELIVERED both forms incl. opt-in PoW/chain; capability under-claims + stale quantified flag**).

## 1. What the BRC requires

Two forms, same 80 bytes. *Datagram:* 92B header FrameVer `0x07`,
Reserved `0x00`, BlockHash=`SHA256d(header80)`@8, HashKey
`XXH64(emitter∥0xFFFA∥zeros)`, PayloadLen **always 80 — any other MUST
reject**, total 172B (86–100,159–162). Header layout LE (169–179).
Emitter splits BRC-131 announce, stamps identity (183–195); MUST NOT
re-inject onto `FF0E::B:FFFE` (55–59); egress `0xFFFA` (61–78); no
BRC-126 retransmission on primary fabric (208–224). *Stream:* bare
80B headers, read-80 self-delimiting; consumer chain-checks
`PrevBlockHash==SHA256d(prev)` (238–266).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_anchors.bend`) | Notes |
|---|---|---|
| Datagram header | FrameVer 7 (`:641`), Reserved 0 (`:625`), **PayloadLen==80 gate** (`:295,597`), exact 80B read (`:586`); `parse_block_header :659` (verified); decisions `:787-800` (blockhash opt-in) | MUST-length enforced ✓ |
| Stream form | Positive-multiple-of-80 decision (`:666-697`) | Self-delimiting ✓ |
| Verified datagram | `verify_block_header_frame :895` (verified): `Spv.header_id` hash + optional `check_header_pow` (`:865-896`) | Opt-in |
| Verified stream chain | `verify_header_stream_chain` PrevHash linkage + optional PoW/anchor (`:946-1038`) | Opt-in |
| Emitter production/egress/anti-loop/chain-tip/work | Absent host duties (`multicast-anchors.md:203`) | |
| Stale texts | Module header `:52-56` "No PoW… NOT performed" (framing decisions) vs verify layer; capability "width only" under-claims verified fns (`:802-804,895,1037`) | Scope sentences need layer qualification |

## 3. Correctness argument

Length MUST is enforced exactly (the batch's cleanest framing gate),
stream framing is correct, and verified layers correctly bind hash/
PoW/prev-linkage when invoked. Framing acceptance proves neither
BlockHash nor PoW — opt-in split must be named. Emission/addressing/
chain-state duties are host-side by spec design.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed header/stream records + gates | No emitter/chain-state types |
| Vectors | 19 contract lanes (13 datagram + 6 stream) + 8/14 verified incl. **real mainnet genesis PoW** (`verified_anchors.mjs:34-44,98-105`) | Recorded, not re-run here |
| General proof | Closed PayloadLen==80 vectors (`LAWS.bend:9087-9094`) + **quantified** stream non-byte reject (`:15544-15547`) | Generated `quantified:false` **stale** |
| Kernel | Corpus pass recorded; per-BRC `kernel_checked:false` by policy; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `135/…` ("payload length pinned; wrong
discriminants rejected", `delivered-bounded`; assumption processing
beyond width host) under-claims verified PoW/chain layer. Refresh
ceiling + quantified flag (shared fix with 131).

## 5. Gaps, divergences, and adapter-delegated parts

1. **Emission/addressing/chain duties host-side** (main bound): split/stamp emitter, `0xFFFA` egress, anti-loop, tip selection, accumulated work.
2. Framing-vs-verified split (§2) — name layer in claims.
3. Stale header/capability scope sentences (§2).

## 6. Verdict

**BOUNDED-DELIVERED for both forms, not whole-BRC conformant.**
Datagram length MUST, stream framing, opt-in hash/PoW/chain
verification evidenced (incl. mainnet genesis PoW lane); emission,
addressing, chain-state duties host-side.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh clause 135 ceiling/`quantified:true`; qualify module header PoW sentence to framing decisions.

# BRC-131: Multicast Block Announcement Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0131.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `905708ab2970f00b85be3c03a6c2d3fb5f374cea7e741a08b880be32db410250`)
- **Normative dependencies read:** BRC-124 header, BRC-144 announce
  object (payload verbatim), BRC-133 deprecated coinbase msgtype.
- **Bend modules reviewed:** `pkgs/protocols/multicast_fragments.bend`
  (`parse_block_frame :847`, `verify_mc131_block_announce :1955` —
  verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**BOUNDED-DELIVERED incl. verified layer; capability under-claims + stale quantified flag**).

## 1. What the BRC requires

92B BRC-124-layout header, FrameVer `0x04`, MsgType `0x01`
BlockAnnounce / `0x02` CoinbaseTx deprecated-reserved, ContentID
(block hash internal or `SHA256d(coinbase)`), HashKey flowIdx
`0xFFFE`/`0xFFF8`, Reserved32 zero@56–87, PayloadLen@88 (56–138).
Payload = complete BRC-144 object verbatim (80B header + counts +
hashes + self-delimiting coinbase + Height + CoinbaseBUMPLen + BUMP);
min 120B+coinbase; no separate coinbase-id field MUST-reject if absent;
old lean grammar treated as BRC-144 (146–192). Standalone `0x02`
deprecated/dropped by default gate (196–208). Exclusively
`FF0E::B:FFFE` (SSM `FF3E::`) (220–235); fragmentation OrigFrameVer
`0x04` (266–270).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_fragments.bend`) | Notes |
|---|---|---|
| Header | FrameVer 4 (`:821`), MsgType {1,2} (`:728`), Reserved32 zero (`:773`); `parse_block_frame :847` (verified) | |
| BRC-144 payload | Bounded parse (`:1196-1213`): 80B split, counts; coinbase `TxBytes.parse_prefix` (`:1134`); BUMP exact-length (`:1084-1102`) | Caps SubtreeCount<2²¹, BUMPLen<2²⁴ local DoS bounds |
| Verified layer | ContentID==SHA256d(hdr80) (`:1911`), optional PoW (`:1892`), BUMP validate height/root/coinbase-mark (`:1767-1787`); entry `verify_mc131_block_announce :1955` (verified) | **Beyond clause assumption** ("reconstruction separate" under-claims) |
| Framing decision | Does **not** recompute ContentID/PoW (`:1379-1380`) — verify-only opt-in | Two strengths |
| Deprecated `0x02` | Codec accepts (lane `mc131-valid-coinbase-legacy`) vs drop-by-default gate (200–204) | Gate = host policy |
| Distribution/stamping/NACK | Absent host duties (`:50-52`) | |

## 3. Correctness argument

Decode is bounded-exact (header, counts, self-delimiting coinbase,
exact BUMP length) and verified layer correctly binds ContentID/PoW/
BUMP root when invoked. Framing acceptance alone proves none of those
— callers must invoke verify entry explicitly (documented split).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed BlockFrame/announce records | No distribution types |
| Vectors | 13 contract lanes (incl. deprecated legacy lane) + 4/15 verified lanes, hand-built provenance | Recorded, not re-run here |
| General proof | Closed MsgType vectors (`LAWS.bend:9020-9027`) + **one quantified law** non-byte reject in parse (`:15554-15557`) | Generated `quantified:false` **stale** — contradicts law |
| Kernel | Corpus pass recorded; per-BRC `kernel_checked:false` by policy; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `131/…` ("subtree msgtype, bump bounds, trailing
rejected", `delivered-bounded`; assumption Merkle/BUMP separate)
under-claims shipped verified layer. Refresh assumption + quantified flag.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Distribution/gating host-side:** `FF0E` egress, stamping, deprecated-`0x02` drop-default gate, NACK.
2. **Derived caps** (2²¹/2²⁴) local DoS bounds, not spec limits — label provenance.
3. Framing-vs-verify split must be named in any claim.
4. Stale capability ceiling/quantified flag (§4).

## 6. Verdict

**BOUNDED-DELIVERED (incl. verified BUMP/PoW layer), not whole-BRC
conformant.** Decode + opt-in verification evidenced; control-plane
distribution, deprecated gating, retransmission host duties. Update
clause to credit verified layer.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh clause 131 assumption + `quantified:true`; label derived caps as local policy in ledger.

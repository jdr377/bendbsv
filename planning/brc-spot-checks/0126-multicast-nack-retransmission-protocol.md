# BRC-126: BSV Multicast NACK Retransmission Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0126.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `b40230fe9f6fa600c6a78551188bae13c90f519c61f3a816ed10387b7e6da549`)
- **Normative dependencies read:** BRC-124 (data plane it adds
  reliability to), BRC-82 (architecture background), BRC-127/129.
- **Bend modules reviewed:** `pkgs/protocols/multicast_control.bend`
  (`nack_decision :999`, `ack_flags_ok :1206` — verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded flag/record parser; retransmission protocol not implemented; NACK SubtreeID divergence**).

## 1. What the BRC requires

7B preamble Magic+ProtoVer+MsgType (48–60); MsgTypes NACK `0x10`/64B,
MISS `0x11`, ACK `0x12`, THROTTLED `0x13` (16B), ADVERT `0x20`/56B
(62–70). NACK: Flags bit0 Proxied bits1–7 zero (137),
HashKey/StartSeq/EndSeq BE U64, SubtreeID 32B@32 (125–141); single-frame
`StartSeq==EndSeq`, ranges reserved (127–130); HashKey 0 bypasses storm
cap (146–149); proxied must not re-proxy (158–163,191–194). MISS
flags/seq 0 (202–214); ACK `0x01/0x02` + repair-confirmation MUSTs
(229,235–244); THROTTLED low-nibble bucket (264,267–273). ADVERT
scope/tier/flags/reserved-zero (79–103); Tier `0xFF` static seed off-wire
(300–306); endpoint sort Tier ASC/Pref DESC (310–312). Escalation state
machine, proxying, flood prevention, retransmit modes (167–198,314–430).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_control.bend`) | Notes |
|---|---|---|
| Preamble/MsgTypes | Magic (`:517`); NACK 16 (`:734`), ADVERT 32 (`:1873`) | |
| NACK flags/seqs | Flags `<2` (`:717`); U64BE HashKey/Start/End (`:667-701`); `StartSeq<=EndSeq` (`:636-665`); decision `nack_decision :999` (verified) | **Divergences:** SubtreeID 32B never read (`Nack` drops it `:116-117`, parser ends at EndSeq) — 32B-truncated NACK accepted; ranges `Start<End` accepted though spec reserves |
| MISS | flags==0, seq==0 (`:789,773`) | |
| ACK/THROTTLED flags | `ack_flags_ok :1206` (verified) `<4`; THROTTLED `<16` (`:1180-1184`) | Header says ACK mask {0,1,2} (`:26-27`) but code admits 3 — internal inconsistency; spec doesn't expressly forbid `0x03` |
| ADVERT | scope∈{5,8,14,255} (`:1269`), tier<255 (`:1272`), flags mask {0x02,0x04,0x08,0x10} (`:1275`), reserved zero (`:1695-1731`); priority comparator (`:1940-1945`) | Trailing bytes ignored |
| Protocol layer (escalation/proxy/flood/retransmit/registry TTL) | **Absent by header** (`:62-67`): no dispatch, timers, registry | Entire protocol host-side |

## 3. Correctness argument

Flag/width gates are correctly fail-closed for MISS/THROTTLED/ADVERT
fields and ACK width. NACK parsing is unsound vs wire spec: the fixed
32-byte SubtreeID is dropped, so truncated datagrams pass and subtree
scoping (storm-cap bypass key) cannot be evaluated. Ranges accepted
contrary to reservation can misdrive a future retransmit engine built
on this parser without revalidation.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed records + flag gates | No state-machine types |
| Vectors | 19 `mc126-*` lanes (NACK×4/MISS×3/ACK×3/THROTTLED×2/ADVERT×7), spec-section oracles (`multicast-control/...:1-19`) | Stronger than capability citation; no SubtreeID/truncation lane exposes §2 gap |
| General proof | Closed throttled laws cited here; ack/seq closed laws filed under BRC-82/uncited (`LAWS.bend:8954-8970`); header admits closed-only (`:8928`) | No quantified 126 law; 82-mislabel trace in 0082 doc |
| Kernel | `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `126/…` ("flag widths/reserved pinned",
`delivered-bounded`; assumption semantics service-specific) accurate as
worded — but much of 126's evidence filed under 82's clause (`mc126-*`
fixtures + ack laws). Rebind.

## 5. Gaps, divergences, and adapter-delegated parts

1. **NACK SubtreeID dropped + ranges accepted** (main divergence, §2).
2. **Protocol absent:** dispatch/escalation/proxy one-hop/TTL registry/flood/retransmit modes all host.
3. **No exact-length enforcement** (trailing ignored); ACK header/code inconsistency.
4. Ceilings local (64KiB header / 16MiB payload reads), not spec values.
5. Evidence misfiled under 82 — reattribute fixtures/laws to 126.

## 6. Verdict

**Bounded record/flag parser delivered; protocol not implemented.**
`delivered-bounded` accurate for clause-as-worded (flag widths) only.
BRC-126 as retransmission protocol is entirely host-side, and NACK
SubtreeID/length permissiveness is a real divergence to fix before any
engine builds on this parser.

## 7. Suggested follow-ups (separate tasks, not done here)

- Parse+carry SubtreeID, enforce exact 64B NACK length, reject Start<End (or record range acceptance as labelled local policy).
- Rebind mc126 fixtures + ack laws from 82 clause to 126.

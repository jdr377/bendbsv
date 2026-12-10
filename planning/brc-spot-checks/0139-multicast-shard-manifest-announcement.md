# BRC-139: Multicast Shard Manifest Announcement Protocol — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0139.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `87aa748d9627f4c9ff9f555fb95a13c35c8176ab82343a7db689f463530a319a`)
- **Normative dependencies read:** BRC-82/129 (control plane), BRC-148
  (DomainsValid bit7 — composition gap, doc 0148).
- **Bend modules reviewed:** `pkgs/protocols/multicast_control.bend`
  (`manifest_decision :1692` — verified; header `:44-56`). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded codec delivered: framing+CRC correct; announcement/adoption machinery absent; parse result placeholder**).

## 1. What the BRC requires

64B header + variable payload, MsgType `0x40`@6 (50–56); fields
Magic@0 ProtoVer@4 Flags@7 SrcIPv6@8 InstanceID@24 Epoch@28 TTL@32
AnnounceInterval@34 ShardBits@36 (MUST≤12) RoleHint@37 GroupCount@38
BitmapBytes@40 SourceCount@42 ManifestCRC@44 GenerationID@48 Payload@64
(58–76). Payload Groups→Sources→Successor, total formula (78–94).
Both-zero/both-nonzero malformed; bitmap bits ≥2^ShardBits MUST zero
(96–107); sources MUST-reject mismatches (109–120); successor 24B
`|Succ−ShardBits|≤1` requires Authoritative (122–152); flags bits 0–6,
PilotOnly/Successor without Authoritative MUST reject; bit7 = BRC-148
DomainsValid (159–176). CRC32C whole datagram CRC-zeroed MUST verify
(196–200). Beacon `0xFFFD`, dispatch on MsgType (202–216). Cadence/TTL
(218–229); identity `(SrcIPv6,InstanceID)` (231–239); quorum/hysteresis/
±1/manual-pin adoption (252–284).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_control.bend`) | Notes |
|---|---|---|
| Header/flags gates | MsgType==64 (`:1649-1657`); Pilot/Successor-without-Authoritative (`:1624-1631`); grammar summary (`:44-56`) | |
| CRC | `manifest_decision :1692` (verified) entry (`:1678-1693`) | CRC32C zeroed-bytes verify ✓ (no encoder shipped) |
| Parse result | **Placeholder:** `manifest_done_of` hardcodes `shard_bits:0`, zero counts (`:1073`, type `:128`) | Decision carries flags only — registry values unusable downstream |
| DomainsValid (bit7) | Trailing bytes accepted uninterpreted (`manifest_end_gate :1087-1096`) | Correct 139-consumer behavior; 148 suffix not located/validated (doc 0148) |
| Transport/state | **Absent:** beacon join/emission, registry, TTL eviction, quorum/hysteresis/pin, TransitionEpoch floor (clock) — header NOT-list (`:62-70`) | Announcement machinery host-side |
| MTU 1232 | Not enforced (spec SHOULD 89–94) | |

## 3. Correctness argument

Framing + flag gates + CRC verification are correct as a *decision*
predicate. Argument stops there: parse result discards shard/group/
source values (hardcoded zeros), so no consumer can build a registry
from Bend output without re-parsing; adoption machinery doesn't exist.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed decision + CRC gate | Placeholder result record caveat |
| Vectors | 19 `mc139-*` lanes (valid-list/crc/shardbits/role…); capability cites 4; verified runner +3 CRC lanes uncited | Spec-section oracles |
| General proof | Closed CRC vector law (`LAWS.bend:8972-8973`); section closed-only (`:8920-8929`); no quantified 139 law | Single-input pins |
| Kernel | Not re-run here; `wire_compatible:false` recorded | Inspection-level verdict only |

Repo cross-check: clause `139/…` ("shard bit count/role pinned; CRC
mismatch/bad magic rejected", `delivered-bounded`; assumption CRC
known-vector, no encoder) accurate.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Placeholder parse result** (main finding, §2) — populate Manifest fields or scope decision as gate-only.
2. **Announcement/adoption absent:** beacon, registry, TTL, quorum, pin (host duties); TransitionEpoch needs clock host input.
3. Domains suffix composition gap shared with 148.
4. Host: sockets/group joins, emission cadence, identity management.

## 6. Verdict

**Bounded codec delivered.** Manifest framing + CRC verification
correct; announcement/adoption machinery absent by design. Fix
placeholder result or document gate-only contract at API.

## 7. Suggested follow-ups (separate tasks, not done here)

- Populate Manifest record from parsed fields; cite verified CRC lanes under clause 139.
- Wire Domains suffix location (see 0148 follow-up).

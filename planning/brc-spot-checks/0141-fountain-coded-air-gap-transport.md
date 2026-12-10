# BRC-141: Fountain-Coded Air-Gap Transport for Arbitrary Payloads — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0141.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `28dc99e803ae8e83d7a865a2c631c347915a89e6968fb63454828a229e3c8f1b`)
- **Normative dependencies read:** none beyond CRC/base64url primitives;
  spec self-declares experimental v0x01, no shared vectors yet (5).
- **Bend modules reviewed:** `pkgs/protocols/airgap.bend`
  (`part_at_source :1186`, `encode_part :1256`, `parse_part :1390` —
  verified; sampler absence search-verified). Not public graph.
- **Adaptive note:** BRC-225 TKQR1 collector in same module is a different
  BRC — must not credit (§2).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**systematic boundary only; defining fountain coding/reassembly absent proven by stub + zero search hits**).

## 1. What the BRC requires

Wire `part="air-gap:"‖base64url_unpadded(header‖body)`; header 23B BE:
ver u8@0 (=1), sessionId 8B@1, seq u32@9, K u16@13, msgLen u32@15,
crc32 u32@19; blockBytes=len−23 (39–69). Chunking blockBytes 1..2048,
payload 1..65536 (MUST NOT exceed), K=ceil(len/blockBytes)≤65535, last
zero-padded (73–81). Fountain: seq<K systematic; seq≥K XOR of
`blocksForPart(seq,K)`; pure `partAt` (85–92). Sampler §5.1: xorshift32
(zero-seed→`0x6d2b79f5`), draw23, seed `(seq×0x9e3779b1) mod 2^32`
(Math.imul), degree `floor((2^23+r)/(r+1))`, >K→1, partial Fisher–Yates
ideal-soliton (96–125). CRC-32 IEEE check `0xCBF43926` over payload
(127–135). Reassembly: soft-reject, session lock (sessionId,K,msgLen,crc),
switch after 3 foreign, peel decoding, bounded buffers (≤65536 seqs,
≤1024 mixes, ≤4096 refs), CRC gate, MUST NOT emit partial (141–185).

## 2. Bend implementation map

Module self-scopes: prefix/header/K–msgLen/CRC + systematic encoder;
coded emission typed unavailable; no reassembly state machine
(`airgap.bend:15-35`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| Wire/header/bounds | `AirGap141Part :1114-1115`; K≤65535, session 8B, blockBytes 1..2048, msgLen≤65536, empty reject (`:1200-1225`); `encode_part :1256` (verified) `"air-gap:"+b64url`; `parse_part :1390` (verified) prefix strip; CRC `part_crc_ok` (`:1179`) | Boundary exact |
| Systematic parts | `part_at_source :1186` (verified) slice+zero-pad (`:1182-1184`) | Vector B serialization ✓ |
| Coded parts seq≥K | **Stub:** `Fail{MissingDependency{"brc141-coded-parts"}}` (`:1186-1191`); fixture expects exactly this error | Defining feature absent |
| Sampler §5.1 | **Absent:** grep `blocksForPart|draw23|0x9e3779b1|2654435761` → no matches repo-wide | Proven absence |
| Reassembly/peel/session-lock/buffers | **Absent** by header (`:31-35`) | Decoder entirely adapter |
| QR/camera/peer ports | Typed `Unavailable` (ledger `airgap.md:75`); sessionId entropy caller input | Presentation host duties |

## 3. Correctness argument

Systematic serialization (slice/pad/header/CRC/base64url) is byte-exact
vs Vector B. Coded emission — the rateless property that defines the
BRC — returns typed failure for every seq≥K, and no decoder exists, so
"fountain transport" claims would be false: implemented subset is a
systematic chunked encoding with fountain-shaped headers.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed part/header + bounds | No sampler/decoder types |
| Vectors | Vector B exact string, parse bad-ver/K, **coded-unavailable lane** expecting stub error, CRC A/B (`airgap/...jsonl:1-19`) | Negative lane honestly pins absence |
| General proof | Closed CRC/vector/encode/parse laws (`LAWS.bend:9297-9331`, header concedes decoder-side) | No quantified fountain law |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `141/…` ("§§2–7 layout/validation + systematic
Vector B", `delivered-bounded`; assumption coded+reassembly separate)
accurate — though citing §§2–7 while conceding §5-coded/§7-reassembly
undone invites overread; assumption controls.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Fountain core absent** (main finding, §2): sampler, coded emission, peel decoder, session locking, buffer budgets.
2. Host: QR render/capture/animation (out-of-scope in-spec 9,21), sessionId entropy (caller input), authenticity/confidentiality application-layer.
3. BRC-225 TKQR1 in same module — distinct protocol, no credit transfer.

## 6. Verdict

**Delivered-bounded accurate only for packet boundary + systematic-part
serialization (Vector B).** Defining feature — fountain-coded emission
and reassembly — absent, proven by typed stub + zero sampler hits.
Systematic-only subset, not a fountain transport.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement §5.1 sampler (xorshift32/ideal-soliton/Fisher–Yates) + peel decoder as scoped work with shared vectors when spec matures.
- Narrow clause citation to §§2–4 systematic scope.

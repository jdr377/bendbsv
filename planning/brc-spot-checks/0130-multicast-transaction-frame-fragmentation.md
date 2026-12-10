# BRC-130: Multicast Transaction Frame Fragmentation — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0130.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `08c951ea9dac4bbdcfaf6b9d0c46988bdc5a6b5e9023b8bbcf48ee7c1d5ea9fc`)
- **Normative dependencies read:** BRC-124 (bytes 0–91 layout-identical,
  71–74), BRC-131/132 planes (`0x04/0x05` no-hash rules).
- **Bend modules reviewed:** `pkgs/protocols/multicast_fragments.bend`
  (`parse_fragment :990`, `reassemble_mc130_fragments :1729` — verified).
  Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**BOUNDED-DELIVERED framing+pure reassembly; stateful listener absent; duplicate/keying divergences**).

## 1. What the BRC requires

104B header BE: magic@0, proto informational@4, FrameVer `0x03`@6,
carried MsgType@7, TxID `SHA256d(reassembled)`@8–39, HashKey XXH64@40,
SeqNum@48, SubtreeID@56, PayloadLen@88, OrigPayloadLen@92, FragIndex
u16@96, FragTotal u16@98, OrigFrameVer@100 (`0x00⇒0x02`), Reserved
`0x000000`@101–103, data@104 (48–69). Reassembly: slot keyed by TxID
(except `0x09` by (TxID,SubtreeID)) (223–234); placement
`fragIndex*fragDataSize` (236–237); SHA256d verify only planes
`0x00/0x02/0x09`, not `0x04/0x05` (242–252); TTL 10s/4096 slots
(264–270); duplicates silently ignored (272–273); error table (289–299).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_fragments.bend`) | Notes |
|---|---|---|
| Header gates | FrameVer 3 (`:722`), MsgType domain {0,1,2} (`:511`), OrigFrameVer∈{0,2,4,5,9} (`:508`), FragTotal≥1 (`:624`), FragIndex<Total (`:613`), OrigLen>0 (`:655`), reserved-zero (`:579`), degenerate total1 len equality (`:546-551`), exact PayloadLen consume (`:562`); `parse_fragment :990` (verified) | Field-exact framing |
| Pure reassembly | `reassemble_mc130_fragments :1729` (verified): meta-consistency (`:1605`), hash-needed {0,2,9} (`:1671`), exact length (`:1700`) | Batch-pure, below ceiling |
| Duplicates | **Diverges:** fails `DuplicateFragment{}` (`:1666`) vs spec silently-ignore (272–273) | Pure-batch semantics differ from listener |
| Slot keying/TTL | **Absent:** `FragmentFull` drops SubtreeID/HashKey/SeqNum (`:1422`), so `0x09` (TxID,SubtreeID) keying unimplemented; TTL/slots/metrics host (`:55-58`) | Stateful core missing |
| MTU sizing | `PayloadLen>fragDataSize` not enforced; only derived 128MiB cap (`:303`) | Transport-derived limit absent |
| Stale header | `:59-61` "never recomputed" vs later pure section (`:1418+`) | Doc lag |

## 3. Correctness argument

Framing gates and pure placement/hash-needed logic are correct for
batch inputs (meta-consistency, exact-length, plane-dependent hashing).
Stateful listener semantics — the spec's reassembly *system* (slots,
TTL, keying, duplicate tolerance, MTU) — are host duties; pure function
is a compositional checkpoint, not the protocol.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed fragment/full records, closed errors | No slot/TTL state types |
| Vectors | 17 contract lanes hand-built frames (independent provenance) + 6/15 verified lanes (registered count 15) | Recorded, not re-run here |
| General proof | Closed vectors only (`LAWS.bend:8985-9018` "no universal claim"); no quantified 130 law | Single-input pins |
| Kernel | Corpus pass recorded generically; per-BRC `kernel_checked:false` by policy; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `130/…` ("discriminant/index/count/pad/truncation
rejected", `delivered-bounded`; assumption stateful reassembly adapter)
accurate for framing+pure slice.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Stateful reassembly absent** (main bound): slots/TTL 10s/4096/metrics/keying host-side.
2. **Duplicate divergence** (§2) + `0x09` keying unimplementable from `FragmentFull`.
3. MTU-derived fragDataSize limit unenforced; 128MiB local cap vs siblings 16MiB (0082 inconsistency).
4. Host: sockets, stamping, gap/dedup state, relay.

## 6. Verdict

**BOUNDED-DELIVERED, not whole-BRC conformant.** Framing + pure batch
reassembly evidenced; stateful listener reassembly, TTL/slot/metrics,
MTU sizing unimplemented host duties. Fix duplicate semantics or scope
pure fn explicitly as batch-only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Carry SubtreeID/HashKey/SeqNum in FragmentFull; implement duplicate-ignore in pure fn or rename semantics.
- Refresh stale header; harmonize payload ceilings (see 0124 follow-up).

# BRC-132: Multicast Subtree Data Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0132.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `3fd8cf5ed30ebd19adc4bf9a066cd8d64291628a943b707d2c557605a7925aff`)
- **Normative dependencies read:** BRC-124 header, BRC-130 fragmentation
  (OrigFrameVer `0x05`, no-hash-verify plane).
- **Bend modules reviewed:** `pkgs/protocols/multicast_fragments.bend`
  (`parse_subtree_frame :965`, `verify_mc132_subtree_frame :2221` —
  verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**BOUNDED-DELIVERED framing + opt-in verified layer; capability under-claims; stale header**).

## 1. What the BRC requires

92B header FrameVer `0x05`, MsgType `0x01` HashesOnly (32B/node) /
`0x02` FullNodes (48B/node TxHash∥Fee∥Size), SubtreeID=Merkle root@8,
HashKey `XXH64(sender∥0xFFFB∥SubtreeID)`, LayoutPad32 zero (64–95).
Payload 24B prefix (TotalFees/TotalSize/NodeCount u64BE) + nodes +
ConflictCount + conflicts; ~32/48MB at 1M nodes (99–128).
Fragmentation `0x05`, SHA256d does NOT apply (132–144); root verification
MAY optional (174–183); group `FF0X::B:FFFB`, retry TTL 5min default
(37–55,166–170).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_fragments.bend`) | Notes |
|---|---|---|
| Header | FrameVer 5 (`:943`), MsgType {1,2} (`:850`), LayoutPad32 zero (`:895`); `parse_subtree_frame :965` (verified) | |
| Payload structure | 32n/48n node sizes (`:1392,1399`), exact-end conflict gate (`:1215-1234`), caps Node/Conflict<2²¹ (`:1253,1290`) | Counts/lengths at framing tier |
| Verified layer | `verify_mc132_subtree_frame :2221` (verified): double-SHA256 Merkle root vs SubtreeID (`:2075-2085`), FullNodes fee/size totals (`:2131-2140`) | Opt-in; framing decision checks neither totals nor root |
| Stale header | `:59-61` "no Merkle recomputation" vs verified section `:2075+` | Doc lag |
| Fragment keying/TTL/groups/SSM | Absent host duties (138–142,166–170) | |

## 3. Correctness argument

Framing tier correctly enforces mode-discriminated node widths and
exact-end counts. Verified tier correctly recomputes root (incl.
odd-tail duplication lane) and totals when invoked. Spec's no-hash
fragment plane honored by *absence* of hash check at framing tier —
but reassembly keying to exploit it is host-side.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed SubtreeFrame/nodes | No reconciliation types |
| Vectors | 10 contract lanes + 5/15 verified incl odd-tail (`verified_fragments.mjs:127,160-164`) | Recorded, not re-run here |
| General proof | Closed MsgType vectors only (`LAWS.bend:9029-9036`); no quantified 132 law | Single-input pins |
| Kernel | Corpus pass recorded; per-BRC `kernel_checked:false`; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `132/…` ("hash-only/fullnodes; inconsistent
counts rejected", `delivered-bounded`; assumption reconciliation host)
under-claims verified layer (ceiling vector-only). Refresh stale header
+ ceiling.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Reconciliation/distribution host-side:** fragment keying, 5min retry TTL, joins/SSM discovery.
2. **Derived caps** (128MiB payload, <2²¹ counts) exceed spec illustrative sizes — local DoS bounds, label provenance.
3. Framing-vs-verify split (§2) must be named in claims.

## 6. Verdict

**BOUNDED-DELIVERED, not whole-BRC conformant.** Framing + opt-in
Merkle/totals verification evidenced; reassembly keying, TTL,
distribution host duties.

## 7. Suggested follow-ups (separate tasks, not done here)

- Refresh module header + clause ceiling to credit verified layer (shared with 131).

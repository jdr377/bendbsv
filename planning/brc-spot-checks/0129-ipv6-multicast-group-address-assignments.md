# BRC-129: IPv6 Multicast Group Address Assignments — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0129.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `d21f04397df05d9efcf10a0b2e473d9e8b3aa82ff5066850e56de74620c9bc71`)
- **Normative dependencies read:** BRC-82 (architecture it concretizes),
  BRC-148 (partly supersedes free-space §, 153–157), BRC-124/127
  (consumers).
- **Bend modules reviewed:** `pkgs/protocols/multicast_control.bend`
  (`group_index :615`, `group_index_checked :605`,
  `brc129_ipv6_multicast_addr :1936` — verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**derivation predicates correct; assembly restrictions missing + zero assembly evidence; lossy unchecked deriver**).

## 1. What the BRC requires

IANA 96-bit boundary, bottom 32 bits: group-id `0x000B` bytes[12:14] /
shard index bytes[14:16], MUST `0x000B` unless overridden (45–66).
ASM `FF0x` default, SSM `FF3x`, **global scope SSM-only** (73–96).
Address `[prefix][0x00×10][group-id][idx]` (98–126). Shards
`0x0000–0x0FFF` only, shardBits≤12,
`groupIndex=BE(txid[0:4])>>(32-shardBits)` low16 (128–142). Free
`0x1000–0xF7FF` MUST NOT join/transmit unless assigned (partly
superseded by 148) (144–157). Control `0xF800–0xFFFF`, pinned
FFFA/FFFB/FFFC/FFFD/FFFE, FFFF reserved (159–186). Virtual FFF8/FFF9
never joined (188–208). SSM (S,G) joins + source discovery (225–251).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_control.bend`) | Notes |
|---|---|---|
| Derivation formula | Shift+mask (`:536-541`; mask added vs bare shift — equivalent); checked variant rejects bits∉1..12 (`:575-606`); `group_index :615` (verified) | |
| Shard/control bounds | `shard_index_ok<4096` (`:618-619`); `control_plane_reserved>=0xF800` (`:621-622`); `control_index_pinned` FFFA–FFFE (`:624-625`) | |
| Assembly layout | `brc129_ipv6_multicast_addr :1936` (verified): `[FF][prefix][0×10][gid][idx]`, scope∈{5,8,14}, prefix `0x30\|scope` iff SSM (`:1905-1937`) | Layout arithmetic correct |
| Mode/range restrictions at assembly | **Absent:** permits ASM global `FF0E::` (spec SSM-only 86–92), any idx incl. reserved FFFF/free range (only `<65536` checked `:1927-1937`) | Spec-forbidden combos constructible |
| Free-range MUST-NOT-join | Only labelled `"data"` by decision (`:1052-1060`), never rejected | §144–157 unenforced; 148 partition unreflected |
| Unchecked deriver | `group_index` collapses all errors→0 (`:550-616`) — valid shard, silent misroute risk (also 0082 doc) | Prefer checked variant |
| Joins/SSM discovery/operational rules | Absent (host) | |

## 3. Correctness argument

Derivation/bounds predicates are correct (formula equivalence under
masking, exact range sets). Assembly *layout* is correct but assembly
*admissibility* is not: spec's mode constraints (global⇒SSM) and index
class exclusions (free-unassigned, FFFF, virtual FFF8/9 never joined)
are unchecked, so the constructor can emit spec-forbidden addresses.
And the assembly function — the scheme's headline output — has no
fixture or law at all (grep-verified).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed predicates/derivers/assembler | No join/classification enforcement types |
| Vectors | 7 `mc129-*` lanes (group 8/12/0-bit, shard max/over, control FFFD/F7FF), spec-section oracle (`multicast-control/...:24-30`); capability cites subset; **no lane covers address assembly** | Derivation-only evidence |
| General proof | Closed group/shard/control laws (`LAWS.bend:8933-8952`, control double-filed under 127); sole quantified: non-byte reject on checked deriver (`:15539-15542`) | No assembly law |
| Kernel | `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `129/…` ("widths pinned; over-range rejected",
`delivered-bounded`; assumption assignment host-side) defensible for
derivation only — assembly restrictions/evidence gap undisclosed.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Assembly admissibility missing** (main finding, §2).
2. **Zero assembly evidence** (§4).
3. **Lossy unchecked deriver** (§2) — deprecate in favor of checked.
4. BRC-148 free-space partition unreflected; joins/SSM discovery host duties.
5. Law double-filing (control under 127) — rebind.

## 6. Verdict

**Bounded predicates/deriver delivered; addressing scheme only partially
conformant.** Derivation/bounds/layout arithmetic correct, but assembly
lacks spec mode/range restrictions and has zero credited evidence.
`delivered-bounded` defensible for derivation only.

## 7. Suggested follow-ups (separate tasks, not done here)

- Add assembly admissibility (global⇒SSM, idx class checks) + assembly fixture/law lanes.
- Route all callers through `group_index_checked`; rebind control laws to 129.

# BRC-127: Multicast Subtree Group Announcement Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0127.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `57dc15edc6eb00bb45c0ec1f56c6e6114dade1417bdb953a1eee6856386b3b09`)
- **Normative dependencies read:** BRC-82/129 (control addressing,
  `0xFFFC` group), BRC-124 preamble conventions.
- **Bend modules reviewed:** `pkgs/protocols/multicast_control.bend`
  (`group_announce_decision :1032` — verified). Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded wire parser, field-exact; listener protocol absent; law misfiled from 129**).

## 1. What the BRC requires

64-byte datagram: MsgType `0x30`@6, Flags MUST `0x00` (70–82,87–90),
SubtreeID 32B@8, GroupID 16B@40, Epoch u32BE@56, TTL u16BE@60
(0=listener default, SHOULD default ≥900s, re-announce 10–30s,
99–105), Reserved `0x0000`@62; sent to control index `0xFFFC` (42–56);
listener join/validate/filter/evict behaviour (132–150). GroupID
derivation XXH3-128 recommended only (94–97).

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_control.bend`) | Notes |
|---|---|---|
| MsgType/Flags | `==48` (`:900`), Flags `==0` (`:883`) | Exact |
| SubtreeID/GroupID | `read_32` (`:867`), 16B (`:854-855`) | |
| Epoch/TTL | U32BE (`:836-843`), U16BE (`:824-834`) | Values carried, TTL never evaluated |
| Reserved | U16 `==0` (`:812-822`); decision `group_announce_decision :1032` (verified) | |
| Exact length | **Absent:** >64B datagrams accepted (rest ignored `:805-810`) | Permissiveness divergence |
| Join/send to `0xFFFC`, listener registry/filter/evict, TTL expiry | **Absent** (header `:68` "No liveness or TTL evaluation") | Host duties |
| GroupID derivation | Opaque (correctly — recommendation only) | |

## 3. Correctness argument

For inputs ≤64B the parser is field-for-field conformant: offsets,
widths, endianness, and zero-checks all match. Length permissiveness
means oversized datagrams also pass the decision — a parser-level
soundness gap if consumers assume fixed size. No listener semantics
exist to argue about.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed announcement record + closed gates | No registry/expiry types |
| Vectors | 4 `mc127-*` lanes (valid/bad-flags/bad-reserved/bad-magic), spec-section oracle (`multicast-control/...:20-23`); capability cites only 2 | Valid/bad-flags credited under BRC-82 clause instead |
| General proof | Cited `control_reserved/free` laws test BRC-129 predicate `control_plane_reserved` — **misfiled as 127** (`LAWS.bend:8948-8952`); no 127-specific/quantified law | Closed only |
| Kernel | `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clause `127/…` ("reserved bits/discriminants pinned",
`delivered-bounded`; assumption routing host-side) accurate for wire
slice. Evidence split across 82/127 clauses — rebind mc127 lanes here,
move control laws to 129.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Exact-length enforcement absent** (main divergence).
2. Listener/sender protocol (join, filter, evict, TTL) entirely host-side.
3. Law misfile (§4).
4. Local 64KiB header-read ceiling vs spec fixed 64B — length, not ceiling, is the issue.

## 6. Verdict

**Bounded wire parser delivered.** Field-for-field conformant for ≤64B
inputs; `delivered-bounded` defensible for wire format only.
Listener/sender behaviour unimplemented host duty. Fix length check
and law filing.

## 7. Suggested follow-ups (separate tasks, not done here)

- Enforce exact 64B length (reject trailing); rebind mc127 fixtures + control laws correctly (127 vs 129).

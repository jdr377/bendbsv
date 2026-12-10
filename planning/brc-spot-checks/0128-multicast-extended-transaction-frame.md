# BRC-128: Multicast Extended Transaction Frame Format — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/transactions/0128.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `0a994a9cdb0e0bba3d3b20a7bf2463f7be08be924fac43c796fc6fae0bc9ba85`)
- **Normative dependencies read:** BRC-124 (header unchanged, doc 0124),
  BRC-30 (EF payload, doc 0030).
- **Bend modules reviewed:** `pkgs/protocols/multicast_data.bend`
  (`parse_data_frame :728`, `mc128_frame_decision` near `:1349` —
  verified; note research line `:1326-1350` vs grep `1349` entry).
  Not public graph.
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**bounded EF-variant codec delivered; validation semantics and transport absent**).

## 1. What the BRC requires

BRC-124 92-byte header unchanged, FrameVer stays `0x02`, no bump
(45–68,121–136); payload is BRC-30 EF; detection by payload bytes 4–9
== `00 00 00 00 00 EF` after 4-byte LE version (103–119); proxies/
listeners treat payload opaque (138–157). Motivation claims
signature/fee validation without UTXO lookups (28–30) rest on EF payload
semantics, not frame layer.

## 2. Bend implementation map

| Requirement | Bend disposition (`multicast_data.bend`) | Notes |
|---|---|---|
| Shared 124 header | Reuses `parse_data_frame :728` (verified, shared 124/128 parser `:636-729`) | FrameVer stays 2 ✓ |
| EF marker detection | Skip 4 take 6 == `[0,0,0,0,0,239]` (`:212-230`) | Exact spec bytes 4–9 |
| EF payload gate | `mc128_frame_decision` (verified entry): wrong marker ⇒ `rejected:ef-marker`, else requires `EfWire.deserialize_checked` (`:1326-1350`) | Structural deserialize only |
| TXID binding (stricter) | `verify_mc128_ef_frame` checks TXID via `EfWire.txid` (`:1536-1560`) | Unwired stricter path (as 124) |
| Validation-without-lookups semantics | **Absent:** only EF structure deserialized (`:25-28`) | Motivation unrealized at frame layer |
| Version bytes freedom | Any 4 version bytes accepted if marker+EF-parse pass | Spec detection rule permits; note |
| TCP reader | Absent (159–172) | Host duty |

## 3. Correctness argument

Marker discrimination + checked EF deserialization on the shared header
is conformant: detection bytes, offset, and reject class match spec.
Frame layer correctly treats payload as EF-structure only; deeper
validation semantics (script/fee without lookups) belong to EF/SPV
layers, not evidenced here.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Shared typed frame + marker/EF gates | No validation-semantics types |
| Vectors | 5 `mc128-*` lanes, oracle "BRC-128 Payload (marker at 4..9)" (`multicast-data/...:9-13`); capability cites 4/5 | Header-truncated lane uncredited |
| General proof | `ef_marker_ok/reject` closed (`LAWS.bend:8883-8887`) — **ok filed under 124**, reject under 128; no quantified 128 law, none over decision fn | Split-ownership citation defect |
| Kernel | `wire_compatible:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: clauses `128/…` (EF marker recognition; checked-byte
validation, `delivered-bounded`) accurate; assumption says "Full BEEF
parse" — wrong acronym (EF). Fix wording + law filing.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Validation semantics absent** at frame layer (by design — EF/SPV layers own them; don't cite frame lanes for them).
2. Trailing-bytes permissiveness + 16MiB local ceiling (as 124).
3. No TCP reader.
4. Law split-filing (§4).

## 6. Verdict

**Bounded EF-variant codec delivered.** Marker discrimination + EF
deserialization on shared header conformant; `delivered-bounded`
defensible. Full BRC-128 validation semantics remain outside module.

## 7. Suggested follow-ups (separate tasks, not done here)

- File `ef_marker_ok` under 128; fix "BEEF"→"EF" assumption wording; enforce exact length (shared fix with 124).

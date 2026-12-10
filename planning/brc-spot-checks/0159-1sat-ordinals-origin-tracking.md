# BRC-159: 1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/tokens/0159.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `e564ba80d31bb80a3ab4ef1e47e6b22bb7e3e846e09725d5baf85aade550c74f`)
- **Normative dependencies read:** BRC-147 (basket profile, doc 0147),
  BRC-150 (provenance consumer — sat-ordering GAP G2 there is this BRC's
  core, doc 0150), BRC-160 (inscription envelopes).
- **Bend modules reviewed:** `pkgs/protocols/ordinal_provenance.bend`
  (`outpoint_from_string :341` — verified) + `ordinal_validate.bend`
  (`satoshi_forward_hop_checked :257`, `trace_ordinal :570` — verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**partial: forward ordering + normalization delivered; backward origin derivation — the token-ID definition — unimplemented**).

## 1. What the BRC requires

Token = chain of exactly-1-sat outputs (49–55); **origin = outpoint of
first 1-sat output, stable ID, transfers never change it** (59); every
1-sat output is next link or new origin (61). Normalization: dot≡underscore
when 64-hex + nonneg decimal, MUST treat equal after normalization (45).
**Sat ordering (central math):** satoshis flow input→output in order,
counts not indexes (65); 1-sat input `S_in=(Σ earlier inputs)+1`, find
output where running total first reaches `S_in` — value1 transfer,
value>1 chain ends, none burn-as-fee (67–71). **Origin derivation:**
walk **backward** from any 1-sat outpoint; when walk cannot continue as
1→1 hop, current outpoint is origin (75); pseudocode loads each source
tx (missing→fail), value==1, hop iff `inSats==1 ∧ inAcc==outAcc` (78–110).

## 2. Bend implementation map

| Requirement | Bend disposition | Notes |
|---|---|---|
| Outpoint normalization | `outpoint_from_string :341` (verified): `_`(95)/`.`(46) same record, 64hex, parsed-byte equality (`ordinal_provenance.bend:285-369`) | Exact (45) |
| 1-sat identity | `one_sat` U64{1,0} + `sat_output` reject (`:375-392`) | |
| Forward sat ordering | `satoshi_forward_hop_checked :257` (verified): offset over inputs (`:202-232`), conservation+placement (`:257-259`); counts-not-indexes lane `[3,1]→out1` | Forward math correct |
| Forward trace | `trace_ordinal :570` (verified) consumes caller-supplied ordered `OrdinalLink` steps from supplied Origin (`:416-573`) | **No backward search** |
| Backward origin derivation (75–110) | **Absent:** no proveOrigin/graph traversal in `pkgs/`; older module ports still `Unavailable{}` (`ordinal_provenance.bend:553-562` stale vs validate module); `ancestry_check=AncestryUnavailable` (`ordinal_validate.bend:84-85`) | Token-ID derivation open (clause assumptions admit) |
| Inclusion/Script validity | Separate evidence required (clause); ports unavailable in provenance module | Host/graph duties |

Stale-port pattern: provenance module still declares ordering/walk
delegated (`:55-64`) while validate module implements forward pieces —
two modules, split truth; cite validate module for hops, provenance
ports for what's still open.

## 3. Correctness argument

Forward placement arithmetic (half-open intervals, conservation-before-
placement, counts-not-indexes) is sound and boundary-lane pinned
(transfer/chain-end/burn/wrong-prevout). What cannot be claimed is the
spec's defining derivation: given a tip, Bend cannot *find* its origin —
caller must supply ordered path + validated prevouts, so origin
equality/stability (59) is asserted by construction input, not proven.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed outpoint/placement/trace records | No graph/traversal types |
| Vectors | Outpoint lanes (dot/underscore/overflow/leading-zero) + runtime interval/hop + path transfer/end/burn/wrong-prevout lanes, altered-expectation controls | Supplied-path only |
| General proof | Closed normalization/one_sat/port/hop vectors (`LAWS.bend:6293-6366,11514-11527` "no universal claim"); **no quantified sat-ordering/origin law** | Single-input pins |
| Kernel | No clause binds kernel; not re-run here | Inspection-level verdict only. (Group-48 kernel pass is BRC-114's, not this.) |

Repo cross-check: clauses `159/cl-159-outpoint` + `cl-159-supplied-forward-trace`
(`delivered-bounded`; assumptions: caller supplies path/validated txs,
"backward origin search remains open") — exemplary honesty, accurately scoped.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Backward origin search absent** (main finding, §2): tip→origin walk, source loading, missing-source failure — indexer/graph traversal host duty.
2. Inclusion (BEEF/SPV) + Script validity separate evidence; provenance ports stale-unavailable vs validate forward code — reconcile module headers.
3. Host: indexer discovery, package assembly (BRC-150 sender duties), chain queries.

## 6. Verdict

**Delivered-bounded only — partial.** Normalization, 1-sat identity,
forward ordering, supplied-path tracing implemented with closed laws +
compiled fixtures. Central derivation (backward walk to origin,
75–110) explicitly open; full token-ID derivation cannot be claimed.
Clauses honestly scoped — keep assumptions verbatim in any citation.

## 7. Suggested follow-ups (separate tasks, not done here)

- Implement backward walk over supplied/validated graph (missing-source fail-closed) + quantified hop law.
- Refresh provenance-module stale port text or deprecate in favor of validate module.

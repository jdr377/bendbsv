# Canonical candidate sets and privacy groups — requirements ledger

Bead: `bsv-plan-coin-canonical` (Batch X, main lane). Contract module:
`pkgs/wallet/coin_select_v1.bend`. Fixture suite:
`conformance/fixtures/coin-canonical/contract_fixtures.jsonl` (11 retained lanes; runner
`conformance/coin_canonical_contract_runner.bend`) — **8/8 PASS under the
interpreter backend** (native emission fails on this host; never relabeled).

**Coverage statement.** Exact clause coverage for the subset of BRC-221 that
this bead implements: §4.1 (canonical outpoint message), §4.2 (canonical group
and candidate order), R1-R2 transitive (pure function of the set; no
enumeration input to decisions), R3 (grouping pure), R12 (duplicate/conflict
treatment at this boundary), R13 (serialisation order). **Contract coverage is
not whole-BRC conformance.** Normative clauses below are assigned to exactly
one of: **IMPLEMENTED** / **DEPENDENCY** / **ADAPTER** / **GAP** / **AMBIGUITY**.

## BRC-221 — Requirements table

| Clause | Assignment | Notes |
|---|---|---|
| §4.1 canonical serialisation of outpoints | IMPLEMENTED | `ser_outpoint`: txid internal byte order (caller-owned convention for the 32-byte id) followed by the vout as 4 little-endian bytes; fixed 36 bytes. |
| §4.1 ascending lexicographic order on `ser(o)` | IMPLEMENTED | `bytes_cmp.go` — unsigned byte comparison, first unequal wins; prefix length decides only on equal-prefix. |
| §4.1 display/internal txid inversion is NOT performed here | IMPLEMENTED / ADAPTER | Callers supply txids in the convention this library uses (store/hash order); display-form reversal belongs in the caller or an adapter that converts from `"<txid>.<vout>"` strings to the internal form. |
| §4.2 group sort key = `min_{o in g} ser(o)` | IMPLEMENTED | `sort_cands` fixes the canonical member order inside a group; the fold (over the `(group_key, ser)`-sorted input) assigns `sort_key = first_ser(members)`. |
| §4.2 groups in ascending order of group sort keys | IMPLEMENTED | Candidates are re-sorted by `(group_key, canonical outpoint bytes)` after the duplicate scan; equal keys fold together; the finished groups are then sorted by their own `sort_key` ascending before emission, so emission order is independent of the accumulation order. |
| §4.2 all-or-nothing group membership | IMPLEMENTED | Groups are formed by identical `group_key` bytes; a candidate joins exactly one group; there is no partial-group mode. |
| §4.2 ordering retained across enumeration permutations | IMPLEMENTED | `sort_cands` is a deterministic byte sort; the sorted sequence is the same for every input permutation of the same set. Fixtures pin permutations and rejects. |
| §4.2 members in ascending canonical order within a group | IMPLEMENTED | `rev(members_rev)` pushes members back into canonical ser order inside each group object. |
| §4.2 group index derivation from the set alone (R5) | IMPLEMENTED | No index is ever assigned from an enumeration; indices are the positions of groups in ascending `sort_key` order in the caller-serialised result. |
| R1 selection is a pure function of `(C, w, R)` | DEPENDENCY / GAP | The pseudo-random source and the 4.5 search are NOT built here; only the canonical order and grouping are. Full R1 requires the remainder of the BRC; recorded as GAP. |
| R2 no enumeration-order input to selection | IMPLEMENTED (transitively) | No enumeration position is read; ordering decisions are taken from `ser(o)` bytes and `group_key` bytes alone. |
| R3 group identity is a function of the set | IMPLEMENTED | Same `group_key` forms the same group regardless of enumeration order. |
| R4 wallet secret, entropy | GAP / DEPENDENCY | Out of scope of this bead; no secret is consumed here. |
| R5 canonical order used for selection | IMPLEMENTED | The output member order inside each group and the group sort order `sid(min_ser)` are the canonical orders; any downstream search would see them. |
| R6 no two groups share a group sort key | IMPLEMENTED | A sort key is `ser(o)` of the minimum member; two distinct outpoints have distinct `ser`, so sort keys are distinct. |
| R7 fixed sequence of stream draws, only canonical order | GAP | No PRNG in this bead. |
| R12 duplicate / conflict rejection | IMPLEMENTED | `dup_scan` catches identical outpoints; conflicting outpoints (same txid+vout, differing satoshis or group key) are rejected with the same error. |
| R13 inputs serialised by a fixed function of outpoints | IMPLEMENTED | The group members are kept in ascending `ser(o)` order; any transaction builder that walks the group gets outpoint order directly. |
| §4.3 pseudo-random source | GAP | Not implemented here. |
| §4.4 seeding | GAP | Not implemented here. |
| §4.5 search over the canonical order | GAP | Out of scope of this bead. |
| §4.6 candidate iteration / tie-break | GAP | Out of scope of this bead. |
| Checked arithmetic for amounts | IMPLEMENTED | All sums are `U64` with overflow detection; a total that overflows 2^64-1 raises `CanonErr{Overflow{}}` and the whole outcome fails closed. |

## § Group-membership repair (Batch XI, `bsv-plan-coin-group-membership`)

A pipelined defect was reproduced and fixed in `pkgs/wallet/coin_select_v1.bend`:
the fold merged only *consecutive* equal-key candidates in canonical outpoint order,
so a same-key unit split across another key's candidates (the BRC-221 test vector's
K1 = `bravo`/`alpha` and K3 = `echo`/`delta` interleave) was split into singleton
groups and emitted in first-appearance order, violating §4.2's group-order rule
( R6: groups MUST be placed in ascending group-sort-key order ).

**Reproduced on the Batch X tree** (`probe_aba4.bend`): six published candidates
answered with six singleton groups, set total 21200 unchanged.

**Repair** (this bead, `bsv-plan-coin-group-membership`): preserve the outpoint sort
and duplicate scan; re-sort candidates by `(opaque group_key, canonical outpoint
sbytes)`; fold equal keys together with the existing checked-totals path; sort the
finished groups ascending by their own `sort_key` (the least member `ser`). The fold,
`Group.total_satoshis`, duplicate/conflict/overflow rejections and `CanonErr` paths
are unchanged. Duplicate scan still runs on the canonical outpoint order first, so a
conflicting outpoint seen under two keys is still rejected.

**Evidence**: the suite `coin-canonical` now pins the published six-candidate vector
in three input enumerations (spec order, reversed, shifted): 4 groups (K3
`[echo,delta]@4500`, K1 `[bravo,alpha]@4500`, K4 `foxtrot@7000`, K2 `charlie@5200`),
members ascending in `ser`, group order = `K3,K1,K4,K2`; set total 21200 unchanged; member order canonical.
New laws: `bsv_plan_coin_group_membership_groups_strict`,
`bsv_plan_coin_group_membership_groups_nonmonotone_reject` — `{==}` reflexivity;
isolated group_72 ALL PROOFS CHECK. Gate-level evidence belongs to the batch gate.

## Laws (small, closed vectors; quantified scope)

`bsv_plan_coin_canonical_vout_le_encode`,
`bsv_plan_coin_canonical_ser_layout`,
`bsv_plan_coin_canonical_ser_compare_first_gt`,
`bsv_plan_coin_canonical_ser_compare_first_lt`,
`bsv_plan_coin_canonical_duplicate_reject`,
`bsv_plan_coin_canonical_conflicting_reject`
(`{==}` reflexivity; isolated group ALL PROOFS CHECK).

Batch XI group-membership repair laws (this bead):

`bsv_plan_coin_group_membership_groups_strict`,
`bsv_plan_coin_group_membership_groups_nonmonotone_reject`
(`{==}` reflexivity; isolated group_72 ALL PROOFS CHECK).

## Remaining assumptions (explicit)

1. This bead delivers the canonical order + grouping inputs for `bsv-plan-coin-stream`. It does NOT implement the search, the PRNG, or the keyed tie-break.
2. `sort_cands` relies on `List.sort` on `Cmp` comparisons — total order is stable, sorted output is independent of enumeration.
3. An outpoint with a wrong-length txid is rejected (`BadTxidLength{}`), not truncated — unknown input is never silently mutated to a guessed value.
4. `sort_key` is the serialized min member outpoint, matching §4.2 wording; any different choice would still produce a strict total order by min-unique-bytes keying.
5. The fold consumes `candidate_sats` through checked `U64` — never `Nat` magnitudes; overflow fails closed; we do not pretend that "natural numbers are unbounded".
6. No wallet secret enters this boundary; the secret is the stream-MASTER source under §4.4 in the companion bead.

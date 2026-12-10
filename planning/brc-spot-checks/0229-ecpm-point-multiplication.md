# BRC-229: Wallet-Native Elliptic Curve Point Multiplication (BRC-98 Module) — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/wallet/0229.md`
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `81a44eabbc9378722b0e972024da16b025edc8bad7216b6d865afa93da4d1f9d`)
- **Normative dependencies read:** BRC-98 (`wallet/0098.md`, `p ` reserved
  namespaces), BRC-42/43 (canonical scalar derivation), BRC-100
  (`getPublicKey` carrier).
- **Bend modules reviewed:** `pkgs/protocols/wallet_math.bend` (the ecpm
  operation), `pkgs/crypto/brc43_contract.bend` (raw derivation path,
  `p ` rejection), `pkgs/crypto/secp256k1_limb.bend` (`ScalarMulBits`),
  `pkgs/wallet/interface100.bend` + `library.bend` (dispatch absence),
  `conformance/wallet_math_contract_runner.bend` + fixtures.
- **Review date / mode:** 2026-12-09; inspection only (load-bearing claims
  re-verified directly: operation chain, absence of dispatch, vector
  expectations). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**split verdict**: operation
  implemented at module level; BRC-98/BRC-100 installed-module dispatch
  absent — §5.1).

## 1. What the BRC requires

`ecpm` is a BRC-98 permission module carried **only** by BRC-100
`getPublicKey`; every other method under `p ecpm` MUST be rejected
(0229.md lines 7–9, 53). Outer grammar:
`p ecpm <operation> <pointHex> <logicalProtocolID>` with operation exactly
`apply`/`remove`, `pointHex` lowercase 66-char compressed SEC (lines
58–65); `identityKey: true` prohibited, `forSelf` absent/false (line 88).

Mathematics (lines 121–156): derive a nonzero scalar `d` by BRC-42/43 with
protocol `[s, "p ecpm " + L]`, the supplied keyID and counterparty — the
point and operation MUST NOT enter the invoice (load-bearing: otherwise
round-trip/commutativity fail). Then:

```
apply :  d·P
remove:  d⁻¹·P        (inverse mod n)
remove(apply(P)) = P ;  a·(b·P) = b·(a·P)
```

Result is the ordinary `{publicKey}` shape, lowercase compressed;
infinity MUST be rejected, not encoded. Point validation (lines 220–228):
exactly 33 bytes / 66 lowercase hex, prefix `02`/`03`, `x < p` checked
**before** any reducing parser, on-curve, finite; same for a public-key
counterparty. Logical ID 5–273 chars (lines 94–97); outer envelope ≤354
chars (lines 101–108). Privileged requests need reason + explicit
authorization even at level 0, from separate root material, fail-closed
(lines 164–172). Five conformance vectors are pinned in the spec
(lines 244–321).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Canonical scalar `d` (point/op excluded) | Invoice built as `"<level>-p ecpm <logical>-<keyID>"`, then `Brc43.derive_child_bytes(root, invoice, peer, Private{})` — `pkgs/protocols/wallet_math.bend:892-898` | Raw-bytes path necessarily bypasses `make_protocol_name` (which rejects `p `, §3) |
| `apply → d·P` on caller's point | `ecpm_multiply`: `ScalarMulBits(bits(d), pub_point(x,y))`, affine-normalize, SEC-encode (`wallet_math.bend:868-873`) | Caller point, not `G` — the whole point of the BRC (lines 370–376) |
| `remove → d⁻¹·P` | `Inverse.inverse_n256(s)` then multiply (`wallet_math.bend:875-884`) | Binary-GCD inverse mod n (`inverse256.bend`) |
| Infinity rejected | Encoder refuses `Infinity{}` (`brc43_contract.bend:376-388` via `pub_from_normalized`) | |
| Request validation | `ecpm_request_ok` chain: level ≤ 2 → identity-key reject → `forSelf`/method=`getPublicKey` → op∈{apply,remove} → point width/prefix/`x<p`/curve → logical-ID grammar incl. 273 ceiling → key-ID/counterparty/privileged-reason (`wallet_math.bend:851-854` entry; chain at `:489-690` per research, spot-verified) | Request type is **pre-decomposed** (`EcpmReq` fields, `:285-286`): no protocol string, no hex parsing in Bend |
| Root authorization (ordinary vs privileged) | Host-supplied `EcpmRoot`; label must match request flag else `MissingDependency` before derivation (`wallet_math.bend:858-860, 900-904`); entry `execute_ecpm` validates then authorizes (`:906-913`) | Quantified law `bsv_plan_proto_wallet_ecpm_missing_root` (`LAWS.bend:15529-15533`) |
| Outer grammar `p ecpm apply <hex> <logical>` | **Absent in Bend** — host parsing duty (`planning/requirements/wallet-math.md:54`) | §5.1 |
| `getPublicKey` semantic dispatch | **Absent**: zero `ecpm` matches in `interface100.bend`; no `wallet_math` import in `library.bend` (verified by grep/read) | §5.1 |

## 3. BRC-98 substrate (what exists around it)

Three distinct mechanisms, none of which installs ecpm:

1. **Ordinary-name rejection:** `make_protocol_name` rejects every
   `p `-prefixed name (`brc43_contract.bend:46, 175-202`) — correct
   fail-closed behaviour for *unsupported* schemes, and the reason ecpm
   must use the raw-bytes derivation path.
2. **Generic parser + supplied registry:** `pkgs/protocols/modules.bend`
   parses `p <scheme> <payload>` and looks the scheme up in a
   **caller-supplied** registry that ships empty for protocol schemes
   (`modules.bend:23-34, 547-548`). Permission layer
   (`pkgs/wallet/permissions.bend:808-816, 976-979`) rejects
   unregistered extensions as unknown — before the level-0 open path.
3. **Rabin carrier (`route_rabin`, `wallet_math.bend:698-810`)** proves
   the BRC-98 carrier-routing pattern exists in-tree for BRC-206 — but
   recognizes only the `rabin` scheme. There is no `route_ecpm` analogue.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Decomposed `EcpmReq` + `EcpmRoot` types encode the authorization boundary (host must supply an authorized, correctly-labelled root); validation chain rejects bad level/op/point/identity/forSelf before derivation | The *outer wire grammar* is not represented in Bend types at all |
| Vectors | Spec vectors 1–4 reproduced exactly in compiled fixtures: `ecpm-vector-apply` → `023414ff…ce4f2`, `ecpm-vector-remove` → base point, `ecpm-vector-a-then-b`/`b-then-a` → `035eebd9…580d` both orders, `ecpm-vector-explicit-peer` → `032406ec…b8a4` (`conformance/fixtures/wallet-math/contract_fixtures.txt:27-31`), runner `conformance/wallet_math_contract_runner.bend:230-239`, gate-registered with a corrupted-expectation negative control (`scripts/verify.ps1:2833-2839, 2945-2959` per research). Vector 5: all-`ff` x and `x=5` nonresidue rejected in byte form; 65-byte and 64-char forms tested only in byte-list equivalents; uppercase-hex untested (no hex layer in Bend) | Derived scalars `d_A/d_B/d_A'` from the spec appear nowhere in-repo — points are pinned, scalars are not. 273/274 and 353/354 length boundaries enforced in code (273 ceiling) but have no fixtures |
| General proof | One quantified law: missing/wrong-label root ⇒ `MissingDependency` (`LAWS.bend:15529-15533`, `PROOF.bend:11094-11097`) | **No quantified apply/remove/commutativity law** (`remove(apply(P)) = P` ∀d,P is unproven in `LAWS.bend`; it holds by `ScalarMulBits` + inverse correctness, vector-evidenced) |
| Kernel | Proof entry exists for the missing-root law; vectors are compiled-fixture (not kernel) evidence; not re-run in this review | Inspection-level verdict only |

Repo cross-check: `capability-evidence.json` clauses
`229/cl-229-grammar` and `229/cl-229-ports` are `delivered-bounded` with
the explicit assumption "the host authorizes the exact request, selects
the ordinary or privileged root, and encodes the returned compressed
point in getPublicKey". `capabilities.json` marks 229
`fully_conformant: false`, `validated: false` despite citing the vector
fixtures — an internal inconsistency between the two ledgers;
`brc-coverage.json` still lists 229 (and 98) as `planned`.

## 5. Gaps, divergences, and adapter-delegated parts

1. **No installed BRC-98 module dispatch (main finding).** Nothing parses
   `p ecpm <op> <pointHex> <logical>`, routes it from `getPublicKey`, or
   installs the scheme: `interface100.bend` has no ecpm branch (verified:
   zero matches; `getPublicKey` goes straight to ordinary derivation, and
   `p `-names are rejected even earlier at protocol validation), and
   `wallet_math.bend` is not imported by `library.bend` (verified: zero
   matches). Through the public entrypoint, an ecpm request therefore
   fails closed as an invalid/reserved protocol — which is correct
   BRC-98 behaviour for an *unsupported* wallet, but means **BRC-229 as
   specified (a `@bsv/ecpm-permission-module`-style installable) is not
   delivered**. The repo ledger agrees: "ECPM dispatch remains a host
   responsibility" (`planning/requirements/wallet-math.md:54`). The
   capability clauses' `delivered-bounded` status must be read with that
   assumption attached.
2. **Hex layer absent:** lowercase-66-char enforcement, uppercase
   rejection, and 273/274 + 353/354 boundary fixtures are host duties;
   Bend sees byte lists. Spec vector 5's encoding rows are therefore only
   partially covered (byte-form equivalents).
3. **Permissions/grouped authorization** (BRC-229 lines 174–214:
   level-scoped grants distinguishing ordinary/privileged roots,
   BRC-116 grouping, ProtoMap metadata) is host-adapter territory;
   only the root-label match is enforced in Bend. Ledger GAPs recorded
   at `wallet-math.md:46-58`.
4. **No quantified commutativity/round-trip law** (§4). The two
   mathematical identities the BRC exists for are fixture-evidenced on
   fixed vectors only.
5. `reserved_ecpm_tag` predicate exists (`wallet_math.bend:465-466`) but
   has no conformance lane (only the Rabin tag is fixtured) — minor.

## 6. Verdict

**Split: the mathematics conforms; the deployment shape does not (yet).**
Given a decomposed, pre-authorized request, `execute_ecpm` computes
exactly the spec's canonical scalar (point/op excluded from the invoice —
the load-bearing detail), applies/inverts it on the caller's point,
rejects infinity and every malformed encoding class tested, and
reproduces spec vectors 1–4 plus the byte-form half of vector 5 against
the compiled runner. What does **not** exist is the BRC-98/BRC-100
installable module: no `p ecpm` grammar parser, no `getPublicKey`
semantic dispatch, no adapter/CLI/consumer wiring, and `wallet_math`
is outside the public entrypoint. A host that supplies parsing,
authorization, root selection, and result encoding (as the capability
ledger assumes) gets a conforming operation; Bend-as-shipped does not
offer one. Claims must therefore stay at `delivered-bounded` for the
operation and **not** be read as BRC-229 module conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Install the dispatch: a `route_ecpm` analogue of `route_rabin` in the
  wallet stack, reachable from `library.bend`, with host-supplied
  registry entry — or explicitly record in `capabilities.json` that
  229's module layer is host-delivered (and reconcile its
  `validated: false` flag with the compiled vector suite).
- Add fixtures for the 273/274 logical-ID and 353/354 envelope
  boundaries, uppercase-hex rejection (once a hex layer exists), and a
  lane pinning `d_A` itself.
- Quantified laws: `remove(apply(P)) = P` and commutativity under
  validity preconditions.

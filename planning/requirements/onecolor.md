# OneColor — requirements ledger

Bead: `bsv-plan-cat-onecolor` (Batch VII, worker lane).
Contract module: `pkgs/protocols/onecolor.bend`.
Fixture suite: `conformance/fixtures/onecolor/contract_fixtures.jsonl`
(runner: `conformance/onecolor_contract_runner.bend`; generator:
`conformance/fixtures/onecolor/generate_contract_fixtures.py`).
Laws: `LAWS.bend`, block `bsv-plan-cat-onecolor`; proofs `PROOF.bend`
(`Laws.bsv_plan_cat_onecolor_*_fixture`).

**Coverage statement.** This ledger records the exact named boundary for
the 1Color binary token prefix (BRC-162), the per-token conservation check
and the defined display form of a coin id. **Contract coverage is not
whole-BRC conformance.** Every normative statement below is assigned to
exactly one of:

- **IMPLEMENTED** — checked by `pkgs/protocols/onecolor.bend` and/or cited
  fixtures/laws. Scope is exactly the cited inputs; no universal claim.
- **DEPENDENCY** — a named module/bead owns the backing. Nothing is closed by
  this bead.
- **ADAPTER** — an external operation performed by a host (chain reads,
  script interpretation, storage, wallet policy, UI).
- **GAP** — a normative requirement not implemented and not modeled behind a
  port. Each GAP names why.
- **AMBIGUITY** — a documented decision or open conflict, recorded, not
  resolved by silence.

A validated record is **never** a performed action and **never** a proven
claim: a `Coin` binds only its prefix shape, a `Balance` verdict binds only
the conservation relation computed from the amounts handed to it, and the
display string binds bytes to a name. No validator in this module can return
"admitted", "issuer verified" or "funded". Conservation across a live
transaction, authority lineages, indexer admission and the UTXO set are
**not** implemented here; they are DEPENDENCY/GAP/PORT boundaries, never
caller-supplied booleans. A token quantity (`TokenAmount`) is never a
satoshi value: the two share only the checked `U64` carrier and are never
implicitly interchanged here.

## 0. Scope directives (from the bead)

Line in the sand, kept honestly throughout:

- **Preserve chain/issuer assumptions.** Nothing here reads or rewrites an
  inscription, an id's history, or issuer intent; issuer minting authority is
  the host's rule, never a parse outcome.
- **Do not conflate a resource claim with native BSV value.** `TokenAmount`
  wraps a token quantity only; no satoshi arithmetic exists in this module;
  the 1-sat carrier convention is recorded as an ecosystem convention
  (BRC-162 §Satoshi value) and enforced nowhere.
- **Exact coin/resource identity.** The id on the wire is consumed in its
  canonical binary form (32-byte txid with implied vout 0, or 36-byte
  txid+voutLE from a value-5 deploy); non-canonical 36-byte ids with vout 0
  are rejected outright, preserving the "every token has exactly one wire
  form" invariant the comparison logic relies on.
- **Transfers are conservation, not balance plausibility.** Value outputs
  are admitted only when the sum of same-token value inputs covers them,
  computed in an exact 128-bit domain (two `U64` limbs), or when a same-token
  authority is spent (mint path). Mint path is data (a typed list of
  authority references), never a caller boolean.
- **Proof references.** `coin_id_text` emits the defined display form
  `<64 hex display-order txid>_<vout>` (32 txid bytes reversed relative to
  the wire; a 32-byte id renders with vout 0). No other encoding is
  invented.

## 1. Boundary implemented (exact quantified scope)

| # | BRC | Area | What is checked | What is not |
|---|-----|------|-----------------|-------------|
| 1 | BRC-162 | Prefix layout | `<push id \| OP_0> <push amount \| OP_0> OP_2DROP [<push payload> OP_DROP] <rest>` over the instruction stream; pushes minimal for ids; the rest is any valid Bitcoin script (left over verbatim) | the rest of the script's spend semantics (script engine, DEPENDENCY); payload contents (opaque by design) |
| 2 | BRC-162 | Token id | empty (`OP_0`) on deploys; otherwise a **direct push** of exactly 32 bytes (vout implied 0) or 36 bytes (txid + uint32 LE vout, BRC-161 legacy deploys at non-zero outputs); 36-byte id with vout 0 rejected; other push encodings rejected | the outpoint's existence on chain (DEPENDENCY); display-order conversion (done here, as specified) |
| 3 | BRC-162 | Amount | script number rules for the amount slot: minimal (no redundant trailing zeros; a trailing `0x00` requires MSB set in the preceding byte), non-negative, at most 9 bytes with the 9th exactly `0x00` (explicit positive sign byte); domain `0..2^64-1`; OP_0 = authority; OP_1..OP_16 minimal; zero is OP_0 | negative numbers (invalid by domain); amounts > u64 (unreachable by construction) |
| 4 | BRC-162 | Roles | deploys: empty id + amount > 0 (fixed) / amount == 0 (authority); otherwise: id + 0 → Authority, id + > 0 → Value | the mint/authority economic rules across a transaction (DEPENDENCY) |
| 5 | BRC-162 | Conservation (`balance_check`) | same-token value inputs vs value outputs; `I >= O` required without an authority spent (all-or-nothing); with a same-token authority spent, value outputs admit without coverage; sums in an exact 128-bit domain with a sticky full-width overflow flag that fails closed | the sums themselves enforce nothing beyond the inequality; indexer admission is the overlay's duty |
| 6 | BRC-162 | Payload | after `OP_2DROP`, a single push (any push opcode) followed by `OP_DROP` is the payload, recorded verbatim; otherwise no payload; never validated; never affects validity | DAG-CBOR decoding of `req`/`ext` (BRC-207 wallet processing) (GAP) |
| 7 | BRC-162 | Display form | `coin_id_text` = 64 lowercase hex display-order txid + `_` + vout; 32-byte id → vout 0 | id's semantic meaning (BRC-161 vs BRC-162 origin) |
| 8 | BRC-162 | `OP_2DROP`/payload-`OP_DROP` presence | `OP_2DROP` after the two slots; `OP_DROP` after the payload push | — |

## 2. Clause ledger

### 2.1 BRC-162 — 1Color (tokens/0162.md)

| Clause (source) | Status | Where / note |
|---|---|---|
| §Wire format: `OP_0` or a direct push of 32/36 bytes for the id; "A 32- or 36-byte id is a direct push of its bytes (opcode `0x20` or `0x24`); any other push of an id is invalid" | **IMPLEMENTED** | `id_slot`/`id_push`/`id_push_len`; fixture `onecolor-id-bad-len` (33-byte push → `BadId{}`); law `bsv_plan_cat_onecolor_coin_bad_id_len_fixture` |
| §Token identification: "Binary deploys MUST be output 0" | **DEPENDENCY** | the transaction view is at the wallet/indexer; nothing here can see the output index; the wire form is enforced independently of it |
| §Token identification: 32 bytes = deploy output 0 (index implied), 36 bytes = txid + uint32 LE vout for BRC-161 legacy deploys at non-zero outputs; "A 36-byte id whose vout is 0 is non-canonical and **invalid**" | **IMPLEMENTED** | `id_push36.vout`/`id_push36.gate`; fixture `onecolor-id-36-vout0-reject`; law `bsv_plan_cat_onecolor_coin_id_36_vout0_fixture` |
| §Token identification: "Indexers SHOULD treat every token id as a full outpoint, expanding a 32-byte id to `<txid>` with vout 0" | **IMPLEMENTED (as a rendering rule)** | `CoinId{txid, vout}` always carries an explicit vout (0 for the 32-byte form) |
| §Token identification: display form `<txid>_<vout>` (64 hex, display-order bytes, underscore); wire order is internal/LE | **IMPLEMENTED** | `coin_id_text` (byte-reverse + underscore + vout decimal); fixtures `onecolor-id-text-0` / `onecolor-id-text-7`; laws `bsv_plan_cat_onecolor_coin_id_text_fixture`, `bsv_plan_cat_onecolor_coin_id_text_v7_fixture` |
| §Roles: "Each output's role is determined only by whether the token id is present and by the amount" | **IMPLEMENTED** | `role`/`role.gate`/`role.authority`/`role.value` |
| §Roles table: empty id + value → Deploy (fixed); empty + 0 → Deploy (authority); id + 0 → Authority; id + > 0 → Value | **IMPLEMENTED** | fixtures `onecolor-coin-deploy-fixed-ok`, `onecolor-coin-deploy-authority-ok`, `onecolor-coin-authority-ok`, `onecolor-coin-value-ok`, `onecolor-coin-value-36-ok` |
| §Amounts: "Bitcoin script numbers: minimally encoded, non-negative, little-endian" | **IMPLEMENTED** | `script_num.*` (LE, non-negative, minimal); OP_1NEGATE rejected |
| §Amounts: "Domain: `0 .. 2^64 - 1`. The maximum encodes in nine bytes (eight value bytes + high zero sign byte)" | **IMPLEMENTED** | 9-byte form enforced with the 9th byte exactly `0x00`; the 8 value bytes fill `U64.U64{lo, hi}` exactly; fixture `onecolor-coin-max-amount-ok`; law `bsv_plan_cat_onecolor_coin_max_amount_fixture` (parses to `U64{4294967295, 4294967295}`) |
| §Amounts: "Amounts above the maximum, negative values, or non-minimal encodings are **invalid**" | **IMPLEMENTED** | fixtures `onecolor-amount-negative-reject`, `onecolor-amount-nonminimal-reject`; laws `bsv_plan_cat_onecolor_coin_amount_zero_push_fixture`, `bsv_plan_cat_onecolor_coin_nonminimal_fixture` |
| §Amounts: "Amount zero marks **authority**, not value" | **IMPLEMENTED** | role gate on u64-zero |
| §Amounts: OP_0 is zero; OP_1..OP_16 are the minimal script-number encodings of 1..16 | **IMPLEMENTED** | `amount_small` accepts `0x00` and `0x51..0x60`; fixture `onecolor-coin-op1-16-amount-ok` (OP_5) |
| §Wire format: "The payload is optional on every output. If the script after the `OP_2DROP` begins with a single push operation followed by `OP_DROP`, that push **is** the payload" | **IMPLEMENTED** | `coin_check.payload.*`; fixture `onecolor-coin-payload-ok`; the payload bytes are recorded verbatim |
| §Payload: "It is **not validated**" | **IMPLEMENTED** | payload is opaque in `CoinParse.payload`; nothing else reads it |
| §Payload/DAG-CBOR: `req`/`ext` reserved keys; profile enforcement | **GAP G3** | BRC-207 wallet-processing layer; this base module implements no payload decoding |
| §Validation rules: "Deploy ... Valid as genesis (no token-input check) only when it is output 0" | **DEPENDENCY** | output index is a transaction-view fact; out of reach here |
| §Validation rules: "Authority ... Valid only when the transaction spends a valid authority of the same token" | **DEPENDENCY** | transaction view; this module does not admit authorities |
| §Validation rules: "Value ... If the transaction spends a valid authority ... value outputs are valid **without** input balance coverage (mint)" | **IMPLEMENTED (as a typed mint path)** | `balance_check` takes `authority_refs: +List<CoinId>`; non-empty → admit; fixture `onecolor-balance-mint-ok`; law `bsv_plan_cat_onecolor_balance_mint_fixture` |
| §Validation rules: "Value ... let `I` = sum of amounts on valid value inputs; `O` = sum on value outputs; Admit value outputs only when `I >= O` (all-or-nothing)" | **IMPLEMENTED** | `balance.sums`; exact 128-bit sums; fixtures `onecolor-balance-ok` (equality admits), `onecolor-balance-over` (800 > 500 rejects), `onecolor-balance-u64-max-ok`; laws `bsv_plan_cat_onecolor_balance_ok_fixture`, `bsv_plan_cat_onecolor_balance_over_fixture` |
| §Validation rules: "If `O > I`: outputs invalid, input tokens are burned; If `I > O`: difference is burned (implicit burn)" | **IMPLEMENTED (as verdict)** | the `OverBalance{}` failure is the only signal; inputs are NOT burned/destroyed here — admission is the indexer's, not this module's |
| §Validation rules: sum width — "Validators MUST sum amounts exactly in a sufficiently wide integer domain" | **IMPLEMENTED** | 128-bit accumulator (two `U64` limbs, limb-wise carry, sticky full-width overflow flag; overflow fails closed) |
| §Wire format: "The id and amount pushes are always present and minimally encoded; empty values use `OP_0`" | **IMPLEMENTED** | id via OP_0 or minimal direct push; amount via OP_0/OP_N/minimal push (non-minimal push encodings rejected) |
| §Wire format: "OP_2DROP ... Drops id and amount"; "Every value the prefix pushes is dropped" | **IMPLEMENTED** | `OP_2DROP` presence enforced (`BadDrop{}`); payload followed by `OP_DROP` enforced when present |
| §Amounts: "Splitting or combining outputs does not permit any resulting output to exceed the limit" | **DEPENDENCY** | per-output bound is enforced by the 9-byte/domain check; the transaction-level split/merge admission is the indexer's rule |
| §Satoshi value (convention): 1-sat convention is "ecosystem practice ... not a protocol rule" | **CONTEXT/DEPENDENCY** | no 1-sat check anywhere here; explicitly out of the contract boundary |

### 2.2 Cross-cutting

| Clause (source) | Status | Where / note |
|---|---|---|
| NUMERIC CONTRACT (this bead) | **IMPLEMENTED** | `TokenAmount{value: U64.U64}`; `Sum128{lo, hi, over: Bool}`; no Nat magnitudes; vout travels as uint32 LE bytes re-rendered as bounded decimals |
| Effects via typed ports | **IMPLEMENTED** | `needed_backend_result()` → `MissingDependency{}` (unconditional sentinel law `bsv_plan_cat_onecolor_needed_backend_fixture` retired in `bsv-vrp6`; retained in `contract_fixtures.jsonl`) |
| Name/conformance: "Tokens ... that do not conform MUST NOT be presented as 1Color" | **CONTEXT** | naming rule; this module decides nothing about marketing |
| BRC-207/BRC-209 wallet-processing profiles (`req`/`ext`) | **GAP G3** | base indexer MAY ignore; no enforcement here |
| BRC-161 interop (36-byte ids for legacy deploys) | **IMPLEMENTED** | the 36-byte form is accepted and vout-0-rejected as specified |
| BRC-162 binary prefix precedence over JSON ("Binary wins") | **CONTEXT** | the JSON encoding layer is the inscriptions/BSV-21 beads' boundary; nothing here re-decides precedence |

## 3. Pinned constants and decisions (provenance)

BRC-162 pins **no byte-level test vectors** of its own. Every pinned value
below is either (a) a named constant from the BRC prose, or (b) a boundary of
a pinned rule. Recorded provenance, not invented vectors:

- `0x6d` — `OP_2DROP` (the drop opcode following the two slots; appears in the
  BRC's wire format examples and in the pinned example outputs).
- `0x75` — `OP_DROP` (payload drop).
- `0x20` — 32-byte direct push of the id; `0x24` — 36-byte direct push.
- `OP_0` / `OP_1..OP_16` (`0x00`, `0x51..0x60`) — zero/one..sixteen amounts; `OP_1NEGATE` (`0x4f`) invalid (negative domain).
- `2^64 - 1` — the amount domain bound; encodes as 9 bytes (8 value bytes + `0x00` sign byte) — law `bsv_plan_cat_onecolor_coin_max_amount_fixture` pins the parse of exactly this encoding.
- The display form `<64 hex display-order txid>_[0-9]+` (BRC-162 §Token identification); byte reversal is the wire↔display conversion.
- The pinned scripts in the fixtures are the BRC's own example outputs (fixed-deploy, authority-deploy, value, authority, payload formes) with P2PKH-flavoured remainders for the deploy cases.

## 4. Ambiguities

- **A1 — Role split (indexer vs wallet).** The BRC distinguishes indexer admission (per-token conservation, authority validity) from wallet custody and processing profiles (BRC-207). This module is the indexer's *prefix/verdict* layer, not its admission layer: it computes relations, never admits.
- **A2 — vout bound in the display form.** BRC-162 does not cap the vout string; outpoint vout is uint32 on the wire (BRC-158/176), so the display renderer emits at most 10 digits (bounded by construction; `u32_decimal`).
- **A3 — Zero-length amount pushes.** A zero-length data push in the amount slot is rejected (`BadAmount{}`): zero is `OP_0` on the wire, and a redundant zero push is non-minimal.
- **A4 — Non-minimal PUSHDATA encodings for the amount.** `OP_PUSHDATA1` over a short number is a non-minimal push encoding and is rejected (`BadAmount{}`), matching "minimally encoded" literally.
- **A5 — OP_1..OP_16 as amounts.** The BRC's minimal-script-number rule (as in Bitcoin Core) treats `OP_1..OP_16` as the minimal encodings of 1..16; this module accepts them as amounts (a data push of `[0x05]` and `OP_5` both parse to 5). An explicit `OP_1NEGATE` is rejected as negative.
- **A6 — Payload push opcodes.** Any push opcode (OP_0, OP_1NEGATE, OP_1..OP_16, direct data pushes) is a payload push; the BRC says "a single push"; OP_DROP-following is the only disambiguator.
- **A7 — Over-balance is a verdict, not a burn.** On `I < O` (no authority), the module returns `OverBalance{}`; the inputs are NOT destroyed, flagged or confiscated here — burning is the indexer admission layer's action, never a module verdict.
- **A8 — Authority references are data.** `balance_check` takes the *list* of same-token authority inputs the host proved valid upstream; empty list → conservation path; non-empty → mint path. The host asserts nothing as a bare boolean; it hands over typed evidence.
- **A9 — 128-bit sums and the full-width overflow flag.** The `Sum128.over` sticky flag fails closed. It is unreachable for any real transaction (a transaction cannot have 2^64 inputs) but is pinned so that no wrap-around can ever silently admit an unbalanced output set.
- **A10 — The `1-sat` convention.** Not a validity rule of this boundary; enforced nowhere here (BRC-162 §Satoshi value). A basket-layer concern (BRC-163), sibling bead's.
- **A11 — `DeployFixed` at non-zero output.** Binary deploys MUST be output 0; a valid 1Color deploy at any other index is out of reach of this module and reported by the transaction layer (DEPENDENCY), never "fixed" or reinterpreted here.
- **A12 — Byte order.** Wire id is internal/little-endian byte order; the display form reverses the 32 txid bytes. Conflating them produces two wrong-but-plausible strings for the same token; the pinned laws compare against the exact reversed literals.

## 5. Gaps

- **G1** — Deploy-at-output-0 rule, authority validity over a transaction, mint/split/merge economics, implicit burns, supply caps: indexer rules; transaction view required.
- **G2** — Script interpretation of the prefix-free remainder (`<rest of script>`): script engine.
- **G3** — DAG-CBOR `req`/`ext` payload profiles (BRC-207/209): wallet processing; deliberately opaque here.
- **G4** — Indexer admission, overlays, `color` services (BRC-207), validity proofs over the packet (BRC-176): overlay/graph beads.
- **G5** — Anything involving signatures, outpoint existence, or UTXO set membership.

## 6. Laws and fixtures

Laws (`LAWS.bend`, block `bsv-plan-cat-onecolor`; proofs `PROOF.bend`):

| Law | Pin |
|---|---|
| `bsv_plan_cat_onecolor_coin_value_fixture` | value output parses to `Value{CoinId{txid, 0}, TokenAmount{5000}}` |
| `bsv_plan_cat_onecolor_coin_value_36_fixture` | 36-byte id (vout 5) parses to `Value{CoinId{txid, 5}, …}` |
| `bsv_plan_cat_onecolor_coin_deploy_fixed_fixture` | fixed-supply deploy parses (`OP_0 <21000000> OP_2DROP…`) |
| `bsv_plan_cat_onecolor_coin_deploy_authority_fixture` | authority deploy parses (`OP_0 OP_0 OP_2DROP…`) |
| `bsv_plan_cat_onecolor_coin_authority_fixture` | authority output parses (`<id> OP_0 OP_2DROP`) |
| `bsv_plan_cat_onecolor_coin_bad_id_len_fixture` | 33-byte push id → `BadId{}` |
| `bsv_plan_cat_onecolor_coin_id_36_vout0_fixture` | 36-byte id vout 0 → `BadId{}` |
| `bsv_plan_cat_onecolor_coin_amount_zero_push_fixture` | `[0x00]` push amount → `BadAmount{}` |
| `bsv_plan_cat_onecolor_coin_max_amount_fixture` | 9-byte max encodes to `U64{4294967295, 4294967295}` |
| `bsv_plan_cat_onecolor_coin_nonminimal_fixture` | `[5, 0]` → `BadAmount{}` |
| `bsv_plan_cat_onecolor_balance_ok_fixture` | 500+300 in, 400+400 out → `Done{Unit{}}` |
| `bsv_plan_cat_onecolor_balance_over_fixture` | 500 in, 800 out → `OverBalance{}` |
| `bsv_plan_cat_onecolor_balance_mint_fixture` | authority spent → value admits without coverage |
| `bsv_plan_cat_onecolor_coin_id_text_fixture` | display form, vout 0: byte-reversed literal |
| `bsv_plan_cat_onecolor_coin_id_text_v7_fixture` | display form, vout 7 |

Fixtures (`conformance/fixtures/onecolor/contract_fixtures.jsonl`) — 20 lanes, one cited positive plus one meaningful rejection per boundary:

coin-value-ok, coin-value-36-ok, coin-deploy-fixed-ok, coin-deploy-authority-ok,
coin-authority-ok, coin-payload-ok, coin-op1-16-amount-ok, coin-max-amount-ok,
id-bad-len (BadId), id-36-vout0-reject (BadId),
amount-zero-push-reject (BadAmount), amount-negative-reject (BadAmount),
amount-nonminimal-reject (BadAmount),
id-text-0 (exact display-order literal), id-text-7,
balance-ok, balance-over (OverBalance), balance-mint-ok, balance-u64-max-ok,
needed-backend-missing (MissingDependency).

Provenance: BRC-162 pins no byte-level vectors; the scripts are the BRC's own example outputs or the pinned boundaries of its rules (§Amounts: the 9-byte max; §Roles: the role table; §Token identification: the id forms). No vector was invented.

## 7. Receipts

Commands (all from the repository root):

| Receipt | Command | Result |
|---|---|---|
| Module type-check | `bend pkgs/protocols/onecolor.bend --check-only` | `ALL PROOFS CHECK` |
| Isolated laws probe | `bend .scratch/onecolor_proof_min.bend --check-only` (mirrors the onecolor block of `LAWS.bend`) | `ALL PROOFS CHECK` |
| Fixture suite — interpreter | `python3 scripts/conformance.py --fixtures conformance/fixtures/onecolor/contract_fixtures.jsonl --runner conformance/onecolor_contract_runner.bend --backend interpreter --report .scratch/onecolor-report2.json` | 20/20 PASS, exit 0, run_seconds ≈ 5.3, peak_rss_kb ≈ 444224, toolchain `bend 2.0.40` |
| Law-by-law evaluation | the isolated probe evaluates every law above against the cited vectors; the exact 128-bit sum `[2^64-1, 2^64-1] == [2^64-1, 2^64-1]` admits and the over-balance path fails closed | verified by probe exit code 0 |
| LAWS/PROOF append | no `bend PROOF.bend` run (the global gate is reserved); the isolated probe evaluates exactly the laws this bead added | appended `bsv-plan-cat-onecolor` block; no existing law weakened or deleted (`git diff --stat LAWS.bend PROOF.bend` = 16 laws / 16 proofs added, additive-only); a duplicate `U64` import that would have broken the global integration gate was found and removed before committing |

Integrity: fixtures regenerate via
`python conformance/fixtures/onecolor/generate_contract_fixtures.py`
(deterministic; the runner carries the constants inline and the generator
documents every constant's source clause).

## 8. Out of scope by design

- Indexer admission, overlays, validity proofs, UTXO/BEEF walking.
- Economics: mint policy, authority lineage, split/merge, implicit burns.
- Deploy-at-output-0 enforcement (transaction layer).
- DAG-CBOR payload profiles (BRC-207/209).
- Anything touching a satoshi, a basket, or a display beyond the one pinned string form.

## 9. Law provenance appendix

All law IDs `bsv_plan_cat_onecolor_*_fixture` are closed-vector laws: the
quantification is exactly the cited BRC rules and pinned constants of §3; no
universal claim is made or implied. `bsv-plan-cat-onecolor` is a bead id,
not a BRC id.


## Real Crypto Wiring Update (`bsv-plan-proto-identity-markets-real`, 2026-12-02)

- **Wired in place:** Added `coin_id_checked` (`Common.outpoint_ok`) and `verify_signed_onecolor_transfer` combining outpoint validation, exact 128-bit `balance_check` conservation, and full-width DER ECDSA (`Common.verify_der_ecdsa`).
- **Evidence:**
  - Vectors: 20/20 retained contract fixtures (`conformance/fixtures/onecolor/contract_fixtures.jsonl`) + 3 real-crypto ESM fixtures (`onecolor-signed-transfer-{valid,overbalance,forged-sig}`) in `conformance/fixtures/identity-markets-real/fixtures.jsonl` (45/45 PASS, altered-expectation exit 1).
  - Laws: added quantified `bsv_plan_proto_id_mkt_onecolor_bad_outpoint_rejected`.

# BRC-207: 1Color Wallet Module — Spot Check

> Follow-up on 2026-12-12. See [compiled coverage and remaining limits](../evidence/brc-wallet-baselines.md) for changes since this spot check.

- **BRC text:** `ReferenceRepos/BRCs/wallet/0207.md` (normative to 1571,
  Appendices A CWI examples, B B01–B45 transition vectors, C attested)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `8ef6bf407159796f925a02ba62a7094d80de52957cadc7f5adeb2933d67c8147`)
- **Normative dependencies read:** BRC-162 codec (doc 0162), BRC-161 JSON
  (doc 0161), BRC-209 minimal profile exception (doc 0209), BRC-194/175
  overlay admission (adjacent, fenced §5).
- **Bend modules reviewed:** boundary in `pkgs/protocols/wallet_assets.bend`
  (214/209 only, header `:29-34`); codec in `onecolor.bend` credited to 162.
  **No 207 wallet module exists** (search-verified).
- **Review date / mode:** 2026-12-09; inspection only. No code changed,
  no gate re-run.
- **Status:** spot-checked with findings (**NOT implemented as wallet module; only surrounding boundaries (162 codec, 176 validation, 175 shape, 214/209 table mis-bound as 207 clause)**).

## 1. What the BRC requires (condensed — 10k lines with appendices)

Canonical `color` module fungible 1Color: counterparty custody, per-asset
baskets, overlay-verified admission, amount-aware consent, selection/
change/issuance/authority/burns/swaps, foreign/partially-signed via BRC-100
(9–16); P2PKH+overlay baseline, required payload profiles may add/replace
bounded (18–22); no-module wallet MUST reject reserved ids, module MUST NOT
reduce core/authorize ops (28–30). Identity assetId txid_decimal no leading
zeroes, binary prefix BRC-162 incl legacy 36B, issuance outpoint never
symbol, 162 precedence (34–40); exact-int amounts 1..2⁶⁴−1 zero=authority,
decimal-strings JSON, overflow sums, dec display-only (42–48); custody
admissible prefix+payload+P2PKH under derived key both encodings recognized
new outputs 162 (50–58). Required profiles: pre-sign/select/credit/balance
authenticate deploy, read req, every payload; 161 JSON no profiles/ext
inherited req applies, binary precedence, cache bound verified bytes
(64–76); invalid DAG-CBOR⇒no attrs MUST NOT partial recover; malformed/
mismatch MUST fail (78–89); enforce exact version/params trusted code,
unsupported fail pre-sign/mutation no partial/fallback/bypass (91–102);
contract deterministic only custody-recognition/evidence procedures
replaceable conflicts fail (114–148); profileData carrier (150–160).
Sub-profiles attested `https://brc.dev/207/attested` v1 trust/coverage/graph
(164–428), 209 exception (453–468), contract-resource roles (472–517).
Derivation logical `p color <assetId|ISSUE> <prefix> <suffix>` remittance
exact nonempty strict UTF-8 no ws (521–531); wire assetTag `<txid>v<idx>`/
issue, prefix/suffix lowerhex UTF-8-not-b64, proto `[2,"p color"…]` keyID
color invoice `2-…-color` ≤280 fail pre-derivation no truncate/alias
(536–549); BRC-42 cp relation forSelf owner, ISSUE preserved, exact tuple
stored (551–565). Baskets `p color <assetTag>`/`… authority` one value+one
authority/asset never global provisional pending (569–582); dispatch trusted
before generic perms no bypass rename/metadata/originator (584–591);
createSignature envelope-only, encrypt/decrypt/HMAC/linkage under p color
MUST reject (593–598). listOutputs selectors assets/balance queries-not-
baskets (602–614); inventory records-not-assets authority-only appear
pending/reserved non-spendable (618–639); one state tag available/reserved/
pending/restricted (641–650); coherent snapshot error-not-truncate scoped
auth (652–668); BRC-112 exact sums error >u64 no partial (672–693). Overlay
tm_color_/ls_color_ canonical ID wallet derives every input no hint unresolved
fail (697–712); user-accepted provider freshness/disagreement fail-closed
cached insufficient (714–726); color-spendability mandatory shape admitted-
unspent queried outputs+index+BEEF byte-matched (740–764); historical
color-admission (766–772); tm_color bootstrap wallet-created deploy submitted
then per-asset admission pre-credit internalize MUST NOT silently submit
(790–822). Tx complete authenticated context trustSelf waives nothing
(826–834); validate sources/scripts/roles current-spendability pre-release
historical completed (836–842); exact mixed arithmetic V/T/E/M/B R=V−T−E
funded/min(B,R) minted/burned/transferred positive-only (864–896); authority
count exactly one end/combine/transfer/split consent each no-auth-in⇒no-
auth-out (898–910); sat conservation independent no 1-sat rule (912–916);
consensus-valid completed pending never validated (918–923). Authorization
trusted facts whole action (927–941); per-asset netting swaps all legs bare
sats no cross-cancel (943–962); consent actual consequences generic grant
insufficient (964–971). Strict JSON exact members dup/unknown fail every
level tokenProofs envelope/plan-only canonical ids inputTopics MUST fail
unknown (975–1024). createSignature `{version1,tx,inputIndex,sighashType,
ownedOutputs}`(+tokenProofs/profileData) hashToDirectlySign MUST absent
16MiB remittances checked (1028–1047); wallet digest DER low-S reserve/record
consent pre-release MUST NOT silently sign default funding (1049–1067); all
sighash incl Chronicle SINGLE refused inputIndex≥outputs every path
(1071–1086); conditional-swap commitments rejected-leg prohibition (1102–1144).
Hex-chunked `p color plan <i> <n> <chunk>` ≤200hex/part one ≤16MiB strict
decode-once (1164–1204); createAction selection/change/position fail pre-sign
overlay absent (1206–1221); signAction preserve+refresh atomic reservations
exposure retention (1234–1253); non-final/auction finality chain-not-clock
(1257–1295); processor coordination higher-seq MUST accept arrangement pre-
first-release family/handoff noSend=prepared (1310–1424). Internalize per-asset
basket strict CI 1000B except 209/attested 16MiB tokenProofs receipts MUST
reject admitted-unspent baseline MUST NOT submit-to-pass (1428–1478); submit
every topic post-completion credit only all admission (1480–1490). Attribute
brc207-color=4 required, attested=1 optional, omission≠unsupport presence≠
auth, MUST NOT strip/fallback generic, no live conformance asserted
(1494–1530). Appendices A/B/C vectors (1546–10207).

## 2. Bend implementation map

Header references 0207 but WHAT IS = 214 table + 209 bound; WHAT IS NOT
conservation/SPV/burial/approval/custody/issuance/authority/overlay
(BRC-207 body entire ops) (`wallet_assets.bend:6-34` per research).

| Requirement area | Bend disposition | Notes |
|---|---|---|
| Module existence/dispatch/baskets/derivation tuples | **Absent:** zero `p color`/`tm_color`/`ls_color`/`color_state` in wallet_assets; no color dispatch in pkgs/wallet (search-verified) | Wallet layer missing |
| Codec/conservation (162) | Real in onecolor.bend credited 162 (doc 0162) | Not 207 evidence |
| Supplied-evidence validation (176) | bsv21_validate DAG etc credited 176 | No custody/overlay/consent |
| Attestation shape (175) | offline_swaps message shape only | No trust-mode/graph acceptance |
| Profile table mis-bound as 207 | wallet_assets 214 rows + 209 bound cited by 207 clause (fixture oracle BRC-214!) | Citation defect |
| brc207-color string | Only 212 flag-name table label (`features:422,426`) no emission/dispatch | Label ≠ module |
| Appendices A/B/C vectors | None compiled as 207 fixtures (verified search) | Zero vector evidence |

## 3. Correctness argument

No 207 equalities exist to check: derivation tuples, profile enforcement,
overlay queries, plan codec, netting arithmetic, sighash envelope rules,
processor coordination — all absent. Surrounding boundaries (162 codec
conservation, 176 DAG proof, 175 message shape) are each sound in their
own docs but compose into none of 207's wallet invariants (custody
recognition, admission-gated credit, consent-to-consequences).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | 214 profile table only | No module types |
| Vectors | Cited fixture oracle is **BRC-214 §2** (contract_fixtures:1) | Wrong-BRC binding |
| General proof | Closed 214/209 laws only (`LAWS.bend:6692-6702`); codec laws also closed | No 207 law |
| Kernel | `validated:false` recorded; not re-run here | Inspection-level verdict only |

Repo cross-check: capability title itself admits "(boundary only at 1Color
profile layer)", clause `207/cl-207-color-module` (table pins profiles,
non-color not accepted, split documented; `delivered-bounded`; assumption
conservation/SP onecolor bead, profile binding only) — arguably generous:
cited evidence exercises no 207 clause. `fully_conformant:false` correct.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Entire module absent** (main finding, §2): `- color` derivation/baskets/dispatch, both-encodings custody, req/ext enforcement, plan labels, selection/change/netting, overlay spendability/admission/bootstrap, signature envelope + SINGLE guard wiring, reservations/exposure, processor coordination, attested acceptance, internalization limits, inventory/balance views, brc207-color=4 advertisement.
2. Host: wallet custody/signing, overlay providers, HTTP transport, consent UI, chain/SPV.
3. Citation defect (§4) — rebind or downgrade clause to 214-table credit.

## 6. Verdict

**Not implemented as a wallet module. Only surrounding boundaries exist:**
162 codec, 176 validation, 175 shape, 214/209 table mis-bound as 207 clause.
`delivered-bounded` with validated:false accurate — arguably generous.
Cite 162/176/214 docs for their slices; never 207 conformance.

## 7. Suggested follow-ups (separate tasks, not done here)

- Correct clause 207 binding (214 table belongs 214); implement module incrementally (derivation/baskets/dispatch first) with Appendix B vectors.

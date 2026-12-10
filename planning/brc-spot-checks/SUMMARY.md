# BRC Spot-Checks — Summary (read this first)

Fast gist for the whole series. For any specific BRC: **this page →
row in [`README.md`](README.md) index → that BRC's document §2 (map) +
§5 (gaps) + §6 (verdict)**. Re-verify `file:line` before citing — code
drifts; these reviews are dated snapshots.

## What this series is

- **250 catalogue rows** (every number in `planning/brc-coverage.json`,
  max 370), **238 document files** (some documents cover several numbers:
  opinions/withdrawn bundles 49–59, 80–92, 137/151/152, 186/187/191).
- Each review is **pinned BRC text vs Bend code, inspection only** —
  no gates re-run this series. "Passes" means retained fixtures/laws
  recorded in-repo, not fresh execution.
- Evidence tiers kept separate (AGENTS §4): **Contract** (types encode
  clause) / **Vectors** (compiled fixtures) / **General proof**
  (quantified `LAWS.bend` theorem) / **Kernel** (`PROOF.bend --verdict`).
  A closed `{==}` law evidences one input only, whatever its name.
- **No implementation code was changed.** Follow-ups below are separate tasks.

## Overall shape (by verdict lead-in in the index)

| Shape | Count | Meaning |
|---|---|---|
| Bounded / partial / delivered-bounded slices | ~178 | Real but narrowed delivery: validators, codecs, decision boundaries, subset engines. Host/adapter duties explicitly typed. This is the dominant pattern. |
| Explicit PASS-bounded lead-ins (62, 67, 81, 84, 95–97, 182–185, 192–195) | 15 | Strongest tier — still bounded, none claims full conformance. |
| Fence/bounded lead-ins (103, 122, 125, 147, 160, 168–174, 178–181, 199–202, 215, 226, 369, 370…) | 24 | Real slice inside a larger absent protocol; doc is a fence. |
| NOT / GAP / NO-CLAIM lead-ins (79, 82, 83, 115, 117, 120, 197, 213…) | 8 | Protocol core absent, invented substitute, or withdrawn. |
| Not-implemented-flavoured (5, 55, 63, 203, 207, 225…) | 6 | Transport/substrate/conformance absent (225 is a broken-parser case). |
| Classified no-claim (opinions/withdrawn/deferred) | 18 | 49, 51, 57, 59, 80, 89–92, 110, 137, 151, 152, 156, 186, 187, 191, 234 |
| Skipped (defines no protocol) | 1 | BRC-20 |

Takeaway: **"delivered-bounded" almost always means a sound pure
boundary (parser/validator/decision/crypto slice) with the protocol's
stateful/transport/wallet behaviour in host adapters.** Full-spec
conformance is rare; never upgrade a bounded verdict by reading the
capability clause title instead of the document's §6.

## Strongest implementations (start here for "what actually works")

| BRC | Why it's strong | Doc |
|---|---|---|
| 42 BKDS | Line-for-line transcription; all 10 published vectors; quantified scalar laws | 0042 |
| 29 SAP | Derivation→P2PKH→recipient chain conforms by construction; published + independent vectors | 0029 |
| 12 Raw tx | Quantified roundtrip/soundness/minimality laws (strongest proof tier) | 0012 |
| 74 BUMP | Wire codec + reducer + extract/trim; mainnet vector + quantified premise laws | 0074 |
| 95 Atomic BEEF | Wrapper + closure-to-Merkle-cut + both named errors; published-example PoW pair | 0095 |
| 103 Mutual auth | Real signature-gated state machine; quantified fail-closed laws + RFC6979 oracle | 0103 |
| 190 Access gates | Exact decimals, 7-condition evaluation, published 351B vector, 2 quantified laws | 0190 |
| 195 Paid lookup | `verify_paid_lookup_funding` real: 29 independent-wire lanes + 2 quantified laws | 0195 |
| 199 Eviction | Packet auth + spend/advertisement verification + quantified family | 0199 |
| 176 Validity proofs | Envelope→BEEF/SPV→memoized DAG prove; quantified fail-closed family | 0176 |
| 253 IPT | Live countersigned validation with real Script/ECDSA; quantified class/version/reason laws | 0253 |
| 215 Deadline covenants | Generation + FORKID after-deadline validation; quantified boundary laws (partial-strong) | 0215 |
| 221 Coin selection | Pinned construction + published vectors + quantified adjacent-swap invariance pockets (partial-strong) | 0221 |
| 369 Keyed content | Derivation/commitment/ordered-check/split with quantified derivation laws | 0369 |
| 161 BSV-21 | Validate-layer DAG + 128-bit conservation; quantified surroundings (core bound closed-pinned) | 0161 |

## Weakest / not implemented (don't cite these as conformance)

| BRC | One-line reason |
|---|---|
| 79 Token exchange | Invented records/signatures; sighash flow, registration, broadcast absent |
| 82 Multicast arch. | MLDv2/mBGP/payment absent by design; successor codecs mislabeled under 82 |
| 83 Teranode processing | Five-Boolean stub; no graph/fee/root computation exists |
| 106–115 tokens core | 107 commitment MUST absent; 115 derivation/sighash/flow absent (106 ASM is the exception — strong) |
| 117 Hash-to-mint | Shape + invented attestation over wrong preimage; PoW/halving absent |
| 120 x402 | Designation boundary only; spec forbids reduced-profile compliance claims |
| 197 Revenue listings | Generic delta arithmetic vs invented cap; covenant absent |
| 207 1Color wallet module | No module exists; only surrounding boundaries (162/176/175/214) |
| 225 TKQR1 | Parser defects break round-trip (leading-zero); collector unexercised |
| 254 Market offers | Invented record shared with 79; 0xC3/token mechanism absent |

## Recurring patterns (the gist of 250 reviews)

1. **Boundary, not protocol.** Most modules are fail-closed record
   validators / pure decision functions over caller-supplied state, with
   network/storage/clock/UI/entropy/broadcast correctly typed as
   `Unavailable` ports. Sound — but a verdict proves the slice, not the system.
2. **Two-strength splits.** Framing decision vs stricter verifier in the
   same module (88, 124, 128, 142–144, 149, 131–135): acceptance at the
   framing tier does not bind hashes/keys/amounts. Always name the tier.
3. **Invented substitutes.** Where the spec under-pins a mechanism, Bend
   sometimes invents records/digests/constants (79 offer digest, 117
   attestation, 121 raw-time suffix, 166 receipt sig, 197 target cap,
   209 `notEk`/1665 bound, 226 bps). These are defects when they contradict
   pinned text; label them local policy or fix them — never cite as interop.
4. **Public-reachability splits.** Registry/decision layers allow what
   public name/engine layers reject (98, 99, 116, 123, 165): supported
   `p `-schemes cannot complete publicly. Fail-closed, but the allow path is dead.
5. **Unwired pure cores.** Correct classifiers/verifiers exist but no
   execution path calls them (114 filter, 148 Domains suffix, 153 injection,
   160 first-envelope, 247 sig verify, 235 sig verifier). Composition is the gap.
6. **Capability-evidence defects are documentation, not code.** Recurring:
   under-citation of strongest lanes (94, 97, 105, 165, 166, 204, 228, 232),
   cross-BRC law/fixture misfiles (124←128/149 laws, 143←148, 144←148/149,
   158↔233 swap, 208→249 lane, 250's 249/154 items), stale `quantified:false`
   (131, 135, 221), stale headers (184, 191, 212, 143/144, 215).
7. **Order/timing bugs hide in composition.** Pre-marking before internalize
   (155), raw-vs-base64 suffix (121), whole-input caps (205), blind prefix
   strips accepting malformed targets as zero (112). Pure predicates can be
   locally correct and systemically wrong.
8. **Same-name traps.** `envelope_check` (bsv21 validity ≠ inscription),
   `parse_subtree_frame` (132 fragments ≠ 143 block_frames),
   `parse_block_frame` (131 envelope ≠ 144 bare), `remittance`
   (228 private_remittance ≠ 150 provenance), `templates.bend` (215 lives in
   covenants.bend), `resolution.bend` (26/35/167 ≠ 169), `wallet_discovery`
   (185/325 ≠ 155). Always check the module, not the name.
9. **Spec underspecification is real.** Many BRCs pin no vectors/encodings
   (107, 117, 122, 162, 250). Bend's refusal to invent (107/122) is often
   correct; the gap is then spec-side, recorded as GAP/AMBIGUITY — don't
   "fix" by inventing silently.

## Per-range gist

| Range | Gist |
|---|---|
| Foundations (1–19, 42–44) | Strongest tier: crypto/script/SPV cores conform boundedly; transport/JSON hosts absent (5, 6, 7 substrates are the weak end). |
| Wallet/crypto/payments (21–48, 52–59) | Record-shape boundaries dominate; certs (52/53) real; DPP/paymail shapes only; opinions 49/51/57/59 no-claim. |
| Overlays/BEEF/labels (50, 58–78) | 62/67/74 strong; 63 not implemented, 65 exec-limit bug, 66 validation-only, 69/72 linkage real with trust caveats. |
| Tokens/overlays (79–95) | Weak-to-mixed: 79/82/83 not implemented; 84/87/88/94/95 genuine slices; 81 shape-only (195 funding credited later batch). |
| Wallet interface (96–115) | 95-style strength ends; 100 bounded-not-conforming (no JSON/ABI/permissions wiring); 107/108 partial, 115 GAP, 110 no-claim. |
| Extensions (116–135) | P-family boundaries (98/99 partial, 111 parser-only, 112 strongest, 114 classifier-only); multicast codecs bounded with citation defects (124–135). |
| Deferred + crypto (136–155) | 136 pure core strong; 138/140/141/154 cores absent-or-unbound; 145 core real; 147/150 shapes only. |
| Ordinals/tokens (156–175) | 159 forward-only (no backward origin), 160 syntax-only, 161 strongest token tier, 164 MUST unimplemented, 165 unreachable, 166 invented sig; 168/170–174 fences. |
| Identity/overlays (176–195) | 176/190/195 strong; 178–181 fences; 182 derivation real; 186/187/191 essays; 192–194 pure cores pass-bounded. |
| Markets/BNT (196–215) | 196/199 strong slices; 197/226/254 invented records; 209 wrong constants; 215 partial-strong covenants. |
| Transport/identity tail (216–235) | 216/220/221/228 partials with real cores; 225 parser broken; 227 credible slice; 231/232 shapes only; 233 strong-but-misfiled; 234 no-claim; 235 strongest supplied-record contract. |
| Sparse tail (237–370) | 237 reader-only, 246 shape-only, 247 tape-shape, 248 bounds-only, 249 validators, 250 manifest-only, 251–255 BNT partials (253 strongest), 256 record slice, 257 lookup-only, 300/325/326 bounded UI slices, 369 real crypto, 370 shape-only. |

## If you're fixing things (suggested order, separate tasks)

1. **Cheap citation fixes:** swap 158↔233 bindings; rebind 208→249 release lane;
   cite verified suites under 94/97/105/165/166/204/211/221/228/232/235;
   fix stale `quantified` flags (131, 135, 221) and stale headers (191, 212, 143/144, 215).
2. **Correctness bugs:** 225 leading-zero parser + uppercase tags; 205 whole-input
   30B caps; 121 base64(time) suffix; 209 16MiB bound + `params:null`; 155 pre-marking;
   112 malformed-target acceptance; 164 case-insensitive matching.
3. **Composition wiring:** 114 filter into listActions; 148 Domains location;
   153 injection; 160/150 first-envelope; 235 sig-verify composition; 204 B→A binding.
4. **Major implementations (only if required):** 207 wallet module, 197 covenant,
   254 mechanism, 140/206 crypto cores, 122 ARIA, 185 mobile Noise.

## How to cite a verdict from this series

Quote: BRC number + tier + scope sentence from the doc's §6, e.g.
"BRC-195 PASS-bounded for `verify_paid_lookup_funding` (29 lanes + 2 quantified
gate laws); stores/policy/ledger host-side (0195 doc §6)". Never cite:
capability clause titles alone, closed-law names as general proof, framing-tier
acceptance as verified-tier proof, or sibling-BRC lanes as this BRC's evidence.

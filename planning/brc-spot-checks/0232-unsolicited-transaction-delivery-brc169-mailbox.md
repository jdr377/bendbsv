# BRC-232: Unsolicited Transaction Delivery to a BRC-169 Mailbox — Spot Check

- **BRC text:** `ReferenceRepos/BRCs/peer-to-peer/0232.md` (566 lines)
  (pinned SHA-256 in `planning/brc-coverage.json`:
  `b3e8bf0ba899b445be4d085345a6d9dd2051dde588d2e8d1a8a151ff01be5ac3`)
- **Normative dependencies read:** BRC-169 framing (outer envelope),
  BRC-207/209/162 receipts, BRC-177 lifecycle, BRC-95/62 BEEF bodies.
- **Bend modules reviewed:** `pkgs/protocols/relay.bend`
  (`brc232_mime_decision :1128`, `verify_brc232_delivery_evidence :1893`
  — verified, read `:1831-1895`). **Not** identity_discovery (169 only).
- **Review date / mode:** 2026-12-09; inspection only (direct after stall). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**narrow framing+evidence verifier real; mailbox delivery application — bulk of spec — adapter/dependency**).

## 1. What the BRC requires

Conforming Application MUST default auto-accept, authenticated bounded
framing, whole-tx preflight, durable recovery, wallet adapter (21–25);
exact deps 207/162/209/177+attested (27–36). Framing sender MUST encrypt
plaintext MIME under BRC-169 with contentHash exact bytes; recipient MUST
verify sig, decrypt, check hash pre-act; relays MUST NOT transcode signed
envelope; no-contentHash not actionable (49–55). MIME CT
`application/vnd.metanet.transaction+cbor` + CTE binary; CRLF exactly one
blank line; names/media case-insensitive exactly-one each no params;
reject dup/folded/malformed/multipart/unsupported; other headers advisory
(59–70). Bounds headers ≤8KiB entity ≤32MiB pre-alloc smaller documented
explicit fail; exactly one canonical DAG-CBOR map reject trailing/dup-keys/
indefinite/nonminimal/tags/unsupported scalars strict UTF-8 (72–78). Body
exactly version1, txid display32, beef BRC-62 V1/V2 complete subject,
outputs nonempty strictly-increasing uint32 exist-once exact bytes computed
TXID matching BEEF no byte-guess, lifecycles 177 objects incl never,
memo ≤2000B profileData (82–100); profiles separate preserve for Atomic
internalize don't strip via 176/175 (97–100). Txid-only only authenticated
local/provider resolved verified or fail/persist unvalidated (102–106).
Receipts ordinary exact map 66-lowerhex sender conversion no decode/re-encode
prefix/suffix (110–123); module basket 207 JSON CI unchanged exact
{version,assetId,derivationPrefix/Suffix,senderIdentityKey}+profileData
strict parse dup-reject, wire `p color <assetTag>[ authority]` assetTag
txid+v+index JSON underscore, ISSUE preserves tuple derives final, wrong
basket reject no rewrite (125–170); limits 1000B ordinary 16MiB authenticated
209/attested exceptions aggregate count repeated bytes MUST NOT split evade
(165–170). Sender protected graphs 177 lifecycle exact objects verification
reconstruct canonical JSON not CBOR sig, derived key + root/anchor + coverage
+ recipient acceptance, dup add nothing conflicts fail, missing for known
roots fails, undisclosed unknown ≠ never, deadlines per-unit no reset/extended,
no publish at/after deadline, never permanent (180–243). Receiving preflight
whole-tx + every asset consequence (sources/scripts/proofs/unlockings/finality/
control), deploy authenticate per encoding binary req binding, conflicts/
expiry pre-publish, whole-effect authority, pending retention no silent rewrite
(249–279); auto-accept default valid+permitted no waiver limits, receiver-choice
optional sender cannot select manual-only nonconformant pending≠pause deadlines
(281–287); three evidence paths baseline (admission pre-receipt tm/ls_color) /
209 restricted spendable:false / attested complete graph policies (291–307);
processing/internalize/deferred settlement (317–353); partial outcomes durable
keys transport-ack-after-durable-hold status reply (357–407); routing box
transaction-delivery verified-identity scoped outer toll distinct (411–444).

## 2. Bend implementation map

Header: MIME boundary, DAG-CBOR NOT parsed host duty (`relay.bend:55-62,70-84`).

| Requirement | Bend disposition | Notes |
|---|---|---|
| MIME framing | `brc232_mime_decision :1128` (verified): case-fold names/media (`:902-912`), exact CT no-params/CE binary (`:881-925`), dup/fold reject, hdr≤8192 exactly-one (`:941-942`), entity≤32MiB saturating count (`:947-963`) | Exact-shape |
| Content-hash + BEEF subject | `verify_brc232_delivery_evidence :1893` (verified read): MIME accepted → SHA256(mime)==expected32 (`:1872-1891`) → V1 checked/V2 checked parse → raw-record display-txid search (txid-only skipped `:1835-1870`) → gate (`:1893-1895`) | Real verifier; hash/beef are **separate host-supplied args** — CBOR never parsed to extract them |
| 169 sig verify/decrypt/hash extraction | Absent (adapter; header no sig verification in module `:71-72`) | Outer envelope host-side |
| DAG-CBOR body grammar (exact members, dup/indefinite/nonminimal/tags, outputs ordering, receipts maps) | **Absent:** body counted not decoded (`:1093-1096` per research); 32MiB bound implemented not fixture-exercised (ledger `:82`) | Core parsing missing |
| 177 lifecycle/protected graphs, preflight/auto-accept, 207/209/attested paths, internalize mapping, durable retention, routing/toll | Absent DEPENDENCY/ADAPTER (ledger `:80-87`); delivery port Unavailable (`mailbox_delivery_availability` per research) | Application absent |
| Subject BEEF identity beyond txid presence | Verifier checks txid found in full records only — no outputs-exist/index/receipts/lifecycle checks | Partial (§94–100 unmet in verifier) |

## 3. Correctness argument

Framing arithmetic exact (CRLF block, counts, bounds saturating) and
evidence chain sound for supplied parts: hash equality over exact MIME
bytes, checked BEEF parse either version, subject raw-record txid match
in display order (reverse internal). Composition gap is structural:
expected hash + beef arrive as separate arguments, so a host could bind
hash of one entity to BEEF of another — Bend cannot prove they came
from the same CBOR body it refuses to parse.

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed MIME/evidence decisions + closed errors | No CBOR/body/lifecycle types |
| Vectors | 12 MIME lanes (ok/no-colon/missing-CTE/wrong-CT/dup/folded/LF-only/CTE-text/params/case-accept/no-blank/missing-CT) + verified suite MIME+Node hash+BEEF V2 display-txid valid/bad-hash/wrong-txid controls — **verified suite uncited, validated:false stale** | Recorded, not re-run here |
| General proof | No direct 232 law (closest closed mime-tag law + identity-key nonbyte quantified adjacent) | Zero direct proof tier |
| Kernel | No gate re-run in this review | Inspection-level verdict only |

Repo cross-check: clause `232/cl-232-mime` ("required MIME headers and
structural rejections", `delivered-bounded`; assumption retrieval/delivery
adapters) accurate narrowly. Bind verified_relay lanes; fix validated flag.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Application absent** (main bound, §2): 169 envelope crypto, DAG-CBOR decode + full body/receipt grammar, 177 graphs/lifecycle, preflight/auto-accept, 207/209/attested paths, overlay admission, internalize mapping, retry/durable keys, status replies, routing/toll.
2. Composition gap (§3): hash/beef binding is caller-asserted separation.
3. Host: mailbox store/forward, wallet, chain/SPV, clocks/deadlines.

## 6. Verdict

**Narrow framing-plus-evidence verifier: MIME rules, content-hash binding,
BEEF subject-TXID matching genuinely implemented and oracle-fixtured;
mailbox delivery application (bulk of 566-line spec) explicitly
adapter/dependency.** `fully_conformant:false` correct; validated:false
understates verified suite.

## 7. Suggested follow-ups (separate tasks, not done here)

- Parse DAG-CBOR body in adapter and feed extracted hash/beef (close composition gap) with outputs/receipt lanes.
- Bind verified_relay suite under clause 232; add direct laws.

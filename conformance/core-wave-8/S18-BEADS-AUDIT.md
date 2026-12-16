# Sweep 8 · S18 · Beads audit — wave-6/7/8 beads (read-only)

Date: 2026-12-16. Method: `bd show <id>` (bd 1.2.2) for each assigned bead,
`bd list --status open` skim (68 open issues; note in-progress beads do not
appear in that listing), and mapping against the coordinator-verified Sweep 8
evidence summary. No bead was modified, no Bend/proof/conformance/heavy job was
run, nothing was committed. Local `conformance/core-wave-8/*/NOTES.md` files
(S02–S03, S06, S09, S10, S13, S14, S16) were read only to sharpen citations;
where a NOTES file is older than the coordinator summary (S16 in particular),
the coordinator summary governs.

## Decision summary

**No bead closes.** Every assigned bead still has at least one obligation that
the Sweep 8 evidence summary does not satisfy. Recommendations below use
APPEND-remaining = coordinator appends the remaining-obligations note and
keeps the current status (in-progress stays in-progress, open stays open);
KEEP = leave status untouched (a progress note may still be appended).

| Bead | Status (per `bd show`) | Sweep 8 progress credited | Recommendation | Broader than sweep evidence? |
|---|---|---|---|---|
| bsv-av1e.33 | IN_PROGRESS P2 | S14 | APPEND-remaining | Yes — E05 laws, JSON folds, consumer BUMP op |
| bsv-av1e.34 | IN_PROGRESS P2 | S15 | APPEND-remaining | Yes — quantified roundtrip laws, count-fits caps, dead arm |
| bsv-av1e.35 | IN_PROGRESS P2 | S06, S07/S08, S09 | APPEND-remaining (narrowed) | Yes — prune/deepScan/recover consumer ops, host-store contract |
| bsv-av1e.37 | OPEN P2 | S10 audit, S11/S12, S13 | APPEND-remaining, keep OPEN | Yes — native-c endpoint, threshold GAP rows |
| bsv-h1wa.10 | IN_PROGRESS P2 | S02/S03 track H | APPEND-remaining | Yes — docs classification, host-clock chain, consumer op |
| bsv-j64p.266 | OPEN P0 | S16 (in progress) | APPEND-remaining, keep OPEN | Yes — Argon2id, NFC, sealer/export, Phase 2 |
| bsv-j64p.265 | IN_PROGRESS P0 | none direct | APPEND-remaining | Yes — essentially untouched by Sweep 8 |
| bsv-j64p.268 | IN_PROGRESS P1 | none direct (S17 freshness only) | APPEND-remaining | Yes — parser wiring + PeerPay/DID consumer ops |

---

## 1. bsv-av1e.33 — IN_PROGRESS P2 (task)

**Title:** BRC-74 checked BUMP encoding, JSON parser, and odd-tail/merge
induction proofs. Parent: open epic bsv-av1e.

**Existing notes summary.** Wave 6: claimed for track work from base
6b079ca, baseline wave3 ok. Wave 7 P03: checked encode + full-U64 JSON landed
in Wave 6 (9f94d9f); E checker `--validate` PASS (121 rows). Explicitly OPEN:
E05 quantified odd-tail correctness + merge idempotence induction stuck
(exact goals in `conformance/core-wave-7/P03-P07/NOTES.md`); consumer bridge
has no BUMP op. "Not closed."

**Sweep 8 mapping.** S14 (76dd15e): 12 laws landed and PASS
(`bsv_w6e_bump_` ×8, `bsv_w6e_tree_` ×4) plus E07 fixtures 17/17. Per S14
NOTES §2–3 this lands the tractable gate/tree subset over production code that
already existed (checked `encode_bump`/`encode_shape`, exact `u64_decimal`,
`json_to_bump`, library cap 15). It does **not** discharge the items S14
itself lists as open (§2 table, §5): quantified duplicate/bad-order rejects
(needs cmp reflexivity + `Bool.and` decomposition), quantified
`json_u64_decimal_exact`, general quantified JSON round trip, E05(1)
validate-fold congruence (incl. the missing `hash256` length/byte induction),
E05(2) merge idempotence (U64 cmp reflexivity in the bump namespace,
`list_eq(xs,xs)`, flag case split, sortedness preservation). S14 §1/§2 also
grep-verify the consumer bridge still exposes no BUMP op.

**Recommendation: APPEND-remaining. Do not close.** ⚠ Scope is broader than
sweep evidence (all E05 obligations and the consumer-bridge item remain).

**Remaining obligations (exact text for the note):**

> Wave8 S18 audit: S14 landed 12 laws (bsv_w6e_bump_ x8, bsv_w6e_tree_ x4 PASS, 76dd15e) + E07 fixtures 17/17 — tractable subset only. OPEN: (1) quantified duplicate/bad-order encode rejects; (2) quantified json_u64_decimal_exact; (3) general quantified JSON round trip (parser/emitter inverse + E05(1) congruence); (4) E05(1) width-3/general validate-fold == tree fold (exactly_32/bytes_ok Bool.and congruence + hash256 exactly_32/bytes_ok induction, S14 NOTES §5 verbatim stuck goal); (5) E05(2) merge idempotence (U64.cmp_u64 reflexivity ported to bump namespace, list_eq(xs,xs) induction, 3-way flag split, multi-leaf sortedness preservation); (6) consumer bridge BUMP op absent in adapters/ — implement or record explicit contract-boundary decision. Not closed.

## 2. bsv-av1e.34 — IN_PROGRESS P2 (task)

**Title:** BRC-62/95/96 CLI graph V1 dispatch, checked BEEF/Atomic serializers,
and wire roundtrip laws. Parent: open epic bsv-av1e.

**Existing notes summary.** Wave 6: claimed from base 6b079ca, baseline ok.
Wave 7 P07: V1 CLI dispatch + checked V2/Atomic serializers landed
(3df4648/992b1ce). OPEN: quantified V1/V2 wire roundtrip laws
(`txidonly_roundtrip_iff` helper missing); V1 serialize still returns raw
unchecked bytes (`beef_wire.bend:547` per audit); BEEF-level count-fits caps;
F self-test BLOCKED in WSL (no node). "Not closed." Description also names:
32-byte txid/subject-length and bump-index bounds unguarded, and
`AtomicError.Trailing` as an unreachable dead arm.

**Sweep 8 mapping.** S15 (add00d1): checked `serialize_v1` + 2 laws — this
addresses the Wave-7 "V1 serialize returns raw unchecked bytes" item (subject
to verifying the 2 laws pin the checked gate, not merely samples). No Sweep 8
summary item credits quantified V1/V2 roundtrip laws, count-fits caps, or the
`Trailing` dead arm. S02/S03's PASS is the track **H** (http402) lane, a
different lane from track F; S02 NOTES scopes track F as self-test-only
altered controls, so the former F/node block is not credited as closed by
this sweep summary.

**Recommendation: APPEND-remaining. Do not close.** ⚠ Broader than sweep
evidence.

**Remaining obligations:**

> Wave8 S18 audit: S15 landed checked serialize_v1 + 2 laws (add00d1), addressing the unchecked-V1-serialize item. OPEN: (1) quantified V1/V2 wire roundtrip laws incl. txidonly_roundtrip_iff helper; (2) BEEF-level count-fits caps; (3) AtomicError.Trailing unreachable dead arm — resolve or remove with rationale; (4) confirm every serializer entrypoint (V1/V2/Atomic) guards 32-byte txid/subject length and bump-index bounds with no unchecked path remaining; (5) track F self-test/node rerun evidence (S02/S03 PASS credited track H only, not F). Not closed.

## 3. bsv-av1e.35 — IN_PROGRESS P2 (task)

**Title:** Follow-up: BRC-29 interface100 UTF-8 parity and BRC-155
consumer/library exposure. Parent: open epic bsv-av1e.

**Existing notes summary.** Wave 6: claimed from base 6b079ca, baseline ok.
Wave 7 P06: BRC-29 literal UTF-8 half production-reachable; BRC-155 pure
transitions complete, library cap 1010 landed (e63ea8d). OPEN: wallet_bridge
`OP_WALLET_RECEIVE_*` consumer ops + host save-then-adopt sequencing not
landed; synthetic receive-to-spend corpus through production JS/C not run.
"Not closed." Description has two halves: (1) relax interface100
derivationPrefix/Suffix from base64-only to arbitrary UTF-8 matching pinned
BRC-29; (2) decide/implement exposure of receive_discovery **including
nextAddress, prune, deepScan, recover transitions** through `library.bend`
and `wallet_bridge.bend` for both JS and C.

**Sweep 8 mapping.** Half (2) core is now landed: S06 (abfb212) library
`receive_discovery_*` flat wrappers + trace 13/13 pass (altered controls fail
exactly); S07/S08 (1961c9e) `OP_WALLET_RECEIVE_*` 57–60 (discover/adopt/
allocate/unsee) in C/JS/worker with disposable-store traces JS=C; S09
(60acc1a) receive→spend public example executed RESULT ok against the fresh
build (mutant-balance fails), using public surface only and documenting the
one-atomic-write host contract. S06 §2/§5 also traces half (1): `wallet_payment_ok`
treats derivation text as UTF-8, never base64-decoded, with non-base64 and
unicode positives and wrong-sender negatives, production-reachable via OP 40.
**Not credited by the summary:** consumer coverage of prune/deepScan/recover
(opcodes 57–60 do not include them; S06 §8 reserved 61/62 for decide/finish),
an explicit derivationSuffix-only arbitrary-UTF-8 distinguishing case, and
the host duties S09 §"Remaining gaps" labels (single-writer/CAS/fsync
transactional store, concurrency/multi-device, snapshot/gap-scan ports
`Unavailable`, host-persisted entry metadata, `unsee` not debiting credit).
This is the closest bead to closure, but strictly the named
prune/deepScan/recover transitions and the accepted-host-contract record are
still outstanding.

**Recommendation: APPEND-remaining (narrowed). Do not close yet.** ⚠ Broader
than sweep evidence in the respects above; if the coordinator accepts the
host-contract boundaries and scopes prune/deepScan/recover to library-only
by explicit decision recorded on the bead, this becomes closable next sweep.

**Remaining obligations:**

> Wave8 S18 audit: S06 library receive_discovery_* wrappers trace 13/13 (abfb212), S07/S08 OP_WALLET_RECEIVE_* 57-60 C/JS/worker JS=C disposable-store traces (1961c9e), S09 receive->spend public example RESULT ok (60acc1a). OPEN (narrowed): (1) prune/deepScan/recover transitions (+ decide/finish DiscoverySource lane) have no consumer ops 57-60 — expose or record explicit library-only/host contract-boundary decision on this bead; (2) confirm derivationPrefix AND derivationSuffix arbitrary-UTF-8 parity through interface100 production path with distinguishing fixtures (suffix case not enumerated in sweep summary); (3) record accepted host duties: one-write/CAS+fsync store, single-writer serialization, entry metadata persistence, snapshot/gap-scan host ports, unsee-does-not-debit (host proof-monitor). Not closed.

## 4. bsv-av1e.37 — OPEN P2 (feature)

**Title:** Expose BRC-140 threshold shares and BRC-157 share/native recovery
on consumer ABI and native wallet. Parent: open epic bsv-av1e. Acceptance:
C and JS expose split_shares/reconstruct_shares/recover_mnemonic with full
parity on worked examples + negative controls; native C restores BRC-157
m/0′/0′ alongside BRC-75.

**Existing notes summary.** Wave 7 P13: recovery.bend verified, recovery lane
52 PASS; library cap 38 landed (e63ea8d). OPEN: C/JS consumer ops absent (only
OP_HD import_mnemonic), native-c `wallet_endpoint.c` still BRC-75 only,
threshold matrix edges (256 cap divergence, surplus strictness) unpinned.
"Not closed." No Wave-6 claim note.

**Sweep 8 mapping.** Part (1) is substantially landed: S10 (caef052) audit
designed OP_HD subops 7–11 (§4 of S10 NOTES: 7 split, 8 reconstruct,
9 recover_entropy, 10 recover_mnemonic, 11 shares→seed) and S11/S12
(5e0e771) landed them in Bend+C/JS with pinned-vector tests PASS; S13
(f37918e) offline split→discard→reconstruct→recover→derive demo runs JS and
C byte-identical to an independent (non-Bend) BIP32 m/0′/0′ expectation.
Part (2) is **not** landed: S13 explicitly separates sibling native
UI/persistence as "not claimed here" — `adapters/consumer` OP_HD is not
`native-c/wallet_endpoint.c`. S10 §3 also lists many GAP boundary rows not
shown as covered by the pinned-vector pass (B4 minimum tape, B5 m=256 cap,
B7 threshold-text edges, B11 surplus strictness vs pin, B12 precedence,
B13 helper retries, B14 field edges, B19 cross-split quorum, B20 split
negatives remainder, B25 widths 24/28/0/33, B26 fallback ladder remainder,
B27 15/18/21-word end-to-end, B30 recover_mnemonic direct negatives), and
§1.3 notes the proposed library split/mnemonic signature-pin examples did
not land (cap-38 alias exposure itself did).

**Recommendation: APPEND-remaining, keep OPEN.** ⚠ Broader than sweep
evidence (native endpoint + GAP matrix). Note: BRC-38/39 export under this
bead stays with bsv-c8yt.4.5 / bsv-j64p.266 per its own description.

**Remaining obligations:**

> Wave8 S18 audit: S10 audit (caef052) designed OP_HD 7-11; S11/S12 landed OP_HD 7-11 Bend+C/JS pinned-vector PASS (5e0e771: split/reconstruct/recover_entropy/recover_mnemonic/shares->seed); S13 offline demo JS=C equals independent BIP32 m/0'/0' (f37918e). OPEN: (1) native-c/wallet_endpoint.c BRC-157 m/0'/0' + BRC-140 threshold recovery alongside BRC-75 (consumer OP_HD does not satisfy this; S13 sibling native explicitly not claimed); (2) S10 §3 GAP rows: B4/B5/B7/B11 surplus strictness/B12/B13/B14/B19/B20/B25/B26/B27/B30 incl. 256-cap divergence pinning, surplus-strictness disposition (pin-as-stricter or fix), 15/18/21-word end-to-end, recover_mnemonic direct negatives — full parity + negative controls per acceptance; (3) optional library example_recovery_split/mnemonic signature pins. Not closed.

## 5. bsv-h1wa.10 — IN_PROGRESS P2 (bug)

**Title:** Replace mismatched BRC-121 and BRC-166 payment verification rules.
Parent: open epic bsv-h1wa. Spec ref BRC-121.

**Existing notes summary.** Wave 6: claimed from base 6b079ca, baseline ok.
Wave 7 P07: base64(time) + base BRC-166 fixes landed Wave 6 (3383c5a). OPEN:
H proposed-docs corrections unapplied (`requirements/http402.md`
classification, capability-evidence cl-120/cl-121 stale); freshness/replay
chain host-clock dependent; no production consumer op. "Not closed."
Acceptance requires independent BRC-121 fixtures (raw-vs-base64 time, wrong
sender/server, stale time, merge/replay), BRC-166 base-payload acceptance
without detached signature with wrong-destination/underpay/invalid-settlement
rejects and permitted overpay retained, and preflight/verification/settled
distinction in the ledger.

**Sweep 8 mapping.** S02/S03 (3675e62) fixed track H — which is the http402
lane (`http402_wave6_runner.bend`, fixtures W6-H01..H06) — to prepare the
artifact once and run Linux Node per fixture file with per-fixture receipts
and an altered control; coordinator credits track H lane PASS on a clean
tree. Per S02 NOTES this evidence is scoped: "node driver over Bend artifact
only", explicitly **no consumer parity** in A–H as invoked. S04/S05 refreshed
163 stale capability bindings with validator PASS, but the summary does not
name cl-120/cl-121, so the docs-classification subitem cannot be credited
without a specific check. Nothing in the summary lands a production consumer
op or resolves the host-clock freshness/replay chain, custody/chain-evidence
transport, or the header-identity↔verification-key binding and
request/settlement binding named in the description.

**Recommendation: APPEND-remaining. Do not close.** ⚠ Broader than sweep
evidence. Overlaps bsv-j64p.267 subreqs BRC-0121-R011 / BRC-0166-R013 (see
report-only list) — coordinate so neither is closed on the other's evidence.

**Remaining obligations:**

> Wave8 S18 audit: S02/S03 track H (http402 W6-H01..H06) now genuinely Node-executed per-fixture with receipts, lane PASS clean tree (3675e62) — execution-tier fixture evidence only, no consumer parity (S02 NOTES scope). OPEN: (1) requirements/http402.md + capability-evidence cl-120/cl-121 corrections specifically (BRC-120 opaque designation = local shape only, no x402 v1.0 role; verify named rows, S04/S05 refresh not itemised for these); (2) freshness/replay chain + time/custody/internalization/chain-evidence/exact request-settlement binding through host interfaces (host-clock dependent, Wave7); (3) production consumer op; (4) per-case acceptance mapping: raw-vs-base64 time, wrong sender/server key binding, stale, merge/replay, BRC-166 base accept without detached sig, wrong-destination/underpay/invalid-settlement rejects, overpay retained, preflight/verification/settled ledger distinction. Not closed.

## 6. bsv-j64p.266 — OPEN P0 (task)

**Title:** Complete BRC-38/39 user wallet data format (JCS codec, Argon2id,
NFC, export). Parent: open epic bsv-j64p. Acceptance: pinned BRC-39 vectors
open end-to-end through a production surface incl. NFC/NFD password forms;
negative controls for synthetic DAG/tamper.

**Existing notes summary.** Wave 7 P09–P12: audits done; Python JCS + BRC-38
integrity oracles executed PASS. OPEN/BLOCKED: no Bend JCS document codec or
BRC-38 export serializer; Argon2id port `Unavailable` (no Bend sealer; Node
crypto supplied-key harness); NFC password pre-processing absent in Bend
(oracle only); counting-KDF Bend test not yet implemented.

**Sweep 8 mapping.** S16 is in progress, not complete: Phase 1 = 48 PASS,
`PacketBrc38` dialect landed, Phase 2 validator module being compiled now
(coordinator summary; S16 NOTES §§4/6/7 define the Phase-2 surface and hard
limits). Even on completion of Phase 2, S16 NOTES §7 lists as remaining:
Argon2id `Unavailable` with no dependency selected and no substitution
allowed, no NFC in Bend (host-port duty), no header serializer/`seal_envelope`
(R018 export serializer/RNG/emission), typed-row/§5.2/§5.3/§6.4/§10 slices
outside the Phase-2 slice, and the counting-KDF seam existing only in the
conformance runner until a production importer mirrors it. The bead's
acceptance (production surface, NFC/NFD forms, end-to-end pinned vectors)
is therefore not met.

**Recommendation: APPEND-remaining, keep OPEN (P0).** ⚠ Broader than sweep
evidence. Overlaps bsv-c8yt.4.5 (report-only below) — keep both tracked
until a de-duplication decision is recorded.

**Remaining obligations:**

> Wave8 S18 audit: S16 Phase1 48 PASS + PacketBrc38 dialect landed, Phase2 validator compiling (in progress). OPEN on completion of Phase2: (1) validate/canonical/validated-canonical BRC-38 document acceptance incl. D-rows and unknown-table freeze decision; (2) typed WalletDocument rows §7, §5.2 base64 grammar, §5.3 JSON-in-string, §5.4 null policy, §6.4 closure, §10 ID-remap decision, >8192-char/>2^53 number policy; (3) Argon2id Bend sealer/port (still Unavailable; no PBKDF2/SHA substitution) + BRC-39 header serializer/seal_envelope/RNG/emission (R018) + header salt/params re-derivation binding; (4) NFC password pre-processing in production Bend surface (R005) with NFC/NFD pinned vectors end-to-end (acceptance); (5) production importer sequencing parse->derive->GCM->BRC-38 validate->commit (counting-KDF seam is runner-only); (6) synthetic DAG/tamper negative controls (acceptance). Not closed.

## 7. bsv-j64p.265 — IN_PROGRESS P0 (task)

**Title:** Harden wallet approval/derivation boundaries (fail-open default,
fee field, coin namespaces). Parent: open epic bsv-j64p. Acceptance: each
named requirement re-verified SATISFIED/PARTIAL with distinguishing negative
controls through public paths; no fail-open defaults.

**Existing notes summary.** Wave 6: claimed from base 6b079ca, baseline ok.
Wave 7 P07 audit: nonce/method binding + sign-time gate landed Wave 6
(3df4648); freeze trace PASS. OPEN subreqs carried: `destcaps_present_min_allowed`
law absent (production `present_dest_caps` exists); no deployed autonomous
caller (offline caller only, by design); single-use event consumption
remains host duty. "Not closed." Description subreqs: BRC-0116-R038 JS
defaults approval to authorized; BRC-0181-R019 no fee field so `max_fee`
unenforceable; BRC-0213-R018/R055 + BRC-0214-R014/R018 coin namespaces not
refused by the Bend engine; cross-ref bsv-av1e.43 (BRC-69/72).

**Sweep 8 mapping.** **None.** No S01–S17 summary item addresses the fail-open
JS default, the fee field, coin-namespace refusal, the destcaps law, or
single-use consumption. S04/S05 capability-binding refresh is evidence
hygiene, not behaviour change; S09's example spend (fee 500 inside a
receive→spend trace) does not make `max_fee` enforceable in
PolicyRecord/SpendRequest and must not be credited here; S17 sibling-test
PASS is generic freshness. This bead is effectively untouched by Sweep 8
evidence.

**Recommendation: APPEND-remaining. Do not close.** ⚠ Broader than sweep
evidence — in fact almost entirely unevidenced this sweep.

**Remaining obligations:**

> Wave8 S18 audit: no Sweep 8 evidence mapped to this bead (S04/S05 binding refresh and S09 example spend do not address these subreqs). OPEN: (1) BRC-0116-R038 JS WalletRuntime fail-open approval default -> fail-closed with distinguishing negative control through public path; (2) BRC-0181-R019 fee field on PolicyRecord/SpendRequest so max_fee is enforceable, with negative control; (3) BRC-0213-R018/R055 + BRC-0214-R014/R018 coin-protocol namespaces ([2,'coin']/wltc reserve/' coin payment') refused by Bend engine with negative controls; (4) destcaps_present_min_allowed law or recorded fixture disposition for present_dest_caps; (5) autonomous-caller decision recorded (offline-only by design) or deployed caller; (6) single-use event consumption enforced in production or recorded as accepted host-contract boundary; (7) each named requirement re-verified SATISFIED/PARTIAL per acceptance (cross-ref bsv-av1e.43 for BRC-69/72). Not closed.

## 8. bsv-j64p.268 — IN_PROGRESS P1 (task)

**Title:** Wire compressed-key/on-curve and identifier validation into
reachable parsers. Parent: open epic bsv-j64p.

**Existing notes summary.** Wave 6: claimed from base 6b079ca, baseline ok.
Wave 7 P01/P02: 4 expensive closed laws moved to fixtures with executed
parity (28/28, 86/86, grant field-exact 20/20 + altered control); 7
`bsv_w6b` laws landed (proof_groups PASS g70). OPEN: BRC-0232 MIME accounting
evidence; library exposure cap 1011 but consumer ops for PeerPay/DID parsers
absent; remaining BRC-125/202/370 full-curve laws fixture-routed only. "Not
closed." Description names 7 subreqs (BRC-0125-R007 PeerPay prefix-only,
BRC-0202-R007 DID alphabet-only, BRC-0370-R014 grant keys prefix-only,
BRC-0167-R003 CHIRP alphabet/length-only, BRC-0117-R004 dest nonempty vs
20-byte, BRC-0232-R007 MIME hlen never incremented, BRC-0056-R009 HMAC fixed
32-byte vs minimal-length) and asks to wire `Common.sec_compressed_ok` (or
curve checks) into each path with negative fixtures (02‖ff…, x≥p,
undecodable ids).

**Sweep 8 mapping.** **None direct.** S17 (fresh build + sibling stale-core
resolved, sibling tests PASS) is build-freshness evidence, not parser
wiring; S04/S05 binding refresh does not wire validators. Corroborating
negative evidence: S09 NOTES "Remaining gaps" explicitly lists "PeerPay/DID
consumer ops … none claimed here".

**Recommendation: APPEND-remaining. Do not close.** ⚠ Broader than sweep
evidence.

**Remaining obligations:**

> Wave8 S18 audit: no Sweep 8 evidence mapped to parser wiring (S17 sibling freshness PASS only; S09 explicitly does not claim PeerPay/DID consumer ops). OPEN per-subreq matrix: BRC-0125-R007 PeerPay, BRC-0202-R007 DID, BRC-0370-R014 grant keys, BRC-0167-R003 CHIRP, BRC-0117-R004 (20-byte dest), BRC-0232-R007 MIME hlen accounting, BRC-0056-R009 HMAC minimal-length — each either wired to sec_compressed_ok/curve checks in the reachable parser with negative fixtures (02||ff.., x>=p, undecodable ids) or given a recorded move-to-fixture disposition; plus PeerPay/DID consumer ops (library cap 1011 exists, consumer absent) and full-curve law upgrade-or-accept disposition for BRC-125/202/370. Not closed.

---

## Report-only: other open beads from the `bd list --status open` skim

No action recommended (no `bd note`/`bd close` in §9 for these). The skim
found no other OPEN bead whose title mentions BRC-74, BRC-95/62, BRC-155,
BRC-140/157, http402, or BRC-38/39, beyond the two below and the assigned
bsv-j64p.266 / bsv-av1e.37.

- **bsv-j64p.267** (OPEN P1) "Fix payment-path correctness defects
  (coin-selection secret, 402 suffix/signature, deploy gates, offsets)".
  Overlaps bsv-h1wa.10 on BRC-0121-R011 (base64(time) suffix) and
  BRC-0166-R013 (detached DER signature), and adds distinct subreqs
  (BRC-0221 wallet secret stability in both production wallets,
  BRC-0162-R004 deploy at vout≠0, BRC-0255-R016 members_issued discarded,
  BRC-0065-R006 negative listActions offsets). Its `bd show` has no notes
  section and was last updated 2026-12-15. No Sweep 8 summary item closes
  any part of it (track H PASS is fixture execution over a runner, scoped
  no-consumer-parity; S15 serialize_v1 is unrelated). **Report only:**
  coordinator should de-duplicate against bsv-h1wa.10 explicitly and not
  close either bead on the other's evidence.
- **bsv-c8yt.4.5** (OPEN P2) "Portable wallet data import and export under
  BRC-38 and BRC-39" (parent bsv-c8yt.4, in progress). Its acceptance
  (quote the pinned clause matrix; import published + Wallet Toolbox
  fixtures; independently readable export; exact semantic roundtrip; C and
  JS gated on the same fixtures incl. wrong-password, tamper, and rejection
  before oversized KDF work) overlaps bsv-j64p.266 but adds C/JS parity and
  pre-KDF-rejection requirements that S16 Phase 1 (48 PASS, Bend-side) does
  not satisfy. bsv-av1e.37's description also points BRC-38/39 tracking
  here. **Report only:** keep as the separate production-import/export
  tracker; consider a link/dependency to bsv-j64p.266 rather than merging
  closures.
- Adjacent numeric-title audits seen in the open list but outside the
  keyword skim: **bsv-j64p.212** (BRC-0232 audit) and **bsv-j64p.257**
  (BRC-0370 audit) underlie two bsv-j64p.268 subreqs and remain open —
  report only, do not close on bsv-j64p.268 evidence either way.
- Parent epics bsv-av1e, bsv-j64p, bsv-h1wa remain OPEN; they close only
  when their children do. No action.

## 9. Exact coordinator commands

Apply decisions with `bd note <id> --stdin` (append-only; preserves status —
in-progress beads stay in-progress, open beads stay open). **Do not run
`bd close` for any of the eight beads on this audit.** Run from the repo
root in PowerShell (bd 1.2.2 on PATH). Each block is self-contained; verify
with the trailing `bd show`.

```powershell
@'
Wave8 S18 audit: S14 landed 12 laws (bsv_w6e_bump_ x8, bsv_w6e_tree_ x4 PASS, 76dd15e) + E07 fixtures 17/17 - tractable subset only. OPEN: (1) quantified duplicate/bad-order encode rejects; (2) quantified json_u64_decimal_exact; (3) general quantified JSON round trip; (4) E05(1) validate-fold == tree fold (exactly_32/bytes_ok congruence + hash256 length induction); (5) E05(2) merge idempotence (U64 cmp reflexivity in bump namespace, list_eq(xs,xs), flag split, sortedness); (6) consumer bridge BUMP op absent - implement or record contract-boundary decision. Not closed. See conformance/core-wave-8/S18-BEADS-AUDIT.md S1.
'@ | bd note bsv-av1e.33 --stdin
bd show bsv-av1e.33
```

```powershell
@'
Wave8 S18 audit: S15 landed checked serialize_v1 + 2 laws (add00d1). OPEN: (1) quantified V1/V2 wire roundtrip laws incl. txidonly_roundtrip_iff; (2) BEEF-level count-fits caps; (3) AtomicError.Trailing dead arm resolved/removed; (4) all serializer entrypoints guard 32-byte txid/subject + bump-index bounds, no unchecked path; (5) track F self-test/node rerun evidence (S02/S03 PASS was track H). Not closed. See conformance/core-wave-8/S18-BEADS-AUDIT.md S2.
'@ | bd note bsv-av1e.34 --stdin
bd show bsv-av1e.34
```

```powershell
@'
Wave8 S18 audit: S06 wrappers trace 13/13 (abfb212), S07/S08 OP_WALLET_RECEIVE_* 57-60 C/JS JS=C (1961c9e), S09 receive->spend example ok (60acc1a). OPEN narrowed: (1) prune/deepScan/recover (+decide/finish) consumer ops or recorded library-only/host boundary decision; (2) derivationPrefix AND derivationSuffix UTF-8 parity fixtures via interface100; (3) accepted host duties recorded (CAS/fsync one-write store, single-writer, entry metadata, snapshot/gap-scan ports, unsee-not-debit). Not closed. See conformance/core-wave-8/S18-BEADS-AUDIT.md S3.
'@ | bd note bsv-av1e.35 --stdin
bd show bsv-av1e.35
```

```powershell
@'
Wave8 S18 audit: S10 audit (caef052); S11/S12 OP_HD 7-11 Bend+C/JS pinned-vector PASS (5e0e771); S13 offline demo JS=C = independent BIP32 m/0'/0' (f37918e). OPEN: (1) native-c/wallet_endpoint.c BRC-157 m/0'/0' + BRC-140 recovery alongside BRC-75; (2) S10 S3 GAP rows B4/B5/B7/B11/B12/B13/B14/B19/B20/B25/B26/B27/B30 (256-cap pinning, surplus-strictness disposition, 15/18/21-word e2e, recover_mnemonic negatives) per acceptance full parity + negative controls. Keep OPEN. See conformance/core-wave-8/S18-BEADS-AUDIT.md S4.
'@ | bd note bsv-av1e.37 --stdin
bd show bsv-av1e.37
```

```powershell
@'
Wave8 S18 audit: S02/S03 track H http402 fixtures genuinely Node-executed per-fixture, lane PASS clean tree (3675e62), scope node-over-Bend-artifact only/no consumer parity. OPEN: (1) requirements/http402.md + cl-120/cl-121 corrections specifically (BRC-120 local-shape-only classification); (2) freshness/replay + time/custody/chain/request-settlement binding via host interfaces; (3) production consumer op; (4) per-case acceptance mapping (raw-vs-base64, wrong sender/server binding, stale, merge/replay; BRC-166 base accept, wrong-dest/underpay/invalid-settlement rejects, overpay retained; preflight/verification/settled ledger). Coordinate with bsv-j64p.267. Not closed. See conformance/core-wave-8/S18-BEADS-AUDIT.md S5.
'@ | bd note bsv-h1wa.10 --stdin
bd show bsv-h1wa.10
```

```powershell
@'
Wave8 S18 audit: S16 Phase1 48 PASS + PacketBrc38 dialect landed, Phase2 validator compiling (in progress). OPEN: Phase2 validate/canonical acceptance + freeze decisions; typed rows S7/S5.2/S5.3/S5.4/S6.4/S10 slices; Argon2id Bend sealer (still Unavailable, no substitution) + header serializer/seal/RNG/emission + salt/params re-derivation binding; NFC in production Bend surface (R005) with NFC/NFD vectors end-to-end; production importer sequencing (counting-KDF seam runner-only); synthetic DAG/tamper negatives. Keep OPEN P0. See conformance/core-wave-8/S18-BEADS-AUDIT.md S6.
'@ | bd note bsv-j64p.266 --stdin
bd show bsv-j64p.266
```

```powershell
@'
Wave8 S18 audit: no Sweep 8 evidence mapped (S09 example fee and S04/S05 binding refresh do not count). OPEN: (1) BRC-0116-R038 fail-open JS approval default -> fail-closed + negative control; (2) BRC-0181-R019 fee field/max_fee enforceable + negative control; (3) BRC-0213/0214 coin namespaces refused by Bend engine + negative controls; (4) destcaps_present_min_allowed law or fixture disposition; (5) autonomous-caller decision (offline-only) recorded or deployed; (6) single-use consumption enforced or accepted host boundary recorded; (7) per-requirement SATISFIED/PARTIAL re-verification (cross-ref bsv-av1e.43). Not closed. See conformance/core-wave-8/S18-BEADS-AUDIT.md S7.
'@ | bd note bsv-j64p.265 --stdin
bd show bsv-j64p.265
```

```powershell
@'
Wave8 S18 audit: no Sweep 8 evidence mapped to parser wiring (S17 freshness only; S09 explicitly does not claim PeerPay/DID consumer ops). OPEN per-subreq: BRC-0125 PeerPay, BRC-0202 DID, BRC-0370 grant, BRC-0167 CHIRP, BRC-0117 20-byte dest, BRC-0232 MIME hlen, BRC-0056 HMAC minimal-length - wire sec_compressed_ok/curve checks with negative fixtures (02||ff.., x>=p, undecodable) or recorded fixture dispositions; PeerPay/DID consumer ops; BRC-125/202/370 full-curve upgrade-or-accept. Not closed. See conformance/core-wave-8/S18-BEADS-AUDIT.md S8.
'@ | bd note bsv-j64p.268 --stdin
bd show bsv-j64p.268
```

Report-only beads (bsv-j64p.267, bsv-c8yt.4.5): no note commanded by this
audit. Optional coordinator de-duplication link, only if desired:

```powershell
bd show bsv-j64p.267
bd show bsv-c8yt.4.5
```

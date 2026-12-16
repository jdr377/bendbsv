# S10 · BRC-140/157 recovery: clause→symbol→caller trace, fixture inventory, boundary matrix, OP_HD 7–11 design

- **Role / scope owned:** this file only (`conformance/core-wave-8/S10/NOTES.md`).
  No other file edited, nothing committed, **no heavy job run** (no bend/proof/
  conformance/agent_job) — static inspection only. All coordinator commands in §6
  are unrun proposals for the coordinator's queue.
- **Context:** `planning/brc-reviews/EMBER-SWEEP-8.md` S10–S13 (lines 66–69);
  Wave-7 audit `conformance/core-wave-7/P13-P14/NOTES.md` §P13.5–6. **Status has
  moved since P13:** the §P13.6a library patch partially landed in Wave 7
  (import + cap 38 + one example). This note rechecks HEAD against that proposal
  instead of repeating it (§1.3).

## 0. Pin verification (recomputed this audit)

SHA-256 computed over the pinned files matches `planning/brc-coverage.json`:

| BRC | Coverage entry | Path | sha256 (verified = coverage) |
|---|---|---|---|
| 140 | `planning/brc-coverage.json:1650-1654` | `ReferenceRepos/BRCs/key-derivation/0140.md` | `bc0140ee806eeeab5052f29c6b7ceaa9e26279d255dbdb685dde140d1831b9f8` ✓ |
| 157 | `planning/brc-coverage.json:1836-1840` | `ReferenceRepos/BRCs/key-derivation/0157.md` | `72a519f7df9428f5ebc68a689478d28435659a90474c5c6be967ce1e13f6715c` ✓ |

Clauses relied on: BRC-140 §§Field–Reconstruction + Parameter constraints
(`0140.md:19-123`); BRC-157 §§Entropy generation/Validation/Root key
derivation/Imported mnemonics/worked example (`0157.md:33-179`). Strengths:
140:7 and 157:86–99 use MUST; 157:126 width-recording is SHOULD.

## 1. Clause → symbol → caller trace

### 1.1 BRC-140 (threshold split / reconstruct)

| Pin clause | Bend symbol (`pkgs/protocols/recovery.bend`) | Behaviour traced |
|---|---|---|
| Field 𝔽p, secret `f(0)=k`, degree n−1 via n defining points (`0140.md:21-50`) | `split_shares(+key,+n,+m,+seed,blocks)` `:933-935` → `split_tag` `:910-916` (point `(0,bytes_to_fe256(key))` + `n−1` pairs), `defining_points` `:897-908`, `random_word` `:687-689` (block mod p) | Defining tape blocks reduced mod p; secret is raw key bytes as field element (scalar range checked separately, below) |
| Coordinate generation: 64B CSPRNG seed as HMAC key; `x=HMAC-SHA512(seed,[i,attempt,r₀..r₃₁]) mod p`; distinct non-zero x; abort after 5 attempts (`0140.md:52-64`) | `draw_x` `:828-840` (`Kdf.hmac_sha512(seed, Con{i,Con{attempt,block}})` `:833`), `reduce_digest` `:691-694` (uses `2^256 ≡ 2^32+977 (mod p)`), `choose_x` fuel `5n` `:860-867,894` → `AttemptsExhausted`, `fresh_x` `:696-701` rejects 0/dup x | 5-attempt cap and per-attempt fresh block consumption match pin; 1-byte index byte `i` is a `U32` here but only ever 0..255 by induction on `m` draws |
| Integrity tag = hex[0:8] of HASH160(compressed pubkey), same on all shares, non-secret checksum not authentication (`0140.md:66-74`) | `key_tag` `:816-817` → `tag_from_public` `:809-814` (first 4B of `Hash.hash160(pub)`, lowercase hex via `Common.hex_encode`); suffix `.threshold.tag` built `:915` | Tag is derived from the *secret key's* pubkey at split and re-derived from the *reconstructed* scalar at recovery (`check_secret` `:1028-1034`) |
| Serialization `x.y.n.tag`, Base58 x/y, decimal n, 8-hex tag; parser MUST reject ≠4 fields and unequal threshold/integrity across the set (`0140.md:76-99`) | `encode_field` `:756-757` (canonical minimal Base58, 0→`"1"`), `threshold_text` `:799-800` (≤3 digits); decode side `decode_backup` `:991-992` (102-char fuel) → `share_check` `:325-328` (Base58 charset `:128-144`, threshold ≥2 no leading zeros `:208-209`, 8-char lower-hex tag `:294-295`) → `decode_field` `:786-787` with re-encode-equality canonicality `:772` | Non-canonical (leading-`1`, `≥p`, leading-zero threshold) encodings rejected before interpolation |
| Reconstruction: `|S| ≥ n`; first n used; no duplicate x among used; interpolate at 0; tag compare, abort on mismatch (`0140.md:101-114`) | `reconstruct_shares(shares)` `:1062-1067` → `reconstruct.start` `:1055-1060` → `reconstruct.go` `:1044-1053` → `include_backup` `:1006-1012` (common n/tag via `s_eq`, distinct non-zero x via `fresh_x`) → first n points in input order (`reconstruct.enough` `:1036-1042`, `List.take` after reverse) → `WrongIntegrity` (`confirm_match` `:1014-1019`) | **Divergence (fail-closed):** Bend checks *all supplied* shares incl. surplus for common threshold/tag and distinct x (`:1006-1012`, comment `:937-938`), pin only requires checks among shares *used*. Stricter; pin it (§3, GAP-B11) or record as accepted local profile |
| Parameters `n≥2, m≥2, n≤m` (`0140.md:116-123`) | `threshold_pair_ok` `:211-212` inside `split_valid` `:918-929` (order: pair→`InvalidThreshold`, bound→`ShareResourceLimit`, key→`InvalidSecret`, seed→`InvalidRandomness`) | Plus **local cap `m≤256`** (`le_nat(m,256n)` `:935`): pin has no maximum; TS reference caps at 255. Boundary 255/256/257 therefore differs from both — documented local profile (`:931-932`), keep visible in cap-38 note |
| Secret must be valid scalar (pin `0140.md:27`: key in `[1,n−1]`, `n<p`) | `block_ok(key)` `:825-826` gates `split_valid` key check via `key_tag`→`Scalar.secret_from_bytes` (`:817`, `:809-812`); `key = 0` or `≥n` → `InvalidSecret` | `p−1 ≥ n` also `InvalidSecret` (traced, fixture GAP §3) |

Tape contract (host duty, stated only in module comment `:658-660,931-932`):
consume `2(n−1)` defining blocks first, then ≥1 fresh block per x-attempt
(up to 5/share). Surplus blocks are ignored (no exact-length check in
`defining_points`/`issue_shares` `:887-908`) — host should still supply
`2(n−1)+5m` blocks so retries cannot starve.

### 1.2 BRC-157 (entropy widths, tag check, mnemonic recovery)

| Pin clause | Bend symbol | Behaviour traced |
|---|---|---|
| Entropy = 32B scalar in `[1,n−1]`, fixed-width BE32; generator MUST redraw `≥n` (`0157.md:33-43`) | `entropy_decision` `:439-440` → lengths accepted exactly `{16,20,24,28,32}` (`entropy_length_accepted` `:401-403`), all-octet, non-zero, scalar-valid on left-padded value (`padded_entropy` `:405-406,422`) | Widths {16,20,24,28,32} accepted, everything else `EntropyLength`; zero→`EntropyZero` even with valid checksum |
| Mnemonic validation: wordlist, count ∈ {12,15,18,21,24}, checksum (`0157.md:49-53`) | `import_mnemonic(+words)` `:496-497`: ≤24-word pre-gate (`mnemonic_fits` `:480-487`) → `Profile.mnemonic_input` (`hd.bend:1288-1290`: count/wordlist/checksum) → `entropy_decision` | Valid-checksum zero entropy (`abandon`×11+`about`) rejected `InvalidEntropy{EntropyZero}` — pin `0157.md:57` explicitly requires this check |
| Entropy key must not sign/derive; root = BIP-39 seed from *sentence* (empty passphrase MUST default) → BIP-32 `m/0'/0'` (`0157.md:86-99`) | Existing consumer path only: `op_hd.recovery` (`bridge.bend:650-653`) gates `Hd.seed_from_mnemonic_nfkd(words,passphrase)` (`pkgs/crypto/hd.bend:534-535`) on `Recovery.import_mnemonic` success | Seed is from words, **never** from entropy bytes directly, never BRC-75 `SHA256(seed)` (`hd.bend:551-552`). Subop 11 (§4) must reuse exactly this composition |
| Shorter imports: pad left to 32B entropy key; on share recovery trim `32−length` zeros and re-encode; SHOULD record length; fallback `max(16, roundUp4(32−L))` (`0157.md:120-130`) | `RecoveryEntropy{entropy, entropy_key}` `:455-456`; `import_mnemonic.entropy` `:466-469` returns both trimmed and padded; `recover_entropy(+tag,+key,+original_width: Maybe<Nat>)` `:576-577` (see below); `fallback_width` `:508-526` traced in P13 §P13.2 to `max(16, roundUpToMultipleOf4(32−L))` for all L | Recorded width wins; fallback is heuristic only (genuine leading zeros ≥4 mis-trim — caveat case GAP §3) |
| Tag check on share recovery: reconstructed entropy must match shares' tag (`0157.md:82`, via 140:113) | `recover_entropy` chain: key exactly 32B (`Validated.exactly_32`, `:567-572`) → `entropy_decision(key)` scalar gate precedes tag compare (`recover_entropy.checked` `:558-565`) → tag 8-lower-hex (`share_integrity_ok`) → `hex_decode` → pubkey HASH160 first-4B equality (`:543-549`) → `IntegrityMismatch` (`:535-538`) → width restore (`entropy_length_accepted(width) && zero_prefix(32−width)` else `InvalidEntropyWidth`, `:540-541`) | Precedence pinned by fixtures: scalar-range beats tag (`entropy-rejects-*` vs `shares-rejects-tampered-*`, §3) |
| `recover_mnemonic` re-encodes trimmed bytes (`0157.md:127-128`) | `recover_mnemonic(+tag,+key,+original_width)` `:593-594` → `Hd.mnemonic_from_entropy(bytes)` (`crypto/hd.bend:604-605`) on the **trimmed** `entropy` field (`:590-591`), not `entropy_key` | The pinned shorter-import rule; using padded bytes would emit the 24-word red-flag sentence (`0157.md:164-172`) |

### 1.3 Exposure today (what landed since P13, what is still missing)

- **`library.bend` (landed):** `import ./pkgs/protocols/recovery.bend as Recovery`
  at `library.bend:85`; **capability 38** at `:187`:
  `Capability{38, 140, "Threshold shares and mnemonic recovery (BRC-140/157)", Scope{1,1,2,0}, True{}, "Recovery; Fp Shamir split/reconstruct with HMAC coordinates and integrity tag, plus BRC-157 entropy/mnemonic recovery over the pinned profile; proof is executed fixtures, tamper detection only as far as the format authenticates"}`
  — note the `brc` field is `140` only (name/note carry 157), proof scope `2` =
  executed fixtures only, kernel `0`. Per the exposure model (`:102-105`)
  callers reach `Library.Recovery.split_shares` etc. directly through the alias.
- **`library.bend` examples (partial vs P13 §P13.6a proposal):** only
  `example_recovery_reconstruct()` `:243-244` exists (empty-arg
  `Recovery.reconstruct_shares([])`). The proposed `example_recovery_split()`
  and `example_recovery_mnemonic()` signature pins **did not land** — optional
  coordinator add (signature-pin only, no fixture claim), not a blocker: the
  alias exposure is the v2 contract.
- **Existing library HD wrappers relevant to §4:** `hd_seed_from_mnemonic_nfkd`
  `:320-321`, `hd_master` `:323-324`, `hd_derive_path` `:326-327`.
- **`adapters/consumer/bridge.bend` (still missing):** imports `Recovery`
  (`:14`) only for subop 6 (`op_hd.recovery` `:650-653`, dispatch `:659-661`).
  No split/reconstruct/recover op. Subops 0–6 only (`op_hd` `:655-665`).
- **C/JS consumer (still missing):** `bendbsv_brc157_seed_from_mnemonic` is the
  only BRC-157 surface (`consumer.mjs:606-608`, `capabilities.json:66,77`).
  No `split_shares/reconstruct_shares/recover_entropy/recover_mnemonic` on any
  consumer surface. This is precisely S11/S12's remit (§4 design below).

## 2. Real compiled recovery fixtures to reuse (do not duplicate)

All paths relative to repo root. **No new runner needed** — extend the two
fixture modules below and bump the suite count (`check_receipts_and_positions.mjs:113`, currently `52`).

| Asset | Exact location | Contents |
|---|---|---|
| Suite registration | `conformance/check_receipts_and_positions.mjs:113` | `recovery: { cases: [...recoveryByteCases, ...thresholdCases], controls: [8 ids], count: 52 }`; entry defaults to `pkgs/protocols/recovery.bend` (`:321`). Controls: `threshold-dealer`, `threshold-wrong-tag`, `threshold-tampered-y`, `threshold-brc157-12word-roundtrip`, `entropy-rejects-order`, `mnemonic-pinned-import`, `shares-rejects-tampered-reconstruction`, `mnemonic-pinned-replay-fallback` |
| Byte-level cases (26) | `conformance/fixtures/recovery/verified_recovery.mjs:26-53` | `entropy_decision` boundaries (16B ok, `n−1` ok, `n`/`n+1` scalar-range, zero, non-byte, 15B, 6000B), `import_mnemonic` (pinned 12-word, zero-after-checksum, bad checksum, unknown word, 25-word), `recover_entropy` (Some{32}, tampered key/tag→`IntegrityMismatch`, malformed/uppercase tag→`InvalidIntegrityTag`, short key→`EntropyLength`, nonzero trim→`InvalidEntropyWidth`, width 17→`InvalidEntropyWidth`, recorded 20 honored, fallback L=3/L=4), `recover_mnemonic` replay (recorded + fallback) |
| Threshold cases (26) | `conformance/fixtures/recovery/threshold.mjs:39-92` | Independent BigInt/OpenSSL dealer (`:24-37`, the oracle — never reuse its tape for real backups, `:5`); dealer equality, published `(3,5)` vector, all 10 three-subsets reordered, extra share, tampered-y→`WrongIntegrity`, BRC-157 12-word roundtrip via shares (recorded 16 + fallback, `:63-76`), `TooFewShares`, `RepeatedCoordinate` (dup + zero-x), `MixedShares` (tag + threshold), all-wrong-tag→`WrongIntegrity`, 5×`InvalidShare` canonical rejects, bad counts `(1,2)(4,3)(2,257)`, zero secret, short tape, repeated defining knot |
| Vectors | `conformance/fixtures/recovery/recovery_vectors.json` | `mnemonic` (12-word `legal winner…yellow`, entropy `7f×16`, key, tag `b5613e96`), `publishedShares` (BRC-140 `(3,5)`, key `2589e5…2977`, tag `2f804d43`), `fallback` (L=3 tag `b1b06ebd`, L=4 tag `9f7376b1`) |
| Pinned subset (stale-checked by driver) | `conformance/fixtures/brc-fortification.jsonl:7-11` | `threshold-dealer`, `threshold-published`, `threshold-subset-024`, `threshold-wrong-tag`, `threshold-invalid` — driver deep-compares these against live outcomes (`check_receipts_and_positions.mjs:301-308`); coordinator must refresh together if dealer output ever changes |
| Contract runner (21 rows) | `conformance/recovery_contract_runner.bend` + `conformance/fixtures/recovery/contract_fixtures.txt` (generator `generate_contract_fixtures.py`) | Helper-level decisions only (`share_check`, `set_cons_ok`, `threshold_pair_ok`, `entropy_decision`, word count) — `rec-share-ok` … `rec-share-x-empty`. Complementary layer; does not exercise split/reconstruct arithmetic |
| Share transport (extra) | `threshold.mjs:97-125` (`shareTransport`), driver `share-transport` mode `:293-297` | Split 2-of-3 (scalar 1) → TKQR1 encode → incomplete scan `MissingSlots`, mixed scan `TagMismatch`, reversed collect → reconstruct. Runs only in all-suites mode unless invoked explicitly (§6) |

Altered-control mechanism: driver arg 3 = a case ID forces that row's
expectation to `'altered expectation'` (`:313-318`); a correct suite then prints
exactly one `FAIL <id> got …` line and exits 1. All-suites mode automates this
per control (`:327-334`); single-suite reruns must loop the 8 controls (§6).

## 3. Boundary matrix (existing fixture ID or GAP)

Pin = normative clause. "Traced" = expected outcome derived from §1 symbols
above (P13 §P13.5 items 18–29 largely remain open — rechecked against the
current fixture files this audit; none of those rows exist yet).

### Threshold boundary (m of n, m−1 too few)

| # | Case | Pin | Existing ID | Status |
|---|---|---|---|---|
| B1 | Exactly n reconstructs (3-of-5, all reorderings) | 140:105 | `threshold-published`, `threshold-subset-000`…`threshold-subset-024` (10) | Covered |
| B2 | n−1 shares → `TooFewShares` | 140:105 | `threshold-short` (2 of 3 needed) | Covered |
| B3 | n+1 shares (extra valid) reconstructs | 140:105 | `threshold-extra` | Covered |
| B4 | `n=m=2` minimum split, exact tape (2 defining + 2 attempt blocks = 4) → dealer-equal | 140:118-121 | — | **GAP** |
| B5 | `m=256` maximum split (tape `2+256` blocks) → 256 shares, reconstruct | 140:116-121 vs local cap `recovery:935` | — | **GAP** (pins Bend 256 vs pin-unbounded) |
| B6 | Bad counts `(1,2)`, `(4,3)`, `(2,257)` | 140:118-121 | `threshold-bad-count` → `InvalidThreshold, InvalidThreshold, ShareResourceLimit` | Covered (257 arm pins local-profile divergence) |
| B7 | Decode-side threshold text `"256"` parses → single share `TooFewShares`; `"257"`/`"999"`/`"1000"` → `ShareResourceLimit`; `"3 "`/`"+3"` → `InvalidShare` | 140:88,99 vs `recovery:956-969` | — | **GAP** |

### Invalid / duplicate shares

| # | Case | Pin | Existing ID | Status |
|---|---|---|---|---|
| B8 | Duplicate x (same share twice in quorum) → `RepeatedCoordinate` | 140:106 | `threshold-duplicate` | Covered |
| B9 | Zero x (`x="1"`) → `RepeatedCoordinate` | 140:54,106 | `threshold-zero-x` | Covered |
| B10 | Canonical rejects: leading-`1` x, trailing dot, x=`p`, y=`p`, threshold `03` → `InvalidShare` | 140:78-99 | `threshold-invalid` (5 subcases) | Covered |
| B11 | Surplus strictness: valid quorum + surplus duplicate-x → `RepeatedCoordinate`; + surplus mixed-tag → `MixedShares`; + surplus malformed y → `InvalidShare` | 140:105-106 ("among shares used") vs Bend checks all (`recovery:1006-1012`) | — | **GAP** — pins current stricter behaviour; coordinator records accepted-divergence (preferred: fail-closed) or fixes Bend |
| B12 | Precedence: `[x,x]` below threshold → `RepeatedCoordinate` (not `TooFewShares`); `[x,wrongTag]` → `MixedShares`; 257 copies → `ShareResourceLimit` | 140:99,105-107 | — | **GAP** |
| B13 | Helper retry pins: `fresh_x(0,Nil)==False`; `choose_x(0,…Retry{blocks})==AttemptsExhausted` | 140:56-62 | — | **GAP** (helper-level in contract runner; do NOT promise tape-level HMAC collision — preimage search) |
| B14 | Field edges: y leading `1` → `InvalidShare`; empty fields `"..3.<tag>"` etc; uppercase tag in reconstruct → `InvalidShare`; y=`p−1` accepted by decode (single share → `TooFewShares`) | 140:84-99 | partially `threshold-invalid` | **GAP** (remaining subcases) |

### Inconsistent sets

| # | Case | Pin | Existing ID | Status |
|---|---|---|---|---|
| B15 | Mixed tag in set → `MixedShares` | 140:99 | `threshold-mixed` | Covered |
| B16 | Mixed threshold in set → `MixedShares` | 140:99 | `threshold-wrong-n` | Covered |
| B17 | Tampered y (tag unchanged) → `WrongIntegrity` | 140:113 | `threshold-tampered-y` | Covered |
| B18 | Consistently wrong tag on all shares → `WrongIntegrity` | 140:113 | `threshold-wrong-tag` | Covered |
| B19 | Cross-split quorum: 3 shares from split A + shares from split B, same key/tag/threshold, distinct x, different polynomial → `WrongIntegrity` (not `MixedShares`) | 140:99,113 | — | **GAP** |
| B20 | Split negatives: seed 63B/65B → `InvalidRandomness`; one 31B tape block → `InvalidRandomness`; key 31B → `InvalidSecret`; key=`n` (`…4141`) → `InvalidSecret`; key=`p−1` → `InvalidSecret`; zero key | 140:27,54-61 | zero key only (`threshold-bad-secret`), short tape + repeated knot (`threshold-short-tape`, `threshold-repeated-knot`) | **GAP** (remainder) |

### Entropy widths (BRC-157)

| # | Case | Pin | Existing ID | Status |
|---|---|---|---|---|
| B21 | Width 16 accepted; scalar `n−1` accepted | 157:35,57 | `entropy-checked-shorter-width`, `entropy-checked-max-scalar` | Covered |
| B22 | Scalar `n`, `n+1` rejected; zero rejected; non-byte; 15B; oversized | 157:55-57 | `entropy-rejects-order`, `entropy-rejects-above-order`, `entropy-rejects-zero-bytes`, `entropy-rejects-nonbyte`, `entropy-rejects-unsafe-short-length`, `entropy-rejects-oversized` | Covered |
| B23 | Recorded width 20 honored (trim 12) | 157:126-127 | `shares-honors-recorded-width` | Covered |
| B24 | Invalid recorded width 17 → `InvalidEntropyWidth`; nonzero bytes under trim → `InvalidEntropyWidth` | 157:127 | `shares-rejects-invalid-recorded-width`, `shares-rejects-trimming-nonzero` | Covered |
| B25 | Recorded widths 24, 28 honored; width `0`/`33` (tag-valid key) → `InvalidEntropyWidth`; key=`n` with tag → scalar-range precedes tag; `Some{32}` on key with 4 genuine leading zeros returns all 32B | 157:126-128 | — | **GAP** |
| B26 | Fallback ladder L=8→24, L=12/13→20, L=17→16 (floor); caveat: 32B entropy with 4 genuine leading zeros + `None` → 28B sentence ≠ original, `Some{32}` → original | 157:128 | L=3, L=4 only (`shares-fallback-three-zeros`, `shares-fallback-four-zeros`) | Covered (partial) / **GAP** (ladder remainder) |
| B27 | Shorter imports end-to-end: 15/18/21-word (entropy `0x7f×20/24/28`) → import → split 2-of-3 → any 2 → `recover_mnemonic(Some{20\|24\|28})` = exact sentence; 11-word → `WrongWordCount`; uppercase word → `UnknownWord` | 157:120-128 | 12-word only (`threshold-brc157-12word-roundtrip`, `mnemonic-pinned-import`); rejects: `mnemonic-rejects-bad-checksum`, `mnemonic-rejects-unknown-word`, `mnemonic-rejects-excess-words`, `mnemonic-rejects-zero-after-checksum` | **GAP** (15/18/21-word rows) |

### Tag checks

| # | Case | Pin | Existing ID | Status |
|---|---|---|---|---|
| B28 | Wrong/corrupt tag on `recover_entropy` → `IntegrityMismatch`; tampered key → `IntegrityMismatch` | 157:82 | `shares-rejects-tampered-tag`, `shares-rejects-tampered-reconstruction` | Covered |
| B29 | Malformed tag (non-hex, 7-char) / uppercase → `InvalidIntegrityTag`; short key → `EntropyLength` | 157:82 | `shares-rejects-malformed-tag`, `shares-rejects-uppercase-tag`, `shares-rejects-short-key` | Covered (7-char subcase **GAP**) |
| B30 | `recover_mnemonic` negatives directly: wrong tag → `IntegrityMismatch`; malformed tag → `InvalidIntegrityTag` | 157:111-118 | — (only positive replay covered) | **GAP** |
| B31 | Post-exposure C/JS parity (after S11): split exact strings, reconstruct subset/permutations, one-fewer, corrupted share, bad tag; no usable secret bytes on failure; recovered 12-word → seed → `m/0'/0'` = `27e442c8…e670e55` (`0157.md:177`), `m/0'/1'` distinct, root ≠ entropy key | 157:88-99,177 | — | **GAP** (S12 deliverable; oracle = `recovery_vectors.json` + pin vector) |

**Coordinator fixture work:** add GAP rows to `threshold.mjs`/`verified_recovery.mjs`
(helpers already exist: `generate`/`restore` `threshold.mjs:46-53`, `recover`/
`replay` `verified_recovery.mjs:16-21`), bump suite `count:52` at
`check_receipts_and_positions.mjs:113` by the number added, and extend
`brc-fortification.jsonl` pins only for rows the coordinator chooses to pin.
Oracle tags for B25/B26 keys: compute with the fixture's own OpenSSL dealer
pattern (`threshold.mjs:24-28`) — deterministic public test material only.

## 4. OP_HD subops 7–11 — exact design for coordinator (S11)

Status style is fixed by existing code, no new codes: reply is `[0]+payload`
on success (`ok_bytes` `bridge.bend:73-74`), `[1]` bad arguments (shape
mismatch, e.g. subop-1 index field ≠4B `:637-641`), `[17]` resource limit,
`[29]` domain failure (every existing `op_hd.*` helper `:581-621` collapses
`Fail{..}` → `[29]`, discarding the variant — keep that: no error oracle, no
secret echo). `[17]` is already legal for OP_HD on both consumers
(`protocol.h:134-137` common codes + `:178-179` OP_HD→29;
`consumer.mjs:124` common 1/7/17 + `:151` OP_HD→29). `domain_status` needs
**no change**.

### 4.0 Collision check + gates coordinator must widen (shared files)

- Subops 0–6 taken (`bridge.bend:655-665`; subop 6 = BRC-157 seed gate,
  preserve exactly). 7–11 free; no other OP_HD subop >6 anywhere.
- `adapters/consumer/worker.c:32` — `valid_count`: OP_HD must widen from
  `count==2||3` to per-subop counts below (≤257 fields ≪ `MAX_FIELDS=1024`,
  `protocol.h:82`).
- `adapters/consumer/worker.c:169-173` — OP_HD gate `fields[0].bytes[0] > 6`
  → `> 11`, plus per-subop field-length gates (§4.1–4.5). Keep the generic
  `fields[i].len ≤ BENDBSV_MAX_DATA_BYTES` ceiling.
- `wallet_worker.c` has **no OP_HD handling** (verified) — untouched.
- `bridge.bend` `op_hd` dispatch (`:655-665`) must be restructured: existing
  fixed patterns (`[[sub],a]`, `[[sub],a,b]`) fall through to `[1]` for
  4–257-field calls. Variable-tail matching precedent exists in-file
  (`bridge.bend:355`, `:271` — `… <> rest` patterns). Sketch (coordinator
  writes real Bend; order matters — literal subops before catch-alls):

```bend
def op_hd.split(...)        # §4.1 helpers: chunk32, u16le parse, share join
def op_hd.reconstruct(...)  # §4.2 helper: map bytes_to_string over fields
def op_hd.recover(...)      # §4.3/4.4 shared tag/key/width decode
def op_hd.shares_seed(...)  # §4.5 composition
def op_hd(args):
  match args:
    case [[0], a]: ...      # existing one-field subs 0,2,3 (keep :657-658 shape)
    case [[6], a, b]: ...   # existing BRC-157 gate, unchanged (:659-661)
    case [[+s], a, b]:
      op_hd.two(...)        # existing subs 1,4,5 (:662-663)
    case [[7], key, nf, mf, seed, tape]: op_hd.split(key, nf, mf, seed, tape)
    case [[8]] <> shares: op_hd.reconstruct(shares)
    case [[9], tag, key, [w]]: op_hd.recover_entropy...   # §4.3
    case [[10], tag, key, [w]]: op_hd.recover_mnemonic... # §4.4
    case [[11], [w], pass] <> shares: op_hd.shares_seed(w, pass, shares)
    case _: [1]
```

Fields are byte strings everywhere (`+List<U32>`); strings enter as ASCII
bytes via existing `bytes_to_string` (`bridge.bend:104-109`) and leave via
`HdProfile.codepoints` (`pkgs/protocols/hd.bend:179`, used `:584,612`).

### 4.1 Subop 7 — split (`Recovery.split_shares`, `recovery.bend:933`)

Field order mirrors the Bend signature `(key, n, m, seed, blocks)` exactly —
do not reorder without changing fixtures:

| Field | Width / encoding | Gate (bridge → `[1]`) |
|---|---|---|
| `[7]` | subop byte | — |
| `key` | exactly 32B big-endian scalar bytes | len≠32 → `[1]` (Bend would also `InvalidSecret`→29; shape-first matches subop-1 precedent) |
| `n` | **u16le** (2B: low, high) | len≠2 → `[1]` |
| `m` | **u16le** (2B: low, high) | len≠2 → `[1]`; 1B cannot encode 256, hence u16le both |
| `seed` | exactly 64B HMAC key | len≠64 → `[1]` |
| `tape` | concatenated 32B blocks, wire order = consumption order | len=0 or len%32≠0 → `[1]` |

Bend side: parse `n = U32.to_nat(b0 + 256·b1)` (U32 arithmetic, then
`U32.to_nat` — `Nat` is structural-count only per AGENTS §7, and
`split_shares` takes `Nat`); chunk `tape` into `+List<+List<U32>>` 32B blocks
(recursive take-32/drop-32 over existing `take_n`/`drop_n` `bridge.bend:82-102`
semantics; each block must satisfy `block_ok` `recovery.bend:825-826` —
guaranteed by the %32 gate + octet check in worker). Call
`Recovery.split_shares(key, n, m, seed, blocks)`.
Output: share strings joined with byte `10` (`\n`) — Base58/digits/lower-hex/
`.` alphabet contains no newline (`recovery.bend:128-134`), and the bridge
reply is one byte list so joining is forced. Coordinator needs a small
join-with-separator helper over `codepoints(share)` (pattern precedent:
`mnemonic_sentence` `crypto/hd.bend:503-508`).
Errors: `InvalidThreshold`/`InvalidSecret`/`InvalidRandomness`/`AttemptsExhausted`
→ `[29]`; `ShareResourceLimit` (`m>256`, `recovery.bend:923,935`) → `[17]`
(new mapper, §4.6).
Host precheck (S12, status `[1]`/`[17]` per `host.c`/`consumer.mjs` precedent):
key≠32, seed≠64, n/m field≠2B, tape len%32≠0 → 1; `m>256` → 17
(mirror `impl_seed_from_mnemonic` `host.c:1259-1271` shape).

### 4.2 Subop 8 — reconstruct (`Recovery.reconstruct_shares`, `:1062`)

**Multiple fields, one field per share** (not joined): `[8], share0, …, shareK−1`.
Rationale: field counts must widen anyway (§4.0) for subops 7/9/10, so joining
saves nothing; per-field passing needs no new delimiter-split helper in Bend,
lets `worker.c`'s generic per-field length gate apply, and avoids any
newline-in-share ambiguity. Each field = ASCII share text, ≤102B
(Bend decode fuel `recovery.bend:991-992`; >102B → Bend `InvalidShare`→`[29]`,
host may precheck →1 — S12 pins its own layer's status, §3 B31).
`K=0` (subop byte only) → `[1]` shape. `K>256` → host `[17]` precheck; Bend
enforces identically (`reconstruct.go` room 255 `:1050-1051,1060`) → `[17]`.
Bend side: map `bytes_to_string` over fields → `+List<String>` →
`Recovery.reconstruct_shares`. Output: 32B key (`ok_bytes`). Errors:
`TooFewShares`/`MixedShares`/`RepeatedCoordinate`/`InvalidShare`/
`WrongIntegrity`/`InversionFailed` → `[29]`; `ShareResourceLimit` → `[17]`.

### 4.3 Subop 9 — recover entropy (`Recovery.recover_entropy`, `:576`)

Fields: `[9], tag, key, width` — **count exactly 4**.

- `tag`: exactly 8 ASCII bytes, lowercase hex. len≠8 → `[1]`; content
  malformed (non-hex/uppercase) → Bend `InvalidIntegrityTag` → `[29]`.
- `key`: exactly 32B. len≠32 → `[1]`.
- `width`: exactly **1 byte**, `Maybe` encoding: `0` = `None{}` (fallback
  heuristic), `16|20|24|28|32` = `Some{w}`. Any other byte → `[1]` (arg-shape;
  Bend direct callers still get `InvalidEntropyWidth`→`[29]`, fixture
  `shares-rejects-invalid-recorded-width`).

Call `Recovery.recover_entropy(bytes_to_string(tag), key, widthMaybe)`.
Output: trimmed entropy bytes (16–32B) from `RecoveryEntropy.entropy`.
All `RecoveryError` variants → `[29]`.

### 4.4 Subop 10 — recover mnemonic (`Recovery.recover_mnemonic`, `:593`)

Identical args to §4.3. Output: sentence bytes =
`codepoints(Hd.mnemonic_sentence(words))` (existing `op_hd.words` pattern
`bridge.bend:609-614`). All failures → `[29]`.

### 4.5 Subop 11 — shares → BRC-157 seed (composition, no new math)

Fields: `[11], width(1B, §4.3 encoding), passphrase, share0, …, shareK−1`
— fixed args first (width, then passphrase mirroring subops 4/6's trailing
passphrase `bridge.bend:643-645,659-661`), variable shares last.
Bridge composition, each stage failure short-circuits to `[29]` (`[17]` only
for `ShareResourceLimit` in stage 1):

1. `key32 ← Recovery.reconstruct_shares(shareStrings)` (§4.2 decoding).
2. `tag ← Recovery.key_tag(key32)` (`recovery.bend:816-817`) — already
   guaranteed equal to the shares' tag by stage 1's check, but
   `recover_entropy` requires the string argument and re-derives internally.
3. `ent ← Recovery.recover_entropy(tag, key32, widthMaybe)` (§4.3).
4. `words ← Hd.mnemonic_from_entropy(ent.entropy)` (`crypto/hd.bend:604-605`)
   — from **trimmed** entropy bytes, exactly as `recover_mnemonic` does
   (`recovery.bend:590-591`). (Equivalent shortcut: stage 3+4 =
   `Recovery.recover_mnemonic`; composing via `recover_entropy` reuses the
   §4.3 helper. Either is fine — pick one and fixture it.)
5. `seed ← Hd.seed_from_mnemonic_nfkd(words, passphrase)`
   (`crypto/hd.bend:534-535`; same call as subop 6 gate `bridge.bend:653`).

Output: 64B seed only — never key/entropy/words. Seed from entropy bytes
directly (e.g. `Hd.master(entropy)`) would be wrong: BRC-157 root is
BIP-32 `m/0'/0'` from the *sentence* seed (`0157.md:88-91,97-98`); callers
then use subop 0 (`Hd.master`) + subop 1 (`Hd.derive_child` hardened) or
library `hd_derive_path` (`library.bend:326-327`) for `m/0'/0'`.

### 4.6 Error mapper + secret handling

Add one mapper beside `op_hd.bytes` (`bridge.bend:616-621`):

```bend
def op_hd.share_err(r: Result<…, Recovery.ShareError, …>) -> +List<U32>:
  # Done{..} -> ok_bytes(payload)   (per-subop payload type differs; coordinator
  #   writes one mapper per payload shape or threads payload through)
  # Fail{Recovery.ShareResourceLimit{}} -> [17]
  # Fail{_} -> [29]
```

Secret handling (hard rules for S11/S12): bridge reply is status+payload
only (`bridge.bend:40-41`); failures return bare `[17]`/`[29]` with **no
payload** (JS `callBridge` treats status≠0 with non-Nil tail as runtime
failure, `consumer.mjs:183-187` — bare status matches). Host wrappers must
not log/print key, seed, tape, passphrase, share texts, or recovered
entropy/words on any path; the 8-hex tag is a public checksum
(`0140.md:74`) and is the only recovery field safe to log. No secrets on
command lines (SWEEP S11 acceptance). C share APIs must take `(ptr,len)`
pairs, never NUL-terminated strings (a share field containing NUL must reach
Bend and fail `InvalidShare`, not truncate).

## 5. Host duties (document in S12/S13 consumer docs)

1. **Entropy source for split:** fresh CSPRNG 64B `seed` + fresh 32B tape
   blocks for *every* split, never derived from the key, never reused across
   retries or splits (`recovery.bend:658-660`; pin `0140.md:56-64` MUST).
   Bend checks shape only (64B seed, 32B blocks, distinct defining knots) —
   freshness/origin is unverifiable in-band. Supply `2(n−1)+5m` tape blocks.
2. **Entropy generation for BRC-157 wallets:** uniform scalar in `[1,n−1]`,
   redraw on `≥n` or 0 (pin `0157.md:35-43,57`); serialize fixed-width BE32
   (minimal-length encoding silently drops leading zeros — `0157.md:43`).
3. **Normalization:** passphrase to `seed_from_mnemonic_nfkd` MUST already be
   NFKD UTF-8. JS host does `passphrase.normalize('NFKD')`
   (`consumer.mjs:594,611` precedent); C host must document the caller
   contract (Bend only `utf8_validate`s, `crypto/hd.bend:532`). Mnemonic
   words from `recover_mnemonic` are already-validated ASCII. Default
   passphrase is empty (pin `0157.md:89,99` MUST); a non-empty passphrase is
   a third secret neither shares nor mnemonic can recover — UI must say so.
4. **Width metadata retention:** record original entropy length (16/20/24/28/32)
   or word count alongside the wallet / in share-vault metadata at creation
   (pin `0157.md:126` SHOULD); pass it as subop 9/10/11 width byte. `None`
   fallback mis-trims wallets whose genuine entropy starts with ≥4 zero
   bytes (prob. `2^-32`, pin `:128`) — never present fallback output as
   "the original words" without the recorded-width caveat.
5. **Custody/transport:** dealer sees the whole key; recovery reassembles it
   in one place (pin `0140.md:15,127`). Shares stored in mutually
   independent locations with key-level care (`0140.md:131`). Tag ≠
   authentication (`0140.md:74,129`) — never prove ownership from it.
6. **Share input hygiene at host:** strip surrounding whitespace/newlines
   from pasted/Scanned share text before passing fields (Bend rejects
   interior/edge junk as `InvalidShare`); enforce ≤256 share fields and
   ≤102B per share at the host layer with status `[17]`/`[1]` (§4.2).

## 6. Coordinator rerun commands (agent_job forms — NOT run by this worker)

Run from repo root in WSL. `job` = 600s bounded form (SWEEP-8 work limits).
`ARTIFACT` is the `plan.artifact` path printed as JSON by `--prepare-artifact`
(same pattern as `check_receipts_and_positions.mjs:323-326`).

```bash
# 0. Doctor / toolchain sanity first (once)
bash scripts/agent_job.sh doctor

# 1. Library surface (after any library.bend touch): check-only + graph audit
bash scripts/agent_job.sh job -- bend library.bend --check-only
bash scripts/agent_job.sh probe -- python3 -B scripts/audit_library_graph.py

# 2. Prepare recovery + airgap artifacts (once per input hash)
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact pkgs/protocols/recovery.bend
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact pkgs/protocols/airgap.bend
# (capture each plan.artifact from stdout JSON as RECOVERY_ARTIFACT / AIRGAP_ARTIFACT)

# 3. Recovery suite 52/52 positive (also deep-checks brc-fortification.jsonl pins)
bash scripts/agent_job.sh job -- node conformance/check_receipts_and_positions.mjs recovery "$RECOVERY_ARTIFACT"
# expect: exit 0, no FAIL lines

# 4. Altered controls — one run per control; expect exit 1 + exactly one
#    'FAIL <id> got ...' line naming that control:
for c in threshold-dealer threshold-wrong-tag threshold-tampered-y \
         threshold-brc157-12word-roundtrip entropy-rejects-order \
         mnemonic-pinned-import shares-rejects-tampered-reconstruction \
         mnemonic-pinned-replay-fallback; do
  bash scripts/agent_job.sh job -- node conformance/check_receipts_and_positions.mjs recovery "$RECOVERY_ARTIFACT" "$c"
done

# 5. Share → TKQR1 transport end-to-end (recovery+airgap artifacts)
bash scripts/agent_job.sh job -- node conformance/check_receipts_and_positions.mjs share-transport "$RECOVERY_ARTIFACT" "$AIRGAP_ARTIFACT"
# expect: 'BRC-140 shares passed BRC-225 transport and reconstruction'

# 6. Contract runner 21 rows (helper-level layer)
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/recovery_contract_runner.bend
bash scripts/agent_job.sh job -- node "$CONTRACT_ARTIFACT" conformance/fixtures/recovery/contract_fixtures.txt
# expect: 21 PASS lines + 'RESULT ok', exit 0.
# Altered control: copy contract_fixtures.txt, flip one expected value,
# rerun; expect 'FAIL <id> mismatch' + 'RESULT fail', exit 1.
```

After S11 lands (bridge/C/JS), coordinator additionally runs, per AGENTS §5:
`bend adapters/consumer/bridge.bend --check-only` (agent_job job form), the
consumer C/JS test suites with the §3 B31 parity rows, and
`python3 -B scripts/check_capability_evidence.py` if `capabilities.json`
consumer rows change. No `--verdict`, no `verify.ps1`, no resource overrides.
If GAP rows are added to the fixture modules, the suite `count: 52` and the
control list at `check_receipts_and_positions.mjs:113` must change in the same
commit or the driver inventory check (`:310-312`) fails by design.

*End of S10 static trace. No production code was changed by this package.*

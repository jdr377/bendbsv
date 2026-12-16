# N24–N25 findings (worker-e, bead bsv-av1e.37, Ember Sweep 9)

Repository `E:\bendbsv` (WSL `/mnt/e/bendbsv`), inspected at HEAD `e962528`
(Sweep 9 N01 baseline commit on top of `f59d23d`). The worktree also carries
other workers' uncommitted changes (`pkgs/protocols/brc38_document.bend`,
`conformance/core-wave-8/S16/s16_runner.bend`, untracked `core-wave-9/`
siblings); none of them were touched by this package.

This worker ran **no** Bend, proof, fixture suite, build or `agent_job.sh` job.
Everything below is static tracing plus the cheap Python oracle in this
directory. Nothing here claims a current-revision execution result for Bend.

Pins verified this session with Python `hashlib.sha256` over the raw files
(matching `planning/brc-coverage.json:1650-1654` and `:1836-1840`):

| BRC | Path | Actual SHA-256 | Coverage entry |
|---|---|---|---|
| 140 | `ReferenceRepos/BRCs/key-derivation/0140.md` | `bc0140ee806eeeab5052f29c6b7ceaa9e26279d255dbdb685dde140d1831b9f8` | match |
| 157 | `ReferenceRepos/BRCs/key-derivation/0157.md` | `72a519f7df9428f5ebc68a689478d28435659a90474c5c6be967ce1e13f6715c` | match |

Requirements used: BRC-140 §§Field–Reconstruction, Parameter constraints
(`0140.md:19-123`); BRC-157 §§Entropy generation/Validation/Backup shares/Root
key derivation/Recovery/Imported mnemonics/worked example
(`0157.md:33-178`). MUST-strength clauses are called out per row; 157's width
recording (`0157.md:126`) is SHOULD.

---

## Deliverables in this directory

| File | Contents |
|---|---|
| `FINDINGS.md` | this document: per-ID dispositions for N24 (B4/B5/B7/B11–B14/B19/B20) and N25 (B25–B27/B30/B31) |
| `recovery_oracle.py` | independent Python oracle: BRC-140 dealer/reconstructor, BIP-39, BRC-157 recovery, BIP-32 identity; `--selftest`, `--emit`, `--check` |
| `bip39_english.txt` | the standard English wordlist as pinned data (2048 unique sorted words; anchors `abandon`=0, `about`=3, `zoo`=2047 validated in selftest). Extracted read-only from the repo's embedded list (`pkgs/protocols/hd.bend:637-1052`) by `_extract_wordlist.py`; it is data, not oracle logic |
| `n24_vectors.jsonl` | 34 threshold/dealer/decoder rows with exact inputs and expected outcomes |
| `n25_vectors.jsonl` | 35 entropy/mnemonic/width/malformed rows with expected sentence, seed, root key and xprv |
| `PROPOSED-CONSUMER-TESTS.md` | exact JS/C/contract-runner test text for the rows above (not applied) |

Oracle commands run (Windows `python`, all cheap, wall time < 1 s each):

```text
python conformance/core-wave-9/recovery/recovery_oracle.py --selftest   # exit 0, 17 PASS, RESULT ok
python conformance/core-wave-9/recovery/recovery_oracle.py --emit       # exit 0, wrote both JSONL
python conformance/core-wave-9/recovery/recovery_oracle.py --check      # exit 0, both vectors-match PASS
```

The oracle imports no Bend code. Its selftest anchors it to four independent
facts: the published BRC-140 `(3,5)` shares reconstruct the published key; the
dealer reproduces the Node/OpenSSL oracle output already pinned in
`conformance/fixtures/brc-fortification.jsonl` (`threshold-dealer`); the BIP-39
worked example round-trips; and the BRC-157 worked-example sentence derives the
pinned root key `27e442c8…e670e55` at `m/0'/0'` (`0157.md:177`), with `m/0'/1'`
distinct.

---

## Dispositions: pinned text vs local profile

### D1 · `m ≤ 256` dealer cap (B5)

- **Pinned text:** `0140.md:116-123` requires only integer `n,m`, `n ≥ 2`,
  `m ≥ 2`, `n ≤ m`. There is **no maximum**.
- **Why a bound exists anyway:** `0140.md:58` builds the HMAC counter as
  `[i, attempt, r₀…r₃₁]`; the share index `i` is one byte, so no byte-oriented
  implementation can address more than 256 shares. The TS reference reportedly
  caps at 255 (`conformance/core-wave-8/S10/NOTES.md:38`, not rechecked here -
  interoperability evidence only, never the normative source).
- **Current code:** `pkgs/protocols/recovery.bend:931-932` documents "Local
  profile supports 2..256"; `:935` enforces `le_nat(m, 256n)` →
  `ShareResourceLimit`; `:923` maps the failure.
- **Disposition: LOCAL RESOURCE PROFILE, conformant.** Keep 256. It is more
  permissive than the TS 255 cap and bounded by the pin's own counter encoding.
  257 is a local rejection (`0140.md` permits it in principle), so it must be
  reported as local, never as a pin violation. Test both 256 and 257.

### D2 · Surplus-share strictness (B11)

- **Pinned text:** `0140.md:99` (MUST): "reject a set of shares whose
  `threshold` fields or `integrity` fields are not all equal" - this is
  set-wide over everything supplied. `0140.md:103-106` (reconstruction steps
  1–2) speaks only of "the shares used" ("the first `n` are used", "no two of
  the shares used share the same x-coordinate").
- **Current code:** `include_backup`/`include_point`
  `pkgs/protocols/recovery.bend:997-1012` fully decodes **every** supplied
  share, enforces common threshold/tag on all of them and rejects duplicate x
  across all of them, before `reconstruct.enough` (`:1036-1042`) selects the
  first `n` in input order.
- **Disposition: MIXED.**
  - Common threshold/integrity across the supplied set: **PINNED** (line 99);
    Bend matches.
  - Duplicate-x among surplus shares: **LOCAL STRICT** (fail-closed; line 106
    only requires used shares to be distinct).
  - Canonical field decoding of a surplus share: **LOCAL STRICT** (the pin
    defines Base58 of the big-endian coordinate but not a canonical-decode
    obligation for unused shares).
- **Recommendation:** keep the strict behaviour (rejecting earlier is safer
  than a silent surplus ignore), document it as a local profile in the
  `recovery.bend` header comment, and pin it with the vectors below. Do not
  relax it in this sweep.

### D3 · Error precedence (B12)

The pin does not order errors. Bend's order is: per-share decode/set checks
(`:997-1012`) → resource room (`:1050-1051`) → too-few (`:1036-1042`) → tag
(`:1014-1034`). `[x,x]` therefore reports `RepeatedCoordinate`, not
`TooFewShares`; a mixed set reports `MixedShares`; 257 fields report
`ShareResourceLimit`. **LOCAL (unspecified by pin), conformant.** Fixture-pin
the observed order so it cannot drift.

### D4 · Host shape gates vs Bend domain errors

The JS/C wrappers reject malformed argument *shapes* before the worker
(`consumer.mjs:624-696`, `host.c:1298-1380`), while Bend reports typed domain
errors (`recovery.bend:661-672`). Both layers are legitimate; a test must state
which layer it expects. The parity table in the N25 section records every
difference found. No case returns a success payload with a secret after a
failure.

### D5 · Fallback width heuristic (B26)

`0157.md:128` defines `length = max(16, roundUpToMultipleOf4(32 − L))` for `L`
leading zero bytes and explicitly calls it a guess that fails when genuine
entropy starts with ≥ 4 zero bytes. `fallback_width`
(`recovery.bend:508-519`) implements exactly that ladder: L≥16→16, L≥12→20,
L≥8→24, L≥4→28, else 32. **PINNED behaviour, conformant**, including the
documented mis-trim. Recorded width (`0157.md:126-127`, SHOULD) wins
(`recovered_width` `:521-526`).

### D6 · Attempt exhaustion (B13)

`0140.md:56-61` requires a retry on `x = 0`/duplicate and an abort after 5
attempts. The abort branch is reachable only by forcing five HMAC outputs to be
zero/duplicate - a preimage search, explicitly out of scope ("No random
preimage searches"). What can be tested is the helper contract:
`fresh_x(0, []) == False` (`recovery.bend:696-701`) and
`choose_x(0, …, Retry{blocks}) == AttemptsExhausted` (`:860-867`). **Helper-level
only; no tape-level promise.**

---

# N24 · BRC-140 threshold shares (bead bsv-av1e.37)

Public paths: OP-HD subop 7 split (`bridge.bend:755-756`), subop 8 reconstruct
(`:758-763`), subop 11 shares→seed (`:834-835`); JS `splitRecoveryShares`/
`reconstructRecoveryShares` (`consumer.mjs:639-664`), C
`bendbsv_split_recovery_shares`/`bendbsv_reconstruct_recovery_shares`
(`host.c:1298-1331`).

OP-HD reachability per ID: B4/B5/B20 through subop 7; B7/B11/B12/B14/B19
through subop 8; B13 is helper-only (no subop exposes `choose_x`).

### B4 · minimum `n = m = 2` dealer with the exact minimal tape

- **Requirement / pin:** `0140.md:37-50` (degree n−1 from n defining points),
  `:52-64` (one fresh block per x attempt), `:116-121` (`n,m ≥ 2`, `n ≤ m`).
  For 2-of-2 the tape is exactly 2 defining blocks + 2 x blocks = 4.
- **Current code path:** `split_shares` `recovery.bend:933-935` →
  `split_tag` `:910-916` → `defining_points` `:897-908` (consumes one pair) →
  `issue_shares` `:887-895` → `choose_x` `:860-867` (one draw per share) →
  `add_share` `:872-878`. Reconstruction as B1.
- **Verdict: CONFORMANT** (source trace); no fixture exists (`threshold.mjs`
  only deals 3-of-5).
- **Distinguishing case:** `n24-b4-min-2of2-split` (`blocks_consumed = 4`,
  exact two shares) and `n24-b4-min-2of2-reconstruct` (reversed order).
  Through OP-HD: subop 7 with `n=m=2` and 128 tape bytes, then subop 8.
- **Exact proposed patch:** generalise the fixture dealer's hard-coded
  3-point list (`threshold.mjs:24-37`) to `n` defining points and add:
  ```js
  const tape4 = [0,1,2,3].map(i => createHash('sha256').update('min-2of2-' + i).digest())
  const madeMin = generate(2, 2, tape4)
  rows.push(['threshold-min-2of2', madeMin, reference(secret, seed, tape4, 2)])
  rows.push(['threshold-min-2of2-reconstruct', restore(madeMin), key])
  ```
- **Remaining gap:** fixture row is unexecuted (coordinator's heavy queue).

### B5 · `m = 256` maximum dealer bound and reconstruction

- **Requirement / pin:** `0140.md:52-64` (index byte in the counter),
  `:116-121` (no maximum stated). Local cap `recovery.bend:935`.
- **Current code path:** `split_shares` `:933-935` (`le_nat(m, 256n)`);
  `issue_shares` `:887-895` increments `i` from 0 to 255; `threshold_text`
  `:799-800` has 3 digits, enough for 256. OP-HD split gate
  `bridge.bend:755-756` (`u16le` m, so 256 is representable), worker gate
  `worker.c:174-175` (32-byte tape blocks). Reconstruction room is 255 + first
  share = 256 (`reconstruct.go:1044-1053`, `reconstruct.start:1055-1060`).
- **Verdict: CONFORMANT under disposition D1 (LOCAL PROFILE cap 256).**
- **Distinguishing case:** `n24-b5-max-256-split` (2-of-256, 258 blocks, 256
  shares, first/last/digest pinned) and `n24-b5-max-256-reconstruct`
  (`[share255, share0, share128]`); `n24-b5-over-256-split` for the 257
  rejection.
- **Exact proposed patch:** the opt-in JS row `s12-21` in
  `PROPOSED-CONSUMER-TESTS.md` §3 (split 256, reconstruct 2, then 257 →
  `resource-limit`), plus a Bend-direct fixture row in `threshold.mjs`:
  ```js
  const tape258 = Array.from({length: 258}, (_, i) => createHash('sha256').update('max-256-' + i).digest())
  const madeMax = generate(2, 256, tape258)
  rows.push(['threshold-max-256-count', madeMax.length, 256])
  rows.push(['threshold-max-256-reconstruct', restore([madeMax[255], madeMax[0]]), key])
  ```
- **Remaining gap:** unexecuted; runtime cost of a 256-share split/reconstruct
  is unmeasured (heavy queue). Output size is bounded: ≤ 102 B/share +
  newline ⇒ ≤ 26 367 B < `BENDBSV_MAX_REPLY_BYTES` 65 024.

### B7 · decode-side threshold text

- **Requirement / pin:** `0140.md:88` (threshold is a base-10 integer),
  `:99` (parser MUST reject non-four-field/unequal sets), `:105` (`|S| ≥ n`).
- **Current code path:** `decode_backup.valid` `recovery.bend:963-971`
  (≥4 threshold chars → `ShareResourceLimit`; else parse digits `:942-947`
  and `U32.is_le(n,256)` `:969`), `share_check` threshold/tag checks
  `:304-328`, `reconstruct.enough` `:1036-1042`.
- **Verdict: CONFORMANT.** `"256"` parses and a single share is
  `TooFewShares`; `"257"/"999"/"1000"` are `ShareResourceLimit` (local cap for
  257+, 4-digit early gate); `"3 "`/`"+3"` fail the pinned base-10 integer shape
  → `InvalidShare`.
- **Distinguishing case:** `n24-b7-threshold-text-{256,257,999,1000,3,+3}`.
- **Exact proposed patch:**
  ```js
  const withThreshold = (s, t) => { const q = s.split('.'); q[2] = t; return q.join('.') }
  rows.push(['threshold-decode-text-256', restore([withThreshold(x, '256')]), 'TooFewShares'])
  rows.push(['threshold-decode-text-257', restore([withThreshold(x, '257')]), 'ShareResourceLimit'])
  rows.push(['threshold-decode-text-3-space', restore([withThreshold(x, '3 ')]), 'InvalidShare'])
  ```
- **Remaining gap:** fixture only; no code defect found.

### B11 · surplus shares

- **Requirement / pin:** `0140.md:99` (set-wide threshold/tag MUST),
  `:103-106` (first n used; duplicates among used).
- **Current code path:** `include_backup`/`include_point`
  `recovery.bend:997-1012`; selection `reconstruct.enough:1036-1042`.
- **Verdict: MIXED per disposition D2** - tag/threshold surplus rejection is
  PINNED; surplus duplicate-x and surplus canonical decode are LOCAL STRICT.
- **Distinguishing case:** `n24-b11-surplus-duplicate-x`
  (pin would succeed, Bend `RepeatedCoordinate`),
  `n24-b11-surplus-mixed-tag` (both `MixedShares`),
  `n24-b11-surplus-malformed-y` (pin succeeds, Bend `InvalidShare`).
- **Exact proposed patch:**
  ```js
  rows.push(['threshold-surplus-duplicate', restore([...shares, x]), 'RepeatedCoordinate'])
  rows.push(['threshold-surplus-mixed-tag', restore([...shares, badTag(y)]), 'MixedShares'])
  rows.push(['threshold-surplus-malformed-y', restore([...shares, y.replace('.', '.1', 1)]), 'InvalidShare'])
  ```
  and one sentence in the `recovery.bend` header near `:937-938`: surplus
  shares are fully validated (local strict profile).
- **Remaining gap:** unexecuted; header sentence not applied (no source edits
  allowed here).

### B12 · precedence

- **Requirement / pin:** `0140.md:99`, `:105-107`; no precedence specified.
- **Current code path:** as B11 plus `reconstruct.go` room counter
  `:1044-1053`.
- **Verdict: CONFORMANT, precedence LOCAL** (D3); 257-field room rejection
  LOCAL (D1). Correction to the S10 lead: 257 *identical* copies fail at the
  second share with `RepeatedCoordinate`; `ShareResourceLimit` needs 257
  *distinct-x* shares (the room counter `recovery.bend:1044-1053` stops before
  decoding the 257th).
- **Distinguishing case:** `n24-b12-duplicate-below-threshold`
  (`RepeatedCoordinate`), `n24-b12-mixed-before-short` (`MixedShares`),
  `n24-b12-257-identical-copies` (`RepeatedCoordinate`),
  `n24-b12-257-distinct-room-limit` (`ShareResourceLimit`, derived from the
  B5 split plus one alt-split share).
- **Exact proposed patch:**
  ```js
  rows.push(['threshold-duplicate-precedes-short', restore([x, x]), 'RepeatedCoordinate'])
  rows.push(['threshold-mixed-precedes-short', restore([x, badTag(y)]), 'MixedShares'])
  rows.push(['threshold-257-identical', restore(Array(257).fill(x)), 'RepeatedCoordinate'])
  // opt-in room row: 256 shares of the m=256 split + a first share of a second
  // 2-of-256 split (common tag/threshold, all x distinct)
  ```
- **Remaining gap:** fixture only; the distinct room row depends on the
  opt-in m=256 split.

### B13 · helper retry pins

- **Requirement / pin:** `0140.md:56-61` (retry on zero/duplicate, abort at 5).
- **Current code path:** `fresh_x` `recovery.bend:696-701`,
  `choose_x` `:860-867` (fuel `5n` from `issue_shares:894`), `draw_x`
  `:835-840`.
- **Verdict: CONFORMANT helper contract.** Tape-level exhaustion is not
  reachable without an HMAC preimage search (D6) and is **not** promised.
- **Distinguishing case:** `n24-b13-fresh-x-zero-nil` (`False`),
  `n24-b13-choose-x-fuel-0` (`AttemptsExhausted`).
- **Exact proposed patch:** the two contract-runner cases
  `rec-fresh-x-zero` / `rec-choose-x-fuel0` in
  `PROPOSED-CONSUMER-TESTS.md` §4 (uses `Rr.decode_field("1")` for the zero
  Fe256, so no new import is needed).
- **Remaining gap:** runner cases unexecuted; no OP-HD surface exposes
  `choose_x` directly.

### B14 · field edges

- **Requirement / pin:** `0140.md:76-99` (four fields, Base58 x/y, decimal
  threshold, 8-hex tag), `:66-74` (tag alphabet), `:105` (too few).
- **Current code path:** `share_check:325-328`, `decode_field:786-787`
  (44-digit fuel, canonical re-encode `:766-772`), `decode_backup.fields:973-978`.
- **Verdict: CONFORMANT** (partial fixture `threshold-invalid` covers
  leading-`1` x, trailing dot, x=p, y=p, threshold `03`).
- **Distinguishing case:** `n24-b14-y-leading-one`,
  `n24-b14-empty-x`, `n24-b14-empty-y`, `n24-b14-uppercase-tag`,
  `n24-b14-y-p-minus-1-single`.
- **Exact proposed patch:**
  ```js
  rows.push(['threshold-y-leading-one', restore([x, '1' + y, z]), 'InvalidShare'])
  rows.push(['threshold-empty-x', restore(['.' + y + '.3.' + shares[0].split('.')[3], y, z]), 'InvalidShare'])
  rows.push(['threshold-empty-y', restore([x.split('.')[0] + '..3.' + shares[0].split('.')[3], y, z]), 'InvalidShare'])
  rows.push(['threshold-uppercase-tag', restore([x.slice(0,-8) + shares[0].split('.')[3].toUpperCase(), y, z]), 'InvalidShare'])
  rows.push(['threshold-y-p-minus-1', restore([x.split('.')[0] + '.' + base58(p - 1n) + '.3.' + shares[0].split('.')[3]]), 'TooFewShares'])
  ```
- **Remaining gap:** unexecuted; 102-character maximum envelope already sits
  exactly at `decode_backup.go` fuel 102 (`recovery.bend:980-992`), worth a
  boundary row in the same batch.

### B19 · cross-split integrity

- **Requirement / pin:** `0140.md:99` (common tag/threshold), `:113` (tag
  compare aborts).
- **Current code path:** `include_backup:1006-1012` (tag/threshold equal,
  distinct x) then `check_secret`/`confirm_tag` `:1028-1034`.
- **Verdict: CONFORMANT.** Two splits of the same key share tag and threshold
  but not the polynomial; a mixed quorum must reach interpolation and fail at
  the tag, never `MixedShares`.
- **Distinguishing case:** `n24-b19-cross-split-quorum` (2 shares of split A +
  1 of split B, distinct x → `WrongIntegrity`) vs
  `n24-b19-cross-split-quorum-a-reconstruct` (pure A succeeds).
- **Exact proposed patch:**
  ```js
  const tapeAlt = Array.from({length: 9}, (_, i) => createHash('sha256').update('cross-split-' + i).digest())
  const madeAlt = generate(3, 5, tapeAlt)
  rows.push(['threshold-cross-split-quorum', restore([made[0], made[1], madeAlt[0]]), 'WrongIntegrity'])
  ```
- **Remaining gap:** unexecuted.

### B20 · split negatives

- **Requirement / pin:** `0140.md:27` (key in `[1, n−1]`), `:54-61` (64-byte
  seed, 32-byte blocks).
- **Current code path:** `split_shares:933-935` (seed exactly 64 + bytes,
  `block_ok(key)`), `split_valid:918-929` (precedence pair → cap → secret →
  randomness), `key_tag:816-817` via `Scalar.secret_from_bytes`
  (`scalar256.bend:924-952`: rejects zero and ≥ n), `defining_points:897-908`
  and `draw_x:835-840` (`block_ok` per block).
- **Verdict: CONFORMANT.** Existing fixture covers zero key only
  (`threshold-bad-secret`).
- **Distinguishing case:** `n24-b20-{seed-63,seed-65,tape-31,key-31,key-order,
  key-p-minus-1,key-zero}`.
- **Exact proposed patch:**
  ```js
  const generateWith = (k, blocks, sd = seed) => { /* generate() extended with a seed arg */ }
  rows.push(['threshold-seed-63', generateWith(secret, tape, seed.slice(0, 63)), 'InvalidRandomness'])
  rows.push(['threshold-seed-65', generateWith(secret, tape, Buffer.concat([seed, Buffer.from([64])])), 'InvalidRandomness'])
  rows.push(['threshold-tape-31', generateWith(secret, tape.map((t, i) => i === 5 ? t.slice(0, 31) : t)), 'InvalidRandomness'])
  rows.push(['threshold-key-31', generateWith(secret.slice(0, 31)), 'InvalidSecret'])
  rows.push(['threshold-key-order', generateWith(Buffer.from(n.toString(16).padStart(64, '0'), 'hex')), 'InvalidSecret'])
  rows.push(['threshold-key-p-minus-1', generateWith(Buffer.from((p - 1n).toString(16).padStart(64, '0'), 'hex')), 'InvalidSecret'])
  ```
  (`n` here is the secp256k1 group order; add the same constant used at
  `verified_recovery.mjs:22` to `threshold.mjs`, whose `p` is at `:6`.)
- **Remaining gap:** unexecuted; `generate` currently closes over the seed, so
  the seed parameter is part of the patch.

---

# N25 · BRC-157 recovery (bead bsv-av1e.37)

Public paths: OP-HD subop 6 mnemonic→seed (`bridge.bend:864-871`), subop 9/10
recover entropy/mnemonic (`:782-793`), subop 11 shares→seed (`:834-835`);
JS `brc157SeedFromMnemonic`/`recoverEntropy`/`recoverMnemonic`/
`seedFromRecoveryShares` (`consumer.mjs:606-608,672-696`); C equivalents
(`host.c:1333-1380`). Native wallet endpoint is separately tracked and not
claimed here.

### B25 · recorded widths 24/28, width 0/33, scalar-before-tag, Some{32}

- **Requirement / pin:** `0157.md:55-57` (scalar validation),
  `:124-128` (record/trim/fallback), `:82` (tag check).
- **Current code path:** `recover_entropy.key_width:567-572` (exactly_32 →
  `entropy_decision` → tag shape), `recover_entropy.checked:558-565`
  (scalar error beats tag), `recover_entropy.restore:535-541` (tag compare,
  then `entropy_length_accepted(width) && zero_prefix(drop)`),
  `recovered_width:521-526`.
- **Verdict: CONFORMANT.** Width 0/33 → `InvalidEntropyWidth` (tag-valid key);
  key = n → `EntropyScalarRange` even with a wrong tag; `Some{32}` on a
  leading-zero 32-byte key returns all 32 bytes.
- **Distinguishing case:** `n25-b25-{width-0,width-33,key-order-before-tag,
  some32-leading-zeros}` plus `n25-b25-b26-*-recorded`.
- **Exact proposed patch:** rows in `verified_recovery.mjs`:
  ```js
  ['shares-honors-recorded-24', recover(v24, 24), [v24.entropy, v24.key]],
  ['shares-honors-recorded-28', recover(v28, 28), [v28.entropy, v28.key]],
  ['shares-rejects-width-0', recover(mnemonic, 0), 'InvalidEntropyWidth'],
  ['shares-rejects-width-33', recover(mnemonic, 33), 'InvalidEntropyWidth'],
  ['shares-scalar-range-before-tag', recover(mnemonic, 16, '00000000', keyBytes(n)), 'invalid:scalar-range'],
  ['shares-some32-leading-zeros', recover(lz32, 32), [lz32.key, lz32.key]],
  ```
  with `v24`/`v28`/`lz32` taken from the recorded rows of
  `n25_vectors.jsonl` (24B/28B/32B genuine-leading-zero cases).
- **Remaining gap:** `recover_entropy` returns the *padded* key as its second
  field (`:533`), so a fixture must compare `entropy_key` as well as `entropy`;
  no row exists today for widths 24/28.

### B26 · fallback ladder and the leading-zero caveat

- **Requirement / pin:** `0157.md:128` (SHOULD NOT effectively - the heuristic
  is explicitly a guess; failure probability `2⁻³²` is pinned).
- **Current code path:** `fallback_width:508-519`, `recovered_width:521-526`.
- **Verdict: CONFORMANT** (D5). Ladder 16→16, 12/13→20, 8→24, 4→28, 0→32.
- **Distinguishing case:** `n25-b25-b26-{20B-4,24B-8,28B-12,32B-4}-fallback`
  (mis-trim) vs the matching `-recorded` rows (exact). The 20B fallback and
  24B/28B fallback all collapse to the same 16-byte tail - a useful red flag
  assertion.
- **Exact proposed patch:** extend `verified_recovery.mjs` with ladder rows
  `L=8→24`, `L=12→20`, `L=13→20`, `L=17→16`, plus the caveat pair:
  ```js
  ['shares-fallback-mistrims-leading-zeros', recover(lz32), [lz32.tail28, lz32.key]],
  ['shares-recorded-width-keeps-leading-zeros', recover(lz32, 32), [lz32.entropy, lz32.key]],
  ```
- **Remaining gap:** unexecuted rows; `recover_mnemonic` at the mistrimmed width
  should also be asserted to *differ* from the original sentence (oracle
  records both sentences).

### B27 · 15/18/21-word end-to-end

- **Requirement / pin:** `0157.md:120-128` (accept 12–21 words, pad left,
  record length, trim on share recovery).
- **Current code path:** `import_mnemonic:496-497` → `mnemonic_fits:480-487`
  → `Profile.mnemonic_input` (`pkgs/protocols/hd.bend:1288-1290`; count
  `:1054-1067`, wordlist, checksum `:1264-1290`) → `entropy_decision:439-440`
  → `padded_entropy:405-406`; split as N24; `recover_entropy:576-577` →
  `recover_mnemonic:593-594` → `Hd.mnemonic_from_entropy`
  (`pkgs/crypto/hd.bend:604-605`) → `Hd.seed_from_mnemonic_nfkd`
  (`:534-535`).
- **Verdict: CONFORMANT.** Existing executed fixture covers 12 words only
  (`threshold-brc157-12word-roundtrip`).
- **Distinguishing case:** `n25-b27-{15word,18word,21word}-{import,split,
  recover,fallback}`: exact sentence, `seed`, `root_key` and `xprv` at
  `m/0'/0'` from the independent oracle. 11-word → `WrongWordCount`;
  uppercase word → `UnknownWord`.
- **Exact proposed patch:** JS rows `s12-10`…`s12-16` and C rows
  `s12-10`…`s12-16` in `PROPOSED-CONSUMER-TESTS.md` §§1-2; Bend-direct
  threshold case mirroring the existing 12-word row
  (`threshold.mjs:63-76`) for each width.
- **Remaining gap:** unexecuted. No 15/18/21-word row exists in any suite.

### B30 · `recover_mnemonic` negatives

- **Requirement / pin:** `0157.md:82` (tag binds shares), `:111-118` (recovery
  must accept either artifact and arrive at the same entropy).
- **Current code path:** `recover_mnemonic:593-594` → `recover_entropy` chain
  (as B25).
- **Verdict: CONFORMANT.** Wrong tag → `IntegrityMismatch`; malformed tag →
  `InvalidIntegrityTag`.
- **Distinguishing case:** `n25-b30-mnemonic-wrong-tag`,
  `n25-b30-mnemonic-malformed-tag`.
- **Exact proposed patch:**
  ```js
  const replayWith = (vector, length, tag = vector.tag, key = vector.key) => {
    const restored = bend.recover_mnemonic(tag, bytes(key), width(length))
    return restored.$ === 'Done' ? items(restored.value) : error(restored)
  }
  ['mnemonic-replay-rejects-wrong-tag', replayWith(mnemonic, 16, '00000000'), 'IntegrityMismatch'],
  ['mnemonic-replay-rejects-malformed-tag', replayWith(mnemonic, 16, '2f904d4z'), 'InvalidIntegrityTag'],
  ```
- **Remaining gap:** unexecuted; only the positive replay exists.

### B31 · C/JS parity after exposure

- **Requirement / pin:** `0157.md:88-99` (root key from the sentence seed,
  empty passphrase default) and `:177` (pinned root key).
- **Current code path:** S12 callers `conformance/core-wave-8/S12/
  recovery_callers.mjs` and `recovery_caller.c` (12-word only); S13 demo
  `conformance/core-wave-8/S13/offline_recovery_demo.mjs` and
  `offline_recovery_caller.c` (split→discard→reconstruct→recover→derive).
- **Verdict: PARTIAL.** 12-word parity is executed in Wave 8; 15/18/21-word,
  genuine-leading-zero, malformed and no-partial-secret C/JS rows are proposed
  here but unexecuted.
- **Distinguishing case / patch:** `PROPOSED-CONSUMER-TESTS.md` §§1-3
  (`s12-10`…`s12-22`), including sentinel-buffer assertions and the NUL-share
  row (C must pass `(ptr,len)` and get `InvalidShare`, never truncate at NUL -
  `bridge.bend:104-109` maps every byte to a `Char`, so this is reachable).
- **Remaining gap:** consumer rebuild + C/JS run in the coordinator's queue;
  native wallet endpoint separately tracked.

### Malformed-input and layer-parity matrix

Expected values are in `n25_vectors.jsonl`; "Bend" is the domain error after
the host shape gates, JS/C are the wrapper statuses.

| Input | Bend | JS | C | Note |
|---|---|---|---|---|
| 11 or 13 words | `WrongWordCount` | `invalid-format` | `BENDBSV_INVALID_FORMAT` | subop 6 / library `import_mnemonic` |
| uppercase word | `UnknownWord` | `invalid-format` | `BENDBSV_INVALID_FORMAT` | exact wordlist match |
| bad checksum | `BadChecksum` | `invalid-format` | `BENDBSV_INVALID_FORMAT` | |
| zero-entropy valid sentence | `EntropyZero` | `invalid-format` | `BENDBSV_INVALID_FORMAT` | `0157.md:57` |
| tag 7 chars | `InvalidIntegrityTag` | `bad-argument` | `BENDBSV_BAD_ARGUMENT` | host length gate (D4) |
| tag uppercase | `InvalidIntegrityTag` | `invalid-format` | `BENDBSV_INVALID_FORMAT` | |
| key 31 B | `EntropyLength` | `bad-argument` | `BENDBSV_BAD_ARGUMENT` | host key-length gate |
| key = n, wrong tag | `EntropyScalarRange` | `invalid-format` | `BENDBSV_INVALID_FORMAT` | scalar precedes tag |
| width 0/33 | `InvalidEntropyWidth` | `bad-argument` | `BENDBSV_BAD_ARGUMENT` | host width map |
| nonzero bytes under trim | `InvalidEntropyWidth` | `invalid-format` | `BENDBSV_INVALID_FORMAT` | |
| 257 share fields | `ShareResourceLimit` | `resource-limit` | `BENDBSV_RESOURCE_LIMIT` | local cap D1 |

**No partial secret output:** `decode_reply_payload`
(`host.c:187-207`) writes `payload_out`/`payload_len` only on `BENDBSV_OK`;
failure frames are required to carry zero payload (`:193-196`). JS
`callBridge` (`consumer.mjs:176-195`) returns a bare status object on failure,
and `execute_cstr` (`host.c:416-435`) leaves the caller buffer untouched on
error. The sentinel assertions in `PROPOSED-CONSUMER-TESTS.md` are the
regression that keeps this true.

---

## Remaining gaps (explicit)

1. Every proposed fixture/consumer row is unexecuted. This worker was not
   allowed to run Bend, fixtures or builds; the coordinator owns the heavy
   queue.
2. B5's 256-share runtime and the m=256 OP-HD reply size are unmeasured
   (bounded by calculation only).
3. B13's tape-level exhaustion is deliberately untested: it needs an HMAC
   preimage search.
4. The `recovery.bend` header sentence proposed for D2 is not applied (no
   source edits in this package).
5. Native wallet endpoint (sibling `bendbsv-wallet`) is out of scope and was
   not touched.

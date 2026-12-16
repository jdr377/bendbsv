# P13–P14 · Static audit: BRC-140/157 recovery exposure + BRC-225 TKQR1

- **Role / scope owned:** this file only (`conformance/core-wave-7/P13-P14/NOTES.md`).
  No other file was edited. **No `bend`, proof, `verify.ps1`, or `--verdict` run** —
  static inspection only, per tasking. All "expected" outcomes below are derived by
  reading the cited code, not by execution in this audit.
- **Starting SHA (BendBSV):** `ae6a2804e2ef923522f2847eb83f843d6fd8dc34`
  (`ae6a280` "Plan Wave 7 …"). Working tree also has unrelated pending
  `LAWS.bend`/`PROOF.bend`/`inscriptions_contract_runner.bend` edits (P01/P02) —
  not touched, not relied on.
- **Sibling wallet:** `E:\bendbsv-wallet` @ `0c2ba70` (read-only inspection for
  `native-c/wallet_endpoint.c`; no sibling file edited).
- **Beads:** P13 = `bsv-av1e.37`; P14 = `bsv-h1wa.6`.

| Pkg | Production symbol(s) | Pin | Verdict (this audit) | Next independent action |
|---|---|---|---|---|
| P13 | `Recovery.split_shares` (`recovery.bend:933`), `reconstruct_shares` (`:1062`), `recover_entropy` (`:576`), `recover_mnemonic` (`:593`), `import_mnemonic` (`:496`) | BRC-140 `bc0140ee…`, BRC-157 `72a519f7…` (verified below) | **Bend-complete, exposure-missing.** Pure Bend implements the pinned scheme; `library.bend` has no import/capability; consumer exposes only the BRC-157 *seed* gate (`import_mnemonic`), none of the four target ops. | Integrator applies §P13.6 patches (proposed only here), then bounded C/JS parity fixtures §P13.5. |
| P14 | `Ag.encode_frames` (`airgap.bend:653`), `parse_frame` (`:1517`), `collect_add`/`collect_finalize` (`:993`/`:1079`) | BRC-225 `6e456748…` (verified below) | **Parser/collector defects fixed at `25fe912`; claim holds inside the documented 4096/U32 profile. Not "all of §§1–9":** full Vector D bytes unpublished in pin, local caps, no library/consumer/wallet exposure, no quantified collector law, QR host absent. | Integrator pins §P14.5 remaining lanes; exposure decision §P14.6. |

Existing compiled exercisers (not run here): recovery lanes in
`conformance/check_receipts_and_positions.mjs:113` (suite `recovery`, 52 cases,
controls incl. `threshold-dealer`, `threshold-brc157-12word-roundtrip`) from
`conformance/fixtures/recovery/{threshold,verified_recovery}.mjs`; TKQR1 suite
`airgap` (`:107`, 23 cases) from `conformance/fixtures/airgap/tkqr1.mjs`.
Contract runners: `conformance/recovery_contract_runner.bend`,
`conformance/airgap_contract_runner.bend`.

---

## P13 · BRC-140/157 — `pkgs/protocols/recovery.bend`

### P13.1 Pin verification

`planning/brc-coverage.json` BRC-140 (lines 1650–1654) sha256
`bc0140ee806eeeab5052f29c6b7ceaa9e26279d255dbdb685dde140d1831b9f8` and BRC-157
(lines 1836–1840) `72a519f7df9428f5ebc68a689478d28435659a90474c5c6be967ce1e13f6715c`
both **match** SHA-256 computed over `ReferenceRepos/BRCs/key-derivation/{0140,0157}.md`
this audit. Normative text relied on: 0140 §§Field–Reconstruction (lines 19–123),
0157 §§Validation/Imported-mnemonics/worked-example (lines 45–179).

### P13.2 What the Bend module actually implements (inspection)

- **Split** `split_shares(key,n,m,seed,blocks)` (`recovery.bend:933-935`) →
  `split_valid` (`:918-929`): `threshold_pair_ok` = `2≤n≤m` (`:211-212`), local cap
  `m≤256` (`ShareResourceLimit`), `block_ok(key)` = exactly-32B scalar-valid secret
  else `InvalidSecret`, seed exactly 64B + byte-domain else `InvalidRandomness`.
  Defining points `(0,k)` + `n−1` fresh pairs from tape blocks reduced mod `p`
  (`defining_points:897-908`, `random_word:687-689`); share x-coordinates via
  `HMAC-SHA512(seed,[i,attempt,r]) mod p` (`draw_x.valid:828-833`,
  `reduce_digest:691-694` using `2^256 ≡ 2^32+977 (mod p)`), 5 attempts
  (`choose_x` fuel `5n` at `:894`, `AttemptsExhausted`), zero/dup x rejected
  (`fresh_x:696-701`). Tape contract (host duty, not stated at any callsite —
  none exists): `(n−1)*2` defining blocks first, then ≥1 fresh block per attempt.
  Output share text `x.y.n.tag` with canonical minimal Base58 (`encode_field:756-757`,
  zero→`"1"`), tag = first 4B HASH160(compressed pubkey) lowercase hex
  (`key_tag:816-817`).
- **Reconstruct** `reconstruct_shares` (`:1062-1067`): `decode_backup` (`:991-992`,
  102-char fuel) → `share_check` (Base58 charset, threshold ≥2 no leading zeros
  `threshold_ok_text:208-209`, 8-char lower-hex tag `share_integrity_ok:294-295`) →
  `decode_field` canonical `<p` (`:786-787`, re-encode equality at `:772`) →
  every supplied share (incl. surplus) checked for common threshold/tag and
  distinct non-zero x (`include_backup:1006-1012`, `RepeatedCoordinate`/`MixedShares`)
  → first `n` input-order points interpolated at 0 (`reconstruct.enough:1036-1042`)
  → `WrongIntegrity` unless HASH160 tag of reconstructed scalar matches
  (`check_secret:1028-1034`). `TooFewShares` only after all supplied shares pass
  inclusion (`reconstruct.go:1044-1053`, tail room 255 ⇒ max 256 texts).
- **Entropy/mnemonic** `entropy_decision` (`:439-440`): lengths {16,20,24,28,32},
  all-octet, non-zero, scalar `[1,n−1]` on left-padded value. `import_mnemonic`
  (`:496-497`): ≤24-word pre-gate → `Profile.mnemonic_input` (wordlist/checksum/count)
  → `entropy_decision` — so valid-checksum zero entropy (`abandon`×11+`about`) is
  rejected `InvalidEntropy{EntropyZero}`. `recover_entropy(tag,key,width)`
  (`:576-577`): key exactly 32B, tag 8-lower-hex, scalar-valid, tag-vs-HASH160(pub)
  equality (`IntegrityMismatch`), then recorded-width trim (`Some{w}`, must be in
  accepted set and prefix zeros else `InvalidEntropyWidth`) or fallback
  `fallback_width` (`:508-526`) which I traced to exactly
  `max(16, roundUpToMultipleOf4(32−L))` for every leading-zero count `L`
  (16–32→16, 12–15→20, 8–11→24, 4–7→28, 0–3→32). `recover_mnemonic` (`:593-594`)
  re-encodes the *trimmed* bytes — the pinned shorter-import rule.

Documented divergences to keep visible (not silent bugs):
1. `m≤256` local cap vs pin (no maximum) vs TS reference cap 255 — boundary
   255/256/257 differs from both; the 1-byte HMAC counter `i` (`:833`) is why
   256 is the Bend ceiling. Record as local profile.
2. Surplus-share strictness: pin §Reconstruction says duplicates checked among
   shares *used*; Bend checks **all** supplied shares. Stricter, fail-closed.
3. Defining-point/index randomness quality is a host duty: Bend checks shape
   (32B blocks, 64B seed), cannot check freshness/CSPRNG origin.

### P13.3 Exposure audit (the gap)

- `library.bend`: **no** `recovery` import, no BRC-140/157-share capability
  (capabilities `:129-175` end at code 36 + 1001–1008; cap 36 is BRC-75 mnemonic),
  no `example_*` pinning these signatures. Zero grep hits for
  `split_shares|reconstruct_shares|recover_mnemonic|recover_entropy` in the file.
- `adapters/consumer/bridge.bend`: imports `Recovery` (`:14`) **only** for
  `import_mnemonic`, gating OP_HD subop 6 = `brc157SeedFromMnemonic`
  (`op_hd.recovery:649-660`). No share split/reconstruct/recover op exists.
- C/JS consumer: `bendbsv_mnemonic_from_entropy`, `bendbsv_seed_from_mnemonic`,
  `bendbsv_brc157_seed_from_mnemonic`, `bendbsv_brc75_key_from_mnemonic`
  (`bendbsv.h:428-445`, `consumer.mjs:578-611`, `consumer.d.ts:232-235`,
  `capabilities.json:66-77` lists BRC-157 via the seed op only). None of
  `split_shares/reconstruct_shares/recover_entropy/recover_mnemonic` on any surface.
- CLI (`cli/verify*`): no recovery op (out of scope; offline verifier).

### P13.4 Native-C wallet (`E:\bendbsv-wallet\native-c\wallet_endpoint.c` @ `0c2ba70`)

Status: **BRC-75 only.** `restore_recovery` (`:202-213`) reads one mnemonic line
from stdin → `bendbsv_brc75_key_from_mnemonic` → installs `identity.brc75-v1`;
`generate_recovery` (`:164-179`) draws **16-byte** entropy → 12-word sentence via
`bendbsv_mnemonic_from_entropy`; `profile_info` labels scheme only
`brc75-v1|legacy-random` (`:293-294`). Zero hits for `brc157|split_shares|
reconstruct|recover_` in `native-c/` (the two `bendbsv_*` calls above are the only
mnemonic calls). By contrast the sibling **JS** wallet already has a BRC-157 path
(`src/runtime/root_keys.mjs:52-95`, `brc157-v1` via `brc157SeedFromMnemonic`) —
but also no share ops. Recovering a BRC-157 wallet (incl. from shares) in the
native wallet is therefore not a small follow-up: it needs the consumer ops of
§P13.6 first, then a new `identity.brc157-v1` key-file scheme in the sibling
(proposed under §P13.6d; sibling edits are outside this package's ownership).

### P13.5 Remaining exact test cases (add to `threshold.mjs`/`verified_recovery.mjs`)

Already covered (do not duplicate): independent-dealer 3-of-5 equality, published
`(3,5)` vector `2f804d43`, all 10 subsets reordered, extra valid share, tampered-y
→`WrongIntegrity`, mixed tag/threshold →`MixedShares`, duplicate/zero-x →
`RepeatedCoordinate`, `<p`/leading-zero-`03` canonical rejects, `n/m` bad counts
(1/2, 4/3, 2/257), zero secret, short tape, repeated defining knot, 12-word
BRC-157 roundtrip (recorded 16 + fallback), entropy scalar boundaries `n−1/n/n+1`,
zero/nonbyte/15B/oversized, checksum/unknown/25-word rejects, recorded-width
honored at 20, invalid width 17, non-zero trim reject, fallback at L=3/L=4.

Still missing — each with expected outcome traced from §P13.2:

18. **Split boundaries:** `n=m=2` with exactly 4 tape blocks → `Done`, 2 shares,
    dealer-equal; `n=2,m=256` (tape `2+256`) → `Done`, 256 shares (degree-1 interp
    keeps this bounded); seed 63B and 65B → `InvalidRandomness`; one 31B tape
    block → `InvalidRandomness`; key 31B → `InvalidSecret`; key = group order `n`
    (…`4141`) → `InvalidSecret`; key = `p−1` (≥`n`) → `InvalidSecret`.
19. **Decode threshold boundaries** via crafted shares (published x/y, threshold
    text varied): `"256"` parses (single share → `TooFewShares`, *not*
    `ShareResourceLimit`); `"257"` and `"999"` → `ShareResourceLimit`;
    `"1000"` → `ShareResourceLimit`; `"3 "`, `"+3"` → `InvalidShare`.
20. **Surplus strictness pin (divergence §P13.2.2):** valid 3-of-5 quorum +
    surplus duplicate-x share → `RepeatedCoordinate`; + surplus mixed-tag share →
    `MixedShares`; + surplus malformed share (bad Base58 y) → `InvalidShare`.
    (Pins current Bend behavior; integrator records accepted-divergence or fixes.)
21. **Incompatible quorums:** 3 shares from split A + shares from split B of the
    *same* key (same tag/threshold, distinct x, different polynomial) → quorum
    interpolates to wrong scalar → `WrongIntegrity` (not `MixedShares`).
    Threshold+tag both forged consistently on all shares → `WrongIntegrity`.
22. **Precedence:** `[x,x]` (duplicate, below threshold) → `RepeatedCoordinate`
    (not `TooFewShares`); `[x, wrongTagShare]` → `MixedShares` (not `TooFewShares`);
    257 copies of a valid share → `ShareResourceLimit`.
23. **Field canonical edges:** y with leading `1` → `InvalidShare`; empty fields
    `"..3.<tag>"`, `"x..3.<tag>"`, `"x.y.3."` → `InvalidShare`; uppercase tag in
    reconstruct path → `InvalidShare`; y = base58(`p−1`) accepted by `decode_field`
    (quorum then fails/succeeds per tag — pin via single-share `TooFewShares`).
24. **Retry machinery (helper-level):** `fresh_x(0,Nil{})==False{}`;
    `choose_x(0n,seed,0,0,Nil{},Retry{blocks})==Fail{AttemptsExhausted{}}`.
    Note: forcing an HMAC x-collision at fixture level is a preimage search —
    do not promise a tape-level collision fixture; helper-level is the exact pin.
25. **`recover_entropy` widths/precedence:** recorded widths 24 and 28 honored on
    keys with 8/4 leading zero bytes (oracle-generated tags); width `0` and `33`
    (tag-valid key) → `InvalidEntropyWidth`; key = `n` with a tag →
    `InvalidEntropy{EntropyScalarRange}` (scalar gate precedes tag compare);
    `Some{32}` on a 32B key with 4 genuine leading zeros returns all 32B
    (recorded width must override fallback).
26. **Fallback ladder:** oracle keys with L=8→width 24, L=12→20, L=13→20,
    L=17→16 (floor), each `recover_mnemonic(None)` → words of the trimmed length.
    Documented caveat case: 32B entropy with 4 genuine leading zeros +
    `None` → 28B sentence (≠ original 24 words); `Some{32}` → original words.
27. **Shorter imports end-to-end:** 15/18/21-word sentences (entropy `0x7f×20/24/28`
    via fixture-generator wordlist) → `import_mnemonic` padded key → split 2-of-3
    → any 2 → `recover_mnemonic(Some{20|24|28})` reproduces the exact sentence.
    Only the 12-word instance exists today. Plus: 11-word → `WrongWordCount`;
    one uppercase word → `UnknownWord`.
28. **`recover_mnemonic` negatives:** wrong tag → `IntegrityMismatch`;
    malformed (non-hex / 7-char) tag → `InvalidIntegrityTag`.
29. **Post-exposure C/JS parity (after §P13.6):** identical vectors through C and
    JS — split (exact share strings), reconstruct (subset), recover_mnemonic
    (exact words), composed shares→seed; host-side rejects before Bend:
    key≠32B, seed≠64B, tape length not multiple of 32, share text >102 chars or
    containing NUL/newline (C API must take `(ptr,len)`, never C-strings, for
    shares), >256 share texts, width byte ∉ {0,16,20,24,28,32}. Root-key check:
    recovered 12-word sentence → BRC-157 seed → `m/0'/0'` ==
    `27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55`
    (pin 0157:177), `m/0'/1'` distinct, root ≠ entropy key.

### P13.6 Exposure patches needed (PROPOSED ONLY — integrator owns)

**(a) `library.bend`** — after the `SpendPolicy` import (`:79`), add
`import ./pkgs/protocols/recovery.bend as Recovery`; capabilities (codes 37/38 are
free; existing max sequential is 36):

```bend
Capability{37, 140, "Threshold key sharing via Shamir secret sharing (BRC-140)", Scope{1, 1, 1, 0}, True{}, "Recovery.split_shares/reconstruct_shares over Fp; host supplies 64-byte seed and fresh 32-byte tape blocks; local profile m<=256; integrity tag is a checksum, not authentication"},
Capability{38, 157, "Entropy-rooted backup and recovery (BRC-157 share path)", Scope{1, 1, 1, 0}, True{}, "Recovery.import_mnemonic/recover_entropy/recover_mnemonic with recorded-width and fallback trimming; root derivation via Hd (m/0'/0')"},
```

plus signature-pinning examples in the existing style:
`example_recovery_split() -> Result<…, Recovery.ShareError, +List<String>>`,
`example_recovery_reconstruct()`, `example_recovery_mnemonic()` (empty-arg calls).
Integrator then runs (not run here): `bend library.bend --check-only`,
`scripts/audit_library_graph.py`, capability-evidence check.

**(b) `adapters/consumer/bridge.bend`** — extend OP_HD (11) with subops 7–11
(next free after 6). Existing shape-mismatch → `[1]`, domain `Fail` → `[29]`,
`ShareResourceLimit` → `[17]` (already allowed for all ops, `protocol.h:134-136`;
no new status codes proposed). Packing (fields are byte strings):

| Sub | Fields after `[sub]` | Bend call | Output payload |
|---|---|---|---|
| 7 split | `key32, seed64, params( n:u16le \|\| m:u16le ), tape` (tape = concatenated 32B blocks) | chunk tape into 32B blocks → `Recovery.split_shares` | shares joined `"\n"` (alphabet has no newline) |
| 8 reconstruct | `share0, share1, …` (≤256, each ≤102B) | `Recovery.reconstruct_shares` | 32B key |
| 9 recover_entropy | `tag8(ascii), key32, widthByte` (0=None else 16/20/24/28/32) | `Recovery.recover_entropy` | trimmed entropy bytes |
| 10 recover_mnemonic | same as 9 | `Recovery.recover_mnemonic` | sentence (cstr) |
| 11 shares→seed | `widthByte, passphrase, share0…` | reconstruct → `Recovery.key_tag` → `recover_entropy` → `Hd.seed_from_mnemonic_nfkd` (mirror `op_hd.recovery:649-652`) | 64B seed |

**(c) Consumer surfaces:** `protocol.h` no change needed for (b) except none
(OP_HD `domain_status` already allows 1/17/29). `host.c`: `impl_split_shares` etc.
mirroring `impl_seed_from_mnemonic:1259-1271` (validate lengths above, split tape
only as opaque bytes — Bend chunks it; `execute_cstr`-style for 7/10,
`execute_raw` with out-length for 8/9/11); declarations + session variants in
`bendbsv.h` after `:445`; `consumer.mjs` wrappers after `:611` + `consumer.d.ts`
after `:235`; register symbols/BRC-140 in `capabilities.json` consumer block and
`CAPABILITIES.md`/`README.md` rows. Names proposed: C
`bendbsv_split_shares`, `bendbsv_reconstruct_shares`, `bendbsv_recover_entropy`,
`bendbsv_recover_mnemonic`, `bendbsv_brc157_seed_from_shares`; JS camelCase twins.

**(d) Sibling (external, do-not-edit-from-here):** `bendbsv-wallet/native-c/
wallet_endpoint.c` — new `restore-shares` CLI (shares on stdin lines + recorded
width arg) calling `bendbsv_brc157_seed_from_shares` → BIP-32 `m/0'/0'` →
`install_identity(path,"identity.brc157-v1",…)`; `profile_key_file`/`profile_info`
extended to the third scheme; `generate-recovery-brc157` drawing 32B entropy in
`[1,n−1]`. JS wallet `root_keys.mjs` gains the parallel share entrypoint.
Until (b)/(c) land, neither wallet can offer share recovery.

---

## P14 · BRC-225 TKQR1 — `pkgs/protocols/airgap.bend`

### P14.1 Pin verification

`planning/brc-coverage.json` BRC-225 (lines 2634–2638) sha256
`6e456748f0b0df72be2e6c1e2a25a82222f7e197e9e19f3647cde77fe369eb5d` **matches**
SHA-256 computed over `ReferenceRepos/BRCs/peer-to-peer/0225.md` this audit.

### P14.2 Embedded-zero bug — verified FIXED by inspection

Pre-fix defect (spot-check `planning/brc-spot-checks/0225-…md` §2, at `25fe912`'s
parent): `leading_zero_inner` flagged **any** non-final `0`, so canonical
seq/total containing `0` were rejected. Current code (`git diff 25fe912 HEAD --
pkgs/protocols/airgap.bend` is empty — file unchanged since that commit):

- `parse_dec_strict` (`airgap.bend:733-740`) rejects only `0` followed by another
  char (`SCon{Chr{48}, SCon{_,_}}`); `"0"` alone passes. `parse_dec_go`
  (`:723-731`) accumulates every digit with overflow pre-check
  (`acc<429496729 ∨ (acc==429496729 ∧ d<'6')`) **before** multiply-add.
  Traces: `10→10, 100→100, 101→101, 110→110, 1000→1000` all `Done`;
  `"00"/"01"/"010"` → `Fail{BadSeq}` (remapped to `BadTotal` for the total field,
  `:1441-1449`); `"4294967296"` → `Fail` (law `bsv_plan_cat_airgap_decimal_overflow`,
  `LAWS.bend:16042-16043`; internal-zero law `:16039-16040` pins `"101"`).
- Encoder `u32_dec` (`:529-548`) traced for 10/100/101/110 → `"10"/"100"/"101"/"110"`,
  and `"0"` for zero — canonical, no leading zeros. Existing fixture lanes
  `100@1`/`102@1` in `tkqr1.mjs:30-35` already exercise seq 10/100/101 + totals
  100/102 through encode→parse→collect, but see §P14.5 T-01 for the explicit
  frame-level pins still missing.

### P14.3 Clause-by-clause inspection vs pin §§2–7

| Pin rule | Bend disposition (traced) |
|---|---|
| Grammar `TKQR1\|tag\|seq\|total\|chunk64`, exactly 5 fields, literal prefix (§2) | `split_frame` (`:703-713`) + count gate (`:1514-1515`) + `seg_eq "TKQR1"` (`:1482`). Extra `\|` → `FieldCount` (spec limit-5 model would class chunk-`\|` as bad chunk char — both reject, error class differs). |
| Tag: 16 lowercase hex (§§2–3) | `hex16_step` (`:755-790`) accepts only `0-9a-f` (uppercase `A-F` → invalid → `BadTag`); length exactly 16 (`:843-844`); emission lowercase (`hex_digit_pick:493-498`). `frame_tag` = SHA-256[0:8] (`:553-554`). |
| seq/total: no leading zeros, `seq<total`, `total≥1` (§2) | §P14.2 + `parse_done_f` seq<total (`:1404-1405`) + total∈[1,4096] gate (`parse_chunk_gate:1438-1439`). |
| Chunk: padded b64url, decoders SHOULD accept unpadded (§4) | Emit padded (`b64url_padded_encode:390-391`); decode accepts padded **or fully-unpadded**, rejects partial pad and len≡1 (mod 4) (`b64url_padded_pick:375-383`); `Common.b64_decode` enforces final-quantum padding + zero trailing bits (`common.bend:516-517,747-750`). `+`/`/`/space/`=`-mid-chunk → `BadChunkChar`. |
| Empty chunk only for empty-payload frame (§§2,5) | `parse_empty` requires `total==1` (`:1417-1433`); encoder empty payload → single `…\|0\|1\|` (`:632-637`); `m==0` → `BadChunkSize` checked before empty branch (`:644-651`) — matches §5 step order. |
| Encode: raw slicing, `total=ceil(len/m)` (§5) | `split_chunk`/`encode_next` (`:589-620`), `ceil_frames:566-571`; **4096 cap added** `encode_bounded:625-630` (`SlotsExhausted`) — pre-fix encoder was uncapped while parser capped at 4096 (round-trip break, now closed). |
| Collector: first-seen tag/total lock, mixed reject, dup overwrite, seq range (§6) | `collect_first:930-931` locks; tag checked before total (`:966-974`); `replace_slot:875-880` last-wins for identical **and** conflicting duplicates (spec §6.5); cap accounting restored on replace (`collect_insert_nonzero:939-944`, zero-cap path `:932-937`); constructed-frame gates total/seq/tag/chunk (`collect_add:993-998`). Duplicate no longer consumes capacity (pre-fix defect, fixed). |
| Completeness + finalize: name missing, concat order, mandatory tag re-verify (§6) | `collect_missing`/`missing_go:1057-1063` (ascending indices); `collect_finalize:1079-1086` → `MissingSlots{indices}` or in-order concat + recomputed-tag gate → `PayloadHashMismatch` (`:1046-1048`). Pre-fix `MissingSlots{}`/`CrcMismatch` defects fixed at `25fe912` (error renamed, indices added). |
| Fail-loud table (§7) | Distinct variants (`:115-128`): `BadFramePrefix/FieldCount/BadSeq/BadTotal/BadTag/BadChunkChar/TagMismatch/TotalMismatch/MissingSlots/PayloadHashMismatch/SlotsExhausted`. |
| Whitespace: canonical none, decoder SHOULD strip edges (§2) | `strip_ws:700-701` strips space/\t/\n/\v/\f/\r both ends; encoder emits none. Interior space → field-specific reject (law `parse_frame_interior_space`, `LAWS.bend:10044`). |

Remaining **documented divergences** (fail-closed, not corruption):
(a) `total>4096` and decimals `≥2^32` rejected though pin grammar is unbounded —
local profile, module header (`:39-40`); (b) `seq≥total` rejected at parse
(`BadSeq`) vs §6.5 reference "MAY ignore/store" — aligned with §Security (pin
line 207) SHOULD-reject; spec-internal tension, integrator should pin the choice;
(c) extra-`|` error class (above); (d) finalize on never-started collector →
`MissingSlots{Nil{}}` (no total locked, `collect_finalize:1083-1084`) — cannot
name indices that don't exist yet; (e) QR rendering/camera/default-800 absent —
typed `Unavailable{}` ports (`:49-56`), host duties per pin §8.

### P14.4 The `25fe912` / `bsv-h1wa.6` claim — assessed

Claim as tasked: "`25fe912` fixed all except unpublished D bytes." Evidence:
commit `25fe912e…` message + stat (44 files; `airgap.bend` 259 lines changed,
`tkqr1.mjs` added, laws `internal_zero`/`decimal_overflow` added,
`LEGACY-LAW-SCOPE.md:365-366` rows); `git diff 25fe912 HEAD` shows
`airgap.bend`/`recovery.bend` unchanged since. Against the pre-fix spot-check
defect list, each item is verifiably fixed in current code: leading/internal
zeros (§P14.2), uppercase tag acceptance (now lowercase-only), duplicate-capacity
drain (now restored), payload-less `MissingSlots` (now named indices),
`CrcMismatch` naming (now `PayloadHashMismatch`), encoder cap asymmetry (now
`SlotsExhausted` + parse/collect 4096 gates), constructed-frame `collect_add`
gates (now `:993-998`).

**Verdict: substantially true, but overbroad as stated.** True for the enumerated
parser/collector defects *inside the 4096/U32 profile*. Not true for "all" of
BRC-225: (1) Vector D full bytes are genuinely unpublished in the pin — §Vector D
(lines 175–190) gives only headers + frame-0 prefix `eyJ2IjoxLCJ0eXBl…` (ellipsized),
payload described but not given, reference ports "not published" (line 194) — so
no implementation can reproduce D's five 268-char chunks from the pin; retained
fixture checks only the published prefix (`tkqr1.mjs:43-45`) plus a same-dimension
synthetic 1000@200 oracle. (2) Local caps (a) above. (3) No exposure: `library.bend`
has no `airgap` import/capability (grep zero), no TKQR1 symbol in
`adapters/consumer/` C/JS, no wallet QR flow — interop is Bend-fixture-level only.
(4) No quantified encode∘collect law — closed `{==}` laws only
(`LAWS.bend:9526-9539,10044,16039-16043`). (5) §8 rendering/default-800 host work.

### P14.5 Remaining exact test cases (add to `tkqr1.mjs`)

Already covered: A/B/C encode+collect (reversed), 1000@200 / 100@1 / 102@1 oracle
equality, D-prefix parse, corrupt-replace (→success), corrupt-last
→`PayloadHashMismatch`, mixed→`TagMismatch`, inconsistent→`TotalMismatch`,
missing `[0,2,3]`, unpadded+edge-whitespace accept, partial-pad reject, nonbyte
payload, constructed total=`2^32−1`→`BadTotal`, 11-case invalid battery
(uppercase tag char, bad hex, empty seq, `01` seq, `02` total, seq/total overflow,
4097 total, `+` char, truncated, trailing `|` — battery asserts only `Fail`, not variants).

Still missing:

31. **Canonical decimal frame pins:** `parse_dec_strict` `"10","100","101","110"`
    → values; `"0"`→0; `"00","01","010",""`,"12a3","+10" → `BadSeq`.
    Frame-level: parse frames with seq/total `10/20`, `100/110`, `101/110`,
    `110/111` → `Done` with exact seq/total; encode `110@1` and `101@1` payloads,
    collect reversed → exact bytes.
32. **Error-variant pins:** total `"01"`/`"001"` → `BadTotal` (not `BadSeq`);
    seq `"01"` → `BadSeq`; uppercase tag at **last** char (`…E9`) and mixed-case
    → `BadTag`; tag lengths 15/17/0 → `BadTag`.
33. **Prefix/case:** `"tkqr1|…"` → `BadFramePrefix`; `"TKQR1 |…"` (space before
    `|`) → reject (pin variant); leading tab/VT/FF + trailing CRLF frame → `Done`.
34. **Chunk rules:** `/` in chunk → `BadChunkChar`; `"QQ==QQ=="` and `"===="`
    → `BadChunkChar`; chunk `"="` → `BadChunkChar`; unpadded `"QQ"` → `Done [65]`;
    non-canonical trailing bits `"QR"` (pad-completed) → `BadChunkChar`
    (pins Bend-strict vs pin silence — record as profile decision);
    len≡1 mod 4 `"QQQQQ"` → `BadChunkChar`; interior space in chunk →
    `BadChunkChar`; empty chunk with `total=2,seq=0` → `BadChunkChar`.
35. **Encode boundaries:** empty payload with `m=0` → `BadChunkSize`;
    payload len exactly divisible by `m` → no trailing empty frame (assert total);
    len 4096 @ m=1 → `Done` 4096 frames (cap boundary, positive);
    len 4097 @ m=1 → `SlotsExhausted` (encoder lane missing today).
36. **Collector partial→reordered→complete (stepwise, task wording):** 5-frame
    set — add seq2 → finalize `MissingSlots[0,1,3,4]` and `collect_missing`
    `[0,1,3,4]`; add seq2 duplicate → unchanged missing; add seq4, seq1 → missing
    `[0,3]`; add seq3, seq0 (dup) → finalize `Done` exact payload; finalize again
    → same `Done`. (Today's helper only finalizes at the end.)
37. **Conflicting duplicates at cap:** fill total=4096 collector with seqs
    0..4095, re-add seq0 with different valid bytes → accepted (replace, cap
    intact), finalize → `PayloadHashMismatch`; re-add seq0 original bytes →
    finalize `Done`. Pins `collect_insert_zero` found-path.
38. **Constructed-frame gates:** total 0 → `BadTotal`; seq==total → `BadSeq`;
    tag 7 bytes → `BadTag`; empty chunk total=2 → `BadChunkChar`; chunk byte 256
    → `BadChunkChar`; total 4097 → `BadTotal`.
39. **Precedence:** second frame wrong tag **and** wrong total → `TagMismatch`
    (tag first). Empty collector finalize → `MissingSlots[]` (pin current §P14.3d).
40. **Every emitted frame parses + canonical re-emission:** matrix payload
    lengths {0,1,2,3,10,100,101,110,1000} × m {1,2,3,8,800}: each emitted frame
    `parse_frame == Done`, `tkqr1_frame_str(tag,seq,total,bytes)` == original
    string byte-for-byte, collect(reversed) == payload. (Avoid 4096@1 here;
    covered separately in 35.)
41. **Vector D:** obtain/publish full 1000-byte payload + five frame strings from
    the reference (unpublished, pin line 194) **or** formally record the
    same-dimension synthetic oracle as the D definition in capability evidence.
    Until then D remains prefix-only — this is the one `25fe912`-external item
    that is genuinely unfixable from the pin.
42. **Optional general proof (integrator/LAWS, not fixture):** quantified
    `collect(encode(p,m))==p` and parse∘emit identity under explicit
    `total≤4096`, decimal `<2^32` preconditions. Currently closed examples only.

### P14.6 Exposure patches needed (PROPOSED ONLY — integrator owns)

**(a) `library.bend`** — add `import ./pkgs/protocols/airgap.bend as AirGap`
(after `OutpointMetadata`/`SpendPolicy` block; note existing fe256-after-der
ordering comment `:13-14` — airgap already rides imported modules, integrator
verifies with `--check-only` + `scripts/audit_library_graph.py`):

```bend
Capability{39, 225, "Animated-QR air-gap transport TKQR1 (BRC-225)", Scope{1, 1, 2, 0}, True{}, "AirGap.encode_frames/parse_frame/collect_add/collect_finalize; local 4096-frame and U32-decimal profile; tag is set-binding only, not authentication; BRC-141 in same module is a distinct protocol"},
```

plus `example_tkqr_encode()` / `example_tkqr_parse()` signature pins.
Scope proof=2 (fixtures) is honest today: no quantified collector law (§P14.5.42).

**(b) Consumer (lower priority; only with (a)):** bridge is stateless-per-call, so
propose **batch** ops under a new opcode rather than an incremental Collector
session: `OP_TKQR1 = 58` in `protocol.h` (next after `OP_WALLET_CERTIFICATE=56`;
57 reserved if §P13.6 takes it — integrator picks one ordering and updates
`valid_wallet_op`/`domain_status` ranges accordingly):
subop 0 encode `(payload, m:u32le field)` → frames joined `"\n"`;
subop 1 parse `(frame)` → `tag8 ‖ seq:u32le ‖ total:u32le ‖ chunk`;
subop 2 collect `(frame…)` → feed in arrival order through
`collector_new/collect_add` then `collect_finalize` → payload bytes
(`MissingSlots` indices surfaced as `29` + documented loss, or text payload);
subop 3 missing `(frame…)` → missing indices as u32le list.
Host prechecks: frame count ≤4096, frame length ≤8192B, else `17`.
C/JS wrappers mirror §P13.6c files. **No wallet QR claim** until a host
renderer/scanner exists (ports stay `Unavailable{}`).

---

## Integrator checklist (commands NOT run in this audit)

1. Apply §P13.6a + §P14.6a (library), §P13.6b/c (consumer), optionally §P14.6b.
2. `bend library.bend --check-only`; `bend adapters/consumer/bridge.bend --check-only`
   (via the repo's bounded WSL harness per AGENTS.md §5/§6 — no resource overrides).
3. Add §P13.5 / §P14.5 lanes to the existing fixture files; run suites `recovery`
   and `airgap` in `conformance/check_receipts_and_positions.mjs` incl. controls.
4. `python scripts/check_capability_evidence.py` after any capability rows change;
   law ledger rows if any law statement changes (none proposed here).
5. Sibling wallet share/BRC-157 restore is a separate repo change (§P13.6d).

*End of static audit. No production code was changed by this package.*

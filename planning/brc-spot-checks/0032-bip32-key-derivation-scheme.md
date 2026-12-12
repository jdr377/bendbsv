# BRC-32: BIP32 Key Derivation Scheme — Spot Check

> Historical review. The [December 12 implementation follow-up](../evidence/brc-p1-bend.md) records the revised behavior, tests and remaining limits.

- **BRC text:** `ReferenceRepos/BRCs/key-derivation/0032.md`
  (55-line narrative incorporating BIP32 by name; pinned SHA-256 in
  `planning/brc-coverage.json`: `c45ec48910a0fe5bc1fce73e964ad2e94a6475dfe9bc33168b82afa5bfe9e4fc`)
- **Normative dependencies read:** external BIP32 as pinned through the
  repo's TS reference (`ts-stack/.../compat/HD.ts`). Provenance caveat:
  BRC-32's own text specifies **none** of HMAC-SHA512 master splits,
  CKD formulas, version bytes, 78-byte layout, fingerprint, or retry
  rules — conformance is to external BIP32 under the repo's mainnet profile.
- **Bend modules reviewed:** `pkgs/crypto/hd.bend` (runtime),
  `pkgs/protocols/hd.bend` (profile boundary only — its
  "Unavailable" markers describe the profile layer, superseded by runtime),
  `pkgs/crypto/kdf.bend` (HMAC-SHA512).
- **Review date / mode:** 2026-12-09; inspection only (runtime entry
  points re-verified). No code changed, no gate re-run.
- **Status:** spot-checked with findings (**conditional pass for pinned
  mainnet profile; Vector 1 only; one parser wrap flaw**).

## 1. What the BRC requires (via incorporated BIP32)

Master: `I = HMAC-SHA512("Bitcoin seed", seed[16..64])`, IL→scalar
(must be in `[1,n)`), IR→chain code; depth 0, fingerprint 0, index 0.
CKDpriv: hardened data `0x00‖kpar‖ser32(i)`, normal `compressed(Kpar)‖ser32(i)`;
`I=HMAC-SHA512(cpar,data)`; `ki=(IL+kpar) mod n`, `ci=IR`, fingerprint =
first4(HASH160(parent pub)). CKDpub: normal only, `Ki=Kpar+IL·G` —
hardened-from-public impossible (spec line 19). Invalid child (IL≥n,
zero child, infinity) → proceed with next index per canonical BIP32
(pinned TS throws instead — Bend offers opt-in retry helper).
Serialization: 78 bytes (version BE4 ‖ depth ‖ fingerprint ‖ childnum
BE4 ‖ chain‖ keydata), xprv `0488ADE4` / xpub `0488B21E`, Base58Check
(4-byte double-SHA256 checksum). Paths `m/44'/0'/0'/0/0` (lines 25–29).

## 2. Bend implementation map

| Requirement | Bend definition (`file:line`) | Notes |
|---|---|---|
| Master HMAC-SHA512, IL/IR split, seed 16–64B, invalid IL rejected | `master` (`pkgs/crypto/hd.bend:83-106`, verified `:105`); HMAC in `kdf.bend:380-393` | Invalid IL → `InvalidMaster` (no wrap/reduce), matches pinned TS |
| CKDpriv hardened+normal, `(IL+kpar) mod n`, zero-child reject | (`hd.bend:158-245` per research) | Zero *tweak* allowed; IL≥n rejected |
| CKDpub normal-only `Kpar+IL·G`, infinity reject | (`hd.bend:187-201`) | Point addition via limb backend |
| Hardened-from-public refusal | Two fences: profile request (`protocols/hd.bend:426-433`) and runtime (`crypto/hd.bend:243-255`, verified `:243,247`) — checked from validated version *before* HMAC | **Unreachable through `derive_child`/`derive_path`** |
| Fingerprint = first4(HASH160(parent pub)) | Computed per child (`crypto/hd.bend:215`); master zero (`:88`) | Imported keys' stored fingerprint unauthenticated (inherent) |
| 78-byte codec + Base58Check | Serialize/parse exact (`:339-368, 431` verified encode entry); xpub curve-validated via SEC decode (`public_key.bend:252-263`); decode requires 111 chars/82 bytes | Mainnet versions only (testnet/SLIP-132 excluded by design) |
| Invalid-child retry | `derive_child_retry` opt-in helper (`:262-300`) | Plain `derive_child`/path/bridge do **not** auto-retry |
| BIP39/BRC-75 (adjacent, distinct) | Mnemonic seed PBKDF2 (`:517-535`), BRC-75 = scalar(SHA256(seed)) (`:537-552`) — separate from BIP32 master | No combined mnemonic→master wrapper; caller composes |

Profile layer (`protocols/hd.bend`) owns record/path grammar only; its
`Unavailable` availability markers (pinned by contract lanes) describe
that layer — runtime supersedes them (ledger separation). Do not read
profile unavailability as missing runtime.

## 3. Correctness argument

Master/CKD formulas are the canonical ones (verified constants, correct
HMAC inputs per hardened flag, correct fingerprint source = parent not
child, checked point addition, strict scalar ranges). Hardened-from-public
is enforced twice from validated state, not caller assertion. Codec is
exact-width with checksum and curve validation. This is full-width
256-bit limb arithmetic throughout (no truncation) — correctness reduces
to the already-reviewed scalar/curve substrate plus formula transcription,
which the official vectors pin end-to-end (below).

## 4. Evidence by tier

| Tier | Evidence | Scope limit |
|---|---|---|
| Contract | Typed `ExtendedKey` + profile gates (`protocols/hd.bend:91-374`); runtime version-from-validated-key fences | Profile availability markers are stale-by-layering (§2 note) |
| Vectors | **Official BIP32 Test Vector 1 complete**: master `m`, `m/0'`, `m/0'/1`, `m/0'/1/2'/2/1000000000` xprv+xpub, direct CKDpub `m/0'`-xpub@1, hardened-xpub reject, binary/text codec, bad-checksum/off-curve/short-seed negatives (`conformance/fixtures/hd/runtime_fixtures.jsonl:1-15`); ESM smoke derives `m/0'` exact xprv + hardened-from-neutered reject | **Vectors 2–4 not evidenced** (no lanes; capability assumption's plural "test vectors" overstates if read as all four). Retry lane injects synthetic `InvalidChild` — control-flow evidence, not natural invalid-tweak discovery |
| General proof | Closed helper laws only (seed length, hardened threshold, retry boundaries, tweak ranges, truncated parse) (`LAWS.bend:5929-5969, 11349-11382`) | **No general CKD/Base58 roundtrip law**; `hardened_public_boundary` law proves only the threshold helper despite its name |
| Kernel | Library scope kernel=0 explicitly (`library.bend:94-99,161`) | Inspection-level verdict only |

Repo cross-check: clause `32/bip32-extended-key-codec-and-ckd` is
`delivered-bounded` (wire scope) citing Vector-1 master lane +
hardened-reject fixture + 3 laws — narrower than the suite that exists.

## 5. Gaps, divergences, and adapter-delegated parts

1. **Path-component decimal wrap (minor parser flaw, found by inspection):**
   digit accumulation in U32 (`protocols/hd.bend:444-451, 495-528`) — a
   crafted component like `4294967300` wraps mod 2³² to `4` and is
   *accepted* instead of rejected for exceeding 2147483647. Wrong-index
   derivation from malformed paths; hardened fence unaffected (wrapped
   values stay normal). Fixtures test 2147483648 but not wrap sizes.
2. **Vector coverage:** only Vector 1 (assumption plural overstates).
3. **Retry opt-in only:** path/bridge APIs use single-step derive; BIP32
   next-index semantics require caller to choose `derive_child_retry`.
   Master invalid-IL fails closed (no seed retry) — matches pinned TS.
4. **Mainnet-only profile:** testnet (tprv/tpub) and SLIP-132 versions
   rejected by design (ledger GAP G1); capability assumption doesn't
   state the exclusion (library note does).
5. **Entropy/NFKD host duties:** seed/mnemonic entropy explicit inputs;
   passphrase must arrive already NFKD (validated UTF-8 only).
6. Imported fingerprint/chain-code are unauthenticated data (inherent to
   xpub import; children's fingerprints still computed correctly).

## 6. Verdict

**Conditional pass for the pinned mainnet BIP32 profile.** Master
generation, CKDpriv (hardened+normal), CKDpub (normal), fingerprint/
chain-code propagation, 78-byte/Base58Check codec, and
hardened-from-public refusal are correctly implemented and pinned by the
complete official Vector 1 (text+binary+CKDpub direct+negatives).
Qualifications: Vectors 2–4 unevidenced, retry is opt-in not default,
testnet/SLIP-132 excluded, and the path-parser U32 wrap flaw (§5.1)
should be fixed. `delivered-bounded` is accurate; "verified against
official BIP32 test vectors" should be narrowed to Vector 1.

## 7. Suggested follow-ups (separate tasks, not done here)

- Fix decimal accumulation overflow (reject >2147483647 pre-wrap); add
  wrap-size path lane.
- Add Vectors 2–4 lanes (cheap: seeds/paths already known) and narrow
  the capability assumption wording.

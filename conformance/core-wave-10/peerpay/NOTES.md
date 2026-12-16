# Sweep 10 T18–T20 notes (worker-e, `bsv-j64p.268`)

Scope: PeerPay/DID production path (T18), CHIRP grants/identifier/MIME/HMAC
routing (T19), public identity ops bound to C/JS parity evidence (T20).
Hard constraints honoured: no Bend, proof, conformance, build, Python or Node
execution in this lane; read/grep/edit only. No `LAWS.bend`/`PROOF.bend`/
`library.bend`/`adapters/consumer/**`/`planning/**` edits. Full-width curve
points stay in lane fixtures, not laws (AGENTS §3.3); no law change is
proposed, so no ledger row is needed from this lane. Evidence tiers are kept
separate: contract (clauses below), vectors (fixtures, exercised later),
general proof (existing `bsv_w6b_*` laws only), kernel (none claimed).

**Allocation (T02, not renumbered): `66=OP_PAY_IDENT`, `67=OP_CHIRP_URI`,
`68=OP_WALLET_DOCUMENT` (coordinator/T23).** W9 peerpay proposal 61–63 is
superseded; 61–65 are coordinator receive ops. Bridge text in
`BRIDGE_PATCH_66-67.md` uses only 66/67.

Pinned inputs: BRC-98/99/111/112 assignment pins only (no path in this lane —
wallet caps/modules are other lanes; recorded here so they are not silently
dropped); BRC-125/202/370/167/117/232/56 substantive (table §3). BRC-117
coordinator update applied throughout: a **signed short destination is a
NEGATIVE case** (`attest-dest-19`).

## 1. CHIRP module identification

Grep for `chirp_uri_ok|chirp_uri_id|chirp_to_uhrp_url` under `pkgs/` hits
exactly one module: **`pkgs/protocols/resolution.bend`** (CHIRP boundary at
`:1534-1815`, `chirp_uri_ok` `:1791`). That is the CHIRP module owned here.
Spend/brc38/wire/wallet files were not edited.

## 2. Reachability verdicts (library + curve path, traced by read)

| Decision | Production entry | In `library.bend` graph? | Curve/validity path (actual check, not oracle) |
|---|---|---|---|
| BRC-125 PeerPay | `PayIdentifiers.peerpay_uri_decision` (`pay_identifiers.bend:1422`) | **Yes** — import `:89`, capability 1011 `:192` | `parse_peerpay_uri → … → identity_prefix_ok` (`:1362`) → `Common.sec_compressed_ok(bs)` (`:1348`) → `Sec.decode_sec_pubkey` range+curve (`common.bend:889-908`). x≥p, x=p−1, x=0, non-residue all reject `identity-key-not-on-curve`; bad prefix/length/uppercase reject earlier classes. |
| BRC-202 DID | `Idisc.brc202_did_key_decision` (`identity_discovery.bend:1411`) | **No** — module not imported by `library.bend` (grep: no hit) | Prefix `did:key:z` → base58 decode → exactly `e7 01 ‖ P(33B)` with `Common.sec_compressed_ok(rest)` (`:1393`) → canonical re-encode equality (`:1386`). Same curve classes reject. **Blocker B1** until coordinator lands the import+wrapper in §5. |
| BRC-167 CHIRP | `Resolution.chirp_uri_ok` (`resolution.bend:1791`) + **new** `Resolution.chirp_uri_decision` (`:1794`, this lane) | **Yes** — import `:90` | `chirp_uri_id → chirp_uri_ident_checks` (`:1734`): exactly 38 decoded bytes, `ce00` prefix, double-SHA256 checksum, canonical re-encode. No curve key involved. |
| BRC-370 grant keys | `Inscriptions.grant_owner_ok`/`grant_recipient_ok` (`inscriptions.bend:974/944`, read-only here) | **Yes** — import `:68` | Both → `Common.sec_compressed_ok` via `grant_recipient_ok.go` (`:903-908`). `grant_check` order: magic→version→ts→script→outpoint→**recipient→commitment→owner→sig** (`:1218-1348`), so bad keys reject before the signature gate. |
| BRC-117 dest | `ProofTokens.indexing_mint_claim_valid` (`proof_tokens.bend:134`) + `verify_indexing_attestation` (`:233`) | **Yes** — import `:91` | Both gates require `list_len_eq(dest,20n)` (claim `:138`, attest `:236`) before any ECDSA. Short dest rejects even with a valid 20-byte-dest signature. |
| BRC-232 MIME | `Relay.brc232_mime_decision` (`relay.bend:1131`, read-only here) | **No** — `relay.bend` not imported by `library.bend` | `mime_probe.go` byte-counts the header block, bound `≤8192` (`:944`), entity bound `≤33554432` (`:950`). Reachable only via Wave-6 runner today. |
| BRC-56 HMAC | `Interface100.brc56_minimal` (`interface100.bend:3731`) applied in `exec_create_hmac`/`exec_verify_hmac` (`:3927/:3948`) | **Yes** — import `:62` | Minimal-length X (leading zeros stripped, zero→`[0]`); BRC-2 AES-GCM key untouched (`:3706-3717` per W9). Consumer `OP_HMAC` is raw HMAC, **not** this engine. |

Neighbour boundary (explicitly **not** the DID entry):
`identity_key_hex_ok` (`identity_discovery.bend:381`) is shape-only — 66
lowercase hex + 33 bytes + prefix 02/03, **no curve check**
(`compressed_key_probe :366`). It serves BRC-68/169/247/248 records. It is
not used by `brc202_did_key_decision` and is not claimed as curve validation
anywhere in this lane (see blocker B5).

## 3. Per-clause disposition (125/202/370/167/117/232/56)

Dispositions: **implemented-in-Bend** / **compiled-exercised-later** (this
lane ran nothing) / **unsupported-explicit**.

| BRC clause | Requirement (pin) | Disposition |
|---|---|---|
| 125 R007 | Identity key exactly 66 lowercase hex, 33-byte compressed, prefix 02/03; wallet MUST decode/validate + reject non-valid keys (`0125.md:28,51,64`) | implemented-in-Bend (`peerpay_uri_decision` full path §2); compiled-exercised-later (Wave-6 B01 + `fixtures.jsonl` pp-* rows). sats/query/escaping classes implemented + same lane. |
| 202 R007 | Decoder MUST require exact `did:key:z`, canonical base58btc, exactly 35 bytes `e7 01‖P`, P on-curve, re-encode == input; reject out-of-range/off-curve/infinity (`0202.md:59,42`) | implemented-in-Bend (`brc202_did_key_decision`); compiled-exercised-later (didkey lane); **library reachability unsupported until B1 wrapper lands** — do not claim public DID until then. |
| 370 §4.2/R014 | Owner+recipient MUST each be valid 33-byte compressed on-curve keys, rejected before further processing (`0370.md:130`); fields lowercase hex (§4.1 `:121/123`) | implemented-in-Bend (`grant_*_ok`→`sec_compressed_ok`, recipient-before-owner-before-sig in `grant_check`); compiled-exercised-later (Wave-6 grant + pair rows). §4.1 lowercase vs permissive `hex_decode`: **unsupported-explicit ambiguity** (recorded pin, `grant-owner-uppercase` expected `ok`); full `grant_check` for substituted-owner rows (x-max-valid, uppercase) **unsupported-explicit** (needs re-signed vectors). |
| 167 root id | rootIdentifier MUST be BRC-26 UHRP id: Base58Check `ce00‖32B` SHA-256 root (`0167.md:121-124`); no userinfo/port/path/query/fragment; compact MAY be accepted/canonicalised (`:126-132`) | implemented-in-Bend (`chirp_uri_ident_checks`); compiled-exercised-later (3 goldens + controls). Uppercase scheme `CHIRP://`: **unsupported-explicit** — current parser rejects (fail-closed); canonicalisation not performed, pin ambiguity recorded, not claimed as MUST violation. Downloaded-bytes SHA-256 verify is a resolver duty, out of identifier scope. |
| 117 2.2/R004 | `mint(dest,nonce,workCommitment)`: dest exactly 20 bytes, work 32 bytes (`0117.md:77-83`); `len(work)==32`, `len(nonce)>0` (`:87`) | implemented-in-Bend at **both** gates (claim + signed attestation); compiled-exercised-later. Signed short dest = NEGATIVE (`attest-dest-19` rejects before ECDSA). `bytes_ok>255` limb nuance: unsupported-explicit (direct-Bend callers only, invisible via hex/ABI). |
| 232 R007 | CRLF lines, exactly one CRLFCRLF terminator, exactly one exact `Content-Type: …transaction+cbor` (no params), one `Content-Transfer-Encoding: binary`, no dup/fold/multipart; header ≤8 KiB, entity ≤32 MiB before large allocation (`0232.md:64-78`) | implemented-in-Bend (`brc232_mime_decision`); compiled-exercised-later (boundary rows are `source_ref` to exact W9 bytes). 32 MiB entity bound: implemented-in-code but **unsupported-explicit** (no 32 MiB fixture exercised). Full delivery (BRC-169 envelope, contentHash, canonical DAG-CBOR, `verify_brc232_delivery_evidence`): **unsupported-explicit in this lane**, not claimed. |
| 56 R009 | HMAC MUST use minimal-length unsigned BE X (leading zeros omitted, zero = one zero octet), MUST NOT pad to 32/hash coords/accept alternate encoding; output 32B (`0056.md:71-76,107-114`) | implemented-in-Bend (`brc56_minimal` on create+verify paths); compiled-exercised-later (6 published rows; omitted≥1 rows distinguish minimal vs fixed-32). Zero-octet rule in MAC output: **unsupported-scoped** (HMAC([0])==HMAC([0]*32); observable only via `brc56_minimal_zero` helper law). Consumer BRC-100 HMAC-engine exposure: **unsupported-explicit** (raw `OP_HMAC` ≠ engine). |

## 4. W9 vector accounting (`fixtures.jsonl`, 117 rows)

All 113 W9 IDs from `conformance/core-wave-9/peerpay/vectors.jsonl` are
carried with `w9_id` preserved and routed to the actual production entry
above — never to the oracle. New rows: 1 altered control + 3 bridge-ABI rows.

- peerpay 28 (`pp-*`): `executed-by-Bend-later` via `peerpay_uri_decision`
  (Wave-6 runner `peerpay`). Includes x=p / x=p−1 / x-max-valid / x=0 /
  non-residue curve classes and the W9 nuance that 67-hex/34-byte tails
  report `trailing-bytes`, not `identity-key`.
- did 20 (`did-*`): `executed-by-Bend-later` via `brc202_did_key_decision`
  (runner `didkey`), gated on blocker B1 for library reachability.
- chirp 16 (`chirp-*`): `executed-by-Bend-later` via new
  `chirp_uri_decision`; rows carry both `expected` (decision text
  `ok`/`rejected:chirp-uri`) and `expected_runner_tag`
  (`ok`/`BadChirpUri`, Wave-6 `chirp_tag`). Uppercase-scheme row expects
  rejection under the current parser (see §3).
- grant 16 (`grant-*`): `executed-by-Bend-later`, **key-parsing scope** via
  `grant_owner_ok`+`grant_recipient_ok` (single-fault rows, so oracle
  owner-first vs `grant_check` recipient-first order is unambiguous).
  Full-`grant_check` re-signed scope unsupported-explicit where noted.
- indexing-claim 8 + indexing-attest 5 (`idx-*`/`attest-*`):
  `executed-by-Bend-later`. Caveats recorded per row: runner
  `indexing-claim` hardcodes `claimed_pow=True`, so `idx-pow-false` needs a
  direct-claim run; runner `attest_tag` returns the invalid why-string —
  map any `IndexingAttestInvalid` to this lane's `invalid`.
- mime 13 (`mime-*`): `executed-by-Bend-later` via `brc232_mime_decision`
  (runner `mime`; large rows on interpreter backend per
  `check_wave6_b.py:108-132`). Values are exact `source_ref`s into W9
  `vectors.jsonl` — 8 KiB boundary hex was not hand-copied.
- hmac 7 (`hmac-*`): 6 published rows `executed-by-Bend-later` via
  `exec_create_hmac` (runner `hmac-create`, args `k{id}`/`self|counterparty`
  as in Wave-6 `w6b-b05-*`); `hmac-zero-one-octet` **unsupported-scoped**
  (§3).
- New: `w10-pp-valid-even--altered-control` (expected deliberately `ok:sats`,
  true `ok:unspecified`) — must fail exactly that ID, excluded from pass set;
  `w10-bridge-op66-bad-subop`, `w10-bridge-op66-bad-field-count`,
  `w10-bridge-op67-extra-field` — consumer ABI rows for after the bridge lands.

## 5. Files changed + exact library wrapper text (coordinator applies)

Changed by worker-e:

- `pkgs/protocols/resolution.bend` — added `chirp_uri_decision` only (§2). Parser unchanged.
- `conformance/core-wave-10/peerpay/fixtures.jsonl` — new, 117 rows (§4).
- `conformance/core-wave-10/peerpay/BRIDGE_PATCH_66-67.md` — new, not applied.
- `conformance/core-wave-10/peerpay/NOTES.md` — this file.

Verified, **no edit needed** (entries exist and already reach the curve check):
`pkgs/protocols/pay_identifiers.bend` (`peerpay_uri_decision:1422`),
`pkgs/protocols/identity_discovery.bend` (`brc202_did_key_decision:1411`).
Read-only verified, not owned/no edit: `inscriptions.bend`, `proof_tokens.bend`,
`relay.bend`, `interface100.bend`, `library.bend`, `adapters/consumer/**`.

Exact text for coordinator in `library.bend` — import after the `Resolution`
import (currently line 90), alias `Idisc` to match `LAWS.bend:164` and the
Wave-6 runner (do not use `IDisc`):

```bend
import ./pkgs/protocols/identity_discovery.bend as Idisc
```

Exact wrappers (place after `brc38_open_and_validate`, currently line 414–415):

```bend
# Sweep 10 T18/T19: identifier decision exposure (ops 66/67 bridge entries).
# PeerPay/CHIRP modules were already in the library graph; identity_discovery
# is imported above so the BRC-202 DID decoder is publicly reachable.
def peerpay_uri_decision(+uri: String) -> String:
  PayIdentifiers.peerpay_uri_decision(uri)

def did_key_decision(+did: String) -> String:
  Idisc.brc202_did_key_decision(did)

def chirp_uri_decision(+uri: String) -> String:
  Resolution.chirp_uri_decision(uri)
```

Optional capability-note update (coordinator's call): capability 1011
(currently line 192) note may add `DID (BRC-202) via Idisc` — only together
with the import+wrapper landing, never before.

## 6. Coordinator commands (heavy queue; none run by worker-e)

```bash
# 1. Per-module checks for changed/verified modules (WSL/agent_job pattern):
bash scripts/agent_job.sh job -- bend pkgs/protocols/resolution.bend --check-only
bash scripts/agent_job.sh job -- bend pkgs/protocols/pay_identifiers.bend --check-only
bash scripts/agent_job.sh job -- bend pkgs/protocols/identity_discovery.bend --check-only
# 2. After §5 wrapper+import land:
bash scripts/agent_job.sh job -- bend library.bend --check-only
# 3. Existing Wave-6 B lane (covers peerpay/didkey/grant/chirpuri/indexing-*/mime/hmac-*;
#    includes its own altered-expectation control on w6b-b01-pp-valid-even):
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/B/check_wave6_b.py
# 4. Lane fixtures: build a thin driver mapping fixtures.jsonl rows to the
#    production entries in §2 (peerpay/didkey/chirpuri/indexing-claim/mime/
#    hmac-create capabilities already exist in the Wave-6 runner; grant pair
#    rows via grant_owner_ok/recipient_ok; idx-pow-false via direct claim;
#    chirp rows assert BOTH expected and expected_runner_tag). Run the
#    altered-control row separately and require failure on exactly
#    w10-pp-valid-even--altered-control.
# 5. Surrounding proof-prefix sanity (no law changed by this lane):
bash scripts/agent_job.sh job -- python3 -B scripts/proof_groups.py --check-prefix bsv_w6b_
# 6. After bridge patch + consumer build: C/JS parity on
#    w10-pp-valid-even, w10-pp-x-eq-p, w10-did-pin-generator,
#    w10-did-nonresidue, w10-chirp-pin-golden-0, w10-chirp-bad-checksum and
#    the three w10-bridge-* rows; plus an altered consumer expectation
#    (peerpayDecide(pp-valid-even) == "ok:sats") that must fail.
```

## 7. Blockers (one next command each)

| # | Blocker | Next command / step |
|---|---|---|
| B1 | DID unreachable from public library (`identity_discovery` not imported) | Land §5 import+wrapper, then `bash scripts/agent_job.sh job -- bend library.bend --check-only` |
| B2 | No Bend execution in this lane (by constraint) — all execution above is later | `bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-6/B/check_wave6_b.py` |
| B3 | Bridge 66/67 not applied (coordinator owns consumer; apply after demo) | Apply `BRIDGE_PATCH_66-67.md`, build via `adapters/consumer/build.py`, then parity run in §6.6 |
| B4 | `CHIRP://` uppercase-scheme canonicalisation: pin ambiguity, parser fail-closed | Coordinator ruling; meanwhile lane row `w10-chirp-uppercase-scheme` must return `rejected:chirp-uri`/`BadChirpUri` |
| B5 | `identity_key_hex_ok` shape-only (no curve) for BRC-68/169/247/248 records | Separate strengthening lane only after fixture/law impact audit (grep `identity_key_hex_ok` callers first); not claimed here |
| B6 | Grant full-`grant_check` for substituted-owner rows needs re-signed vectors; 32 MiB MIME entity bound unexercised | Key-parsing scope stands; re-signed/32 MiB fixtures are a future lane (next: Wave-6 grant/mime rows in §6.3) |

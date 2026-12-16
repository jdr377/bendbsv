# S16 — BRC-38 document/integrity in pure Bend + BRC-39 counting-KDF seam (Worker F, Sweep 8 batch 2)

Status: **EXECUTED by coordinator (2026-12-16).** Phase 1 + Phase 2 both run:
**59/59 PASS, RESULT ok** (`.scratch/s8-s16-run6.log`, artifact source sha
`a28e0c03…`). Phase 1 alone was 48 PASS with the 11 D-rows missing-export
by design. Phase 2 landed `pkgs/protocols/brc38_document.bend` (validate +
canonical, mirrors `brc38_oracle.py`) and the `PacketBrc38{}` strict-integer
dialect in `overlay_sessions.bend` (J04 fraction/exponent now reject).
Bugs found+fixed during execution: driver tuple shape (right-nested),
`br38_pk_in.go` Nil-case shadowing eq=True (dup/FK false negatives),
`br38_replace_member` value corruption, computed-scrutinee/forward-ref/
termination restructuring throughout (param helpers + fuel stage loops,
multicast precedent). Altered controls J01/E09 FAIL on intended IDs.
Regression: `bridge.bend`, `overlay_sessions.bend`,
`outpoint_metadata_contract_runner.bend` check-only PASS. Oracle reruns OK
in WSL (the `\u000a` escape bug in `jcs_oracle.py` is fixed separately —
see S18 follow-up in SUMMARY). Argon2id/NFC/sealer remain blocked.
Files: `NOTES.md`, `s16_runner.bend`, `driver.mjs`, `s16_gen_fixtures.py`,
`s16_fixtures.jsonl` (59 rows, regen byte-stable).

## 0. Pin verification (computed this session, read-only)

| BRC | Path | SHA-256 actual == `planning/brc-coverage.json` |
|---|---|---|
| 38 User Wallet Data Format | `ReferenceRepos/BRCs/outpoints/0038.md` (json:448-458) | `57371dab5f7a770644af591aad489a8b50723988a099fc65efe045c7ef782ce6` **match** |
| 39 User Wallet Data Format Encryption Extension | `ReferenceRepos/BRCs/outpoints/0039.md` (json:460-470) | `2461f3047e7a87ef211fb57e8b94ebcb746d43ce56e8949af9d5fa5811217420` **match** |

Clauses read in pinned text: BRC-38 §§3,4,5.1–5.4,6,7.7,8,9,10,11;
BRC-39 §§4.2–4.5,5,6,7,8,9,11,11.1,14. Sweep source: `EMBER-SWEEP-8.md` S16
row (bsv-j64p.266). Prior audit: `core-wave-7/P09-P12/NOTES.md` (P09 RED, P10
RED, P11 PARTIAL+BLOCKED, P12 PARTIAL+BLOCKED) and Wave-7 REPORT P09–P12/P15
rows. P15 (`restore_demo.py`): legs 1/2/6 executed on the Wave-7 oracles,
3/4 demo-oracle EC, **leg 5 (Argon2id wrap) BLOCKED** — unchanged by S16.

## 1. Clause → symbol → oracle trace

### 1.1 What the Python oracles execute today

`conformance/core-wave-7/P09-P12/jcs_oracle.py` (125 lines):
- `canon/canon_bytes`: objects/arrays/strings/bools/null/integers
  (|n| ≤ 2^53−1, plain decimal); **floats rejected** (`JcsError`);
  members sorted by `_key_order = utf-16-be bytes` (RFC 8785 §3.2.3);
  `_escape` emits `\" \\ \b \f` + `\u00xx` C0, else literal (**bug**, §3).
- `parse`: `json.loads` with `_no_dupes` (duplicate key → `JcsError`),
  `parse_float` throws, strict UTF-8 decode.
- `nfc_utf8`: Python `unicodedata.normalize('NFC')` — **Python/host only**.
- `__main__`: order/dup/NFC prints. On a cp1252 Windows console it crashes
  printing 😀 (host encoding, not protocol); rerun in WSL UTF-8 (§8).

`conformance/core-wave-7/P09-P12/brc38_oracle.py` (241 lines):
- `validate(doc)`: header triple (`brc/title/formatVersion`), `exportedAt`
  + key-name-walked timestamps (`created_at/updated_at/exportedAt/when`)
  via regex **and `datetime.strptime` calendar validity**, `sourceStorage`
  required keys, `user.userId`, all 13 `tables` arrays present,
  secret-like key walk (`privateKey/rootKey/mnemonic/seed/password`
  substring, case-insensitive), per-table §8 order + duplicate PK
  (composite keys for the two map tables + `certificateFields`), §6.2/§9
  `userId`-if-present on 10 tables, FK resolution for
  output/commission→transaction, both ends of both map tables,
  certificateField→certificate. **Does not** check: unknown tables/fields,
  §6.4 provenTxReqs-by-txid closure, base64 (§5.2), JSON-in-string (§5.3),
  row schemas (§7), or `null`-vs-omitted (§5.4).
- `canonical_export(doc)`: §8-sort every table, then JCS bytes.
- `import_doc(dest, doc)`: validate-then-commit; on `Reject`, `dest`
  byte-unchanged (host-model property, in Python dicts).
- `__main__` executed cases: valid minimal (canonical **1358 B**,
  SHA-256 `310be7fe…b75ee`, computed here), permuted tables **rejected on
  §8 order by `validate`**, export→import→export stable via the sorted
  path (the permuted-`import_doc` calls at :211-215 are dead
  `if False` branches — permuted import itself is never exercised),
  and 5 rejections leaving a pre-populated dest unchanged: dangling
  `output.transactionId=999`, duplicate transaction identity, Feb-31
  timestamp, `user.rootKey`, missing `tables.outputs`; plus JCS dup-key.

### 1.2 What pure Bend already does (source-inspected, not run)

| Clause | Existing pure-Bend symbol (file:line) | State |
|---|---|---|
| BRC-38 §4 header triple | `ExportHeader` + `export_header` (`pkgs/protocols/outpoint_metadata.bend:147-148,1121-1126`) | `PASS` slice; **no bad-title lane** in contract runner (S16 H02 adds it) |
| BRC-38 §5.1 timestamp | `valid_timestamp/ts_windows` (`outpoint_metadata.bend:319-337`) | shape+ranges only; **Feb 31 / non-leap Feb 29 / Apr 31 pass** (no calendar) |
| BRC-38 §7.7 output row | `WalletOutputRow` 11 fields (`outpoint_metadata.bend:137-138`) | subset only; no document/table types |
| BRC-38 §§3,6,8,9,10 | — | **absent**; module header :64-84 disclaims JCS, document validation, §6/§8/§9 closure |
| BRC-39 §§5,6,11,11.1 header | `parse_envelope` gates + `parse_envelope_header` (`outpoint_metadata.bend:1139-1366`) | `PASS` import-side contract; pure, pre-derivation by construction |
| BRC-39 §8 supplied-key open | `open_envelope/open_parsed_envelope` (`:1387-1396`) | opens under caller key; **discards salt/params** (re-derivation binding is host duty) |
| BRC-39 §4.2 NFC / §4.3 Argon2id | `argon2id_port_availability() = Unavailable{}` (`:1553-1554`), `needed_backend_result() = Fail{MissingDependency{}}` (`:1562`) | **BLOCKED**; no NFC anywhere in `pkgs/` |
| JCS (generic, other BRCs) | `PacketJson` parser/renderer in `pkgs/protocols/overlay_sessions.bend`: UTF-16 member order `packet_utf16/packet_json_key_cmp:4589-4602`, dup reject `packet_json_add_member` EQ→Invalid `:4609-4617`, string escape `json_escape_string/packet_json_string:3848-3878`, surrogate-pair `\u` decode `:4287-4325`, render `packet_json_render_loop:4740-4764`, entry `packet_json_body_utf8:4720-4723` | reusable generic codec exists — **Wave-7 NOTES said "no generic RFC 8785 canonicalizer"; that is now stale for parse+render**, subject to §3 domain limits |
| UTF-8 strictness | `Common.utf8_decode/utf8_encode` (`pkgs/protocols/common.bend:218-347`) | strict overlong/surrogate-range decode; encode rejects surrogates/>U+10FFFF |
| Fixed-order JCS emitters (other BRCs) | e.g. `live_services.packet_chain_json:2031-2035` using `Sessions.packet_json_string` | pattern only; not a document codec |
| BRC-36 JSON decoder | `brc36_decode_json` (`outpoint_metadata.bend:743-1051`) | single-record pattern (dup reject via `Maybe` accumulators, U64 decimal `:650-666`); rejects `\` escapes — **not** JCS, reuse pattern only |

### 1.3 What's missing to "test the BRC-38 document and integrity bytes in pure Bend"

1. A document entry point over bytes: strict UTF-8 → generic JSON parse
   (dup-rejecting, UTF-16-ordered) → top-object members. **Exists** as
   `Sessions.packet_json_body_utf8` + `Common.utf8_decode`; needs a
   BRC-38 number dialect (§3) and a BRC-38 wrapper module (§4).
2. §4/§5.1 checks over the parsed tree: header triple (**exists** as Om
   constructors over typed fields; tree extraction is new), calendar gate
   (**absent**), `sourceStorage`/`user`/13-tables presence (new).
3. §§8–9 integrity over the tree: order, duplicate PK, FK/`userId`,
   secret-like exclusion (all new; oracle semantics in §1.1 are the spec
   for the slice). §6 closure beyond oracle checks and §7 typed rows are
   follow-on, **not** in the smallest slice.
4. Canonical re-emission: §8-sort + JCS render + UTF-8 encode (render
   exists; sorting + wrapper new).
5. BRC-39: counting seam needs **no new pkgs code** (§6); NFC/Argon2id/
   sealer remain blocked/host (§7) — S16 does not close them.

## 2. Oracle bugs/divergences found (must not be copied into Bend)

- **JCS LF/CR/TAB escape bug** — `jcs_oracle.py:34-43`: `o = ord(ch)` is
  compared to `'\n'/'\r'/'\t'` (int vs str, always False), so the oracle
  emits `\u000a/\u000d/\u0009`. RFC 8785 + ECMAScript `JSON.stringify` +
  Bend `json_escape_control` (`overlay_sessions.bend:3848-3855`) emit
  `\n \r \t`. Fixture J02 expected value is RFC-corrected in the
  generator (asserts oracle ≠ RFC form); coordinator should fix the
  oracle in Wave-7 (outside S16 ownership) before golden use.
- **Number lexemes** — oracle rejects all float tokens; Bend
  `PacketBrc192{}` decimal path *accepts* `1.0→1`, `1e3→1000`
  (`packet_decimal_*`, `:4380-4512`). Rows J04-fraction/exponent are
  `BLOCKED-dialect` (Phase 2, §4) — Phase-1 Bend passing them must not be
  claimed as oracle parity.
- **Lone-surrogate `\uD800`** — Python `json.loads` accepts it (surrogate
  str); Bend parser rejects (`packet_json_unicode_code:4304-4308`).
  Bend-stricter is correct for canonical bytes ( lone surrogates have no
  UTF-8 encoding); noted on row J05.
- **Unknown tables** — oracle `validate` ignores extra `tables` keys;
  P09-06/P10-02 recommend closed-schema reject. Row D10 is `FREEZE`
  (expected = proposed reject); coordinator freezes before it can pass.

## 3. JCS domain limits in Bend (honest statement)

What the existing `PacketJson` codec **can** do, verified by reading:
- **Key order**: UTF-16 code-unit order (`packet_utf16_word:4589-4594`
  expands astral code points to surrogate pairs; `bytes_cmp` over the
  unit list). This is the RFC 8785 §3.2.3 order and differs from
  code-point/UTF-8 sort exactly on astral keys — row J01
  (`Z<a<z<é<𐀀(D800 DC00)<�`) is the discriminator.
- **String escaping subset**: `\" \\ \b \f \n \r \t`, other C0 as
  `\u00xx` (lowercase hex via `Bytes.byte_hex`); `/`, DEL, and all
  non-ASCII emitted literally (then UTF-8 encoded). Matches RFC 8785
  string serialization for all inputs the parser can produce. Parser
  accepts all JSON escapes incl. `\/` and `\uXXXX` surrogate pairs,
  rejects raw controls (<0x20) and lone surrogates.
- **Duplicate keys**: rejected at parse at every level (sorted-insert
  EQ arm), before any canonicalization.
- **Integers**: magnitude bound 2^53−1 (`packet_json_integer_done:4364`
  caps at `U64{4294967295,2097151}`; above → Invalid in decimal dialect,
  `PacketWideInteger` in canary dialect, which the renderer rejects).
  `01` rejected (`parse_decimal_u64_strict` zero-tail,
  `bsv21_validate.bend:551-556`). `-0` normalizes to `0` in both oracle
  and Bend (JCS layer; schema-field policy separate freeze).

What it **cannot** do today (hard limits, no silent coercion):
- **Fraction/exponent lexemes** are accepted-and-normalized by
  `PacketBrc192{}` (§2) — needs the `PacketBrc38{}` strict-integer
  dialect (§4). True RFC 8785 *float* serialization (ECMAScript
  Number::toString, binary64) is **not implemented and not in scope**:
  non-integer numbers must reject explicitly (`UnsupportedNumber`),
  never round. Schema integer fields above 2^53−1 (e.g. U64 IDs
  9007199254740993) also reject at this layer — typed-row U64 handling
  is a follow-on design decision (P09-02), not this slice.
- **Resource limits are dialect constants**: depth 32 and loop fuel
  32768 in `packet_json_body_utf8:4723`; value-string fuel 8192 chars
  for `PacketBrc192{}` (`packet_json_value_string_limit:4561-4564`;
  keys hardcoded 8192 at `:4660`). Minimal BRC-38 documents fit;
  production `rawTx/inputBEEF` base64 strings >8192 chars will hit
  `PacketJsonLimit` → mapped to `ResourceLimit`, loudly (row J06).
  Raising the limit is a resource-policy decision (precedent:
  `PacketBrc192Eviction{}` 1 MiB), not assumed here.
- **No NFC, no float, no base64/hex field grammars** at this layer:
  strings are code-point sequences preserved as-is (document strings
  are NOT NFC-normalized; only the BRC-39 password is, host-side).

## 4. Smallest feasible Bend slice (Phase 1 today / Phase 2 coordinator lands)

### Phase 1 — runs against existing symbols (sketch: `s16_runner.bend`)

Thin wrappers only (signatures copied from §1.2 lines):
`Sessions.packet_json_body_utf8(PacketBrc192{}, Common.utf8_decode(b))`
→ `packet_json_render_loop(32768n, [PacketRenderValue{PacketObject{members}}], "")`
as `s16_jcs_canonical_str`; `Om.export_header/valid_timestamp/
parse_envelope/argon2id_port_availability` behind `s16_*_str` tags;
counting seam (§6). This proves in pure Bend: key-reordered and
pretty/whitespace input canonicalizes to oracle bytes, escaped text,
non-ASCII/astral keys, dup-key rejection, malformed-text rejection,
header/timestamp lanes, and every §14.3 header row with counts.

### Phase 2 — proposed pkgs addition (coordinator-owned, not created here)

New module **`pkgs/protocols/brc38_document.bend`** (imports below; no
cycle expected — `overlay_sessions.bend` does not import it, coordinator
confirms via `--check-only` + graph audit). Plus one dialect variant in
`overlay_sessions.bend`:
```
PacketBrc38{}  # in PacketJsonDialect (:4547)
  packet_json_key_admitted -> True{}          # non-ASCII keys (like Brc192)
  packet_json_number        -> strict integer (packet_json_start_integer
                               path, bound 2^53-1; '.'/'e' -> trailing-token Invalid)
  packet_json_value_string_limit -> 8192n      # slice; raise separately if frozen
```

Proposed exact surface of `brc38_document.bend`:
```
import Base
import ./common.bend as Common
import ./overlay_sessions.bend as Sessions
import ./outpoint_metadata.bend as Om
import ../primitives/u64.bend as U64
import ../primitives/bytes.bend as Bytes

type Br38Error is Data:
  InvalidJson{}            # PacketJsonInvalid / bad UTF-8 / trailing garbage / dup key
  ResourceLimit{}          # PacketJsonLimit (fuel/depth/string) -- explicit, never truncates
  UnsupportedNumber{}      # WideInteger / >2^53-1 / negative or non-integer in schema int fields
  BadHeader{error: Om.OutpointMetaError}   # SS4 triple via Om.export_header
  BadTimestamp{}           # SS5.1 shape (Om.valid_timestamp) OR calendar-invalid
  MissingTable{}           # SS4: any of 13 tables absent/not array
  UnknownTable{}           # closed schema (FREEZE D10; oracle ignores -- divergence labelled)
  MissingRequiredField{}   # sourceStorage keys / user.userId (oracle list)
  DuplicateIdentity{}      # SS8 keys repeated (byte-identical duplicates included)
  UnsortedTable{}          # SS8 import order (oracle validate semantics)
  DanglingReference{}      # SS9 FK does not resolve in-document
  UserIdMismatch{}         # SS6.2/SS9 userId-if-present != user.userId
  SecretLikeField{}        # SS1/SS6.5 denylist walk (oracle markers, local policy labelled)
  WrongType{}              # row/key field present with wrong PacketJson kind

def parse_brc38_members(+bytes: +List<U32>)
  -> Result<&2,&2,Br38Error,+List<Sessions.PacketMember>>
  # Common.utf8_decode -> packet_json_body_utf8(PacketBrc38{}, codes);
  # maps PacketJsonLimit->ResourceLimit{}, PacketJsonInvalid->InvalidJson{}

def calendar_ok(+ts: String) -> Bool
  # pre: Om.valid_timestamp(ts). days-per-month + leap-year
  # (y%4==0 && (y%100!=0 || y%400==0)); Feb29/31, Apr31, year 0000 reject
  # (oracle datetime parity). Small U32 fixed-offset parse, no Nat magnitudes.

def validate_brc38_document(+bytes: +List<U32>) -> Result<&2,&2,Br38Error,Unit>
  # oracle validate() parity: parse; SS4 triple (extract brc/title/
  # formatVersion: non-negative PacketInteger -> U64, title PacketString ->
  # Om.export_header); exportedAt shape+calendar; sourceStorage required
  # keys; user.userId; 13 tables present; timestamp walk over keys
  # created_at/updated_at/exportedAt/when (shape+calendar); secret walk;
  # per-table SS8 order + dup PK over PacketInteger/U64 keys (composite
  # for outputTagMaps/txLabelMaps/certificateFields; fieldName cmp via
  # Sessions.packet_json_key_cmp UTF-16); SS9 FK + userId checks.
  # NOTE: fieldName non-ASCII cmp differs from oracle python str cmp
  # (code points) -- UTF-16 is RFC-correct; flag if oracle parity needed.

def canonical_brc38_bytes(+bytes: +List<U32>) -> Result<&2,&2,Br38Error,+List<U32>>
  # parse; reject WideInteger anywhere (walk -> UnsupportedNumber);
  # SS8-sort each tables array (insertion sort by same keys);
  # render PacketObject via packet_json_render_loop, utf8_encode.
  # Export form only: does NOT validate relationships.

def validated_canonical_brc38_bytes(+bytes: +List<U32>)
  -> Result<&2,&2,Br38Error,+List<U32>>
  # validate_brc38_document then canonical_brc38_bytes (import acceptance form).
```

Explicitly **not** in this slice: typed `WalletDocument` row tree
(§7.1–7.14 reconstruction), §5.2 base64 grammar, §5.3 JSON-in-string
schema, §5.4 null policy beyond "absent stays absent in canonical
bytes" (explicit `null` in an *optional typed field* needs the typed
tree), ID remapping (§10 MAY — slice preserves IDs), store/transaction
semantics (host §5 below). Rows D01–D10 need only the generic tree
checks above; a `history`-as-string §5.3 violation would pass this
slice and must be listed as a known gap, not claimed.

Transactional import: pkgs returns `Done` only after full validation;
the future host commits iff `Done` (two-phase). The oracle's
dest-unchanged property is modelled in `driver.mjs` (JS snapshot spy,
`HOST_ONLY` label) — Bend purity gives validate-before-commit
structurally, but no Bend store exists to snapshot.

### Fixtures (`s16_fixtures.jsonl`, 59 rows, oracle-derived)

Generated by `s16_gen_fixtures.py` from Wave-7 oracles + pinned §14
bytes (never from Bend). Runner lanes: `jcs_canonical` (15),
`export_header` (3), `timestamp` (3), `envelope_counting` (26),
`argon2_port` (1), `validate_brc38` (9), `canonical_brc38` (2) = 59…
rows enumerated in the jsonl `oracle`/`note` fields; IDs
`w8-s16-{j01,j02,j03×2,j04×6,j05×4,j06,h01-h03,t01-t03,e01-e27,d01,d01c,
d02-d10}`. Coverage vs sweep ask: reordered fields = J01 (keys) +
D02/D03 (arrays: reject-on-import / sort-on-export, mirroring oracle);
escaped text = J02; non-ASCII keys = J01 (+é/astral/�); tampering =
D04/D05/D07 (structural) + D09 (satoshis flip still validates —
honest limit) + §14.3 envelope rows E05–E26 and GCM tamper via the
**existing** supplied-key lanes (`brc39-ciphertext-tampered`,
`brc39-tag-tampered` in `authenticated_backup.mjs`, not duplicated).
Phase-1 predicted outcome (**UNRUN prediction**): 46 PASS, 13 FAIL —
exactly J04-fraction, J04-exponent (dialect) and the 11 D rows
(missing-export). Phase-2 acceptance: `RESULT ok` with D10 enabled
only after the unknown-table freeze.

## 5. What "integrity" means here (no over-claim)

BRC-38 has no MAC/signature: canonical bytes + structural §§8–9 checks
detect reordering/duplication/dangling refs, **not** value tampering
(D09: `satoshis 1234→9999` validates — same conclusion as P15 leg 6).
Tamper-evidence for backups is BRC-39 AES-256-GCM under a correctly
re-derived key (§8 steps 5–7), which additionally needs the host to
re-derive from the *header* salt/params (Bend `open_parsed_envelope`
discards them — P12 key-binding flaw, host contract). S16 claims
neither.

## 6. Counting-KDF seam for BRC-39 (no Argon2id implemented)

**Where the stub lives: the conformance runner only** (`s16_runner.bend`),
never `pkgs/`. Proposed production shape it mirrors (future host
importer, P09-P12 NOTES §4): `hdr = parse(bytes); if Fail return;
key = derive(nfc(pw), hdr.salt, hdr.params); open(bytes, key); validate
BRC-38; commit`. Bend has no function-typed derive parameter in use in
this codebase, so the seam is an explicit state-free composition:

```
def s16_stub_derive(+password_nfc_utf8: +List<U32>, +salt: +List<U32>,
                    iterations: U32, memory_kib: U32, parallelism: U32)
  -> (+List<U32> & Nat & U32):
  (s16_stub_key(), 1n, memory_kib)   # fixed dummy 32-byte key; counts here only

def s16_import_counting(+bytes: +List<U32>, +password_nfc_utf8: +List<U32>)
  -> (String & Nat & U32):
  match Om.parse_envelope(bytes):
    case Fail{e}:
      (s16_om_tag(e), 0n, 0)                      # stub call site unreachable
    case Done{Om.EnvelopeHeader{...iterations, memory_kib, parallelism, _, salt, _, _}}:
      match s16_stub_derive(password_nfc_utf8, salt, iterations, memory_kib, parallelism):
        case (key, calls, kib):
          ("derived", calls, kib)                # stops BEFORE GCM, by design
```

`Nat` is the structural call count (permitted); `kib` is the header
`U32 memoryKiB` echoed at the stub call site (allocation proxy — the
only allocation point in the design). Driver serializes
`stage;calls=N;kib=N` and asserts: every §14.3 pre-derivation row
(E05–E26 incl. saltLen 0, memKiB 0, par 0 — lanes missing in the
contract runner today — plus `iterations/memoryKiB = 0xFFFFFFFF`
hostile-cost rows E23/E24, which must meet the counter only, never a
real KDF) ⇒ `calls=0;kib=0` with the exact `Om` error tag; positive
controls E01 (Vector-1-synth header), E02 (iter 8), E03/E04
(§11.1 min/max in-bounds edges, MUST-NOT-refuse) ⇒ `calls=1`.
Error precedence is the existing gate order
(min→magic→version→protector→inner→KDF→flags→salt→nonce→zero→floor→
bounds→reserved→tail); rows are single-fault per §14.3.

Why this is **not a fake sealer claim**: the stub returns a dummy key
and the lane never calls `open_envelope`/any header serializer (none
exists), never performs NFC or Argon2id, and row E27 pins
`argon2id_port_availability() == "Unavailable"`. Host-sequencing
caveat labelled `HOST_ONLY`: Bend proves the sequencing inside this
composition and that `Om.parse_envelope` itself derives nothing; a
future host could still bypass it by deriving before calling parse —
the production importer must mirror this exact order (parse → derive
→ GCM → BRC-38 validate → commit), checked when that host exists.

## 7. Hard limits (remain blocked/host after S16)

- **Argon2id**: `Unavailable{}` port only (`outpoint_metadata.bend:1553`);
  `pkgs/crypto/kdf.bend` is SHA-512/HMAC/PBKDF2 — §9 forbids substitution
  (KDF type ≠ 0x01 rejects at `calls=0`, row E09). No dependency
  selected, no Blake2b/Argon2 code improvised.
- **NFC password path**: absent in Bend; full UAX #15 NFC is a host-port
  duty (P11-P1/P2 blocked until a port exists). `jcs_oracle.nfc_utf8`
  (Python `unicodedata`) and P15 leg 6 are oracle/host evidence only.
  Document strings are never NFC-normalized by S16.
- **Sealer/exporter**: no Bend header serializer or `seal_envelope`;
  GCM seal today is Node `createCipheriv` in the harness
  (`authenticated_backup.mjs:9-14`). S16 adds no sealer claim.
- **JCS**: float serialization, >2^53 integers, >8192-char strings
  (dialect limit), and fraction/exponent lexemes (until `PacketBrc38`)
  are explicit rejections, §3.
- **BRC-38 typed rows / §5.2 / §5.3 / §6.4 closure / §10 ID remapping /
  store**: follow-on slices (§4 list); D-rows cover only oracle-mirrored
  structural integrity over the generic tree.

## 8. Coordinator commands (exact; all UNRUN by this worker)

Run from repo root. PowerShell once for doctor, then WSL `agent_job`:

```bash
bash scripts/agent_job.sh doctor
# Oracle reruns (WSL UTF-8; Windows cp1252 crashes jcs_oracle __main__ print)
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-7/P09-P12/jcs_oracle.py
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-7/P09-P12/brc38_oracle.py
# Regenerate fixtures and confirm byte-stability of the committed jsonl
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-8/S16/s16_gen_fixtures.py
git diff --stat -- conformance/core-wave-8/S16/s16_fixtures.jsonl   # expect clean
# Phase-1 Bend lane (existing symbols only)
bash scripts/agent_job.sh job -- bend conformance/core-wave-8/S16/s16_runner.bend --check-only
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-8/S16/s16_runner.bend
# ARTIFACT = .artifact from returned plan JSON (compare S06/G pattern)
bash scripts/agent_job.sh job -- node conformance/core-wave-8/S16/driver.mjs "$ARTIFACT" conformance/core-wave-8/S16/s16_fixtures.jsonl
# Expected Phase-1 (UNRUN prediction): FAIL exactly J04 fraction/exponent + 11 D rows (missing-export), RESULT fail; all other 46 PASS.
# Negative controls (each must FAIL on the named ID, exit 1):
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-8/S16/s16_gen_fixtures.py --alter w8-s16-j01-utf16-key-order .scratch/s16-alt-j01.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-8/S16/driver.mjs "$ARTIFACT" .scratch/s16-alt-j01.jsonl
bash scripts/agent_job.sh job -- python3 -B conformance/core-wave-8/S16/s16_gen_fixtures.py --alter w8-s16-e09-bad-kdf .scratch/s16-alt-e09.jsonl
bash scripts/agent_job.sh job -- node conformance/core-wave-8/S16/driver.mjs "$ARTIFACT" .scratch/s16-alt-e09.jsonl
# Regression: existing Om/Sessions surfaces untouched by Phase 1
bash scripts/agent_job.sh job -- bend pkgs/protocols/outpoint_metadata.bend --check-only
bash scripts/agent_job.sh job -- bend pkgs/protocols/overlay_sessions.bend --check-only
bash scripts/agent_job.sh job -- bend conformance/outpoint_metadata_contract_runner.bend --check-only
```

Phase-2 landing sequence (coordinator, after adding `PacketBrc38{}`
+ `pkgs/protocols/brc38_document.bend` per §4 and `s16_validate_brc38`/
`s16_canonical_brc38` String wrappers in the runner):
```bash
bash scripts/agent_job.sh job -- bend pkgs/protocols/overlay_sessions.bend --check-only
bash scripts/agent_job.sh job -- bend pkgs/protocols/brc38_document.bend --check-only
bash scripts/agent_job.sh job -- bend conformance/core-wave-8/S16/s16_runner.bend --check-only
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-8/S16/s16_runner.bend
bash scripts/agent_job.sh job -- node conformance/core-wave-8/S16/driver.mjs "$ARTIFACT" conformance/core-wave-8/S16/s16_fixtures.jsonl
# Acceptance: RESULT ok (46 + J04x2 + D01..D09; D10 only if UnknownTable freeze adopted, else exclude/mark)
# Then existing retained outpoint-metadata lane via its normal harness (verify.ps1:2363 stage) at integration time -- not run by agents.
```

Risks for coordinator: sketch syntax slips (mitigated: every callee
signature copied from §1.2 lines; tuple/Nat JS shape in driver is
defensive — adjust to artifact); `PacketBrc38` strict-integer path
must be verified to reject trailing `.`/`e` via the caller's
comma/close expectation; import-cycle check for the new module.

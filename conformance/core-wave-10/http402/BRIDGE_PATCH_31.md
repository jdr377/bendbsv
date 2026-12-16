# OP_HTTP402 = 31 bridge patch (T27, bsv-h1wa.10) — coordinator applies/builds

Worker-f deliverable. NOT applied here: `adapters/consumer/**` is
coordinator-owned. Base design: `conformance/core-wave-9/http402/FINDINGS.md`
N36.2–N36.6. Every anchor below was re-verified by reading the current files
on HEAD at sweep-10 start-of-lane (protocol.h enum already carries the T02
comment reserving 31; ops 61–65 are present in protocol.h:73–77,
capabilities.json:65/89 and host.c — `31` is still free, no renumbering
anywhere below).

Deviations from the W9 text, each forced by current code (see §10):

- **D-a** `U64.from_le_bytes` returns `Maybe<U64.U64>`
  (`pkgs/primitives/u64.bend:155`), so the three W9 call sites that pass it
  directly as a `U64.U64` are restructured to the existing bridge pattern
  (`bridge.bend:276-295`, `payment_fields`): match `Some{...}`, else `[1]`.
- **D-b** W9 patched only `valid_count`. `worker.c` also runs `valid_fields`
  on every request (`worker.c:365,383`; falls through to `return false` at
  `:280`), so an `OP_HTTP402` case is added there (§3b) or the worker exits.
- **D-c** `valid_wallet_op` is unchanged: 31 routes to the core worker
  (`host.c:316` picks the wallet slot only for `valid_wallet_op`).
- **D-d** The W9 `consumer.d.ts` settle interface (`requestBound/fresh/
  expired` booleans) does not match its own bridge wire; §7 uses the bridge
  field shape (original/paid request bytes + clocks), matching the C struct.
- **D-e** `c_symbol_count` is 148 today (W9 said 138). Still do not
  hand-increment: the build/generator recomputes it.
- **D-f** `protocol.h:69` cites `conformance/core-wave-10/OPCODE_REGISTRY.md`,
  which does not exist yet (T02/coordinator artifact). No patch hunk here
  depends on it; do not renumber 61–68.

Opcode contract (unchanged from W9 N36.2): one op, 1-byte sub-op first field;
all strings are UTF-8 bytes; integer words little-endian; status byte +
payload is the existing bridge ABI.

| Sub-op | Name | Fields after the sub-op byte | Success payload |
|---|---|---|---|
| 0 | simple preflight | `sats, server_hex, beef_b64, sender_hex, nonce, time, vout` (7 byte strings) | ASCII decision (`accepted` or first `rejected:*`) |
| 1 | simple verify | `server_priv(32), sender_pub, sats, server_hex, beef_b64, sender_hex, nonce, time, vout, now_ms(8), is_merge(1), meta(5), base_value(8), anchor_value(8), anchor_id(32), min_fee(8), final_height(8), final_mtp(8), headers…` | `paid_sats(8)` |
| 2 | p2pkh verify | `scheme, network, amount, asset, pay_to, max_timeout(8), chain, unit, invoice, script_hex, expires, kind, has_submit(1), submit_url, rawtx` (15 fields) | `paid_sats(8)` |
| 3 | settle | `profile(1), preflight, orig_method, orig_url, orig_body, paid_method, paid_url, paid_body, now_ms(8), time, expires_at_ms(8), chain_present(1), offer_bound(1), verification(1), paid(8), wallet(1), wallet_merge(1), durable(1), durable_txid, broadcast(1)` (20 fields) | stage wire (below) |

`meta` for sub-op 1 is `[has_anchor, has_finality, flags, budget_lo, budget_hi]`
(the same 5-byte view/policy prefix as `spv_fields`, `bridge.bend:287-295`;
note `op_verify_payment`'s 13-byte meta is NOT reused). Stage wire for sub-op 3:
`0 ++ reason` (refused), `1 ++ decision` (preflight), `2 ++ paid(8)` (verified),
`3 ++ paid(8) ++ served(1)` (settled).

Enum bytes: `verification` 0 absent / 1 done / 2 failed; `wallet` 0/1/2
(absent/accepted/rejected); `durable` 0/1/2/3 (absent/save-failed/saved-new/
saved-settled; txid exactly 32 bytes iff 3, else empty); `broadcast`
0/1/2/3 (absent/accepted/rejected/unavailable); `profile` 0 simple402 /
1 p2pkh402.

## 1. `adapters/consumer/protocol.h`

Enum (context `protocol.h:39-40`):

```c
     OP_TX_FRAME = 30,
+    OP_HTTP402 = 31,
     OP_BRC43 = 32,
```

Validity (`protocol.h:139-141`; `valid_wallet_op` at :143-145 unchanged):

```c
 static inline int valid_op(uint8_t op) {
-    return op >= RAW && op <= OP_TX_FRAME;
+    return op >= RAW && op <= OP_HTTP402;
 }
```

Domain status: insert before the final `return 0;` (`protocol.h:229-233`
context ends at the `OP_WALLET_WIRE100` clause):

```c
+    if (op == OP_HTTP402)
+        return code == BENDBSV_INVALID_RECEIPT
+            || code == BENDBSV_UNTRUSTED_ANCHOR || code == BENDBSV_MISSING_DEPENDENCY;
```

(`BENDBSV_OK`/`BENDBSV_BAD_ARGUMENT`/`BENDBSV_UNSUPPORTED`/`BENDBSV_RESOURCE_LIMIT`
are already allowed by the generic clause at :148-150. Bridge diag codes:
Invalid→9, Unsupported→7, MissingDependency→16, UntrustedAnchor→10,
ResourceLimit→17 — verified against `bendbsv.h:25-42`.)

Also update the T02 comment at :69-72 when landing: move `31 HTTP402` out of
the RESERVED list (coordinator's registry text).

## 2. `adapters/consumer/worker.c`

### a. `valid_count` (after `worker.c:56`)

```c
         case OP_TX_FRAME: return count == 2;
+        case OP_HTTP402: return count >= 8 && count <= 19 + BENDBSV_MAX_HEADERS;
```

(8 = sub-op + preflight minimum; 19 + headers = simple-verify maximum.
Per-sub-op shape is enforced in `valid_fields` below and in the bridge,
which returns `[1]` on shape mismatch.)

### b. `valid_fields` (NEW vs W9 — required, see D-b)

Insert before `return false;` at `worker.c:280` (end of `valid_fields`,
after the `OP_TSC_VERIFY` block at :268-279):

```c
    if (op == OP_HTTP402) {
        if (fields[0].len != 1 || fields[0].bytes[0] > 3) return false;
        uint8_t sub = fields[0].bytes[0];
        if (sub == 0) {
            if (count != 8) return false;
            for (size_t i = 1; i < count; ++i)
                if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
            return true;
        }
        if (sub == 1) {
            if (count < 19 || fields[1].len != 32 || fields[2].len != 33 ||
                fields[10].len != 8 || fields[11].len != 1 || fields[11].bytes[0] > 1 ||
                fields[12].len != 5 || fields[12].bytes[0] > 1 || fields[12].bytes[1] > 1 ||
                fields[12].bytes[3] > 63 || fields[13].len != 8 || fields[14].len != 8 ||
                fields[15].len != 32 || fields[16].len != 8 || fields[17].len != 8 ||
                fields[18].len != 8) return false;
            if (fields[5].len > BENDBSV_MAX_RECEIPT_BYTES) return false;
            for (size_t i = 3; i < count; ++i) {
                size_t want = (i >= 19) ? 80u : BENDBSV_MAX_DATA_BYTES;
                if (i == 5) continue;
                if (fields[i].len > want) return false;
            }
            return true;
        }
        if (sub == 2) {
            if (count != 16 || fields[6].len != 8 || fields[13].len != 1 ||
                fields[13].bytes[0] > 1 || fields[15].len > BENDBSV_MAX_RECEIPT_BYTES)
                return false;
            for (size_t i = 1; i < count; ++i) {
                if (i == 6 || i == 13 || i == 15) continue;
                if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
            }
            return true;
        }
        /* sub == 3 (settle): counts are sub-op-relative; fields[] index =
           1 + wire position after the sub-op byte. */
        if (count != 21 || fields[1].len != 1 || fields[1].bytes[0] > 1 ||
            fields[9].len != 8 || fields[11].len != 8 ||
            fields[12].len != 1 || fields[12].bytes[0] > 1 ||
            fields[13].len != 1 || fields[13].bytes[0] > 1 ||
            fields[14].len != 1 || fields[14].bytes[0] > 2 ||
            fields[15].len != 8 ||
            fields[16].len != 1 || fields[16].bytes[0] > 2 ||
            fields[17].len != 1 || fields[17].bytes[0] > 1 ||
            fields[18].len != 1 || fields[18].bytes[0] > 3 ||
            fields[20].len != 1 || fields[20].bytes[0] > 3) return false;
        if (fields[18].bytes[0] == 3 ? fields[19].len != 32 : fields[19].len != 0)
            return false;
        for (size_t i = 2; i <= 10; ++i)
            if (fields[i].len > BENDBSV_MAX_DATA_BYTES) return false;
        return true;
    }
```

Field-index derivation (sub-op 1): fields[1]=server_priv, [2]=sender_pub,
[3..9]=sats/server/beef/sender/nonce/time/vout, [10]=now_ms, [11]=is_merge,
[12]=meta, [13]=base, [14]=anchor, [15]=anchor_id, [16]=fee, [17]=height,
[18]=mtp, [19..]=headers (80 B each). Sub-op 2: [6]=max_timeout,
[13]=has_submit, [15]=rawtx is fields-relative to the sub-op byte +1, i.e.
wire positions 5/12/14 after the sub-op → indices 6/13/15. Sub-op 3: wire
positions after sub-op: 0=profile,1=preflight,2..4=orig m/u/b,5..7=paid m/u/b,
8=now,9=time,10=expires,11=chain,12=offer,13=verification,14=paid,
15=wallet,16=merge,17=durable,18=txid,19=broadcast → indices +1:
profile=1, now=9, expires=11, chain=12, offer=13, verification=14, paid=15,
wallet=16, merge=17, durable=18, txid=19, broadcast=20. (The meta budget
bytes [3]/[4] of sub-op 1 meta intentionally unchecked beyond flags≤63:
budget is scriptWork≤4096 enforced host-side; bridge reasm is total.)

## 3. `adapters/consumer/bridge.bend`

Import — append after the last import (`bridge.bend:38`,
`import ../../cli/verify_core.bend as Verify`). Placing it last is safe for
the :9 emitter-order note: every module http402.bend itself imports
(u64, hash, common, tx_bytes, atomic_beef, scalar256, spv, spv_package) is
already imported above it in bridge.bend.

```bend
import ../../pkgs/protocols/http402.bend as Http402
```

Definitions (complete text; names are new and do not collide with existing
bridge names — grepped). Adaptations vs W9 marked in comments (D-a):

```bend
# ---- OP 31: HTTP 402 decisions (Sweep 10 T27, bsv-h1wa.10) ----

def string_bytes(+s: String) -> +List<U32>:
  match s:
    case SNil{}: []
    case SCon{Chr{h}, +t}: h <> string_bytes(t)

def byte_u32(+bs: +List<U32>) -> U32:
  match bs:
    case [b]: b
    case _: 255

def byte_bool(+bs: +List<U32>) -> Bool:
  match bs:
    case [b]: Bool.not(U32.is_eq(b, 0))
    case _: False{}

def http402_diag(+e: Common.Diagnostic) -> +List<U32>:
  match e:
    case Common.Invalid{_}: [9]
    case Common.Unsupported{_}: [7]
    case Common.MissingDependency{_}: [16]
    case Common.UntrustedAnchor{_}: [10]
    case Common.ResourceLimit{_}: [17]

def http402_verify_reply(r: Result<&2, &2, Common.Diagnostic, U64.U64>) -> +List<U32>:
  match r:
    case Done{paid}: ok_bytes(U64.to_le_bytes(paid))
    case Fail{e}: http402_diag(e)

def op_http402.simple_preflight(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [sats, server, beef, sender, nonce, time, vout]:
      +d = Http402.accepts_decision.keep(
        Http402.simple402_challenge_decision(Http402.Simple402Challenge{bytes_to_string(sats), bytes_to_string(server)}),
        Http402.simple402_paid_decision(Http402.Simple402Paid{bytes_to_string(beef), bytes_to_string(sender), bytes_to_string(nonce), bytes_to_string(time), bytes_to_string(vout)}))
      ok_bytes(string_bytes(d))
    case _: [1]

def op_http402.simple_verify.go(+now_value: U64.U64, +server_priv: +List<U32>, +sender_pub: +List<U32>,
    +sats: +List<U32>, +server_hex: +List<U32>, +beef: +List<U32>, +sender_hex: +List<U32>,
    +nonce: +List<U32>, +time: +List<U32>, +vout: +List<U32>, +merge: +List<U32>,
    has_anchor: U32, has_finality: U32, flags: U32, budget_lo: U32, budget_hi: U32,
    +base_value: U64.U64, +anchor_value: U64.U64, +anchor_id: +List<U32>, +min_fee: U64.U64,
    +final_height: U64.U64, +final_mtp: U64.U64, +headers: +List<+List<U32>>) -> +List<U32>:
  budget = U32.to_nat(U64.reasm_word(budget_lo, budget_hi, 0, 0))
  view = Verify.wrap_view(U32.is_eq(has_anchor, 1), base_value, anchor_value, anchor_id, headers)
  policy = Verify.spv_spend_policy(flags, budget, min_fee, U32.is_eq(has_finality, 1), final_height, final_mtp)
  http402_verify_reply(Http402.verify_simple402_payment(
    server_priv, sender_pub,
    Http402.Simple402Challenge{bytes_to_string(sats), bytes_to_string(server_hex)},
    Http402.Simple402Paid{bytes_to_string(beef), bytes_to_string(sender_hex), bytes_to_string(nonce), bytes_to_string(time), bytes_to_string(vout)},
    now_value, byte_bool(merge), view, policy))

def op_http402.simple_verify(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case server_priv <> sender_pub <> sats <> server_hex <> beef <> sender_hex <> nonce <> time <> vout <> now <> merge <> meta <> base <> anchor <> anchor_id <> fee <> height <> mtp <> headers:
      match meta (U64.from_le_bytes(now)) (U64.from_le_bytes(base)) (U64.from_le_bytes(anchor)) (U64.from_le_bytes(fee)) (U64.from_le_bytes(height)) (U64.from_le_bytes(mtp)):
        case [has_anchor, has_finality, flags, budget_lo, budget_hi] Some{now_value} Some{base_value} Some{anchor_value} Some{min_fee} Some{final_height} Some{final_mtp}:
          op_http402.simple_verify.go(now_value, server_priv, sender_pub, sats, server_hex, beef, sender_hex, nonce, time, vout, merge, has_anchor, has_finality, flags, budget_lo, budget_hi, base_value, anchor_value, anchor_id, min_fee, final_height, final_mtp, headers)
        case _ _ _ _ _ _ _: [1]
    case _: [1]

def http402_submit(has_submit: +List<U32>, +url: +List<U32>) -> Maybe<&2, String>:
  match has_submit:
    case [1]: Some{bytes_to_string(url)}
    case _: None{}

def op_http402.p2pkh_verify.go(+mt: U64.U64, +scheme: +List<U32>, +network: +List<U32>, +amount: +List<U32>,
    +asset: +List<U32>, +pay_to: +List<U32>, +chain: +List<U32>, +unit: +List<U32>, +invoice: +List<U32>,
    +script_hex: +List<U32>, +expires: +List<U32>, +kind: +List<U32>,
    +has_submit: +List<U32>, +submit_url: +List<U32>, +rawtx: +List<U32>) -> +List<U32>:
  +extra = Http402.P2pkhExtra{bytes_to_string(chain), bytes_to_string(unit), bytes_to_string(invoice),
    bytes_to_string(script_hex), bytes_to_string(expires), bytes_to_string(kind), http402_submit(has_submit, submit_url)}
  http402_verify_reply(Http402.verify_p2pkh402_payment(
    Http402.P2pkhRequirements{bytes_to_string(scheme), bytes_to_string(network), bytes_to_string(amount),
      bytes_to_string(asset), bytes_to_string(pay_to), mt, extra},
    rawtx))

def op_http402.p2pkh_verify(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [scheme, network, amount, asset, pay_to, max_timeout, chain, unit, invoice, script_hex, expires, kind, has_submit, submit_url, rawtx]:
      match U64.from_le_bytes(max_timeout):
        case Some{mt}:
          op_http402.p2pkh_verify.go(mt, scheme, network, amount, asset, pay_to, chain, unit, invoice, script_hex, expires, kind, has_submit, submit_url, rawtx)
        case None{}: [1]
    case _: [1]

def http402_wallet(+tag: +List<U32>, +merge: +List<U32>) -> Maybe<Http402.Http402Wallet>:
  match tag:
    case [1]: Some{Http402.Http402WalletAccepted{byte_bool(merge)}}
    case [2]: Some{Http402.Http402WalletRejected{}}
    case _: None{}

def http402_durable(+tag: +List<U32>, +txid: +List<U32>) -> Maybe<Http402.Http402Durable>:
  match tag:
    case [1]: Some{Http402.Http402SaveFailed{}}
    case [2]: Some{Http402.Http402SavedNew{}}
    case [3]: Some{Http402.Http402SavedSettled{txid}}
    case _: None{}

def http402_broadcast(+tag: +List<U32>) -> Maybe<Http402.Http402Broadcast>:
  match tag:
    case [1]: Some{Http402.Http402BroadcastAccepted{}}
    case [2]: Some{Http402.Http402BroadcastRejected{}}
    case [3]: Some{Http402.Http402BroadcastUnavailable{}}
    case _: None{}

# D-a: paid arrives as Maybe (from_le_bytes); a done tag with malformed paid
# bytes is a verification failure, never a fabricated zero.
def http402_verification(+tag: +List<U32>, paid: Maybe<U64.U64>) -> Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>:
  match tag paid:
    case [1] Some{v}: Some{Done{v}}
    case [1] None{}: Some{Fail{Common.Invalid{"http402 paid_sats malformed"}}}
    case [2] _: Some{Fail{Common.Invalid{"http402 verification failed"}}}
    case _ _: None{}

def http402_flag_byte(b: Bool) -> U32:
  match b:
    case True{}: 1
    case False{}: 0

def http402_stage_wire(+s: Http402.Http402Stage) -> +List<U32>:
  match s:
    case Http402.Http402Refused{reason}: 0 <> string_bytes(reason)
    case Http402.Http402Preflight{decision}: 1 <> string_bytes(decision)
    case Http402.Http402Verified{paid}: 2 <> U64.to_le_bytes(paid)
    case Http402.Http402Settled{paid, served_from_record}:
      3 <> List.append(&2, U32, U64.to_le_bytes(paid), [http402_flag_byte(served_from_record)])

def http402_request(+method: +List<U32>, +url: +List<U32>, +body: +List<U32>) -> Http402.Http402RequestBytes:
  Http402.Http402RequestBytes{method, url, body}

def op_http402.settle.pick(+profile: +List<U32>, preflight: String,
    +orig: Http402.Http402RequestBytes, +paid_req: Http402.Http402RequestBytes,
    +now: U64.U64, +time: String, +expires: U64.U64, chain_present: Bool, offer_bound: Bool,
    +verification: Maybe<Result<&2, &2, Common.Diagnostic, U64.U64>>,
    +wallet: Maybe<Http402.Http402Wallet>, +durable: Maybe<Http402.Http402Durable>,
    +broadcast: Maybe<Http402.Http402Broadcast>) -> +List<U32>:
  match profile:
    case [1]:
      http402_stage_wire(Http402.p2pkh_settle_stage(preflight, offer_bound, orig, paid_req, now, expires, verification, broadcast, durable))
    case _:
      http402_stage_wire(Http402.simple402_settle_stage(preflight, orig, paid_req, chain_present, now, time, verification, wallet, durable))

def op_http402.settle(+fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [profile, preflight, om, ou, ob, pm, pu, pb, now, time, expires, chain, offer, verification, paid, wallet, merge, durable, durable_txid, broadcast]:
      match (U64.from_le_bytes(now)) (U64.from_le_bytes(expires)):
        case Some{now_v} Some{exp_v}:
          op_http402.settle.pick(profile, bytes_to_string(preflight),
            http402_request(om, ou, ob), http402_request(pm, pu, pb),
            now_v, bytes_to_string(time), exp_v,
            byte_bool(chain), byte_bool(offer),
            http402_verification(verification, U64.from_le_bytes(paid)), http402_wallet(wallet, merge),
            http402_durable(durable, durable_txid), http402_broadcast(broadcast))
        case _ _: [1]
    case _: [1]

def op_http402.pick(sub: U32, +args: +List<+List<U32>>) -> +List<U32>:
  match sub:
    case 0: op_http402.simple_preflight(args)
    case 1: op_http402.simple_verify(args)
    case 2: op_http402.p2pkh_verify(args)
    case 3: op_http402.settle(args)
    case _: [7]

def op_http402(+args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case sub <> rest: op_http402.pick(byte_u32(sub), rest)
    case _: [1]
```

Dispatch patch (context verified unchanged: `bridge.bend:2199-2226`):

```bend
+def dispatch_op.tail(+op: U32, args: +List<+List<U32>>) -> +List<U32>:
+  match U32.is_eq(op, 31):
+    case True{}: op_http402(args)
+    case False{}: dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))
+
 def dispatch_op.extra(+op: U32, args: +List<+List<U32>>, mainnet: Bool, inputs: Bool, source_outputs: Bool, payment: Bool) -> +List<U32>:
   match mainnet inputs source_outputs payment:
     ...
     case _ _ _ _:
-      dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))
+      dispatch_op.tail(op, args)
```

Verified current helpers used above: `bytes_to_string` (:104), `ok_bytes`
(:73), `Verify.wrap_view`/`Verify.spv_spend_policy` call shapes (:279-281,
:290-292), `U64.reasm_word` (:280), `U64.to_le_bytes` (:300),
`List.append(&2, U32, …)` (:77). The `Http402.*` stage signatures are the
ones landed in `pkgs/protocols/http402.bend` by T26 (worker-f), in the order
W9 specified; keep these two files in lock-step if either changes.

## 4. `adapters/consumer/bendbsv.h` + `host.c`

Append declarations to `bendbsv.h` after the tx-frame block (one-shot block
ends near :537-541; mirror each with a `bendbsv_session_*` twin beside the
session tx-frame declarations at :1102-1113 — `bendbsv_session*` first
parameter instead of `const char *worker`):

```c
typedef struct {
    const uint8_t *sats; size_t sats_len;
    const uint8_t *server_hex; size_t server_hex_len;
    const uint8_t *beef_b64; size_t beef_b64_len;
    const uint8_t *sender_hex; size_t sender_hex_len;
    const uint8_t *nonce; size_t nonce_len;
    const uint8_t *time; size_t time_len;
    const uint8_t *vout; size_t vout_len;
} bendbsv_http402_simple_headers;

bendbsv_status bendbsv_http402_simple_preflight(const char *worker,
    const bendbsv_http402_simple_headers *headers,
    uint8_t *out, size_t out_cap, size_t *out_len);

typedef struct {
    const uint8_t *server_priv;             /* 32 bytes */
    const uint8_t *sender_pub; size_t sender_pub_len;
    bendbsv_http402_simple_headers headers;
    uint64_t now_ms;
    uint8_t is_merge;
} bendbsv_http402_simple_verify;

bendbsv_status bendbsv_http402_verify_simple(const char *worker,
    const bendbsv_http402_simple_verify *request, const bendbsv_spv_options *spv,
    uint64_t *paid_sats);

typedef struct {
    const uint8_t *scheme; size_t scheme_len;
    const uint8_t *network; size_t network_len;
    const uint8_t *amount; size_t amount_len;
    const uint8_t *asset; size_t asset_len;
    const uint8_t *pay_to; size_t pay_to_len;
    uint64_t max_timeout_seconds;
    const uint8_t *chain; size_t chain_len;
    const uint8_t *unit; size_t unit_len;
    const uint8_t *invoice_id; size_t invoice_id_len;
    const uint8_t *locking_script_hex; size_t locking_script_hex_len;
    const uint8_t *expires_at; size_t expires_at_len;
    const uint8_t *payload_format_kind; size_t payload_format_kind_len;
    const uint8_t *submit_url; size_t submit_url_len;   /* NULL = absent */
    const uint8_t *rawtx; size_t rawtx_len;
} bendbsv_http402_p2pkh_request;

bendbsv_status bendbsv_http402_verify_p2pkh(const char *worker,
    const bendbsv_http402_p2pkh_request *request, uint64_t *paid_sats);

typedef struct {
    uint8_t profile;                  /* 0 simple402, 1 p2pkh402 */
    const uint8_t *preflight; size_t preflight_len;
    const uint8_t *orig_method; size_t orig_method_len;
    const uint8_t *orig_url; size_t orig_url_len;
    const uint8_t *orig_body; size_t orig_body_len;
    const uint8_t *paid_method; size_t paid_method_len;
    const uint8_t *paid_url; size_t paid_url_len;
    const uint8_t *paid_body; size_t paid_body_len;
    uint64_t now_ms;
    const uint8_t *time_header; size_t time_header_len;  /* simple402 only */
    uint64_t expires_at_ms;                             /* p2pkh402 only */
    uint8_t chain_present, offer_bound;
    uint8_t verification;             /* 0 absent, 1 done, 2 failed */
    uint64_t paid_sats;
    uint8_t wallet;                   /* 0 absent, 1 accepted, 2 rejected */
    uint8_t wallet_is_merge;
    uint8_t durable;                  /* 0 absent, 1 save-failed, 2 saved-new, 3 saved-settled */
    const uint8_t *durable_txid;       /* 32 when durable == 3 */
    uint8_t broadcast;                /* 0 absent, 1 accepted, 2 rejected, 3 unavailable */
} bendbsv_http402_settle_request;

bendbsv_status bendbsv_http402_settle(const char *worker,
    const bendbsv_http402_settle_request *request,
    uint8_t *out, size_t out_cap, size_t *out_len);
```

`host.c` marshalling (templates verified today: `impl_verify_payment`
:605-654, `valid_spv_opts` :1939, `execute_raw` :393, public one-shot
section :2334+, session section :2579+):

- Shared `impl_http402_*` functions taking `exec_target t` (exact pattern of
  `impl_verify_payment:605`); public + session wrappers are one-liners
  (`oneshot(w)` / `sess_t(s)`), appended in the :2334 / session sections.
- Preflight: `field fields[8]`, `execute_raw(t, OP_HTTP402, fields, 8,
  (size_t)-1, out, out_cap, out_len)` — but `execute_raw` writes nothing to
  `out` on non-OK status (mirror `decode_reply_payload` behaviour already in
  host.c; assert in tests that out buffer + out_len are untouched on failure).
- P2pkh verify: 16 fields; on success read 8-byte `paid_sats` via
  `execute_raw(..., 8, buf, 8, &got)` then `read_le64`-equivalent decode
  (copy the decode pattern used by neighbouring fixed-size readers at
  host.c:1097-1161); write `*paid_sats` only on `BENDBSV_OK`.
- Settle: 21 fields in §3 order; variable payload via
  `execute_raw(..., (size_t)-1, ...)` into a `BENDBSV_MAX_REPLY_BYTES`
  scratch, copy to caller buffer only on OK (same no-partial-output rule).
- Simple verify: build the 5-byte meta `[has_anchor, has_finality, flags,
  script_work & 0xff, script_work >> 8]` from `bendbsv_spv_options`
  (`bendbsv.h:127-141`) after `valid_spv_opts` passes; chain fields exactly
  as `impl_verify_payment:632-652` (base/anchor u64 LE, anchor_id, fee,
  final height/mtp, then headers as 80-byte fields). Fixed payload 8:
  same readback as p2pkh.

Validation per entrypoint (host shape layer; Bend re-checks semantics):
all pointers non-NULL when their length is non-zero (`valid_buf`),
`server_priv` exactly 32, `sender_pub` exactly 33, string lengths
≤ `BENDBSV_MAX_DATA_BYTES` (`beef_b64` ≤ `BENDBSV_MAX_RECEIPT_BYTES` as
text), `rawtx` ≤ `BENDBSV_MAX_RECEIPT_BYTES`, header count ≤
`BENDBSV_MAX_HEADERS`, each header exactly 80, `now_ms`/`paid_sats` any
u64, enum bytes in range (`profile≤1, verification≤2, wallet≤2,
durable≤3, broadcast≤3`, flags bytes ≤1), `durable_txid` exactly 32 iff
`durable==3` else length 0, `is_merge`/`chain_present`/`offer_bound`/
`wallet_is_merge` ≤1. `submit_url==NULL` ⇒ `has_submit=0`, empty field.

## 5. `adapters/consumer/consumer.mjs` + `consumer.d.ts`

After `const OP_TX_FRAME = 30;` (`consumer.mjs:77`):

```js
const OP_HTTP402 = 31;
```

In `domainStatusAllowed` (:123-161), after the `OP_TX_FRAME` clause (:141-143):

```js
  if (op === OP_HTTP402) {
    return code === 9 || code === 10 || code === 16;
  }
```

(1/7/17 already allowed by the first clause at :124.) Wrappers (place after
the tx-frame section at :767+; validation mirrors `verifySpv` :304-327 and
`callBridge` payload handling used by txFrameDecode :769-800):

```js
/* --- HTTP 402 decisions (OP_HTTP402 subops 0-3) --- */

const httpStringFields = (obj, keys) => {
  if (!obj || typeof obj !== 'object') return null;
  if (keys.some((k) => typeof obj[k] !== 'string' || utf8Enc.encode(obj[k]).length > limits.dataBytes)) return null;
  return keys.map((k) => utf8Enc.encode(obj[k]));
};

export function http402SimplePreflight(request) {
  const fields = httpStringFields(request, ['sats', 'serverHex', 'beefB64', 'senderHex', 'nonce', 'time', 'vout']);
  if (fields === null) return failed(1);
  const r = callBridge(OP_HTTP402, [Uint8Array.of(0), ...fields]);
  if (!r.ok) return r.res;
  const decision = decodeUtf8(r.payload);
  return decision === null ? runtimeFailed() : { status: 'ok', decision };
}

export function http402VerifySimple(request, spv) {
  if (!request || typeof request !== 'object' || !isBytes(request.serverPriv, 32)
      || !isBytes(request.senderPub, 33) || !isU64(request.nowMs)
      || typeof request.isMerge !== 'boolean') return failed(1);
  const headers = httpStringFields(request.headers, ['sats', 'serverHex', 'beefB64', 'senderHex', 'nonce', 'time', 'vout']);
  if (headers === null) return failed(1);
  /* spv validated exactly as in verifySpv (:304-327): mode/baseHeight/anchor/
     headers(80B)/flags<=63/scriptWork<=limits.scriptWork/minimumFee/finality.
     Chain fields are appended in bridge order; meta is the 5-byte form
     [hasAnchor, hasFinality, flags, scriptWork&0xff, scriptWork>>8]. */
  const chain = spvChainFields(spv); /* coordinator: extract from verifySpv body */
  if (chain === null) return failed(1);
  const r = callBridge(OP_HTTP402, [Uint8Array.of(1), request.serverPriv, request.senderPub,
    ...headers, u64Bytes(request.nowMs), Uint8Array.of(Number(request.isMerge)), ...chain]);
  if (!r.ok) return r.res;
  return r.payload.length === 8 ? { status: 'ok', paidSats: readU64LE(r.payload, 0) } : runtimeFailed();
}

export function http402VerifyP2pkh(request) {
  if (!request || typeof request !== 'object' || !isU64(request.maxTimeoutSeconds)
      || !isBytes(request.rawtx)) return failed(1);
  if (request.rawtx.length > limits.receiptBytes) return failed(17);
  const strings = httpStringFields(request, ['scheme', 'network', 'amount', 'asset', 'payTo',
    'chain', 'unit', 'invoiceId', 'lockingScriptHex', 'expiresAt', 'payloadFormatKind']);
  if (strings === null) return failed(1);
  const hasSubmit = request.submitUrl != null;
  if (hasSubmit && (typeof request.submitUrl !== 'string'
      || utf8Enc.encode(request.submitUrl).length > limits.dataBytes)) return failed(1);
  const r = callBridge(OP_HTTP402, [Uint8Array.of(2),
    strings[0], strings[1], strings[2], strings[3], strings[4], u64Bytes(request.maxTimeoutSeconds),
    strings[5], strings[6], strings[7], strings[8], strings[9], strings[10],
    Uint8Array.of(Number(hasSubmit)), hasSubmit ? utf8Enc.encode(request.submitUrl) : new Uint8Array(0),
    request.rawtx]);
  if (!r.ok) return r.res;
  return r.payload.length === 8 ? { status: 'ok', paidSats: readU64LE(r.payload, 0) } : runtimeFailed();
}

const http402StageParse = (payload) => {
  if (payload.length < 1) return null;
  const tag = payload[0];
  if (tag === 0) { const reason = decodeUtf8(payload.slice(1)); return reason === null ? null : { status: 'ok', stage: 'refused', reason }; }
  if (tag === 1) { const decision = decodeUtf8(payload.slice(1)); return decision === null ? null : { status: 'ok', stage: 'preflight', decision }; }
  if (tag === 2 && payload.length === 9) return { status: 'ok', stage: 'verified', paidSats: readU64LE(payload, 1) };
  if (tag === 3 && payload.length === 10) return { status: 'ok', stage: 'settled', paidSats: readU64LE(payload, 1), servedFromRecord: payload[9] === 1 };
  return null;
};

export function http402Settle(request) {
  /* Validate enums/widths exactly as host.c (§4); build the 20 fields in
     bridge order from original/paid {method,url,body} strings. */
  const r = callBridge(OP_HTTP402, [Uint8Array.of(3), /* …20 fields… */]);
  if (!r.ok) return r.res;
  const stage = http402StageParse(r.payload);
  return stage === null ? runtimeFailed() : stage;
}
```

`decodeUtf8`/`spvChainFields` names are placeholders for the coordinator to
bind to the file's existing helpers (`utf8Dec` at :80 with fatal decoding;
extract the verifySpv chain-field construction at :317-324 verbatim rather
than duplicating rules). `limits`/`statuses`/`callBridge`/`failed` are the
existing module helpers (:82, :186 area).

`consumer.d.ts` (append after the tx-frame declarations at :262-264;
settle shape corrected per D-d):

```ts
export type Http402Stage =
  | { status: 'ok'; stage: 'refused'; reason: string }
  | { status: 'ok'; stage: 'preflight'; decision: string }
  | { status: 'ok'; stage: 'verified'; paidSats: bigint }
  | { status: 'ok'; stage: 'settled'; paidSats: bigint; servedFromRecord: boolean };

export interface Http402SimpleHeaders { sats: string; serverHex: string; beefB64: string; senderHex: string; nonce: string; time: string; vout: string }
export interface Http402SimpleVerify { serverPriv: Uint8Array; senderPub: Uint8Array; headers: Http402SimpleHeaders; nowMs: bigint; isMerge: boolean }
export interface Http402P2pkhRequest { scheme: string; network: string; amount: string; asset: string; payTo: string; maxTimeoutSeconds: bigint; chain: string; unit: string; invoiceId: string; lockingScriptHex: string; expiresAt: string; payloadFormatKind: string; submitUrl?: string | null; rawtx: Uint8Array }
export interface Http402RequestParts { method: string; url: string; body: string }
export interface Http402SettleRequest { profile: 'simple402' | 'p2pkh402'; preflight: string; original: Http402RequestParts; paid: Http402RequestParts; nowMs: bigint; timeHeader: string; expiresAtMs: bigint; chainPresent: boolean; offerBound: boolean; verification: 'absent' | 'done' | 'failed'; paidSats: bigint; wallet: 'absent' | 'accepted' | 'rejected'; walletIsMerge: boolean; durable: 'absent' | 'save-failed' | 'saved-new' | 'saved-settled'; durableTxid?: Uint8Array; broadcast: 'absent' | 'accepted' | 'rejected' | 'unavailable' }

export declare function http402SimplePreflight(request: Http402SimpleHeaders): ConsumerResult<{ decision: string }>;
export declare function http402VerifySimple(request: Http402SimpleVerify, spv: SpvOptions): ConsumerResult<{ paidSats: bigint }>;
export declare function http402VerifyP2pkh(request: Http402P2pkhRequest): ConsumerResult<{ paidSats: bigint }>;
export declare function http402Settle(request: Http402SettleRequest): Http402Stage | ConsumerFailure;
```

## 6. `capabilities.json` / docs

- `modules.consumer.opcodes` (:65): append `31`.
- `modules.consumer.brcs` (:66): append `"BRC-120", "BRC-121", "BRC-166"`.
- `modules.consumer.c_symbols` (:67-84): append `"bendbsv_http402_simple_preflight"`,
  `"bendbsv_http402_verify_simple"`, `"bendbsv_http402_verify_p2pkh"`,
  `"bendbsv_http402_settle"`.
- `exports.c_symbol_count` (:14): do **not** hand-increment (148 today);
  the consumer build/generator recomputes it — verify the emitted count
  increased by exactly 8 (4 one-shot + 4 session) after the build.
- `adapters/consumer/README.md`: add
  `| **HTTP 402** | \`http402SimplePreflight\`, \`http402VerifySimple\`, \`http402VerifyP2pkh\`, \`http402Settle\` | \`bendbsv_http402_*\` | BRC-120 (shape only), BRC-121, BRC-166 |`
  to the Raw Tx & SPV table.
- `adapters/consumer/CAPABILITIES.md`: note BRC-120 is local shape evidence
  only and settlement state is a host-supplied input.

## 7. Tests the coordinator runs after applying (none run by worker-f)

```bash
bash scripts/agent_job.sh job -- python3 -B adapters/consumer/build.py --out .scratch/consumer-sweep10
# JS lane over conformance/core-wave-10/http402/fixtures.jsonl (harness per
# core-wave-9/http402/proposed-tests/http402_consumer_js.mjs, pointed at the
# built consumer.mjs + the new fixtures file):
bash scripts/agent_job.sh job -- node conformance/core-wave-10/http402/http402_consumer_js.mjs .scratch/consumer-sweep10/js/esm/consumer.mjs
# (harness file itself is coordinator-created from the W9 proposed test;
# worker-f did not write a .mjs lane — see fixtures.jsonl header contract)
# C lane (adapt core-wave-9/http402/proposed-tests/http402_consumer_c.c):
bash scripts/agent_job.sh job -- cc -O2 -I adapters/consumer conformance/core-wave-10/http402/http402_consumer_c.c -L .scratch/consumer-sweep10 -lbendbsv -o .scratch/http402_c
bash scripts/agent_job.sh job -- .scratch/http402_c .scratch/consumer-sweep10/libexec/bendbsv-worker
# Frozen H lanes (no-live-payment; existing runner):
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --prepare-artifact conformance/core-wave-6/H/http402_wave6_runner.bend
bash scripts/agent_job.sh job -- python3 -B conformance/check_core_wave6.py --track H
```

Altered control: run the fixtures lane with the single
`n35-simple-settled-new-altered-control` row (marked `"run":"control"`)
included — it must FAIL on exactly that id with exit 1; run without it for
RESULT ok. H-lane altered control is already inside `check_core_wave6.py
--track H`.

## 8. `planning/requirements/http402.md` updates needed (coordinator edits)

Exact replacement text is already prepared and verified against today's
line numbers in `conformance/core-wave-9/http402/FINDINGS.md` §N34.6:

| Current line(s) | Action |
|---|---|
| 33 (designated-headers row) | replace with N34.6 row 1 text |
| 38 (§3.6 settlement row) | replace with N34.6 row 2 text |
| 48 (§3 client row) | replace with N34.6 row 3 text |
| 52 (§5 validation-order row) | replace with N34.6 row 4 text |
| 54 (§5 replay row) | replace with N34.6 row 5 text |
| 80 (§5.5 output-sum row) | replace with N34.6 row 6 text |
| 81 (either-placement row) | replace with N34.6 row 7 text |
| 87 (§5.6 step 6 row) | replace with N34.6 row 8 text |
| 116–131 (assumptions 4,5,7,9) | replace with N34.6 row 9 text |
| 137–139 (Real Crypto Wiring bullets 1–3) | replace with N34.6 row 10 text; **append one bullet**: settlement staging (`simple402_settle_stage`/`p2pkh_settle_stage`, `pkgs/protocols/http402.bend` T26) distinguishes preflight/verified/settled over host-supplied wallet/durable/broadcast outcomes; failed save leaves Verified, never Settled |

Then `python scripts/check_capability_evidence.py` (no timeout/RSS overrides).
`planning/capability-evidence.json` clause updates per FINDINGS §N34.6 item 2
(paths `120/121/166.clauses[...]`; append the listed H-fixture evidence rows
with the listed sha256 values). After T26 lands, also add the stage symbols
to the 121/166 clause text as IMPLEMENTED(pure stage)+ADAPTER(store/HTTP)
per the row above. Worker-f edited no planning files.

## 9. External custody / trust inputs (unchanged from W9 N36.5)

`server_priv`, `now_ms`, `isMerge`, `ChainView`/`PackagePolicy`,
`PAYMENT-SIGNATURE` accepted/rawtx, HTTP status/body, the durable invoice
store (must be atomic CAS/fsync — the pure stage treats its result as
evidence, it cannot prove durability), `expires_at_ms` (host parse of the
pinned RFC 3339 string). Settlement is never marked paid before the Bend
stage returns Settled; a failed save yields Verified (retryable) in both
profiles. No live payment, broadcast, or HTTP is performed by any lane here.

## 10. Deviation log vs W9 text

D-a through D-f in the header. Everything else (opcode contract, sub-op
fields, stage wire, diag codes, C struct shapes, JS wrapper shapes) is W9
verbatim. Overlap note for bsv-j64p.267 is unchanged from W9 N36.6: this
lane evidences only the `simple402_settle_stage`/`p2pkh_settle_stage`
composition around R011/R013-adjacent verifiers; it does not close that bead
or its four unrelated subrequirements.

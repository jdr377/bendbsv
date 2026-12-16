# Bridge patch 66/67 — PeerPay/DID (`OP_PAY_IDENT`) + CHIRP (`OP_CHIRP_URI`)

Worker-e (Ember Sweep 10 T18–T20). **Not applied.** Coordinator applies after
the demo. Adapted from W9 `conformance/core-wave-9/peerpay/proposed-consumer-patch.md`
with the coordinator T02 allocation renumbered:

- `OP_PAY_IDENT = 66` — `[subop, body]`; subop 0 = BRC-125 PeerPay decision,
  subop 1 = BRC-202 `did:key` decision.
- `OP_CHIRP_URI = 67` — `[uri]`; BRC-167 CHIRP URI decision.
- `68 = OP_WALLET_DOCUMENT` is **reserved for coordinator/T23 and is NOT in
  this patch**. W9 numbers 61–63 are superseded (61–65 are the coordinator
  receive ops). Do not paste W9 61–63.
- All `OP_WALLET_DOCUMENT`/BRC-38 hunks from W9 §§1–9 are dropped here.

Behaviour (unchanged from W9 design): both ops return ABI status `OK` with a
decision payload for a well-formed request. Bad field count, non-byte entries,
unknown subop return `BAD_ARGUMENT` (1). Oversized fields are refused with
`RESOURCE_LIMIT` (17) by host/worker caps. Payloads are exactly the library
decision text, UTF-8 encoded: `ok:unspecified|ok:sats|rejected:<reason>`
(PeerPay), `accepted|rejected:did-key` (DID), `ok|rejected:chirp-uri` (CHIRP).
No op returns key material; a rejection never carries a key or document.

One simplification vs W9: `Resolution.chirp_uri_decision(String) -> String`
now exists in `pkgs/protocols/resolution.bend` (added by worker-e, T19), so the
bridge calls it directly. No `chirp_text` Result-mapping helper is needed in
`bridge.bend`, and no protocol rule is duplicated in C/JS.

Anchors below are by symbol (line numbers drift; 61–65 may land first — merge
the `valid_op` range and the dispatch tail into whatever chain exists then).

---

## 1. `adapters/consumer/protocol.h`

```diff
     OP_TX_FRAME = 30,
+    /* Sweep 10 T18/T19: stateless identifier decisions.
+     * Fields: OP_PAY_IDENT [subop, body]; OP_CHIRP_URI [uri].
+     * 68 (OP_WALLET_DOCUMENT) is reserved for T23, not defined here. */
+    OP_PAY_IDENT = 66,
+    OP_CHIRP_URI = 67,
     OP_BRC43 = 32,
```

```diff
 static inline int valid_op(uint8_t op) {
-    return op >= RAW && op <= OP_TX_FRAME;
+    return (op >= RAW && op <= OP_TX_FRAME)
+        || (op >= OP_PAY_IDENT && op <= OP_CHIRP_URI);
 }
```

If the 61–65 landing already widened `valid_op`, extend its upper endpoint to
`OP_CHIRP_URI` instead of adding a second disjunct. `valid_wallet_op`
(32–60 range) is unchanged. No new status code: `domain_status` already
accepts `OK`/`BAD_ARGUMENT`/`UNSUPPORTED`/`RESOURCE_LIMIT` for every op, and
these ops return only `OK`, `BAD_ARGUMENT` or `RESOURCE_LIMIT`.

## 2. `adapters/consumer/bridge.bend`

Imports (after `import ../../pkgs/protocols/common.bend as Common`, line 16;
no Brc38 import in this patch):

```diff
 import ../../pkgs/protocols/common.bend as Common
+import ../../pkgs/protocols/pay_identifiers.bend as PayIdent
+import ../../pkgs/protocols/identity_discovery.bend as Idisc
+import ../../pkgs/protocols/resolution.bend as Resolution
 import ../../pkgs/protocols/asm.bend as Asm
```

New operation block (place before `dispatch_op.brc36`, currently line 2199):

```bend
# ==============================================================================
# Sweep 10 T18/T19: identifier decisions (ops 66/67)
#
# OP_PAY_IDENT (66): [subop, body]
#   subop 0 -> PayIdent.peerpay_uri_decision   (BRC-125)
#   subop 1 -> Idisc.brc202_did_key_decision    (BRC-202)
# OP_CHIRP_URI (67): [uri] -> Resolution.chirp_uri_decision (BRC-167)
# Reply payload: exact library decision text, UTF-8. A decision is not key
# material. Every malformed ABI request is [1] (BAD_ARGUMENT).
# ==============================================================================

def text_bytes(+s: String) -> +List<U32>:
  Common.utf8_encode(HdProfile.codepoints(s))

def op_pay_ident.kind(is0: Bool, is1: Bool, +body: +List<U32>) -> +List<U32>:
  match is0 is1:
    case True{} _:
      ok_bytes(text_bytes(PayIdent.peerpay_uri_decision(bytes_to_string(body))))
    case _ True{}:
      ok_bytes(text_bytes(Idisc.brc202_did_key_decision(bytes_to_string(body))))
    case _ _:
      [1]

def op_pay_ident.pick(ok: Bool, sub: U32, +body: +List<U32>) -> +List<U32>:
  match ok:
    case False{}:
      [1]
    case True{}:
      op_pay_ident.kind(U32.is_eq(sub, 0), U32.is_eq(sub, 1), body)

def op_pay_ident(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [sub, body]:
      match sub:
        case [s]:
          op_pay_ident.pick(Validated.bytes_ok(body), s, body)
        case _:
          [1]
    case _:
      [1]

def op_chirp_uri.pick(ok: Bool, +uri: +List<U32>) -> +List<U32>:
  match ok:
    case False{}:
      [1]
    case True{}:
      ok_bytes(text_bytes(Resolution.chirp_uri_decision(bytes_to_string(uri))))

def op_chirp_uri(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [uri]:
      op_chirp_uri.pick(Validated.bytes_ok(uri), uri)
    case _:
      [1]
```

Dispatch hook (against current HEAD `dispatch_op.extra` tail, lines 2212–2226;
rebase onto the 61–65 chain if it has landed, keeping fall-through to the
existing brc36/lo chain):

```diff
     case _ _ _ _:
-      dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))
+      dispatch_op.s10(op, args, U32.is_eq(op, 66), U32.is_eq(op, 67))
+
+def dispatch_op.s10(+op: U32, args: +List<+List<U32>>, pay: Bool, chirp: Bool) -> +List<U32>:
+  match pay chirp:
+    case True{} _:
+      op_pay_ident(args)
+    case _ True{}:
+      op_chirp_uri(args)
+    case _ _:
+      dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))
```

## 3. `adapters/consumer/worker.c`

```diff
         case OP_TX_FRAME: return count == 2;
+        case OP_PAY_IDENT: return count == 2;
+        case OP_CHIRP_URI: return count == 1;
         default: return false;
```

Field validation (insert after the `OP_TX_FRAME` block, currently lines 196–198):

```c
    if (op == OP_PAY_IDENT) {
        if (fields[0].len != 1 || fields[0].bytes[0] > 1) return false;
        return fields[1].len <= BENDBSV_MAX_DATA_BYTES;
    }
    if (op == OP_CHIRP_URI)
        return fields[0].len <= BENDBSV_MAX_DATA_BYTES;
```

## 4. `adapters/consumer/host.c`

Static implementations (next to `impl_tx_input_outpoints`, currently line 1781):

```c
static bendbsv_status impl_pay_ident(exec_target t, uint8_t subop,
    const uint8_t *body, size_t body_len, uint8_t *out, size_t out_cap,
    size_t *out_len) {
    if (!valid_target(t) || subop > 1 || !valid_buf(body, body_len)
        || !valid_buf(out, out_cap) || !out_len)
        return BENDBSV_BAD_ARGUMENT;
    if (body_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    const field fields[] = {{&subop, 1}, {body, body_len}};
    return execute_raw(t, OP_PAY_IDENT, fields, 2, (size_t)-1, out, out_cap, out_len);
}

static bendbsv_status impl_chirp_uri(exec_target t,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap,
    size_t *out_len) {
    if (!valid_target(t) || !valid_buf(uri, uri_len)
        || !valid_buf(out, out_cap) || !out_len)
        return BENDBSV_BAD_ARGUMENT;
    if (uri_len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    const field fields[] = {{uri, uri_len}};
    return execute_raw(t, OP_CHIRP_URI, fields, 1, (size_t)-1, out, out_cap, out_len);
}
```

Public one-shot wrappers (next to `bendbsv_tx_input_outpoints`, currently line 2477):

```c
bendbsv_status bendbsv_peerpay_uri(const char *w, const uint8_t *uri, size_t uri_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_pay_ident(oneshot(w), 0, uri, uri_len, out, out_cap, out_len); }
bendbsv_status bendbsv_did_key(const char *w, const uint8_t *did, size_t did_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_pay_ident(oneshot(w), 1, did, did_len, out, out_cap, out_len); }
bendbsv_status bendbsv_chirp_uri(const char *w, const uint8_t *uri, size_t uri_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_chirp_uri(oneshot(w), uri, uri_len, out, out_cap, out_len); }
```

Session wrappers (next to `bendbsv_session_tx_input_outpoints`, currently line 2704):

```c
bendbsv_status bendbsv_session_peerpay_uri(bendbsv_session *s, const uint8_t *uri, size_t uri_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_pay_ident(sess_t(s), 0, uri, uri_len, out, out_cap, out_len); }
bendbsv_status bendbsv_session_did_key(bendbsv_session *s, const uint8_t *did, size_t did_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_pay_ident(sess_t(s), 1, did, did_len, out, out_cap, out_len); }
bendbsv_status bendbsv_session_chirp_uri(bendbsv_session *s, const uint8_t *uri, size_t uri_len,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_chirp_uri(sess_t(s), uri, uri_len, out, out_cap, out_len); }
```

## 5. `adapters/consumer/bendbsv.h`

After the `bendbsv_tx_input_outpoints` declaration (currently line 647):

```c
/* --- Sweep 10 T18/T19: identifier decisions (ops 66/67) ---
 * These are decision oracles, not key extractors: the payload is the exact
 * library decision text (UTF-8) and never key material.
 *   bendbsv_peerpay_uri: "ok:unspecified" | "ok:sats" | "rejected:<reason>"
 *   bendbsv_did_key:     "accepted" | "rejected:did-key"
 *   bendbsv_chirp_uri:   "ok" | "rejected:chirp-uri" */
bendbsv_status bendbsv_peerpay_uri(const char *worker,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap,
    size_t *out_len);
bendbsv_status bendbsv_did_key(const char *worker,
    const uint8_t *did, size_t did_len, uint8_t *out, size_t out_cap,
    size_t *out_len);
bendbsv_status bendbsv_chirp_uri(const char *worker,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap,
    size_t *out_len);
```

And after the session `bendbsv_session_tx_input_outpoints` declaration:

```c
bendbsv_status bendbsv_session_peerpay_uri(bendbsv_session *session,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_did_key(bendbsv_session *session,
    const uint8_t *did, size_t did_len, uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_chirp_uri(bendbsv_session *session,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap, size_t *out_len);
```

## 6. `adapters/consumer/consumer.mjs`

(Identifier exports live in `consumer.mjs` per the W9 design. If the
coordinator has since consolidated JS exports into `wallet.mjs`, move the
same three functions there unchanged — do not duplicate them in both.)

Op constants after `OP_TX_FRAME` (currently line 77):

```diff
 const OP_TX_FRAME = 30;
+const OP_PAY_IDENT = 66;
+const OP_CHIRP_URI = 67;
```

New exports (after `txInputOutpoints`):

```js
/* --- Sweep 10 T18/T19: identifier decisions (ops 66/67) --- */

function identifierDecision(op, subop, body) {
  if (!isBytes(body)) return failed(1);
  if (body.length > limits.dataBytes) return failed(17);
  const r = callBridge(op, [new Uint8Array([subop]), body]);
  if (!r.ok) return r.res;
  const decision = decodeUtf8(r.payload);
  return decision !== null ? { status: 'ok', decision } : runtimeFailed();
}

export function peerpayDecide(uri) { return identifierDecision(OP_PAY_IDENT, 0, uri); }
export function didKeyDecide(did) { return identifierDecision(OP_PAY_IDENT, 1, did); }

export function chirpUriDecide(uri) {
  if (!isBytes(uri)) return failed(1);
  if (uri.length > limits.dataBytes) return failed(17);
  const r = callBridge(OP_CHIRP_URI, [uri]);
  if (!r.ok) return r.res;
  const decision = decodeUtf8(r.payload);
  return decision !== null ? { status: 'ok', decision } : runtimeFailed();
}
```

## 7. `adapters/consumer/consumer.d.ts`

```ts
export declare function peerpayDecide(uri: Uint8Array):
  ConsumerResult<{ decision: string }>;
export declare function didKeyDecide(did: Uint8Array):
  ConsumerResult<{ decision: string }>;
export declare function chirpUriDecide(uri: Uint8Array):
  ConsumerResult<{ decision: string }>;
```

## 8. `adapters/consumer/capabilities.json`

- `modules.consumer.opcodes`: append `66, 67`.
- `modules.consumer.brcs`: append `"BRC-125"`, `"BRC-167"`, `"BRC-202"`
  (BRC-370/117/232/56 stay library-only in this patch; no consumer
  grant/MIME/indexing/HMAC-engine op is added).
- `modules.consumer.c_symbols`: append `"bendbsv_peerpay_uri"`,
  `"bendbsv_did_key"`, `"bendbsv_chirp_uri"`.
- `exports.c_symbol_count`: recompute against final `bendbsv.h` at apply
  time (+3 over the then-current count). Do not guess it here (pre-existing
  count discrepancy noted in W9 §8 remains the coordinator's to settle).

## 9. `adapters/consumer/CAPABILITIES.md`

New subsection after 1.1 (renumber to the then-current next subsection):

```markdown
### 1.3 Identifier decisions (Sweep 10 T18/T19)

| Capability | Op | JS/TS (`@bendbsv/core/consumer`) | C99 (`bendbsv.h`) | Pinned BRCs / Specs | Gate Verification |
|---|---:|---|---|---|---|
| PeerPay URI decision | 66 (subop 0) | `peerpayDecide` | `bendbsv_peerpay_uri` | BRC-125 | Oracle vectors, curve boundary (x=p, x=p-1, largest valid x), C==JS parity; decision text only, never a key |
| BRC-202 did:key decision | 66 (subop 1) | `didKeyDecide` | `bendbsv_did_key` | BRC-202 | Published generator vector, multicodec/size/canonical-base58 controls, C==JS parity |
| CHIRP URI decision | 67 | `chirpUriDecide` | `bendbsv_chirp_uri` | BRC-167 | Three pinned golden identifiers, prefix/checksum/size/alphabet controls, C==JS parity |

The identifier ops return the library decision text and never key material.
Opcode numbers are the coordinator T02 allocation (66/67); 68 is reserved
for the wallet-document operation (T23).
```

## 10. Collision note

66/67 sit above the wallet range (32–60) and above the coordinator receive
ops (61–65), so `valid_wallet_op` is untouched. If 61–65 landed with a
contiguous `valid_op` range, extend that range to 67 (§1). Never renumber
66/67 to fit; 68 must remain free for T23.

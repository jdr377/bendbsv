# Proposed consumer patch for N28 (PeerPay/DID) and N29 (BRC-38 documents)

Prepared by worker-f. **Not applied**: the consumer build is coordinator-owned
(`adapters/consumer/build.py`), and this slice is forbidden to edit existing
source files. These are exact, reviewable hunks for the coordinator to apply,
build and test. Opcode numbers 61–63 are proposals: the coordinator owns the
dispatch table and must renumber if another Wave-9 worker claims the same
slots.

Design:

- One opcode per family, subop in field 0 (same style as `OP_HD`/`OP_SCRIPT`):
  - `OP_PAY_IDENT = 61`: `[subop, body]`, subop 0 = PeerPay decision,
    subop 1 = BRC-202 `did:key` decision.
  - `OP_CHIRP_URI = 62`: `[uri]`, decision text.
  - `OP_WALLET_DOCUMENT = 63`: `[subop, bytes]` or `[subop, bytes, key32]`,
    subop 0 validate, 1 canonical, 2 validated canonical, 3 BRC-39
    open+validate.
- All three return ABI status `OK` with a decision payload for a well-formed
  request. Bad field count, non-byte entries, unknown subop, a missing
  document key, or a key that is not 32 bytes return `BAD_ARGUMENT` (1).
  Oversized fields are refused by the worker with `RESOURCE_LIMIT` (17). This
  reuses the existing `domain_status` blanket allowance for
  `OK`/`BAD_ARGUMENT`/`UNSUPPORTED`/`RESOURCE_LIMIT`; no new status code is
  needed.
- Decision payloads are exactly the library decision text, UTF-8 encoded:
  `ok:unspecified|ok:sats|rejected:<reason>` (PeerPay),
  `accepted|rejected:did-key` (DID), `ok|rejected:chirp-uri` (CHIRP).
  A decision is not key material: no op returns a key or a document on
  rejection.
- `OP_WALLET_DOCUMENT` payload = `outcome` byte followed by:
  - subops 1/2 accepted: the canonical document as UTF-8 bytes;
  - every rejection: nothing.
  Outcome 0 = accepted; 1–12 = `Br38Error` tags in the order below; 13 =
  BRC-39 envelope structurally invalid; 14 = envelope authentication failed.
- Reply size: input is capped at `dataBytes` (64,512) and a worker reply at
  `replyBytes` (65,024). A canonical document that somehow exceeds the reply
  cap fails the worker frame (`WORKER_FAILED`); it is never truncated and never
  returned as a partial document. The host must surface that as a failure.
  Subop 3 applies the same `dataBytes` cap to the envelope, so the BRC-39
  envelope of a near-maximum document can exceed it and returns
  `RESOURCE_LIMIT`; that is an explicit scope limit, not a parser opinion.

Tag order (must match `Br38Error` declaration order in
`pkgs/protocols/brc38_document.bend:30-42`):
1 `BadDocument`, 2 `BadExportHeader`, 3 `BadTimestamp`, 4 `MissingTable`,
5 `UnknownTable`, 6 `MissingKey`, 7 `DuplicateIdentity`, 8 `UnsortedTable`,
9 `DanglingReference`, 10 `SecretLikeField`, 11 `UserMismatch`, 12 `WrongType`.

Scope statement to keep in the contract: BRC-38 export is plaintext portable
JSON; the BRC-39 path only authenticates/decrypts an envelope under a
caller-supplied key before validating it. It is not an encrypted-backup or
custody guarantee. NFC normalization and Argon2id derivation stay host duties.

---

## 1. `adapters/consumer/protocol.h`

```diff
@@ enum { FRAME_SIZE = 8, ... }
     OP_TSC_VERIFY = 29,
     OP_TX_FRAME = 30,
+    /* Wave 9 N28/N29: stateless identifier decisions and BRC-38 documents.
+     * Fields: OP_PAY_IDENT [subop, body]; OP_CHIRP_URI [uri];
+     * OP_WALLET_DOCUMENT [subop, bytes] or [subop, bytes, key32]. */
+    OP_PAY_IDENT = 61,
+    OP_CHIRP_URI = 62,
+    OP_WALLET_DOCUMENT = 63,
     OP_BRC43 = 32,
```

```diff
@@ static inline int valid_op(uint8_t op) {
-    return op >= RAW && op <= OP_TX_FRAME;
+    return (op >= RAW && op <= OP_TX_FRAME)
+        || (op >= OP_PAY_IDENT && op <= OP_WALLET_DOCUMENT);
 }
```

`valid_wallet_op` is unchanged (32–60). `domain_status` needs no new branch:
the first line already accepts `OK`, `BAD_ARGUMENT`, `UNSUPPORTED` and
`RESOURCE_LIMIT` for every op, and these ops return only `OK` or
`BAD_ARGUMENT`.

## 2. `adapters/consumer/bridge.bend`

Imports (after `import ../../pkgs/protocols/common.bend as Common`, line 16):

```diff
 import ../../pkgs/protocols/common.bend as Common
+import ../../pkgs/protocols/pay_identifiers.bend as PayIdent
+import ../../pkgs/protocols/identity_discovery.bend as Idisc
+import ../../pkgs/protocols/resolution.bend as Resolution
+import ../../pkgs/protocols/brc38_document.bend as Brc38
 import ../../pkgs/protocols/asm.bend as Asm
```

New operation block (place before `dispatch_op.beef`, line 1714):

```bend
# ==============================================================================
# Wave 9 N28/N29: identifier decisions and BRC-38 document operations
#
# OP_PAY_IDENT (61): [subop, body]
#   subop 0 -> PayIdent.peerpay_uri_decision   (BRC-125)
#   subop 1 -> Idisc.brc202_did_key_decision    (BRC-202)
# OP_CHIRP_URI (62): [uri] -> Resolution.chirp_uri_ok text (BRC-167)
# OP_WALLET_DOCUMENT (63): [subop, bytes] or [subop, bytes, key32]
#   subop 0 validate, 1 canonical, 2 validated canonical,
#   subop 3 open BRC-39 envelope under key32 then validate.
# Reply payload: outcome byte (0 accepted, 1..12 Br38Error tags, 13 envelope
# invalid, 14 envelope authentication failed) followed by the canonical UTF-8
# document only for accepted subops 1/2. Every malformed ABI request is [1].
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

def chirp_text(r: Result<&2, &2, Resolution.ResolutionError, Resolution.ResolutionOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{_}:
      "rejected:chirp-uri"

def op_chirp_uri.pick(ok: Bool, +uri: +List<U32>) -> +List<U32>:
  match ok:
    case False{}:
      [1]
    case True{}:
      ok_bytes(text_bytes(chirp_text(Resolution.chirp_uri_ok(bytes_to_string(uri)))))

def op_chirp_uri(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [uri]:
      op_chirp_uri.pick(Validated.bytes_ok(uri), uri)
    case _:
      [1]

def br38_tag(e: Brc38.Br38Error) -> U32:
  match e:
    case Brc38.BadDocument{}: 1
    case Brc38.BadExportHeader{}: 2
    case Brc38.BadTimestamp{}: 3
    case Brc38.MissingTable{}: 4
    case Brc38.UnknownTable{}: 5
    case Brc38.MissingKey{}: 6
    case Brc38.DuplicateIdentity{}: 7
    case Brc38.UnsortedTable{}: 8
    case Brc38.DanglingReference{}: 9
    case Brc38.SecretLikeField{}: 10
    case Brc38.UserMismatch{}: 11
    case Brc38.WrongType{}: 12

def br38_import_outcome(e: Brc38.Br38ImportError) -> U32:
  match e:
    case Brc38.ImportDocument{error}:
      br38_tag(error)
    case Brc38.ImportEnvelope{error}:
      match error:
        case OutpointMeta.InvalidEnvelope{_}:
          13
        case OutpointMeta.EnvelopeCryptoFailure{_}:
          14

def br38_outcome(outcome: U32, +tail: +List<U32>) -> +List<U32>:
  ok_bytes(Con{outcome, tail})

def op_brc38.validate(r: Result<&2, &2, Brc38.Br38Error, Unit>) -> +List<U32>:
  match r:
    case Done{_}:
      br38_outcome(0, Nil{})
    case Fail{e}:
      br38_outcome(br38_tag(e), Nil{})

def op_brc38.canonical(r: Result<&2, &2, Brc38.Br38Error, String>) -> +List<U32>:
  match r:
    case Done{text}:
      br38_outcome(0, text_bytes(text))
    case Fail{e}:
      br38_outcome(br38_tag(e), Nil{})

def op_brc38.open(r: Result<&2, &2, Brc38.Br38ImportError, Unit>) -> +List<U32>:
  match r:
    case Done{_}:
      br38_outcome(0, Nil{})
    case Fail{e}:
      br38_outcome(br38_import_outcome(e), Nil{})

def op_brc38.sub(is0: Bool, is1: Bool, is2: Bool, is3: Bool, +args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [doc]:
      match is0 is1 is2:
        case True{} _ _:
          op_brc38.validate(Brc38.validate_document(doc))
        case _ True{} _:
          op_brc38.canonical(Brc38.canonical_document(doc))
        case _ _ True{}:
          op_brc38.canonical(Brc38.validated_canonical_document(doc))
        case _ _ _:
          [1]
    case [doc, key]:
      match is3:
        case True{}:
          op_brc38.open(Brc38.open_brc38_and_validate(doc, key))
        case False{}:
          [1]
    case _:
      [1]

def op_brc38(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case +sub <> +rest:
      match sub:
        case [s]:
          op_brc38.sub(U32.is_eq(s, 0), U32.is_eq(s, 1), U32.is_eq(s, 2), U32.is_eq(s, 3), rest)
        case _:
          [1]
    case Nil{}:
      [1]
```

Dispatch hook (replace the last case of `dispatch_op.extra`, lines 2222-2223):

```diff
 def dispatch_op.extra(+op: U32, args: +List<+List<U32>>, mainnet: Bool, inputs: Bool, source_outputs: Bool, payment: Bool) -> +List<U32>:
   match mainnet inputs source_outputs payment:
     case True{} _ _ _:
       op_mainnet_difficulty(args)
     case _ True{} _ _:
       op_tx_input_outpoints(args)
     case _ _ True{} _:
       op_source_outputs(args)
     case _ _ _ True{}:
       op_verify_payment(args)
     case _ _ _ _:
-      dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))
+      dispatch_op.w9(op, args, U32.is_eq(op, 61), U32.is_eq(op, 62), U32.is_eq(op, 63))
+
+def dispatch_op.w9(+op: U32, args: +List<+List<U32>>, pay: Bool, chirp: Bool, doc: Bool) -> +List<U32>:
+  match pay chirp doc:
+    case True{} _ _:
+      op_pay_ident(args)
+    case _ True{} _:
+      op_chirp_uri(args)
+    case _ _ True{}:
+      op_brc38(args)
+    case _ _ _:
+      dispatch_op.brc36(op, args, U32.is_eq(op, 27), U32.is_eq(op, 28), U32.is_eq(op, 29), U32.is_eq(op, 30))
```

## 3. `adapters/consumer/worker.c`

```diff
         case OP_TX_FRAME: return count == 2;
+        case OP_PAY_IDENT: return count == 2;
+        case OP_CHIRP_URI: return count == 1;
+        case OP_WALLET_DOCUMENT: return count == 2 || count == 3;
         default: return false;
```

```diff
     if (op == OP_TSC_VERIFY) {
         ...
         return true;
     }
+    if (op == OP_PAY_IDENT) {
+        if (fields[0].len != 1 || fields[0].bytes[0] > 1) return false;
+        return fields[1].len <= BENDBSV_MAX_DATA_BYTES;
+    }
+    if (op == OP_CHIRP_URI)
+        return fields[0].len <= BENDBSV_MAX_DATA_BYTES;
+    if (op == OP_WALLET_DOCUMENT) {
+        if (fields[0].len != 1 || fields[0].bytes[0] > 3) return false;
+        if (fields[1].len > BENDBSV_MAX_DATA_BYTES) return false;
+        if (fields[0].bytes[0] == 3)
+            return count == 3 && fields[2].len == 32;
+        return count == 2;
+    }
     return false;
```

## 4. `adapters/consumer/host.c`

Static implementations (next to `impl_tx_input_outpoints`, line 1781):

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

static bendbsv_status impl_wallet_document(exec_target t, uint8_t subop,
    const uint8_t *bytes, size_t len, const uint8_t *key,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!valid_target(t) || subop > 3 || !valid_buf(bytes, len)
        || !valid_buf(out, out_cap) || !out_len)
        return BENDBSV_BAD_ARGUMENT;
    if (subop == 3 && !key) return BENDBSV_BAD_ARGUMENT;
    if (len > BENDBSV_MAX_DATA_BYTES) return BENDBSV_RESOURCE_LIMIT;
    const field fields[] = {{&subop, 1}, {bytes, len}, {key, subop == 3 ? 32 : 0}};
    return execute_raw(t, OP_WALLET_DOCUMENT, fields, subop == 3 ? 3 : 2,
        (size_t)-1, out, out_cap, out_len);
}
```

Public one-shot wrappers (next to `bendbsv_tx_input_outpoints`, line 2400):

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
bendbsv_status bendbsv_wallet_document(const char *w, uint8_t subop,
    const uint8_t *bytes, size_t len, const uint8_t *key,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_document(oneshot(w), subop, bytes, len, key, out, out_cap, out_len); }
```

Session wrappers (next to `bendbsv_session_tx_input_outpoints`, line 2625):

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
bendbsv_status bendbsv_session_wallet_document(bendbsv_session *s, uint8_t subop,
    const uint8_t *bytes, size_t len, const uint8_t *key,
    uint8_t *out, size_t out_cap, size_t *out_len)
{ return impl_wallet_document(sess_t(s), subop, bytes, len, key, out, out_cap, out_len); }
```

## 5. `adapters/consumer/bendbsv.h`

After the `bendbsv_tx_input_outpoints` declaration (line 647):

```c
/* --- Wave 9 N28/N29: identifier decisions and BRC-38 documents ---
 * These are decision oracles, not key extractors: the payload is the exact
 * library decision text (UTF-8) and never key material.
 *   bendbsv_peerpay_uri: "ok:unspecified" | "ok:sats" | "rejected:<reason>"
 *   bendbsv_did_key:     "accepted" | "rejected:did-key"
 *   bendbsv_chirp_uri:   "ok" | "rejected:chirp-uri"
 * bendbsv_wallet_document subops: 0 validate, 1 canonical, 2 validated
 * canonical, 3 open a BRC-39 envelope under key (32 bytes) and validate.
 * Success payload: outcome byte (0 accepted; 1..12 Br38Error tags; 13 envelope
 * invalid; 14 envelope authentication failed) followed by the canonical UTF-8
 * document only for accepted subops 1/2. A rejection carries no document.
 * key must point to 32 bytes when subop is 3. Subop 3 inputs are capped at
 * dataBytes, so a near-maximum document's envelope may exceed the cap and
 * return RESOURCE_LIMIT. BRC-38 export is plaintext portable JSON; the BRC-39
 * path is not a claim of encrypted backup or custody. NFC normalization and
 * Argon2id are host duties. */
bendbsv_status bendbsv_peerpay_uri(const char *worker,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap,
    size_t *out_len);
bendbsv_status bendbsv_did_key(const char *worker,
    const uint8_t *did, size_t did_len, uint8_t *out, size_t out_cap,
    size_t *out_len);
bendbsv_status bendbsv_chirp_uri(const char *worker,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap,
    size_t *out_len);
bendbsv_status bendbsv_wallet_document(const char *worker, uint8_t subop,
    const uint8_t *bytes, size_t len, const uint8_t *key,
    uint8_t *out, size_t out_cap, size_t *out_len);
```

And after the session `bendbsv_session_tx_input_outpoints` declaration
(line 1162):

```c
bendbsv_status bendbsv_session_peerpay_uri(bendbsv_session *session,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_did_key(bendbsv_session *session,
    const uint8_t *did, size_t did_len, uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_chirp_uri(bendbsv_session *session,
    const uint8_t *uri, size_t uri_len, uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_document(bendbsv_session *session,
    uint8_t subop, const uint8_t *bytes, size_t len, const uint8_t *key,
    uint8_t *out, size_t out_cap, size_t *out_len);
```

## 6. `adapters/consumer/consumer.mjs`

Op constants after `OP_TX_FRAME` (line 77):

```diff
 const OP_TX_FRAME = 30;
+const OP_PAY_IDENT = 61;
+const OP_CHIRP_URI = 62;
+const OP_WALLET_DOCUMENT = 63;
```

New exports (after `txInputOutpoints`, line 845):

```js
/* --- Wave 9 N28/N29: identifier decisions and BRC-38 documents --- */

const br38ErrorNames = Object.freeze([
  'bad-document', 'bad-export-header', 'bad-timestamp', 'missing-table',
  'unknown-table', 'missing-key', 'duplicate-identity', 'unsorted-table',
  'dangling-reference', 'secret-like-field', 'user-mismatch', 'wrong-type',
  'envelope-invalid', 'envelope-auth-failed',
]);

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

export function walletDocument(subop, bytes, key = null) {
  if (!isU8(subop) || subop > 3 || !isBytes(bytes)) return failed(1);
  if (bytes.length > limits.dataBytes) return failed(17);
  if (subop === 3 && !isBytes(key, 32)) return failed(1);
  const fields = subop === 3
    ? [new Uint8Array([subop]), bytes, key]
    : [new Uint8Array([subop]), bytes];
  const r = callBridge(OP_WALLET_DOCUMENT, fields);
  if (!r.ok) return r.res;
  if (r.payload.length === 0) return runtimeFailed();
  const outcome = r.payload[0];
  if (outcome === 0) {
    if (subop === 0 || subop === 3) return { status: 'ok' };
    const canonical = decodeUtf8(r.payload.slice(1));
    return canonical !== null ? { status: 'ok', canonical } : runtimeFailed();
  }
  if (outcome > br38ErrorNames.length) return runtimeFailed();
  return { status: 'invalid', error: br38ErrorNames[outcome - 1] };
}
```

## 7. `adapters/consumer/consumer.d.ts`

```ts
export type Br38ErrorName =
  | 'bad-document' | 'bad-export-header' | 'bad-timestamp' | 'missing-table'
  | 'unknown-table' | 'missing-key' | 'duplicate-identity' | 'unsorted-table'
  | 'dangling-reference' | 'secret-like-field' | 'user-mismatch' | 'wrong-type'
  | 'envelope-invalid' | 'envelope-auth-failed';

export type Br38Result =
  | { status: 'ok'; canonical?: string }
  | { status: 'invalid'; error: Br38ErrorName }
  | ConsumerFailure;

export declare function peerpayDecide(uri: Uint8Array):
  ConsumerResult<{ decision: string }>;
export declare function didKeyDecide(did: Uint8Array):
  ConsumerResult<{ decision: string }>;
export declare function chirpUriDecide(uri: Uint8Array):
  ConsumerResult<{ decision: string }>;
/** subop 0 validate, 1 canonical, 2 validated canonical, 3 open+validate.
 * `key` (32 bytes) is required for subop 3. `canonical` is present only for
 * accepted subops 1/2 and is plaintext portable JSON, never an encrypted
 * backup. */
export declare function walletDocument(subop: 0 | 1 | 2 | 3,
  bytes: Uint8Array, key?: Uint8Array | null): Br38Result;
```

## 8. `adapters/consumer/capabilities.json`

- `exports.c_symbol_count`: `138` → `142`.
- `modules.consumer.opcodes`: append `61, 62, 63`.
- `modules.consumer.brcs`: append `"BRC-38"`, `"BRC-56"`, `"BRC-125"`,
  `"BRC-167"`, `"BRC-202"` (BRC-370 stays library-only unless grant exposure is
  also added).
- `modules.consumer.c_symbols`: append
  `"bendbsv_peerpay_uri"`, `"bendbsv_did_key"`, `"bendbsv_chirp_uri"`,
  `"bendbsv_wallet_document"`.

The `c_symbol_count` value must be settled against `bendbsv.h` during N38:
`capabilities.json` says 138 while `CAPABILITIES.md:25` says 141 (existing
discrepancy, not introduced here).

## 9. `adapters/consumer/CAPABILITIES.md`

New subsection after 1.1:

```markdown
### 1.3 Identifier decisions and BRC-38 documents (Wave 9 N28/N29)

| Capability | Op | JS/TS (`@bendbsv/core/consumer`) | C99 (`bendbsv.h`) | Pinned BRCs / Specs | Gate Verification |
|---|---:|---|---|---|---|
| PeerPay URI decision | 61 (subop 0) | `peerpayDecide` | `bendbsv_peerpay_uri` | BRC-125 | Oracle vectors, curve boundary (`x=p`, `x=p-1`, largest valid `x`), C==JS parity; decision text only, never a key |
| BRC-202 did:key decision | 61 (subop 1) | `didKeyDecide` | `bendbsv_did_key` | BRC-202 | Published generator vector, multicodec/size/canonical-base58 controls, C==JS parity |
| CHIRP URI decision | 62 | `chirpUriDecide` | `bendbsv_chirp_uri` | BRC-167 | Three pinned golden identifiers, prefix/checksum/size/alphabet controls, C==JS parity |
| BRC-38 document operations | 63 (subops 0-3) | `walletDocument` | `bendbsv_wallet_document` | BRC-38, BRC-39 (import) | Validate/canonical/validated-canonical roundtrip, semantic preservation, typed failures, published BRC-39 Vector 1 open; plaintext portable JSON, not an encrypted backup |

The identifier ops return the library decision text and never key material.
The document ops return an outcome byte: 0 accepted, 1-12 typed BRC-38 errors,
13 invalid BRC-39 envelope, 14 envelope authentication failed; no document
bytes accompany a rejection. Opcode numbers are coordinator-owned proposals.
```

Also update the section-1 count line (`141 C99 Symbols...`) once the final count
is known; do not guess it in this patch.

## 10. Opcode collision note

61–63 sit above the wallet range (32–60), so `valid_wallet_op` is untouched and
the wallet worker cannot see them. If another Wave-9 package proposes the same
numbers, keep the field layouts and renumber the three constants in
`protocol.h`, `consumer.mjs` and the dispatch predicates only.

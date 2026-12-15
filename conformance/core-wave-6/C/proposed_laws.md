# Proposed BRC-12 frame laws for the integrator (bsv-av1e.29)

Nothing here has been added to `LAWS.bend` / `PROOF.bend` (integrator owns
those files, the ledger in `planning/LEGACY-LAW-SCOPE.md`, and
`planning/capability-evidence.json`). Suggested module alias in both files:
`import ./pkgs/transactions/tx_frame.bend as TxF` (matching `TBytes` for
`tx_bytes.bend`). Suggested proof-group prefix for checks:
`bsv_w6c_brc12_frame_`.

Law-change summary for this track: **added (proposed)** the laws below;
**corrected / strengthened / retired: none**. Full-width transactions stay
in the compiled fixtures under this directory, per AGENTS.md §3.3; the laws
below are quantified header/length/round-trip statements only.

## Already proved locally (bend --check-only, not --verdict)

`pkgs/transactions/tx_frame_proofs.bend` proves, as plain proof defs:

- `length_append`, `put_u32_be_width`
- `frame_header_len`: `|frame_header(txid,n)| = 8 + (|txid| + 4)`
- `frame_header_44`: `|txid| = 32n` premise → header length `44n`
- `encode_frame_len`: `|encode_frame(tx)| = 44n + |serialize(tx)|` under the
  premise `|hash256(serialize(tx))| = 32n`

Proposed law text (proofs can be lifted from that file):

```bend
# LAW: the emitted frame header is exactly 44 bytes for a 32-byte TXID
law bsv_w6c_brc12_frame_header_44:
  for +txid: +List<U32> where {List.length(&2, U32, txid) == 32n : Nat}
  for +n: U32
  {List.length(&2, U32, TxF.frame_header(txid, n)) == 44n : Nat}

# LAW: encode_frame length is the 44-byte header plus the serialized payload
law bsv_w6c_brc12_frame_encode_length:
  for +tx: TBytes.TransactionBytes
    where {List.length(&2, U32, Hash.hash256(TBytes.serialize(tx))) == 32n : Nat}
  {List.length(&2, U32, TxF.encode_frame(tx)) ==
   Nat.add(44n, List.length(&2, U32, TBytes.serialize(tx))) : Nat}
```

## Proposed, proof obligation for the integrator

```bend
# LAW: exact decode is sound for the TXID binding and the payload parse.
# A successful decode returns the header TXID, which equals dSHA256 of the
# payload slice, and the payload parses through the existing checked raw
# decoder to exactly the returned transaction. (Protocol version is
# informational and unconstrained; the declared length equals the payload
# length by the exact-leftover check.)
law bsv_w6c_brc12_frame_decode_sound:
  for +bs: +List<U32>
  for +proto: U32
  for +txid: +List<U32>
  for +payload: +List<U32>
  for +tx: TBytes.TransactionBytes
    where {TxF.decode_frame_exact(bs) ==
           Done{TxF.TxFrame{proto, txid, payload, tx}} :
           Result<&2, &2, TxF.TxFrameError, TxF.TxFrame>}
  {txid == Hash.hash256(payload) : +List<U32>}

# LAW: canonical encode then exact decode round-trips, under the same
# premises the raw codec round-trip already uses (codec_proofs), a 32-byte
# computed TXID, and a serialized length that fits the local payload cap.
law bsv_w6c_brc12_frame_roundtrip:
  for +tx: TBytes.TransactionBytes
  for +payload: +List<U32>
    where {TBytes.serialize(tx) == payload : +List<U32>}
    where {TBytes.deserialize_checked(payload) == Done{tx} :
           Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>}
    where {List.length(&2, U32, Hash.hash256(payload)) == 32n : Nat}
    where {U32.is_le( U32.from_nat(List.length(&2, U32, payload)),
                      TxF.max_frame_payload()) == True{} : Bool}
  {TxF.decode_frame_exact(TxF.encode_frame(tx)) ==
   Done{TxF.TxFrame{703, Hash.hash256(payload), payload, tx}} :
   Result<&2, &2, TxF.TxFrameError, TxF.TxFrame>}
```

Suggested proof route for the round-trip: unfold `encode_frame` to
`frame_header(txid, len) ++ payload`; header stages over the prefix recover
proto `703`, the TXID and the BE length (`Cursor.read_exact` split lemmas
already in `codec_proofs.bend` / `raw_length_proofs.bend`); exact-mode
leftover is `Nil`; TXID check is reflexivity of `bytes_eq` on
`hash256(payload)` (needs a `bytes_eq` reflexivity lemma — not yet proved
locally); payload parse is the stated premise. The soundness law is the
converse direction over the same stage chain.

## Proposed rejection checkpoints (quantified where cheap)

```bend
# LAW: an impossible declared length is a resource outcome at the header
# stage, before any payload byte is read (16 MiB local cap is exceeded by
# 0xFFFFFFFF; the check is a U32 comparison, no Nat materialization).
law bsv_w6c_brc12_frame_declared_max_resource:
  for +rest: +List<U32>
  for +txid: +List<U32>
    where {List.length(&2, U32, txid) == 32n : Nat}
  {TxF.decode_frame_header(
     List.append(&2, U32, [227, 225, 243, 232, 2, 191, 1, 0],
       List.append(&2, U32, txid,
         List.append(&2, U32, [255, 255, 255, 255], rest)))) ==
   Fail{TxF.ResourceLimitExceeded{}} :
   Result<&2, &2, TxF.TxFrameError, TxF.TxFrameHeader>}

# LAW: wrong magic is rejected after the 4-byte magic field is read.
law bsv_w6c_brc12_frame_bad_magic:
  for +rest: +List<U32>
  {TxF.decode_frame_header(List.append(&2, U32, [0, 225, 243, 232], rest)) ==
   Fail{TxF.BadMagic{}} : Result<&2, &2, TxF.TxFrameError, TxF.TxFrameHeader>}
```

Caveats for the integrator: the resource/magic laws need `bytes_ok` /
length premises on `rest` matching `Cursor.new_cursor` behaviour
(`Validated.bytes_ok(rest) == True{}`), otherwise `BadByte` fires first;
and `decode_frame_header` reads fields sequentially, so a *short* input
whose first 4 bytes are a wrong magic yields `BadMagic`, not truncation —
this precedence is pinned by fixtures `c02-magic-4bytes-only` /
`c02-magic-3bytes-prefix`. Closed single-input `{==}` variants of the
C02 truncations exist as fixtures already; promoting each to a law is
optional and should not be presented as quantified coverage (§3.5).

## Ledger row draft (for `planning/LEGACY-LAW-SCOPE.md`, integrator to file)

| Law(s) | Disposition | Clause / basis | Evidence |
|---|---|---|---|
| `bsv_w6c_brc12_frame_*` (above) | added | BRC-12 frame table L47 + field definitions; 16 MiB cap is labelled local policy | `conformance/core-wave-6/C/check.py` (74 cases, native+ESM+JS+C), `pkgs/transactions/tx_frame_proofs.bend` |

No existing law is weakened, corrected, moved or retired by this track.

import Base
import ../primitives/hash.bend as Hash
import ./tx_bytes.bend as Tx
import ./tx_frame.bend as Frame

# Local proof helpers for the BRC-12 frame header/encode length invariant
# (Wave-6 Track C, bsv-av1e.29). These are track-local checkpoints for the
# integrator's proposed laws in conformance/core-wave-6/C/proposed_laws.md;
# LAWS.bend is intentionally not edited here.
#
# Proved:
#   1. length of an append is the sum of the lengths (induction on the
#      first list).
#   2. Hash.put_u32_be always emits exactly 4 bytes.
#   3. frame_header(txid, n) is 8 + (len txid) + 4 bytes; with a 32-byte
#      TXID it is exactly the 44-byte BRC-12 header.
#   4. encode_frame(tx) is 44 + len(serialize(tx)) bytes, under the
#      explicit premise that the computed TXID has length 32.

def length_append(+xs: +List<U32>, +ys: +List<U32>) ->
  {List.length(&2, U32, List.append(&2, U32, xs, ys)) ==
   Nat.add(List.length(&2, U32, xs), List.length(&2, U32, ys)) : Nat}:
  match xs:
    case Nil{}: {==}
    case _ <> tail:
      Equal.cong(Nat, Nat, n => 1n+n, List.length(&2, U32, List.append(&2, U32, tail, ys)),
        Nat.add(List.length(&2, U32, tail), List.length(&2, U32, ys)), length_append(tail, ys))

def put_u32_be_width(+x: U32) ->
  {List.length(&2, U32, Hash.put_u32_be(x)) == 4n : Nat}:
  {==}

def frame_header_len(+txid: +List<U32>, +n: U32) ->
  {List.length(&2, U32, Frame.frame_header(txid, n)) ==
   Nat.add(8n, Nat.add(List.length(&2, U32, txid), 4n)) : Nat}:
  %Equal.sym(Nat, List.length(&2, U32, Frame.frame_header(txid, n)),
    Nat.add(List.length(&2, U32, [227, 225, 243, 232, 2, 191, 1, 0]),
      List.length(&2, U32, List.append(&2, U32, txid, Hash.put_u32_be(n)))),
    length_append([227, 225, 243, 232, 2, 191, 1, 0], List.append(&2, U32, txid, Hash.put_u32_be(n)))) :
    {_ == Nat.add(8n, Nat.add(List.length(&2, U32, txid), 4n)) : Nat}
  %Equal.sym(Nat, List.length(&2, U32, List.append(&2, U32, txid, Hash.put_u32_be(n))),
    Nat.add(List.length(&2, U32, txid), List.length(&2, U32, Hash.put_u32_be(n))),
    length_append(txid, Hash.put_u32_be(n))) :
    {Nat.add(8n, _) == Nat.add(8n, Nat.add(List.length(&2, U32, txid), 4n)) : Nat}
  %Equal.sym(Nat, List.length(&2, U32, Hash.put_u32_be(n)), 4n, put_u32_be_width(n)) :
    {Nat.add(8n, Nat.add(List.length(&2, U32, txid), _)) ==
     Nat.add(8n, Nat.add(List.length(&2, U32, txid), 4n)) : Nat}
  {==}

def frame_header_44(+txid: +List<U32>, +n: U32,
  htxid: {List.length(&2, U32, txid) == 32n : Nat}) ->
  {List.length(&2, U32, Frame.frame_header(txid, n)) == 44n : Nat}:
  %Equal.sym(Nat, List.length(&2, U32, Frame.frame_header(txid, n)),
    Nat.add(8n, Nat.add(List.length(&2, U32, txid), 4n)), frame_header_len(txid, n)) :
    {_ == 44n : Nat}
  %Equal.sym(Nat, List.length(&2, U32, txid), 32n, htxid) :
    {Nat.add(8n, Nat.add(_, 4n)) == 44n : Nat}
  {==}

def encode_frame_len(+tx: Tx.TransactionBytes,
  htxid: {List.length(&2, U32, Hash.hash256(Tx.serialize(tx))) == 32n : Nat}) ->
  {List.length(&2, U32, Frame.encode_frame(tx)) ==
   Nat.add(44n, List.length(&2, U32, Tx.serialize(tx))) : Nat}:
  %Equal.sym(Nat, List.length(&2, U32, Frame.encode_frame(tx)),
    Nat.add(List.length(&2, U32, Frame.frame_header(Hash.hash256(Tx.serialize(tx)),
              U32.from_nat(List.length(&2, U32, Tx.serialize(tx))))),
            List.length(&2, U32, Tx.serialize(tx))),
    length_append(Frame.frame_header(Hash.hash256(Tx.serialize(tx)),
      U32.from_nat(List.length(&2, U32, Tx.serialize(tx)))), Tx.serialize(tx))) :
    {_ == Nat.add(44n, List.length(&2, U32, Tx.serialize(tx))) : Nat}
  %Equal.sym(Nat, List.length(&2, U32, Frame.frame_header(Hash.hash256(Tx.serialize(tx)),
          U32.from_nat(List.length(&2, U32, Tx.serialize(tx))))),
    Nat.add(8n, Nat.add(List.length(&2, U32, Hash.hash256(Tx.serialize(tx))), 4n)),
    frame_header_len(Hash.hash256(Tx.serialize(tx)),
      U32.from_nat(List.length(&2, U32, Tx.serialize(tx))))) :
    {Nat.add(_, List.length(&2, U32, Tx.serialize(tx))) ==
     Nat.add(44n, List.length(&2, U32, Tx.serialize(tx))) : Nat}
  %Equal.sym(Nat, List.length(&2, U32, Hash.hash256(Tx.serialize(tx))), 32n, htxid) :
    {Nat.add(Nat.add(8n, Nat.add(_, 4n)), List.length(&2, U32, Tx.serialize(tx))) ==
     Nat.add(44n, List.length(&2, U32, Tx.serialize(tx))) : Nat}
  {==}

import Base
import ./messages_real.bend as Msg
import ../primitives/validated.bend as Validated
import ../primitives/validated_proofs.bend as ByteProofs
import ../crypto/der.bend as Der
import ../crypto/public_key.bend as Sec
import ../crypto/der_proofs.bend as DerProofs

# ==============================================================================
# BRC-77 / BRC-78 Message Codec Structural Proofs (bsv-plan-proof-message-codecs)
# Design: planning/law-triage/message-codec-proof-design.md
#
# Proves over the live public entry points in pkgs/protocols/messages_real.bend:
#   1. BRC-77 parse_signed -> exact wire layout, field widths, mode witness
#      (designated 33-byte curve-checked verifier vs anyone [0]), strict DER
#      witness, bytes_ok, and serialize_signed roundtrip.
#   2. BRC-77 serialize_signed -> parse_signed under independent record premises
#      (designated verifier, anyone [0], and serializer Nil{} -> [0] alias).
#   3. BRC-78 parse_encrypted -> exact version word preservation (both 10334242
#      and 42421033), exact wire layout, 33/33/32 fixed widths, non-anyone
#      compressed SEC guards for BOTH sender and recipient, >=48-byte ciphertext
#      with exact 32/body/16 decomposition matching decrypt_encrypted.len_gate,
#      and serialize_encrypted roundtrip.
#   4. BRC-78 serialize_encrypted -> parse_encrypted under independent record
#      premises for BOTH accepted version words (10334242 and 42421033).
#   5. BRC-78 framing boundaries (ShortInput for <98 body bytes, BadCiphertext
#      for 98..145 body bytes) before identity validation.
#   6. Universal BRC-78 anyone-sender rejection across parse_encrypted,
#      decrypt_encrypted, and encrypt_encrypted.
# ==============================================================================

# ------------------------------------------------------------------------------
# Witness types
# ------------------------------------------------------------------------------

type SignedVerifierWitness<verifier: +List<U32>> is Type:
  SignedAnyone{
    eq_marker: {verifier == [0] : +List<U32>}
  }
  SignedDesignated{
    len_eq: {List.length(&2, U32, verifier) == 33n : Nat},
    valid_key: {Msg.valid_compressed(verifier) == True{} : Bool},
    head_nonzero: {U32.is_eq(Msg.at(verifier, 0n), 0) == False{} : Bool}
  }

type SignedParseWitness<wire: +List<U32>, env: Msg.SignedEnvelope> is Type:
  SignedParseWitness{
    signer: +List<U32>,
    verifier: +List<U32>,
    key_id: +List<U32>,
    signature: +List<U32>,
    der: Der.DerSignature,
    env_eq: {env == Msg.SignedEnvelope{signer, verifier, key_id, signature} : Msg.SignedEnvelope},
    wire_eq: {List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), verifier), key_id), signature) == wire : +List<U32>},
    bytes_ok: {Validated.bytes_ok(wire) == True{} : Bool},
    signer_len: {List.length(&2, U32, signer) == 33n : Nat},
    signer_valid: {Msg.valid_compressed(signer) == True{} : Bool},
    verifier_mode: SignedVerifierWitness<verifier>,
    key_id_len: {List.length(&2, U32, key_id) == 32n : Nat},
    der_parsed: {Der.der_parse(signature) == Done{der} : Result<&2, &2, Der.DerError, Der.DerSignature>}
  }

type EncryptedVersionWitness<version: +List<U32>> is Type:
  EncryptedVersionBrc{
    eq_brc: {version == Msg.encrypted_version_brc() : +List<U32>}
  }
  EncryptedVersionSdk{
    eq_sdk: {version == Msg.encrypted_version_sdk() : +List<U32>}
  }

type EncryptedParseWitness<wire: +List<U32>, env: Msg.EncryptedEnvelope> is Type:
  EncryptedParseWitness{
    version: +List<U32>,
    sender: +List<U32>,
    recipient: +List<U32>,
    key_id: +List<U32>,
    ciphertext: +List<U32>,
    iv: +List<U32>,
    body: +List<U32>,
    tag: +List<U32>,
    env_eq: {env == Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext} : Msg.EncryptedEnvelope},
    version_slice: {version == Msg.take_n(4n, wire) : +List<U32>},
    version_kind: EncryptedVersionWitness<version>,
    wire_eq: {List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, version, sender), recipient), key_id), ciphertext) == wire : +List<U32>},
    ct_eq: {List.append(&2, U32, iv, List.append(&2, U32, body, tag)) == ciphertext : +List<U32>},
    iv_eq: {iv == Msg.take_n(32n, ciphertext) : +List<U32>},
    body_eq: {body == Msg.take_n(Nat.sub(Nat.sub(List.length(&2, U32, ciphertext), 32n), 16n), Msg.drop_n(32n, ciphertext)) : +List<U32>},
    tag_eq: {tag == Msg.drop_n(Nat.sub(Nat.sub(List.length(&2, U32, ciphertext), 32n), 16n), Msg.drop_n(32n, ciphertext)) : +List<U32>},
    iv_len: {List.length(&2, U32, iv) == 32n : Nat},
    tag_len: {List.length(&2, U32, tag) == 16n : Nat},
    ct_min_len: {Nat.is_le(48n, List.length(&2, U32, ciphertext)) == True{} : Bool},
    bytes_ok: {Validated.bytes_ok(wire) == True{} : Bool},
    sender_len: {List.length(&2, U32, sender) == 33n : Nat},
    recipient_len: {List.length(&2, U32, recipient) == 33n : Nat},
    key_id_len: {List.length(&2, U32, key_id) == 32n : Nat},
    sender_valid: {Msg.valid_encryption_recipient(sender) == True{} : Bool},
    recipient_valid: {Msg.valid_encryption_recipient(recipient) == True{} : Bool}
  }

# ------------------------------------------------------------------------------
# Basic Bool, Result, and Nat lemmas
# ------------------------------------------------------------------------------

def is_done_signed(r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def is_done_encrypted(r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> Bool:
  match r:
    case Done{_}:
      True{}
    case Fail{_}:
      False{}

def unwrap_signed(fallback: Msg.SignedEnvelope, r: Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>) -> Msg.SignedEnvelope:
  match r:
    case Done{e}:
      e
    case Fail{_}:
      fallback

def unwrap_encrypted(fallback: Msg.EncryptedEnvelope, r: Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>) -> Msg.EncryptedEnvelope:
  match r:
    case Done{e}:
      e
    case Fail{_}:
      fallback

def done_signed_inj(+a: Msg.SignedEnvelope, +b: Msg.SignedEnvelope, h: {Done{a} == Done{b} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) -> {a == b : Msg.SignedEnvelope}:
  Equal.cong(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.SignedEnvelope, r => unwrap_signed(a, r), Done{a}, Done{b}, h)

def done_encrypted_inj(+a: Msg.EncryptedEnvelope, +b: Msg.EncryptedEnvelope, h: {Done{a} == Done{b} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) -> {a == b : Msg.EncryptedEnvelope}:
  Equal.cong(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, Msg.EncryptedEnvelope, r => unwrap_encrypted(a, r), Done{a}, Done{b}, h)

def absurd_fail_signed(-P: Type, +e: Msg.MsgError, +env: Msg.SignedEnvelope, h: {Fail{e} == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) -> P:
  DerProofs.absurd_false_eq_true(P,
    Equal.cong(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Bool, is_done_signed, Fail{e}, Done{env}, h))

def absurd_fail_encrypted(-P: Type, +e: Msg.MsgError, +env: Msg.EncryptedEnvelope, h: {Fail{e} == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) -> P:
  DerProofs.absurd_false_eq_true(P,
    Equal.cong(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, Bool, is_done_encrypted, Fail{e}, Done{env}, h))

def with_and_both(-P: Type, +a: Bool, +b: Bool, h: {(a && b) == True{} : Bool},
  k: ({a == True{} : Bool} -> {b == True{} : Bool} -> P)) -> P:
  match a:
    case True{}:
      k({==}, h)
    case False{}:
      DerProofs.absurd_false_eq_true(P, h)

def with_bool_eq_dup(-P: Type, +a: Bool, +b: Bool, h: {a == b : Bool},
  k: ({a == b : Bool} -> {a == b : Bool} -> P)) -> P:
  match a:
    case False{}:
      match b:
        case False{}:
          k({==}, {==})
        case True{}:
          DerProofs.absurd_false_eq_true(P, h)
    case True{}:
      match b:
        case False{}:
          DerProofs.absurd_false_eq_true(P, Equal.sym(Bool, True{}, False{}, h))
        case True{}:
          k({==}, {==})

def with_bool_eq_dup3(-P: Type, +a: Bool, +b: Bool, h: {a == b : Bool},
  k: ({a == b : Bool} -> {a == b : Bool} -> {a == b : Bool} -> P)) -> P:
  with_bool_eq_dup(P, a, b, h, h1 => h23 => with_bool_eq_dup(P, a, b, h23, h2 => h3 => k(h1, h2, h3)))

def nat_is_succ(n: Nat) -> Bool:
  match n:
    case 0n:
      False{}
    case 1n+_:
      True{}

def nat_is_zero(n: Nat) -> Bool:
  match n:
    case 0n:
      True{}
    case 1n+_:
      False{}

def nat_pred(n: Nat) -> Nat:
  match n:
    case 0n:
      0n
    case 1n+p:
      p

def with_nat_eq_dup(-P: Type, +a: Nat, +b: Nat, h: {a == b : Nat},
  k: ({a == b : Nat} -> {a == b : Nat} -> P)) -> P:
  match a:
    case 0n:
      match b:
        case 0n:
          k({==}, {==})
        case 1n+bp:
          DerProofs.absurd_false_eq_true(P, Equal.cong(Nat, Bool, nat_is_succ, 0n, 1n+bp, h))
    case 1n+ap:
      match b:
        case 0n:
          DerProofs.absurd_false_eq_true(P, Equal.cong(Nat, Bool, nat_is_zero, 1n+ap, 0n, h))
        case 1n+bp:
          with_nat_eq_dup(P, ap, bp, Equal.cong(Nat, Nat, nat_pred, 1n+ap, 1n+bp, h),
            p1 => p2 => k(Equal.cong(Nat, Nat, x => 1n+x, ap, bp, p1), Equal.cong(Nat, Nat, x => 1n+x, ap, bp, p2)))

def with_nat_eq_dup3(-P: Type, +a: Nat, +b: Nat, h: {a == b : Nat},
  k: ({a == b : Nat} -> {a == b : Nat} -> {a == b : Nat} -> P)) -> P:
  with_nat_eq_dup(P, a, b, h, h1 => h23 => with_nat_eq_dup(P, a, b, h23, h2 => h3 => k(h1, h2, h3)))

def and_elim_right(+a: Bool, +b: Bool, h: {(a && b) == True{} : Bool}) -> {b == True{} : Bool}:
  match a:
    case True{}:
      h
    case False{}:
      DerProofs.absurd_false_eq_true({b == True{} : Bool}, h)

def and_false_right(+a: Bool) -> {(a && False{}) == False{} : Bool}:
  match a:
    case True{}:
      {==}
    case False{}:
      {==}

def nat_sub_self(+a: Nat) -> {Nat.sub(a, a) == 0n : Nat}:
  match a:
    case 0n:
      {==}
    case 1n+p:
      nat_sub_self(p)

def nat_is_le_refl(+a: Nat) -> {Nat.is_le(a, a) == True{} : Bool}:
  match a:
    case 0n:
      {==}
    case 1n+p:
      nat_is_le_refl(p)

def nat_is_le_succ_right(+a: Nat, +b: Nat, h: {Nat.is_le(a, b) == True{} : Bool}) -> {Nat.is_le(a, 1n+b) == True{} : Bool}:
  match a:
    case 0n:
      {==}
    case 1n+ap:
      match b:
        case 0n:
          DerProofs.absurd_false_eq_true({Nat.is_le(1n+ap, 1n) == True{} : Bool}, h)
        case 1n+bp:
          nat_is_le_succ_right(ap, bp, h)

def nat_sub_le(+a: Nat, +b: Nat) -> {Nat.is_le(Nat.sub(a, b), a) == True{} : Bool}:
  match a:
    case 0n:
      {==}
    case 1n+ap:
      match b:
        case 0n:
          nat_is_le_refl(ap)
        case 1n+bp:
          nat_is_le_succ_right(Nat.sub(ap, bp), ap, nat_sub_le(ap, bp))

def nat_sub_succ_left(+a: Nat, +b: Nat, h: {Nat.is_le(b, a) == True{} : Bool}) -> {Nat.sub(1n+a, b) == 1n+Nat.sub(a, b) : Nat}:
  match a:
    case 0n:
      match b:
        case 0n:
          {==}
        case 1n+bp:
          DerProofs.absurd_false_eq_true({Nat.sub(1n, 1n+bp) == 1n+Nat.sub(0n, 1n+bp) : Nat}, h)
    case 1n+ap:
      match b:
        case 0n:
          {==}
        case 1n+bp:
          nat_sub_succ_left(ap, bp, h)

def nat_sub_sub_cancel(+m: Nat, +k: Nat, h: {Nat.is_le(k, m) == True{} : Bool}) -> {Nat.sub(m, Nat.sub(m, k)) == k : Nat}:
  match m:
    case 0n:
      match k:
        case 0n:
          {==}
        case 1n+kp:
          DerProofs.absurd_false_eq_true({Nat.sub(0n, Nat.sub(0n, 1n+kp)) == 1n+kp : Nat}, h)
    case 1n+mp:
      match k:
        case 0n:
          nat_sub_self(mp)
        case 1n+kp:
          +h1 = nat_sub_succ_left(mp, Nat.sub(mp, kp), nat_sub_le(mp, kp))
          +h2 = Equal.cong(Nat, Nat, x => 1n+x, Nat.sub(mp, Nat.sub(mp, kp)), kp, nat_sub_sub_cancel(mp, kp, h))
          Equal.trans(Nat, Nat.sub(1n+mp, Nat.sub(mp, kp)), 1n+Nat.sub(mp, Nat.sub(mp, kp)), 1n+kp, h1, h2)

# ------------------------------------------------------------------------------
# Exact split, append, count_at_least, and bytes_ok lemmas for Msg.take_n/drop_n
# ------------------------------------------------------------------------------

def take_n_zero_acc(+xs: +List<U32>, +acc: +List<U32>) -> {Msg.take_n.go(0n, xs, acc) == acc : +List<U32>}:
  match xs:
    case Nil{}:
      {==}
    case Con{_, _}:
      {==}

def drop_n_zero(+xs: +List<U32>) -> {Msg.drop_n(0n, xs) == xs : +List<U32>}:
  match xs:
    case Nil{}:
      {==}
    case Con{_, _}:
      {==}

def take_n_go_acc(+n: Nat, +xs: +List<U32>, +acc: +List<U32>) -> {Msg.take_n.go(n, xs, acc) == List.append(&2, U32, acc, Msg.take_n.go(n, xs, Nil{})) : +List<U32>}:
  match n:
    case 0n:
      match xs:
        case Nil{}:
          Equal.sym(+List<U32>, List.append(&2, U32, acc, Nil{}), acc, DerProofs.list_append_nil_right(acc))
        case Con{_, _}:
          Equal.sym(+List<U32>, List.append(&2, U32, acc, Nil{}), acc, DerProofs.list_append_nil_right(acc))
    case 1n+p:
      match xs:
        case Nil{}:
          Equal.sym(+List<U32>, List.append(&2, U32, acc, Nil{}), acc, DerProofs.list_append_nil_right(acc))
        case Con{+h, +t}:
          +ih1 = take_n_go_acc(p, t, List.append(&2, U32, acc, [h]))
          +ih2 = take_n_go_acc(p, t, [h])
          +assoc = DerProofs.list_append_assoc(acc, [h], Msg.take_n.go(p, t, Nil{}))
          +step2 = Equal.trans(+List<U32>,
            List.append(&2, U32, List.append(&2, U32, acc, [h]), Msg.take_n.go(p, t, Nil{})),
            List.append(&2, U32, acc, List.append(&2, U32, [h], Msg.take_n.go(p, t, Nil{}))),
            List.append(&2, U32, acc, Msg.take_n.go(p, t, [h])),
            assoc,
            Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, acc, r),
              List.append(&2, U32, [h], Msg.take_n.go(p, t, Nil{})),
              Msg.take_n.go(p, t, [h]),
              Equal.sym(+List<U32>, Msg.take_n.go(p, t, [h]), List.append(&2, U32, [h], Msg.take_n.go(p, t, Nil{})), ih2)))
          Equal.trans(+List<U32>,
            Msg.take_n.go(p, t, List.append(&2, U32, acc, [h])),
            List.append(&2, U32, List.append(&2, U32, acc, [h]), Msg.take_n.go(p, t, Nil{})),
            List.append(&2, U32, acc, Msg.take_n.go(p, t, [h])),
            ih1, step2)

def take_n_cons(+p: Nat, +h: U32, +t: +List<U32>) -> {Msg.take_n(1n+p, h <> t) == h <> Msg.take_n(p, t) : +List<U32>}:
  take_n_go_acc(p, t, [h])

def take_drop_append(+n: Nat, +xs: +List<U32>) -> {List.append(&2, U32, Msg.take_n(n, xs), Msg.drop_n(n, xs)) == xs : +List<U32>}:
  match n:
    case 0n:
      match xs:
        case Nil{}:
          {==}
        case Con{_, _}:
          {==}
    case 1n+p:
      match xs:
        case Nil{}:
          {==}
        case Con{+h, +t}:
          +h1 = Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, r, Msg.drop_n(p, t)),
            Msg.take_n(1n+p, h <> t), h <> Msg.take_n(p, t), take_n_cons(p, h, t))
          +h2 = Equal.cong(+List<U32>, +List<U32>, r => h <> r,
            List.append(&2, U32, Msg.take_n(p, t), Msg.drop_n(p, t)), t, take_drop_append(p, t))
          Equal.trans(+List<U32>,
            List.append(&2, U32, Msg.take_n(1n+p, h <> t), Msg.drop_n(p, t)),
            h <> List.append(&2, U32, Msg.take_n(p, t), Msg.drop_n(p, t)),
            h <> t,
            h1, h2)

def take_n_len(+n: Nat, +xs: +List<U32>, h: {Validated.count_at_least(n, xs) == True{} : Bool}) -> {List.length(&2, U32, Msg.take_n(n, xs)) == n : Nat}:
  match n:
    case 0n:
      match xs:
        case Nil{}:
          {==}
        case Con{_, _}:
          {==}
    case 1n+p:
      match xs:
        case Nil{}:
          DerProofs.absurd_false_eq_true({List.length(&2, U32, Msg.take_n(1n+p, Nil{})) == 1n+p : Nat}, h)
        case Con{+hd, +tl}:
          +h1 = Equal.cong(+List<U32>, Nat, ys => List.length(&2, U32, ys),
            Msg.take_n(1n+p, hd <> tl), hd <> Msg.take_n(p, tl), take_n_cons(p, hd, tl))
          +h2 = Equal.cong(Nat, Nat, k => 1n+k, List.length(&2, U32, Msg.take_n(p, tl)), p, take_n_len(p, tl, h))
          Equal.trans(Nat, List.length(&2, U32, Msg.take_n(1n+p, hd <> tl)), 1n+List.length(&2, U32, Msg.take_n(p, tl)), 1n+p, h1, h2)

def drop_n_len(+n: Nat, +xs: +List<U32>, h: {Validated.count_at_least(n, xs) == True{} : Bool}) -> {List.length(&2, U32, Msg.drop_n(n, xs)) == Nat.sub(List.length(&2, U32, xs), n) : Nat}:
  match n:
    case 0n:
      match xs:
        case Nil{}:
          {==}
        case Con{+hd, +tl}:
          {==}
    case 1n+p:
      match xs:
        case Nil{}:
          DerProofs.absurd_false_eq_true({List.length(&2, U32, Msg.drop_n(1n+p, Nil{})) == Nat.sub(0n, 1n+p) : Nat}, h)
        case Con{+hd, +tl}:
          drop_n_len(p, tl, h)

def take_n_append_len(+xs: +List<U32>, +ys: +List<U32>) -> {Msg.take_n(List.length(&2, U32, xs), List.append(&2, U32, xs, ys)) == xs : +List<U32>}:
  match xs:
    case Nil{}:
      take_n_zero_acc(ys, Nil{})
    case Con{+h, +t}:
      +h1 = take_n_cons(List.length(&2, U32, t), h, List.append(&2, U32, t, ys))
      +h2 = Equal.cong(+List<U32>, +List<U32>, r => h <> r,
        Msg.take_n(List.length(&2, U32, t), List.append(&2, U32, t, ys)), t, take_n_append_len(t, ys))
      Equal.trans(+List<U32>,
        Msg.take_n(1n+List.length(&2, U32, t), h <> List.append(&2, U32, t, ys)),
        h <> Msg.take_n(List.length(&2, U32, t), List.append(&2, U32, t, ys)),
        h <> t,
        h1, h2)

def take_n_append_exact(+n: Nat, +xs: +List<U32>, +ys: +List<U32>, hlen: {List.length(&2, U32, xs) == n : Nat}) -> {Msg.take_n(n, List.append(&2, U32, xs, ys)) == xs : +List<U32>}:
  %hlen : {Msg.take_n(_, List.append(&2, U32, xs, ys)) == xs : +List<U32>}
  take_n_append_len(xs, ys)

def drop_n_append_len(+xs: +List<U32>, +ys: +List<U32>) -> {Msg.drop_n(List.length(&2, U32, xs), List.append(&2, U32, xs, ys)) == ys : +List<U32>}:
  match xs:
    case Nil{}:
      drop_n_zero(ys)
    case Con{+h, +t}:
      drop_n_append_len(t, ys)

def drop_n_append_exact(+n: Nat, +xs: +List<U32>, +ys: +List<U32>, hlen: {List.length(&2, U32, xs) == n : Nat}) -> {Msg.drop_n(n, List.append(&2, U32, xs, ys)) == ys : +List<U32>}:
  %hlen : {Msg.drop_n(_, List.append(&2, U32, xs, ys)) == ys : +List<U32>}
  drop_n_append_len(xs, ys)

def count_at_least_add_left(+a: Nat, +b: Nat, +xs: +List<U32>, h: {Validated.count_at_least(Nat.add(a, b), xs) == True{} : Bool}) -> {Validated.count_at_least(a, xs) == True{} : Bool}:
  match a:
    case 0n:
      {==}
    case 1n+ap:
      match xs:
        case Nil{}:
          DerProofs.absurd_false_eq_true({False{} == True{} : Bool}, h)
        case Con{+hd, +tl}:
          count_at_least_add_left(ap, b, tl, h)

def count_at_least_drop(+a: Nat, +b: Nat, +xs: +List<U32>, h: {Validated.count_at_least(Nat.add(a, b), xs) == True{} : Bool}) -> {Validated.count_at_least(b, Msg.drop_n(a, xs)) == True{} : Bool}:
  match a:
    case 0n:
      match xs:
        case Nil{}:
          h
        case Con{_, _}:
          h
    case 1n+ap:
      match xs:
        case Nil{}:
          DerProofs.absurd_false_eq_true({Validated.count_at_least(b, Nil{}) == True{} : Bool}, h)
        case Con{+hd, +tl}:
          count_at_least_drop(ap, b, tl, h)

def count_at_least_append_len(+xs: +List<U32>, +b: Nat, +ys: +List<U32>, hb: {Validated.count_at_least(b, ys) == True{} : Bool}) -> {Validated.count_at_least(Nat.add(List.length(&2, U32, xs), b), List.append(&2, U32, xs, ys)) == True{} : Bool}:
  match xs:
    case Nil{}:
      hb
    case Con{+h, +t}:
      count_at_least_append_len(t, b, ys, hb)

def count_at_least_append_exact(+a: Nat, +b: Nat, +xs: +List<U32>, +ys: +List<U32>, ha: {List.length(&2, U32, xs) == a : Nat}, hb: {Validated.count_at_least(b, ys) == True{} : Bool}) -> {Validated.count_at_least(Nat.add(a, b), List.append(&2, U32, xs, ys)) == True{} : Bool}:
  %ha : {Validated.count_at_least(Nat.add(_, b), List.append(&2, U32, xs, ys)) == True{} : Bool}
  count_at_least_append_len(xs, b, ys, hb)

def nat_is_le_zero_left(+b: Nat) -> {Nat.is_le(0n, b) == True{} : Bool}:
  match b:
    case 0n:
      {==}
    case 1n+_:
      {==}

def count_at_least_implies_is_le(+n: Nat, +xs: +List<U32>, h: {Validated.count_at_least(n, xs) == True{} : Bool}) -> {Nat.is_le(n, List.length(&2, U32, xs)) == True{} : Bool}:
  match n:
    case 0n:
      nat_is_le_zero_left(List.length(&2, U32, xs))
    case 1n+p:
      match xs:
        case Nil{}:
          DerProofs.absurd_false_eq_true({False{} == True{} : Bool}, h)
        case Con{+hd, +tl}:
          count_at_least_implies_is_le(p, tl, h)

def is_le_implies_count_at_least(+n: Nat, +xs: +List<U32>, h: {Nat.is_le(n, List.length(&2, U32, xs)) == True{} : Bool}) -> {Validated.count_at_least(n, xs) == True{} : Bool}:
  match n:
    case 0n:
      {==}
    case 1n+p:
      match xs:
        case Nil{}:
          DerProofs.absurd_false_eq_true({False{} == True{} : Bool}, h)
        case Con{+hd, +tl}:
          is_le_implies_count_at_least(p, tl, h)

def rest_is_nil_implies_nil(+xs: +List<U32>, h: {Validated.rest_is_nil(xs) == True{} : Bool}) -> {xs == Nil{} : +List<U32>}:
  match xs:
    case Nil{}:
      {==}
    case Con{+hd, +tl}:
      DerProofs.absurd_false_eq_true({hd <> tl == Nil{} : +List<U32>}, h)

def exact_shape_len(+n: Nat, +xs: +List<U32>, hc: {Validated.count_at_least(n, xs) == True{} : Bool}, hr: {Validated.rest_is_nil(Validated.drop_n(n, xs)) == True{} : Bool}) -> {List.length(&2, U32, xs) == n : Nat}:
  match n:
    case 0n:
      +hnil = rest_is_nil_implies_nil(xs, hr)
      Equal.cong(+List<U32>, Nat, ys => List.length(&2, U32, ys), xs, Nil{}, hnil)
    case 1n+p:
      match xs:
        case Nil{}:
          DerProofs.absurd_false_eq_true({0n == 1n+p : Nat}, hc)
        case Con{+hd, +tl}:
          Equal.cong(Nat, Nat, k => 1n+k, List.length(&2, U32, tl), p, exact_shape_len(p, tl, hc, hr))

def bytes_ok_append(+xs: +List<U32>, +ys: +List<U32>, hx: {Validated.bytes_ok(xs) == True{} : Bool}, hy: {Validated.bytes_ok(ys) == True{} : Bool}) -> {Validated.bytes_ok(List.append(&2, U32, xs, ys)) == True{} : Bool}:
  match xs:
    case Nil{}:
      hy
    case Con{+h, +t}:
      with_and_both({Validated.bytes_ok(h <> List.append(&2, U32, t, ys)) == True{} : Bool},
        U32.is_lt(h, 256), Validated.bytes_ok(t), ByteProofs.bytes_ok_as_and(h, t, hx),
        hhead => htail =>
          ByteProofs.bytes_ok_cons(h, List.append(&2, U32, t, ys), hhead, bytes_ok_append(t, ys, htail, hy)))

# ------------------------------------------------------------------------------
# Compressed SEC key invariants over live Msg.valid_compressed / Sec.decode_sec_pubkey
# ------------------------------------------------------------------------------

def valid_compressed_shape.go(+ok: Bool, +key: +List<U32>, hok: {(Validated.count_at_least(33n, key) && Validated.rest_is_nil(Validated.drop_n(33n, key))) == ok : Bool}, h: {Msg.valid_compressed(key) == True{} : Bool}) -> {(Validated.count_at_least(33n, key) && Validated.rest_is_nil(Validated.drop_n(33n, key))) == True{} : Bool}:
  match ok:
    case True{}:
      hok
    case False{}:
      hf = Equal.cong(Bool, Bool, b => Msg.valid_compressed.curve(b, key),
        Validated.count_at_least(33n, key) && Validated.rest_is_nil(Validated.drop_n(33n, key)),
        False{}, hok)
      hc = Equal.trans(Bool, False{}, Msg.valid_compressed(key), True{},
        Equal.sym(Bool, Msg.valid_compressed(key), False{}, hf), h)
      DerProofs.absurd_false_eq_true({(Validated.count_at_least(33n, key) && Validated.rest_is_nil(Validated.drop_n(33n, key))) == True{} : Bool}, hc)

def valid_compressed_shape(+key: +List<U32>, h: {Msg.valid_compressed(key) == True{} : Bool}) -> {(Validated.count_at_least(33n, key) && Validated.rest_is_nil(Validated.drop_n(33n, key))) == True{} : Bool}:
  +ok = Validated.count_at_least(33n, key) && Validated.rest_is_nil(Validated.drop_n(33n, key))
  valid_compressed_shape.go(ok, key, {==}, h)

def valid_compressed_len_33(+key: +List<U32>, h: {Msg.valid_compressed(key) == True{} : Bool}) -> {List.length(&2, U32, key) == 33n : Nat}:
  with_and_both({List.length(&2, U32, key) == 33n : Nat},
    Validated.count_at_least(33n, key), Validated.rest_is_nil(Validated.drop_n(33n, key)), valid_compressed_shape(key, h),
    hc => hr => exact_shape_len(33n, key, hc, hr))

def valid_compressed_zero_head_false.go(+ok: Bool, +t: +List<U32>, hok: {(Validated.count_at_least(33n, 0 <> t) && Validated.rest_is_nil(Validated.drop_n(33n, 0 <> t))) == ok : Bool}) -> {Msg.valid_compressed(0 <> t) == False{} : Bool}:
  match ok:
    case False{}:
      Equal.cong(Bool, Bool, b => Msg.valid_compressed.curve(b, 0 <> t),
        Validated.count_at_least(33n, 0 <> t) && Validated.rest_is_nil(Validated.drop_n(33n, 0 <> t)),
        False{}, hok)
    case True{}:
      Equal.cong(Bool, Bool, b => Msg.valid_compressed.curve(b, 0 <> t),
        Validated.count_at_least(33n, 0 <> t) && Validated.rest_is_nil(Validated.drop_n(33n, 0 <> t)),
        True{}, hok)

def valid_compressed_zero_head_false(+t: +List<U32>) -> {Msg.valid_compressed(0 <> t) == False{} : Bool}:
  +ok = Validated.count_at_least(33n, 0 <> t) && Validated.rest_is_nil(Validated.drop_n(33n, 0 <> t))
  valid_compressed_zero_head_false.go(ok, t, {==})

def valid_compressed_head_nonzero.go(+eq0: Bool, +h: U32, +t: +List<U32>, heq: {U32.is_eq(h, 0) == eq0 : Bool}, hvc: {Msg.valid_compressed(h <> t) == True{} : Bool}) -> {U32.is_eq(h, 0) == False{} : Bool}:
  match eq0:
    case False{}:
      heq
    case True{}:
      +hh0 = DerProofs.u32_is_eq_true_implies_eq(h, 0, heq)
      +hvc0 = Equal.trans(Bool, Msg.valid_compressed(0 <> t), Msg.valid_compressed(h <> t), True{},
        Equal.cong(U32, Bool, x => Msg.valid_compressed(x <> t), 0, h, Equal.sym(U32, h, 0, hh0)), hvc)
      +hcontra = Equal.trans(Bool, False{}, Msg.valid_compressed(0 <> t), True{},
        Equal.sym(Bool, Msg.valid_compressed(0 <> t), False{}, valid_compressed_zero_head_false(t)), hvc0)
      DerProofs.absurd_false_eq_true({U32.is_eq(h, 0) == False{} : Bool}, hcontra)

def valid_compressed_head_nonzero(+key: +List<U32>, hvc: {Msg.valid_compressed(key) == True{} : Bool}) -> {U32.is_eq(Msg.at(key, 0n), 0) == False{} : Bool}:
  match key:
    case Nil{}:
      DerProofs.absurd_false_eq_true({U32.is_eq(0, 0) == False{} : Bool}, hvc)
    case Con{+h, +t}:
      valid_compressed_head_nonzero.go(U32.is_eq(h, 0), h, t, {==}, hvc)

def valid_encryption_recipient_len_33(+key: +List<U32>, h: {Msg.valid_encryption_recipient(key) == True{} : Bool}) -> {List.length(&2, U32, key) == 33n : Nat}:
  valid_compressed_len_33(key, and_elim_right(Bool.not(Msg.bytes_eq(key, Msg.anyone_public_key())), Msg.valid_compressed(key), h))

# ------------------------------------------------------------------------------
# Exact 4-byte nonzero version inversion
# ------------------------------------------------------------------------------

def version_ok_4_exact.s1(+v0: U32, +v1: U32, +v2: U32, +v3: U32, +b0: U32,
  hnz1: {U32.is_eq(0, v1) == False{} : Bool},
  +a0: Bool, ha0: {U32.is_eq(b0, v0) == a0 : Bool},
  hv: {Msg.version_ok([b0], [v0, v1, v2, v3]) == True{} : Bool}) ->
  {List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0] : +List<U32>}:
  match a0:
    case False{}:
      hf = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(0, v1), [b0], [v0, v1, v2, v3]), U32.is_eq(b0, v0), False{}, ha0)
      DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0] : +List<U32>},
        Equal.trans(Bool, False{}, Msg.version_ok([b0], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0], [v0, v1, v2, v3]), False{}, hf), hv))
    case True{}:
      h1 = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(0, v1), [b0], [v0, v1, v2, v3]), U32.is_eq(b0, v0), True{}, ha0)
      h2 = Equal.cong(Bool, Bool, y => Msg.version.ok2(True{}, y, [b0], [v0, v1, v2, v3]), U32.is_eq(0, v1), False{}, hnz1)
      hf = Equal.trans(Bool, Msg.version_ok([b0], [v0, v1, v2, v3]), Msg.version.ok2(True{}, U32.is_eq(0, v1), [b0], [v0, v1, v2, v3]), False{}, h1, h2)
      DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0] : +List<U32>},
        Equal.trans(Bool, False{}, Msg.version_ok([b0], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0], [v0, v1, v2, v3]), False{}, hf), hv))

def version_ok_4_exact.s2(+v0: U32, +v1: U32, +v2: U32, +v3: U32, +b0: U32, +b1: U32,
  hnz2: {U32.is_eq(0, v2) == False{} : Bool},
  +a0: Bool, +a1: Bool, ha0: {U32.is_eq(b0, v0) == a0 : Bool}, ha1: {U32.is_eq(b1, v1) == a1 : Bool},
  hv: {Msg.version_ok([b0, b1], [v0, v1, v2, v3]) == True{} : Bool}) ->
  {List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0, b1] : +List<U32>}:
  match a0:
    case False{}:
      hf = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1], [v0, v1, v2, v3]), U32.is_eq(b0, v0), False{}, ha0)
      DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0, b1] : +List<U32>},
        Equal.trans(Bool, False{}, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), False{}, hf), hv))
    case True{}:
      match a1:
        case False{}:
          h1 = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1], [v0, v1, v2, v3]), U32.is_eq(b0, v0), True{}, ha0)
          h2 = Equal.cong(Bool, Bool, y => Msg.version.ok2(True{}, y, [b0, b1], [v0, v1, v2, v3]), U32.is_eq(b1, v1), False{}, ha1)
          hf = Equal.trans(Bool, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), Msg.version.ok2(True{}, U32.is_eq(b1, v1), [b0, b1], [v0, v1, v2, v3]), False{}, h1, h2)
          DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0, b1] : +List<U32>},
            Equal.trans(Bool, False{}, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), False{}, hf), hv))
        case True{}:
          h1 = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1], [v0, v1, v2, v3]), U32.is_eq(b0, v0), True{}, ha0)
          h2 = Equal.cong(Bool, Bool, y => Msg.version.ok2(True{}, y, [b0, b1], [v0, v1, v2, v3]), U32.is_eq(b1, v1), True{}, ha1)
          h3 = Equal.cong(Bool, Bool, z => z && U32.is_eq(0, v3), U32.is_eq(0, v2), False{}, hnz2)
          hf = Equal.trans(Bool, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), U32.is_eq(0, v2) && U32.is_eq(0, v3), False{},
            Equal.trans(Bool, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), Msg.version.ok2(True{}, U32.is_eq(b1, v1), [b0, b1], [v0, v1, v2, v3]), U32.is_eq(0, v2) && U32.is_eq(0, v3), h1, h2),
            h3)
          DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0, b1] : +List<U32>},
            Equal.trans(Bool, False{}, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0, b1], [v0, v1, v2, v3]), False{}, hf), hv))

def version_ok_4_exact.s3(+v0: U32, +v1: U32, +v2: U32, +v3: U32, +b0: U32, +b1: U32, +b2: U32,
  hnz3: {U32.is_eq(0, v3) == False{} : Bool},
  +a0: Bool, +a1: Bool, ha0: {U32.is_eq(b0, v0) == a0 : Bool}, ha1: {U32.is_eq(b1, v1) == a1 : Bool},
  hv: {Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]) == True{} : Bool}) ->
  {List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0, b1, b2] : +List<U32>}:
  match a0:
    case False{}:
      hf = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1, b2], [v0, v1, v2, v3]), U32.is_eq(b0, v0), False{}, ha0)
      DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0, b1, b2] : +List<U32>},
        Equal.trans(Bool, False{}, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), False{}, hf), hv))
    case True{}:
      match a1:
        case False{}:
          h1 = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1, b2], [v0, v1, v2, v3]), U32.is_eq(b0, v0), True{}, ha0)
          h2 = Equal.cong(Bool, Bool, y => Msg.version.ok2(True{}, y, [b0, b1, b2], [v0, v1, v2, v3]), U32.is_eq(b1, v1), False{}, ha1)
          hf = Equal.trans(Bool, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), Msg.version.ok2(True{}, U32.is_eq(b1, v1), [b0, b1, b2], [v0, v1, v2, v3]), False{}, h1, h2)
          DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0, b1, b2] : +List<U32>},
            Equal.trans(Bool, False{}, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), False{}, hf), hv))
        case True{}:
          h1 = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1, b2], [v0, v1, v2, v3]), U32.is_eq(b0, v0), True{}, ha0)
          h2 = Equal.cong(Bool, Bool, y => Msg.version.ok2(True{}, y, [b0, b1, b2], [v0, v1, v2, v3]), U32.is_eq(b1, v1), True{}, ha1)
          h3 = Equal.cong(Bool, Bool, z => U32.is_eq(b2, v2) && z, U32.is_eq(0, v3), False{}, hnz3)
          h4 = and_false_right(U32.is_eq(b2, v2))
          hf = Equal.trans(Bool, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), U32.is_eq(b2, v2) && False{}, False{},
            Equal.trans(Bool, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), U32.is_eq(b2, v2) && U32.is_eq(0, v3), U32.is_eq(b2, v2) && False{},
              Equal.trans(Bool, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), Msg.version.ok2(True{}, U32.is_eq(b1, v1), [b0, b1, b2], [v0, v1, v2, v3]), U32.is_eq(b2, v2) && U32.is_eq(0, v3), h1, h2),
              h3),
            h4)
          DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == [b0, b1, b2] : +List<U32>},
            Equal.trans(Bool, False{}, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0, b1, b2], [v0, v1, v2, v3]), False{}, hf), hv))

def version_ok_4_exact.s4_eq(+v0: U32, +v1: U32, +v2: U32, +v3: U32, +b0: U32, +b1: U32, +b2: U32, +b3: U32, +tail: +List<U32>,
  e0: {v0 == b0 : U32}, e1: {v1 == b1 : U32}, e2: {v2 == b2 : U32}, e3: {v3 == b3 : U32}) ->
  {v0 <> v1 <> v2 <> v3 <> tail == b0 <> b1 <> b2 <> b3 <> tail : +List<U32>}:
  p3 = Equal.cong(U32, +List<U32>, x => x <> tail, v3, b3, e3)
  p2 = Equal.trans(+List<U32>, v2 <> v3 <> tail, b2 <> v3 <> tail, b2 <> b3 <> tail,
    Equal.cong(U32, +List<U32>, x => x <> v3 <> tail, v2, b2, e2),
    Equal.cong(+List<U32>, +List<U32>, r => b2 <> r, v3 <> tail, b3 <> tail, p3))
  p1 = Equal.trans(+List<U32>, v1 <> v2 <> v3 <> tail, b1 <> v2 <> v3 <> tail, b1 <> b2 <> b3 <> tail,
    Equal.cong(U32, +List<U32>, x => x <> v2 <> v3 <> tail, v1, b1, e1),
    Equal.cong(+List<U32>, +List<U32>, r => b1 <> r, v2 <> v3 <> tail, b2 <> b3 <> tail, p2))
  Equal.trans(+List<U32>, v0 <> v1 <> v2 <> v3 <> tail, b0 <> v1 <> v2 <> v3 <> tail, b0 <> b1 <> b2 <> b3 <> tail,
    Equal.cong(U32, +List<U32>, x => x <> v1 <> v2 <> v3 <> tail, v0, b0, e0),
    Equal.cong(+List<U32>, +List<U32>, r => b0 <> r, v1 <> v2 <> v3 <> tail, b1 <> b2 <> b3 <> tail, p1))

def version_ok_4_exact.s4(+v0: U32, +v1: U32, +v2: U32, +v3: U32, +b0: U32, +b1: U32, +b2: U32, +b3: U32, +tail: +List<U32>,
  +a0: Bool, +a1: Bool, ha0: {U32.is_eq(b0, v0) == a0 : Bool}, ha1: {U32.is_eq(b1, v1) == a1 : Bool},
  hv: {Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]) == True{} : Bool}) ->
  {v0 <> v1 <> v2 <> v3 <> tail == b0 <> b1 <> b2 <> b3 <> tail : +List<U32>}:
  match a0:
    case False{}:
      hf = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1, b2, b3], [v0, v1, v2, v3]), U32.is_eq(b0, v0), False{}, ha0)
      DerProofs.absurd_false_eq_true({v0 <> v1 <> v2 <> v3 <> tail == b0 <> b1 <> b2 <> b3 <> tail : +List<U32>},
        Equal.trans(Bool, False{}, Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]), False{}, hf), hv))
    case True{}:
      match a1:
        case False{}:
          h1 = Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1, b2, b3], [v0, v1, v2, v3]), U32.is_eq(b0, v0), True{}, ha0)
          h2 = Equal.cong(Bool, Bool, y => Msg.version.ok2(True{}, y, [b0, b1, b2, b3], [v0, v1, v2, v3]), U32.is_eq(b1, v1), False{}, ha1)
          hf = Equal.trans(Bool, Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]), Msg.version.ok2(True{}, U32.is_eq(b1, v1), [b0, b1, b2, b3], [v0, v1, v2, v3]), False{}, h1, h2)
          DerProofs.absurd_false_eq_true({v0 <> v1 <> v2 <> v3 <> tail == b0 <> b1 <> b2 <> b3 <> tail : +List<U32>},
            Equal.trans(Bool, False{}, Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]), True{}, Equal.sym(Bool, Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]), False{}, hf), hv))
        case True{}:
          with_bool_eq_dup({v0 <> v1 <> v2 <> v3 <> tail == b0 <> b1 <> b2 <> b3 <> tail : +List<U32>}, U32.is_eq(b0, v0), True{}, ha0, ha0a => ha0b =>
            with_bool_eq_dup({v0 <> v1 <> v2 <> v3 <> tail == b0 <> b1 <> b2 <> b3 <> tail : +List<U32>}, U32.is_eq(b1, v1), True{}, ha1, ha1a => ha1b =>
              with_and_both({v0 <> v1 <> v2 <> v3 <> tail == b0 <> b1 <> b2 <> b3 <> tail : +List<U32>}, U32.is_eq(b2, v2), U32.is_eq(b3, v3),
                Equal.trans(Bool, U32.is_eq(b2, v2) && U32.is_eq(b3, v3), Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]), True{},
                  Equal.sym(Bool, Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]), U32.is_eq(b2, v2) && U32.is_eq(b3, v3),
                    Equal.trans(Bool, Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]), Msg.version.ok2(True{}, U32.is_eq(b1, v1), [b0, b1, b2, b3], [v0, v1, v2, v3]), U32.is_eq(b2, v2) && U32.is_eq(b3, v3),
                      Equal.cong(Bool, Bool, x => Msg.version.ok2(x, U32.is_eq(b1, v1), [b0, b1, b2, b3], [v0, v1, v2, v3]), U32.is_eq(b0, v0), True{}, ha0a),
                      Equal.cong(Bool, Bool, y => Msg.version.ok2(True{}, y, [b0, b1, b2, b3], [v0, v1, v2, v3]), U32.is_eq(b1, v1), True{}, ha1a))),
                  hv),
                hb2 => hb3 =>
                  version_ok_4_exact.s4_eq(v0, v1, v2, v3, b0, b1, b2, b3, tail,
                    Equal.sym(U32, b0, v0, DerProofs.u32_is_eq_true_implies_eq(b0, v0, ha0b)),
                    Equal.sym(U32, b1, v1, DerProofs.u32_is_eq_true_implies_eq(b1, v1, ha1b)),
                    Equal.sym(U32, b2, v2, DerProofs.u32_is_eq_true_implies_eq(b2, v2, hb2)),
                    Equal.sym(U32, b3, v3, DerProofs.u32_is_eq_true_implies_eq(b3, v3, hb3))))))

def version_ok_4_exact(+v0: U32, +v1: U32, +v2: U32, +v3: U32, +wire: +List<U32>,
  hnz0: {U32.is_eq(0, v0) == False{} : Bool},
  hnz1: {U32.is_eq(0, v1) == False{} : Bool},
  hnz2: {U32.is_eq(0, v2) == False{} : Bool},
  hnz3: {U32.is_eq(0, v3) == False{} : Bool},
  hv: {Msg.version_ok(Msg.take_n(4n, wire), [v0, v1, v2, v3]) == True{} : Bool}) ->
  {List.append(&2, U32, [v0, v1, v2, v3], Msg.drop_n(4n, wire)) == wire : +List<U32>}:
  match wire:
    case Nil{}:
      hc = Equal.trans(Bool, False{}, Msg.version_ok(Nil{}, [v0, v1, v2, v3]), True{},
        Equal.sym(Bool, Msg.version_ok(Nil{}, [v0, v1, v2, v3]), False{},
          Equal.cong(Bool, Bool, a0 => Msg.version.ok2(a0, U32.is_eq(0, v1), Nil{}, [v0, v1, v2, v3]), U32.is_eq(0, v0), False{}, hnz0)),
        hv)
      DerProofs.absurd_false_eq_true({List.append(&2, U32, [v0, v1, v2, v3], Nil{}) == Nil{} : +List<U32>}, hc)
    case Con{+b0, +w1}:
      match w1:
        case Nil{}:
          version_ok_4_exact.s1(v0, v1, v2, v3, b0, hnz1, U32.is_eq(b0, v0), {==}, hv)
        case Con{+b1, +w2}:
          match w2:
            case Nil{}:
              version_ok_4_exact.s2(v0, v1, v2, v3, b0, b1, hnz2, U32.is_eq(b0, v0), U32.is_eq(b1, v1), {==}, {==}, hv)
            case Con{+b2, +w3}:
              match w3:
                case Nil{}:
                  version_ok_4_exact.s3(v0, v1, v2, v3, b0, b1, b2, hnz3, U32.is_eq(b0, v0), U32.is_eq(b1, v1), {==}, {==}, hv)
                case Con{+b3, +tail}:
                  hv4 = Equal.trans(Bool,
                    Msg.version_ok([b0, b1, b2, b3], [v0, v1, v2, v3]),
                    Msg.version_ok(Msg.take_n.go(0n, tail, [b0, b1, b2, b3]), [v0, v1, v2, v3]),
                    True{},
                    Equal.cong(+List<U32>, Bool, t => Msg.version_ok(t, [v0, v1, v2, v3]),
                      [b0, b1, b2, b3], Msg.take_n.go(0n, tail, [b0, b1, b2, b3]),
                      Equal.sym(+List<U32>, Msg.take_n.go(0n, tail, [b0, b1, b2, b3]), [b0, b1, b2, b3], take_n_zero_acc(tail, [b0, b1, b2, b3]))),
                    hv)
                  hs4 = version_ok_4_exact.s4(v0, v1, v2, v3, b0, b1, b2, b3, tail, U32.is_eq(b0, v0), U32.is_eq(b1, v1), {==}, {==}, hv4)
                  Equal.trans(+List<U32>,
                    v0 <> v1 <> v2 <> v3 <> Msg.drop_n(0n, tail),
                    v0 <> v1 <> v2 <> v3 <> tail,
                    b0 <> b1 <> b2 <> b3 <> tail,
                    Equal.cong(+List<U32>, +List<U32>, r => v0 <> v1 <> v2 <> v3 <> r, Msg.drop_n(0n, tail), tail, drop_n_zero(tail)),
                    hs4)

# ------------------------------------------------------------------------------
# Append reassociation helpers for 5-part envelopes
# ------------------------------------------------------------------------------

def reassoc_5(+a: +List<U32>, +b: +List<U32>, +c: +List<U32>, +d: +List<U32>, +e: +List<U32>) ->
  {List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, a, b), c), d), e)
   == List.append(&2, U32, a, List.append(&2, U32, b, List.append(&2, U32, c, List.append(&2, U32, d, e)))) : +List<U32>}:
  +s1 = DerProofs.list_append_assoc(List.append(&2, U32, List.append(&2, U32, a, b), c), d, e)
  +s2 = DerProofs.list_append_assoc(List.append(&2, U32, a, b), c, List.append(&2, U32, d, e))
  +s3 = DerProofs.list_append_assoc(a, b, List.append(&2, U32, c, List.append(&2, U32, d, e)))
  Equal.trans(+List<U32>,
    List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, a, b), c), d), e),
    List.append(&2, U32, List.append(&2, U32, a, b), List.append(&2, U32, c, List.append(&2, U32, d, e))),
    List.append(&2, U32, a, List.append(&2, U32, b, List.append(&2, U32, c, List.append(&2, U32, d, e)))),
    Equal.trans(+List<U32>,
      List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, a, b), c), d), e),
      List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, a, b), c), List.append(&2, U32, d, e)),
      List.append(&2, U32, List.append(&2, U32, a, b), List.append(&2, U32, c, List.append(&2, U32, d, e))),
      s1, s2),
    s3)

def serialize_signed_nonempty_eq(+signer: +List<U32>, +vh: U32, +vt: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>) ->
  {Msg.serialize_signed(Msg.SignedEnvelope{signer, vh <> vt, key_id, signature})
   == List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), vh <> vt), key_id), signature) : +List<U32>}:
  Equal.sym(+List<U32>,
    List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), vh <> vt), key_id), signature),
    List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), vh <> vt), List.append(&2, U32, key_id, signature)),
    DerProofs.list_append_assoc(List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), vh <> vt), key_id, signature))

# ------------------------------------------------------------------------------
# 1. BRC-77 Signed Envelope Forward Theorem (live Msg.parse_signed)
# ------------------------------------------------------------------------------

def signed_parse_step_sig(+wire: +List<U32>, +env: Msg.SignedEnvelope, +signer: +List<U32>, +verifier: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>,
  +r: Result<&2, &2, Der.DerError, Der.DerSignature>, hr: {Der.der_parse(signature) == r : Result<&2, &2, Der.DerError, Der.DerSignature>},
  hwire: {List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), verifier), key_id), signature) == wire : +List<U32>},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hslen: {List.length(&2, U32, signer) == 33n : Nat},
  hsval: {Msg.valid_compressed(signer) == True{} : Bool},
  hmode: SignedVerifierWitness<verifier>,
  hklen: {List.length(&2, U32, key_id) == 32n : Nat},
  hdone: {Msg.parse_signed.signature(r, signature, verifier, key_id, signer) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match r:
    case Done{+der}:
      +henv = Equal.sym(Msg.SignedEnvelope, Msg.SignedEnvelope{signer, verifier, key_id, signature}, env,
        done_signed_inj(Msg.SignedEnvelope{signer, verifier, key_id, signature}, env, hdone))
      SignedParseWitness{signer, verifier, key_id, signature, der, henv, hwire, hbok, hslen, hsval, hmode, hklen, hr}
    case Fail{Der.Truncated{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.ShortInput{}, env, hdone)
    case Fail{Der.BadByte{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.BadSequence{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.LongLength{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.BadSeqLength{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.Trailing{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.BadIntegerTag{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.BadIntLength{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.NegativeInteger{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.RedundantZero{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.ZeroValue{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)
    case Fail{Der.OutOfRange{}}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadSignature{}, env, hdone)

def signed_parse_anyone_tail(+tail: +List<U32>, signer: +List<U32>) -> Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>:
  +sig = Msg.drop_n(32n, tail)
  Msg.parse_signed.signature(Der.der_parse(sig), sig, [0], Msg.take_n(32n, tail), signer)

def signed_parse_step_anyone(+wire: +List<U32>, +env: Msg.SignedEnvelope, +rest: +List<U32>, +body: +List<U32>, +signer: +List<U32>,
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hwrest: {List.append(&2, U32, Msg.signed_version(), rest) == wire : +List<U32>},
  hrest: {List.append(&2, U32, signer, body) == rest : +List<U32>},
  hslen: {List.length(&2, U32, signer) == 33n : Nat},
  hsval: {Msg.valid_compressed(signer) == True{} : Bool},
  hge33: {Validated.count_at_least(33n, body) == True{} : Bool},
  hz0: {U32.is_eq(Msg.at(body, 0n), 0) == True{} : Bool},
  hdone: {Msg.parse_signed.body(True{}, body, 1n, [0], signer) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match body:
    case Nil{}:
      DerProofs.absurd_false_eq_true(SignedParseWitness<wire, env>, hge33)
    case Con{+b0, +after_verifier}:
      +hb0 = DerProofs.u32_is_eq_true_implies_eq(b0, 0, hz0)
      +kid = Msg.take_n(32n, after_verifier)
      +sig = Msg.drop_n(32n, after_verifier)
      +hklen = take_n_len(32n, after_verifier, hge33)
      +hks = take_drop_append(32n, after_verifier)
      +hbody = Equal.trans(+List<U32>,
        List.append(&2, U32, [0], List.append(&2, U32, kid, sig)),
        0 <> after_verifier,
        b0 <> after_verifier,
        Equal.cong(+List<U32>, +List<U32>, r => 0 <> r, List.append(&2, U32, kid, sig), after_verifier, hks),
        Equal.cong(U32, +List<U32>, x => x <> after_verifier, 0, b0, Equal.sym(U32, b0, 0, hb0)))
      +hwire_r = Equal.trans(+List<U32>,
        List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, List.append(&2, U32, [0], List.append(&2, U32, kid, sig)))),
        List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, b0 <> after_verifier)),
        wire,
        Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, r)),
          List.append(&2, U32, [0], List.append(&2, U32, kid, sig)), b0 <> after_verifier, hbody),
        Equal.trans(+List<U32>,
          List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, b0 <> after_verifier)),
          List.append(&2, U32, Msg.signed_version(), rest),
          wire,
          Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, Msg.signed_version(), r), List.append(&2, U32, signer, b0 <> after_verifier), rest, hrest),
          hwrest))
      +hwire = Equal.trans(+List<U32>,
        List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), [0]), kid), sig),
        List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, List.append(&2, U32, [0], List.append(&2, U32, kid, sig)))),
        wire,
        reassoc_5(Msg.signed_version(), signer, [0], kid, sig),
        hwire_r)
      +tail_eq = drop_n_zero(after_verifier)
      +parsed = Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>,
        signed_parse_anyone_tail(after_verifier, signer), signed_parse_anyone_tail(Msg.drop_n(0n, after_verifier), signer), Done{env},
        Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, tail => signed_parse_anyone_tail(tail, signer),
          after_verifier, Msg.drop_n(0n, after_verifier),
          Equal.sym(+List<U32>, Msg.drop_n(0n, after_verifier), after_verifier, tail_eq)),
        hdone)
      signed_parse_step_sig(wire, env, signer, [0], kid, sig, Der.der_parse(sig), {==}, hwire, hbok, hslen, hsval, SignedAnyone{{==}}, hklen, parsed)

def signed_parse_step_designated_vc.ok(+wire: +List<U32>, +env: Msg.SignedEnvelope, +rest: +List<U32>, +body: +List<U32>, +signer: +List<U32>, +verifier: +List<U32>,
  hok1: {Msg.valid_compressed(verifier) == True{} : Bool},
  hok2: {Msg.valid_compressed(verifier) == True{} : Bool},
  hok3: {Msg.valid_compressed(verifier) == True{} : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hwrest: {List.append(&2, U32, Msg.signed_version(), rest) == wire : +List<U32>},
  hrest: {List.append(&2, U32, signer, body) == rest : +List<U32>},
  hslen: {List.length(&2, U32, signer) == 33n : Nat},
  hsval: {Msg.valid_compressed(signer) == True{} : Bool},
  hge65: {Validated.count_at_least(65n, body) == True{} : Bool},
  hveq: {verifier == Msg.take_n(33n, body) : +List<U32>},
  hdone: {Msg.parse_signed.body(True{}, body, 33n, verifier, signer) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  +after_verifier = Msg.drop_n(33n, body)
  +kid = Msg.take_n(32n, after_verifier)
  +sig = Msg.drop_n(32n, after_verifier)
  hvlen = valid_compressed_len_33(verifier, hok1)
  hvnz = valid_compressed_head_nonzero(verifier, hok2)
  hge32 = count_at_least_drop(33n, 32n, body, hge65)
  hklen = take_n_len(32n, after_verifier, hge32)
  hks = take_drop_append(32n, after_verifier)
  hbody = Equal.trans(+List<U32>,
    List.append(&2, U32, verifier, List.append(&2, U32, kid, sig)),
    List.append(&2, U32, Msg.take_n(33n, body), after_verifier),
    body,
    Equal.trans(+List<U32>,
      List.append(&2, U32, verifier, List.append(&2, U32, kid, sig)),
      List.append(&2, U32, Msg.take_n(33n, body), List.append(&2, U32, kid, sig)),
      List.append(&2, U32, Msg.take_n(33n, body), after_verifier),
      Equal.cong(+List<U32>, +List<U32>, v => List.append(&2, U32, v, List.append(&2, U32, kid, sig)), verifier, Msg.take_n(33n, body), hveq),
      Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, Msg.take_n(33n, body), r), List.append(&2, U32, kid, sig), after_verifier, hks)),
    take_drop_append(33n, body))
  hwire_r = Equal.trans(+List<U32>,
    List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, List.append(&2, U32, verifier, List.append(&2, U32, kid, sig)))),
    List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, body)),
    wire,
    Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, r)),
      List.append(&2, U32, verifier, List.append(&2, U32, kid, sig)), body, hbody),
    Equal.trans(+List<U32>,
      List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, body)),
      List.append(&2, U32, Msg.signed_version(), rest),
      wire,
      Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, Msg.signed_version(), r), List.append(&2, U32, signer, body), rest, hrest),
      hwrest))
  hwire = Equal.trans(+List<U32>,
    List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), verifier), kid), sig),
    List.append(&2, U32, Msg.signed_version(), List.append(&2, U32, signer, List.append(&2, U32, verifier, List.append(&2, U32, kid, sig)))),
    wire,
    reassoc_5(Msg.signed_version(), signer, verifier, kid, sig),
    hwire_r)
  signed_parse_step_sig(wire, env, signer, verifier, kid, sig, Der.der_parse(sig), {==}, hwire, hbok,
    hslen, hsval, SignedDesignated{hvlen, hok3, hvnz}, hklen, hdone)

def signed_parse_step_designated_vc(+wire: +List<U32>, +env: Msg.SignedEnvelope, +rest: +List<U32>, +body: +List<U32>, +signer: +List<U32>, +verifier: +List<U32>,
  +ok: Bool, hok: {Msg.valid_compressed(verifier) == ok : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hwrest: {List.append(&2, U32, Msg.signed_version(), rest) == wire : +List<U32>},
  hrest: {List.append(&2, U32, signer, body) == rest : +List<U32>},
  hslen: {List.length(&2, U32, signer) == 33n : Nat},
  hsval: {Msg.valid_compressed(signer) == True{} : Bool},
  hge65: {Validated.count_at_least(65n, body) == True{} : Bool},
  hveq: {verifier == Msg.take_n(33n, body) : +List<U32>},
  hdone: {Msg.parse_signed.body(ok, body, 33n, verifier, signer) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match ok:
    case False{}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadIdentityKey{}, env, hdone)
    case True{}:
      with_bool_eq_dup3(SignedParseWitness<wire, env>, Msg.valid_compressed(verifier), True{}, hok, hok1 => hok2 => hok3 =>
        signed_parse_step_designated_vc.ok(wire, env, rest, body, signer, verifier, hok1, hok2, hok3, hbok, hwrest, hrest, hslen, hsval, hge65, hveq, hdone))

def signed_parse_step_designated(+wire: +List<U32>, +env: Msg.SignedEnvelope, +rest: +List<U32>, +body: +List<U32>, +signer: +List<U32>,
  +ok65: Bool, h65: {Validated.count_at_least(65n, body) == ok65 : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hwrest: {List.append(&2, U32, Msg.signed_version(), rest) == wire : +List<U32>},
  hrest: {List.append(&2, U32, signer, body) == rest : +List<U32>},
  hslen: {List.length(&2, U32, signer) == 33n : Nat},
  hsval: {Msg.valid_compressed(signer) == True{} : Bool},
  hdone: {Msg.parse_signed.designated(ok65, body, signer) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match ok65:
    case False{}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.ShortInput{}, env, hdone)
    case True{}:
      +verifier = Msg.take_n(33n, body)
      signed_parse_step_designated_vc(wire, env, rest, body, signer, verifier, Msg.valid_compressed(verifier), {==}, hbok, hwrest, hrest, hslen, hsval, h65, {==}, hdone)

def signed_parse_step_mode(+wire: +List<U32>, +env: Msg.SignedEnvelope, +rest: +List<U32>, +body: +List<U32>, +signer: +List<U32>,
  +is_any: Bool, hany: {U32.is_eq(Msg.at(body, 0n), 0) == is_any : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hwrest: {List.append(&2, U32, Msg.signed_version(), rest) == wire : +List<U32>},
  hrest: {List.append(&2, U32, signer, body) == rest : +List<U32>},
  hslen: {List.length(&2, U32, signer) == 33n : Nat},
  hsval: {Msg.valid_compressed(signer) == True{} : Bool},
  hge33: {Validated.count_at_least(33n, body) == True{} : Bool},
  hdone: {Msg.parse_signed.verifier(is_any, body, signer) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match is_any:
    case True{}:
      signed_parse_step_anyone(wire, env, rest, body, signer, hbok, hwrest, hrest, hslen, hsval, hge33, hany, hdone)
    case False{}:
      signed_parse_step_designated(wire, env, rest, body, signer, Validated.count_at_least(65n, body), {==}, hbok, hwrest, hrest, hslen, hsval, hdone)

def signed_parse_step_signer.ok(+wire: +List<U32>, +env: Msg.SignedEnvelope, +rest: +List<U32>, +signer: +List<U32>,
  hok1: {Msg.valid_compressed(signer) == True{} : Bool},
  hok2: {Msg.valid_compressed(signer) == True{} : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hwrest: {List.append(&2, U32, Msg.signed_version(), rest) == wire : +List<U32>},
  hge66: {Validated.count_at_least(66n, rest) == True{} : Bool},
  hseq: {signer == Msg.take_n(33n, rest) : +List<U32>},
  hdone: {Msg.parse_signed.signer(True{}, Msg.drop_n(33n, rest), signer) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  +body = Msg.drop_n(33n, rest)
  hslen = valid_compressed_len_33(signer, hok1)
  hge33 = count_at_least_drop(33n, 33n, rest, hge66)
  hrest = Equal.trans(+List<U32>,
    List.append(&2, U32, signer, body),
    List.append(&2, U32, Msg.take_n(33n, rest), body),
    rest,
    Equal.cong(+List<U32>, +List<U32>, s => List.append(&2, U32, s, body), signer, Msg.take_n(33n, rest), hseq),
    take_drop_append(33n, rest))
  signed_parse_step_mode(wire, env, rest, body, signer, U32.is_eq(Msg.at(body, 0n), 0), {==}, hbok, hwrest, hrest, hslen, hok2, hge33, hdone)

def signed_parse_step_signer(+wire: +List<U32>, +env: Msg.SignedEnvelope, +rest: +List<U32>, +signer: +List<U32>,
  +ok: Bool, hok: {Msg.valid_compressed(signer) == ok : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hwrest: {List.append(&2, U32, Msg.signed_version(), rest) == wire : +List<U32>},
  hge66: {Validated.count_at_least(66n, rest) == True{} : Bool},
  hseq: {signer == Msg.take_n(33n, rest) : +List<U32>},
  hdone: {Msg.parse_signed.signer(ok, Msg.drop_n(33n, rest), signer) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match ok:
    case False{}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadIdentityKey{}, env, hdone)
    case True{}:
      with_bool_eq_dup(SignedParseWitness<wire, env>, Msg.valid_compressed(signer), True{}, hok, hok1 => hok2 =>
        signed_parse_step_signer.ok(wire, env, rest, signer, hok1, hok2, hbok, hwrest, hge66, hseq, hdone))

def signed_parse_step_fields(+wire: +List<U32>, +env: Msg.SignedEnvelope, +rest: +List<U32>,
  +ok66: Bool, h66: {Validated.count_at_least(66n, rest) == ok66 : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hwrest: {List.append(&2, U32, Msg.signed_version(), rest) == wire : +List<U32>},
  hdone: {Msg.parse_signed.fields(ok66, rest) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match ok66:
    case False{}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.ShortInput{}, env, hdone)
    case True{}:
      +signer = Msg.take_n(33n, rest)
      signed_parse_step_signer(wire, env, rest, signer, Msg.valid_compressed(signer), {==}, hbok, hwrest, h66, {==}, hdone)

def signed_parse_step_ver(+wire: +List<U32>, +env: Msg.SignedEnvelope,
  +vok: Bool, hvok: {Msg.version_ok(Msg.take_n(4n, wire), Msg.signed_version()) == vok : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hdone: {Msg.parse_signed.version(vok, wire) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match vok:
    case False{}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadVersion{}, env, hdone)
    case True{}:
      +rest = Msg.drop_n(4n, wire)
      +hwrest = version_ok_4_exact(66, 66, 51, 1, wire, {==}, {==}, {==}, {==}, hvok)
      signed_parse_step_fields(wire, env, rest, Validated.count_at_least(66n, rest), {==}, hbok, hwrest, hdone)

def signed_parse_step_bytes(+wire: +List<U32>, +env: Msg.SignedEnvelope,
  +bok: Bool, hbok: {Validated.bytes_ok(wire) == bok : Bool},
  hdone: {Msg.parse_signed.bytes(bok, wire) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  match bok:
    case False{}:
      absurd_fail_signed(SignedParseWitness<wire, env>, Msg.BadIdentityKey{}, env, hdone)
    case True{}:
      signed_parse_step_ver(wire, env, Msg.version_ok(Msg.take_n(4n, wire), Msg.signed_version()), {==}, hbok, hdone)

def signed_parse_sound(+wire: +List<U32>, +env: Msg.SignedEnvelope,
  hdone: {Msg.parse_signed(wire) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  SignedParseWitness<wire, env>:
  signed_parse_step_bytes(wire, env, Validated.bytes_ok(wire), {==}, hdone)

def signed_witness_serialize(+wire: +List<U32>, +signer: +List<U32>, +verifier: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>,
  mode: SignedVerifierWitness<verifier>,
  wire_eq: {List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), verifier), key_id), signature) == wire : +List<U32>}) ->
  {Msg.serialize_signed(Msg.SignedEnvelope{signer, verifier, key_id, signature}) == wire : +List<U32>}:
  match verifier:
    case Nil{}:
      match mode:
        case SignedAnyone{marker}:
          DerProofs.absurd_false_eq_true({Msg.serialize_signed(Msg.SignedEnvelope{signer, Nil{}, key_id, signature}) == wire : +List<U32>},
            Equal.cong(+List<U32>, Bool, xs => Validated.rest_is_nil(xs), [0], Nil{}, Equal.sym(+List<U32>, Nil{}, [0], marker)))
        case SignedDesignated{len, _, _}:
          DerProofs.absurd_false_eq_true({Msg.serialize_signed(Msg.SignedEnvelope{signer, Nil{}, key_id, signature}) == wire : +List<U32>},
            Equal.cong(Nat, Bool, nat_is_succ, 0n, 33n, len))
    case Con{+head, +tail}:
      Equal.trans(+List<U32>, Msg.serialize_signed(Msg.SignedEnvelope{signer, head <> tail, key_id, signature}),
        List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), head <> tail), key_id), signature),
        wire, serialize_signed_nonempty_eq(signer, head, tail, key_id, signature), wire_eq)

def signed_parse_serialize.witness(+wire: +List<U32>, +env: Msg.SignedEnvelope, witness: SignedParseWitness<wire, env>) ->
  {Msg.serialize_signed(env) == wire : +List<U32>}:
  match witness:
    case SignedParseWitness{+signer, +verifier, +key_id, +signature, _, env_eq, wire_eq, _, _, _, mode, _, _}:
      +parsed : Msg.SignedEnvelope = Msg.SignedEnvelope{signer, verifier, key_id, signature}
      Equal.trans(+List<U32>, Msg.serialize_signed(env), Msg.serialize_signed(parsed), wire,
        Equal.cong(Msg.SignedEnvelope, +List<U32>, record => Msg.serialize_signed(record), env, parsed, env_eq),
        signed_witness_serialize(wire, signer, verifier, key_id, signature, mode, wire_eq))

def signed_parse_serialize(+wire: +List<U32>, +env: Msg.SignedEnvelope,
  hdone: {Msg.parse_signed(wire) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}) ->
  {Msg.serialize_signed(env) == wire : +List<U32>}:
  signed_parse_serialize.witness(wire, env, signed_parse_sound(wire, env, hdone))

# ------------------------------------------------------------------------------
# 2. BRC-77 Signed Envelope Reverse Theorems (serialize_signed -> parse_signed)
# ------------------------------------------------------------------------------

def signed_serialize_parse_designated.fin(+signer: +List<U32>, +vh: U32, +vt: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, +der: Der.DerSignature,
  hs_ok: {Validated.bytes_ok(signer) == True{} : Bool},
  hv_ok: {Validated.bytes_ok(vh <> vt) == True{} : Bool},
  hk_ok: {Validated.bytes_ok(key_id) == True{} : Bool},
  hg_ok: {Validated.bytes_ok(signature) == True{} : Bool},
  hs_vc2: {Msg.valid_compressed(signer) == True{} : Bool},
  hv_vc2: {Msg.valid_compressed(vh <> vt) == True{} : Bool},
  hv_vc3: {Msg.valid_compressed(vh <> vt) == True{} : Bool},
  hslen1: {List.length(&2, U32, signer) == 33n : Nat},
  hslen2: {List.length(&2, U32, signer) == 33n : Nat},
  hslen3: {List.length(&2, U32, signer) == 33n : Nat},
  hvlen2: {List.length(&2, U32, vh <> vt) == 33n : Nat},
  hvlen3: {List.length(&2, U32, vh <> vt) == 33n : Nat},
  hklen2: {List.length(&2, U32, key_id) == 32n : Nat},
  hklen3: {List.length(&2, U32, key_id) == 32n : Nat},
  hge65_body1: {Validated.count_at_least(65n, List.append(&2, U32, vh <> vt, List.append(&2, U32, key_id, signature))) == True{} : Bool},
  hge65_body2: {Validated.count_at_least(65n, List.append(&2, U32, vh <> vt, List.append(&2, U32, key_id, signature))) == True{} : Bool},
  hder: {Der.der_parse(signature) == Done{der} : Result<&2, &2, Der.DerError, Der.DerSignature>}) ->
  {Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, vh <> vt, key_id, signature})) == Done{Msg.SignedEnvelope{signer, vh <> vt, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}:
  +v : +List<U32> = vh <> vt
  +tail = List.append(&2, U32, key_id, signature)
  +body = List.append(&2, U32, v, tail)
  +rest = List.append(&2, U32, signer, body)
  +wire_r = List.append(&2, U32, Msg.signed_version(), rest)
  +wire = Msg.serialize_signed(Msg.SignedEnvelope{signer, v, key_id, signature})
  hwire_eq = Equal.trans(+List<U32>,
    wire,
    List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), v), key_id), signature),
    wire_r,
    serialize_signed_nonempty_eq(signer, vh, vt, key_id, signature),
    reassoc_5(Msg.signed_version(), signer, v, key_id, signature))
  hvnz = valid_compressed_head_nonzero(v, hv_vc2)
  hbok_tail = bytes_ok_append(key_id, signature, hk_ok, hg_ok)
  hbok_body = bytes_ok_append(v, tail, hv_ok, hbok_tail)
  hbok_rest = bytes_ok_append(signer, body, hs_ok, hbok_body)
  hbok_wire_r = bytes_ok_append(Msg.signed_version(), rest, {==}, hbok_rest)
  hge33_body = count_at_least_add_left(33n, 32n, body, hge65_body1)
  hge66_rest = count_at_least_append_exact(33n, 33n, signer, body, hslen1, hge33_body)
  htake_s = take_n_append_exact(33n, signer, body, hslen2)
  hdrop_s = drop_n_append_exact(33n, signer, body, hslen3)
  htake_v = take_n_append_exact(33n, v, tail, hvlen2)
  hdrop_v = drop_n_append_exact(33n, v, tail, hvlen3)
  htake_k = take_n_append_exact(32n, key_id, signature, hklen2)
  hdrop_k = drop_n_append_exact(32n, key_id, signature, hklen3)
  step_bytes = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.bytes(b, wire_r), Validated.bytes_ok(wire_r), True{}, hbok_wire_r)
  step_ver_take = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, t => Msg.parse_signed.version(Msg.version_ok(t, Msg.signed_version()), wire_r), Msg.take_n.go(0n, rest, Msg.signed_version()), Msg.signed_version(), take_n_zero_acc(rest, Msg.signed_version()))
  step_ver_drop = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, r => Msg.parse_signed.fields(Validated.count_at_least(66n, r), r), Msg.drop_n(0n, rest), rest, drop_n_zero(rest))
  step_to_fields = Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>,
    Msg.parse_signed(wire_r),
    Msg.parse_signed.version(True{}, wire_r),
    Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest),
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>,
      Msg.parse_signed(wire_r),
      Msg.parse_signed.bytes(True{}, wire_r),
      Msg.parse_signed.version(True{}, wire_r),
      step_bytes, step_ver_take),
    step_ver_drop)
  step_fields = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.fields(b, rest), Validated.count_at_least(66n, rest), True{}, hge66_rest)
  step_signer_take = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, s => Msg.parse_signed.signer(Msg.valid_compressed(s), Msg.drop_n(33n, rest), s), Msg.take_n(33n, rest), signer, htake_s)
  step_signer_drop = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, r => Msg.parse_signed.signer(Msg.valid_compressed(signer), r, signer), Msg.drop_n(33n, rest), body, hdrop_s)
  step_signer_ok = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.signer(b, body, signer), Msg.valid_compressed(signer), True{}, hs_vc2)
  step_ver_mode = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.verifier(b, body, signer), U32.is_eq(vh, 0), False{}, hvnz)
  step_des_ge = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.designated(b, body, signer), Validated.count_at_least(65n, body), True{}, hge65_body2)
  step_des_take = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, vv => Msg.parse_signed.body(Msg.valid_compressed(vv), body, 33n, vv, signer), Msg.take_n(33n, body), v, htake_v)
  step_des_ok = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.body(b, body, 33n, v, signer), Msg.valid_compressed(v), True{}, hv_vc3)
  step_body_drop = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, av => Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, av)), Msg.drop_n(32n, av), v, Msg.take_n(32n, av), signer), Msg.drop_n(33n, body), tail, hdrop_v)
  step_sig_take = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, kk => Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), v, kk, signer), Msg.take_n(32n, tail), key_id, htake_k)
  step_sig_drop = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, ss => Msg.parse_signed.signature(Der.der_parse(ss), ss, v, key_id, signer), Msg.drop_n(32n, tail), signature, hdrop_k)
  step_der = Equal.cong(Result<&2, &2, Der.DerError, Der.DerSignature>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, dr => Msg.parse_signed.signature(dr, signature, v, key_id, signer), Der.der_parse(signature), Done{der}, hder)
  p_wire_r =
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed(wire_r), Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest), Done{Msg.SignedEnvelope{signer, v, key_id, signature}},
      step_to_fields,
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest), Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Done{Msg.SignedEnvelope{signer, v, key_id, signature}},
        Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest), Msg.parse_signed.signer(Msg.valid_compressed(signer), Msg.drop_n(33n, rest), signer), Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer),
          Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest), Msg.parse_signed.signer(Msg.valid_compressed(Msg.take_n(33n, rest)), Msg.drop_n(33n, rest), Msg.take_n(33n, rest)), Msg.parse_signed.signer(Msg.valid_compressed(signer), Msg.drop_n(33n, rest), signer), step_fields, step_signer_take),
          step_signer_drop),
        Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Msg.parse_signed.body(True{}, body, 33n, v, signer), Done{Msg.SignedEnvelope{signer, v, key_id, signature}},
          Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Msg.parse_signed.designated(Validated.count_at_least(65n, body), body, signer), Msg.parse_signed.body(True{}, body, 33n, v, signer),
            Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Msg.parse_signed.verifier(U32.is_eq(vh, 0), body, signer), Msg.parse_signed.designated(Validated.count_at_least(65n, body), body, signer), step_signer_ok, step_ver_mode),
            Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.designated(Validated.count_at_least(65n, body), body, signer), Msg.parse_signed.body(Msg.valid_compressed(v), body, 33n, v, signer), Msg.parse_signed.body(True{}, body, 33n, v, signer),
              Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.designated(Validated.count_at_least(65n, body), body, signer), Msg.parse_signed.body(Msg.valid_compressed(Msg.take_n(33n, body)), body, 33n, Msg.take_n(33n, body), signer), Msg.parse_signed.body(Msg.valid_compressed(v), body, 33n, v, signer), step_des_ge, step_des_take),
              step_des_ok)),
          Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.body(True{}, body, 33n, v, signer), Msg.parse_signed.signature(Der.der_parse(signature), signature, v, key_id, signer), Done{Msg.SignedEnvelope{signer, v, key_id, signature}},
            Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.body(True{}, body, 33n, v, signer), Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), v, key_id, signer), Msg.parse_signed.signature(Der.der_parse(signature), signature, v, key_id, signer),
              Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.body(True{}, body, 33n, v, signer), Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), v, Msg.take_n(32n, tail), signer), Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), v, key_id, signer), step_body_drop, step_sig_take),
              step_sig_drop),
            step_der))))
  Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed(wire), Msg.parse_signed(wire_r), Done{Msg.SignedEnvelope{signer, v, key_id, signature}},
    Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, w => Msg.parse_signed(w), wire, wire_r, hwire_eq),
    p_wire_r)

def signed_serialize_parse_designated.go(+signer: +List<U32>, +vh: U32, +vt: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, +der: Der.DerSignature,
  hs_ok: {Validated.bytes_ok(signer) == True{} : Bool},
  hv_ok: {Validated.bytes_ok(vh <> vt) == True{} : Bool},
  hk_ok: {Validated.bytes_ok(key_id) == True{} : Bool},
  hg_ok: {Validated.bytes_ok(signature) == True{} : Bool},
  hs_vc2: {Msg.valid_compressed(signer) == True{} : Bool},
  hv_vc2: {Msg.valid_compressed(vh <> vt) == True{} : Bool},
  hv_vc3: {Msg.valid_compressed(vh <> vt) == True{} : Bool},
  hslen1: {List.length(&2, U32, signer) == 33n : Nat},
  hslen2: {List.length(&2, U32, signer) == 33n : Nat},
  hslen3: {List.length(&2, U32, signer) == 33n : Nat},
  hvlen1: {List.length(&2, U32, vh <> vt) == 33n : Nat},
  hvlen2: {List.length(&2, U32, vh <> vt) == 33n : Nat},
  hvlen3: {List.length(&2, U32, vh <> vt) == 33n : Nat},
  hklen1: {List.length(&2, U32, key_id) == 32n : Nat},
  hklen2: {List.length(&2, U32, key_id) == 32n : Nat},
  hklen3: {List.length(&2, U32, key_id) == 32n : Nat},
  hder: {Der.der_parse(signature) == Done{der} : Result<&2, &2, Der.DerError, Der.DerSignature>}) ->
  {Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, vh <> vt, key_id, signature})) == Done{Msg.SignedEnvelope{signer, vh <> vt, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}:
  +v : +List<U32> = vh <> vt
  +tail = List.append(&2, U32, key_id, signature)
  +body = List.append(&2, U32, v, tail)
  with_bool_eq_dup(
    {Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, v, key_id, signature})) == Done{Msg.SignedEnvelope{signer, v, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>},
    Validated.count_at_least(65n, body), True{},
    count_at_least_append_exact(33n, 32n, v, tail, hvlen1, count_at_least_append_exact(32n, 0n, key_id, signature, hklen1, {==})),
    hge65_body1 => hge65_body2 =>
      signed_serialize_parse_designated.fin(signer, vh, vt, key_id, signature, der, hs_ok, hv_ok, hk_ok, hg_ok, hs_vc2, hv_vc2, hv_vc3, hslen1, hslen2, hslen3, hvlen2, hvlen3, hklen2, hklen3, hge65_body1, hge65_body2, hder))

def signed_serialize_parse_designated(+signer: +List<U32>, +verifier: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, +der: Der.DerSignature,
  hs_ok: {Validated.bytes_ok(signer) == True{} : Bool},
  hv_ok: {Validated.bytes_ok(verifier) == True{} : Bool},
  hk_ok: {Validated.bytes_ok(key_id) == True{} : Bool},
  hg_ok: {Validated.bytes_ok(signature) == True{} : Bool},
  hs_vc: {Msg.valid_compressed(signer) == True{} : Bool},
  hv_vc: {Msg.valid_compressed(verifier) == True{} : Bool},
  hk_len: {List.length(&2, U32, key_id) == 32n : Nat},
  hder: {Der.der_parse(signature) == Done{der} : Result<&2, &2, Der.DerError, Der.DerSignature>}) ->
  {Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, verifier, key_id, signature})) == Done{Msg.SignedEnvelope{signer, verifier, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}:
  match verifier:
    case Nil{}:
      DerProofs.absurd_false_eq_true(
        {Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, Nil{}, key_id, signature})) == Done{Msg.SignedEnvelope{signer, Nil{}, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>},
        hv_vc)
    case Con{+vh, +vt}:
      with_bool_eq_dup({Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, vh <> vt, key_id, signature})) == Done{Msg.SignedEnvelope{signer, vh <> vt, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}, Msg.valid_compressed(signer), True{}, hs_vc, hs_vc1 => hs_vc2 =>
        with_bool_eq_dup3({Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, vh <> vt, key_id, signature})) == Done{Msg.SignedEnvelope{signer, vh <> vt, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}, Msg.valid_compressed(vh <> vt), True{}, hv_vc, hv_vc1 => hv_vc2 => hv_vc3 =>
          with_nat_eq_dup3({Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, vh <> vt, key_id, signature})) == Done{Msg.SignedEnvelope{signer, vh <> vt, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}, List.length(&2, U32, signer), 33n, valid_compressed_len_33(signer, hs_vc1), hslen1 => hslen2 => hslen3 =>
            with_nat_eq_dup3({Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, vh <> vt, key_id, signature})) == Done{Msg.SignedEnvelope{signer, vh <> vt, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}, List.length(&2, U32, vh <> vt), 33n, valid_compressed_len_33(vh <> vt, hv_vc1), hvlen1 => hvlen2 => hvlen3 =>
              with_nat_eq_dup3({Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, vh <> vt, key_id, signature})) == Done{Msg.SignedEnvelope{signer, vh <> vt, key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}, List.length(&2, U32, key_id), 32n, hk_len, hklen1 => hklen2 => hklen3 =>
                signed_serialize_parse_designated.go(signer, vh, vt, key_id, signature, der, hs_ok, hv_ok, hk_ok, hg_ok, hs_vc2, hv_vc2, hv_vc3, hslen1, hslen2, hslen3, hvlen1, hvlen2, hvlen3, hklen1, hklen2, hklen3, hder))))))

def signed_serialize_parse_anyone.go(+signer: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, +der: Der.DerSignature,
  hs_ok: {Validated.bytes_ok(signer) == True{} : Bool},
  hk_ok: {Validated.bytes_ok(key_id) == True{} : Bool},
  hg_ok: {Validated.bytes_ok(signature) == True{} : Bool},
  hs_vc2: {Msg.valid_compressed(signer) == True{} : Bool},
  hslen1: {List.length(&2, U32, signer) == 33n : Nat},
  hslen2: {List.length(&2, U32, signer) == 33n : Nat},
  hslen3: {List.length(&2, U32, signer) == 33n : Nat},
  hklen1: {List.length(&2, U32, key_id) == 32n : Nat},
  hklen2: {List.length(&2, U32, key_id) == 32n : Nat},
  hklen3: {List.length(&2, U32, key_id) == 32n : Nat},
  hder: {Der.der_parse(signature) == Done{der} : Result<&2, &2, Der.DerError, Der.DerSignature>}) ->
  {Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature})) == Done{Msg.SignedEnvelope{signer, [0], key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}:
  +tail = List.append(&2, U32, key_id, signature)
  +body : +List<U32> = 0 <> tail
  +rest = List.append(&2, U32, signer, body)
  +wire_r = List.append(&2, U32, Msg.signed_version(), rest)
  +wire = Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature})
  hwire_eq = Equal.trans(+List<U32>,
    wire,
    List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), [0]), key_id), signature),
    wire_r,
    serialize_signed_nonempty_eq(signer, 0, Nil{}, key_id, signature),
    reassoc_5(Msg.signed_version(), signer, [0], key_id, signature))
  hbok_tail = bytes_ok_append(key_id, signature, hk_ok, hg_ok)
  hbok_rest = bytes_ok_append(signer, body, hs_ok, hbok_tail)
  hbok_wire_r = bytes_ok_append(Msg.signed_version(), rest, {==}, hbok_rest)
  hge32_tail = count_at_least_append_exact(32n, 0n, key_id, signature, hklen1, {==})
  hge66_rest = count_at_least_append_exact(33n, 33n, signer, body, hslen1, hge32_tail)
  htake_s = take_n_append_exact(33n, signer, body, hslen2)
  hdrop_s = drop_n_append_exact(33n, signer, body, hslen3)
  htake_k = take_n_append_exact(32n, key_id, signature, hklen2)
  hdrop_k = drop_n_append_exact(32n, key_id, signature, hklen3)
  step_bytes = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.bytes(b, wire_r), Validated.bytes_ok(wire_r), True{}, hbok_wire_r)
  step_ver_take = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, t => Msg.parse_signed.version(Msg.version_ok(t, Msg.signed_version()), wire_r), Msg.take_n.go(0n, rest, Msg.signed_version()), Msg.signed_version(), take_n_zero_acc(rest, Msg.signed_version()))
  step_ver_drop = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, r => Msg.parse_signed.fields(Validated.count_at_least(66n, r), r), Msg.drop_n(0n, rest), rest, drop_n_zero(rest))
  step_to_fields = Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>,
    Msg.parse_signed(wire_r),
    Msg.parse_signed.version(True{}, wire_r),
    Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest),
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>,
      Msg.parse_signed(wire_r),
      Msg.parse_signed.bytes(True{}, wire_r),
      Msg.parse_signed.version(True{}, wire_r),
      step_bytes, step_ver_take),
    step_ver_drop)
  step_fields = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.fields(b, rest), Validated.count_at_least(66n, rest), True{}, hge66_rest)
  step_signer_take = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, s => Msg.parse_signed.signer(Msg.valid_compressed(s), Msg.drop_n(33n, rest), s), Msg.take_n(33n, rest), signer, htake_s)
  step_signer_drop = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, r => Msg.parse_signed.signer(Msg.valid_compressed(signer), r, signer), Msg.drop_n(33n, rest), body, hdrop_s)
  step_signer_ok = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, b => Msg.parse_signed.signer(b, body, signer), Msg.valid_compressed(signer), True{}, hs_vc2)
  step_any_drop = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, av => Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, av)), Msg.drop_n(32n, av), [0], Msg.take_n(32n, av), signer), Msg.drop_n(0n, tail), tail, drop_n_zero(tail))
  step_sig_take = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, kk => Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), [0], kk, signer), Msg.take_n(32n, tail), key_id, htake_k)
  step_sig_drop = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, ss => Msg.parse_signed.signature(Der.der_parse(ss), ss, [0], key_id, signer), Msg.drop_n(32n, tail), signature, hdrop_k)
  step_der = Equal.cong(Result<&2, &2, Der.DerError, Der.DerSignature>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, dr => Msg.parse_signed.signature(dr, signature, [0], key_id, signer), Der.der_parse(signature), Done{der}, hder)
  p_wire_r =
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed(wire_r), Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest), Done{Msg.SignedEnvelope{signer, [0], key_id, signature}},
      step_to_fields,
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest), Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Done{Msg.SignedEnvelope{signer, [0], key_id, signature}},
        Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest), Msg.parse_signed.signer(Msg.valid_compressed(signer), Msg.drop_n(33n, rest), signer), Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer),
          Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.fields(Validated.count_at_least(66n, rest), rest), Msg.parse_signed.signer(Msg.valid_compressed(Msg.take_n(33n, rest)), Msg.drop_n(33n, rest), Msg.take_n(33n, rest)), Msg.parse_signed.signer(Msg.valid_compressed(signer), Msg.drop_n(33n, rest), signer), step_fields, step_signer_take),
          step_signer_drop),
        Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Msg.parse_signed.signature(Der.der_parse(signature), signature, [0], key_id, signer), Done{Msg.SignedEnvelope{signer, [0], key_id, signature}},
          Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), [0], key_id, signer), Msg.parse_signed.signature(Der.der_parse(signature), signature, [0], key_id, signer),
            Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), [0], Msg.take_n(32n, tail), signer), Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), [0], key_id, signer),
              Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed.signer(Msg.valid_compressed(signer), body, signer), Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, Msg.drop_n(0n, tail))), Msg.drop_n(32n, Msg.drop_n(0n, tail)), [0], Msg.take_n(32n, Msg.drop_n(0n, tail)), signer), Msg.parse_signed.signature(Der.der_parse(Msg.drop_n(32n, tail)), Msg.drop_n(32n, tail), [0], Msg.take_n(32n, tail), signer), step_signer_ok, step_any_drop),
              step_sig_take),
            step_sig_drop),
          step_der)))
  Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, Msg.parse_signed(wire), Msg.parse_signed(wire_r), Done{Msg.SignedEnvelope{signer, [0], key_id, signature}},
    Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, w => Msg.parse_signed(w), wire, wire_r, hwire_eq),
    p_wire_r)

def signed_serialize_parse_anyone(+signer: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, +der: Der.DerSignature,
  hs_ok: {Validated.bytes_ok(signer) == True{} : Bool},
  hk_ok: {Validated.bytes_ok(key_id) == True{} : Bool},
  hg_ok: {Validated.bytes_ok(signature) == True{} : Bool},
  hs_vc: {Msg.valid_compressed(signer) == True{} : Bool},
  hk_len: {List.length(&2, U32, key_id) == 32n : Nat},
  hder: {Der.der_parse(signature) == Done{der} : Result<&2, &2, Der.DerError, Der.DerSignature>}) ->
  {Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature})) == Done{Msg.SignedEnvelope{signer, [0], key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}:
  with_bool_eq_dup({Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature})) == Done{Msg.SignedEnvelope{signer, [0], key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}, Msg.valid_compressed(signer), True{}, hs_vc, hs_vc1 => hs_vc2 =>
    with_nat_eq_dup3({Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature})) == Done{Msg.SignedEnvelope{signer, [0], key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}, List.length(&2, U32, signer), 33n, valid_compressed_len_33(signer, hs_vc1), hslen1 => hslen2 => hslen3 =>
      with_nat_eq_dup3({Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature})) == Done{Msg.SignedEnvelope{signer, [0], key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}, List.length(&2, U32, key_id), 32n, hk_len, hklen1 => hklen2 => hklen3 =>
        signed_serialize_parse_anyone.go(signer, key_id, signature, der, hs_ok, hk_ok, hg_ok, hs_vc2, hslen1, hslen2, hslen3, hklen1, hklen2, hklen3, hder))))

def serialize_signed_nil_alias_eq(+signer: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>) ->
  {Msg.serialize_signed(Msg.SignedEnvelope{signer, Nil{}, key_id, signature}) == Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature}) : +List<U32>}:
  Equal.sym(+List<U32>,
    List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), [0]), List.append(&2, U32, key_id, signature)),
    List.append(&2, U32, List.append(&2, U32, Msg.signed_version(), signer), List.append(&2, U32, [0], List.append(&2, U32, key_id, signature))),
    DerProofs.list_append_assoc(List.append(&2, U32, Msg.signed_version(), signer), [0], List.append(&2, U32, key_id, signature)))

def signed_serialize_parse_anyone_nil_alias(+signer: +List<U32>, +key_id: +List<U32>, +signature: +List<U32>, +der: Der.DerSignature,
  hs_ok: {Validated.bytes_ok(signer) == True{} : Bool},
  hk_ok: {Validated.bytes_ok(key_id) == True{} : Bool},
  hg_ok: {Validated.bytes_ok(signature) == True{} : Bool},
  hs_vc: {Msg.valid_compressed(signer) == True{} : Bool},
  hk_len: {List.length(&2, U32, key_id) == 32n : Nat},
  hder: {Der.der_parse(signature) == Done{der} : Result<&2, &2, Der.DerError, Der.DerSignature>}) ->
  {Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, Nil{}, key_id, signature})) == Done{Msg.SignedEnvelope{signer, [0], key_id, signature}} : Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>}:
  Equal.trans(Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>,
    Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, Nil{}, key_id, signature})),
    Msg.parse_signed(Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature})),
    Done{Msg.SignedEnvelope{signer, [0], key_id, signature}},
    Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.SignedEnvelope>, w => Msg.parse_signed(w),
      Msg.serialize_signed(Msg.SignedEnvelope{signer, Nil{}, key_id, signature}),
      Msg.serialize_signed(Msg.SignedEnvelope{signer, [0], key_id, signature}),
      serialize_signed_nil_alias_eq(signer, key_id, signature)),
    signed_serialize_parse_anyone(signer, key_id, signature, der, hs_ok, hk_ok, hg_ok, hs_vc, hk_len, hder))

# ------------------------------------------------------------------------------
# 3. BRC-78 Encrypted Envelope Forward Theorem (live Msg.parse_encrypted)
# ------------------------------------------------------------------------------

def ct_tag_len_16.go(+ct: +List<U32>, hge48a: {Validated.count_at_least(48n, ct) == True{} : Bool}, hge48b: {Validated.count_at_least(48n, ct) == True{} : Bool}) ->
  {List.length(&2, U32, Msg.drop_n(Nat.sub(Nat.sub(List.length(&2, U32, ct), 32n), 16n), Msg.drop_n(32n, ct))) == 16n : Nat}:
  +body_tag = Msg.drop_n(32n, ct)
  hge32 = count_at_least_add_left(32n, 16n, ct, hge48a)
  hge16 = count_at_least_drop(32n, 16n, ct, hge48b)
  hbt_len = drop_n_len(32n, ct, hge32)
  +m = List.length(&2, U32, body_tag)
  +n_body = Nat.sub(m, 16n)
  hle16 = count_at_least_implies_is_le(16n, body_tag, hge16)
  hle_nb = nat_sub_le(m, 16n)
  hge_nb = is_le_implies_count_at_least(n_body, body_tag, hle_nb)
  hdrop_nb = drop_n_len(n_body, body_tag, hge_nb)
  hcancel = nat_sub_sub_cancel(m, 16n, hle16)
  hstep_m = Equal.trans(Nat, List.length(&2, U32, Msg.drop_n(n_body, body_tag)), Nat.sub(m, n_body), 16n, hdrop_nb, hcancel)
  hrew = Equal.cong(Nat, Nat, k => List.length(&2, U32, Msg.drop_n(Nat.sub(k, 16n), body_tag)),
    Nat.sub(List.length(&2, U32, ct), 32n), m, Equal.sym(Nat, m, Nat.sub(List.length(&2, U32, ct), 32n), hbt_len))
  Equal.trans(Nat,
    List.length(&2, U32, Msg.drop_n(Nat.sub(Nat.sub(List.length(&2, U32, ct), 32n), 16n), body_tag)),
    List.length(&2, U32, Msg.drop_n(n_body, body_tag)),
    16n,
    hrew, hstep_m)

def ct_tag_len_16(+ct: +List<U32>, hge48: {Validated.count_at_least(48n, ct) == True{} : Bool}) ->
  {List.length(&2, U32, Msg.drop_n(Nat.sub(Nat.sub(List.length(&2, U32, ct), 32n), 16n), Msg.drop_n(32n, ct))) == 16n : Nat}:
  with_bool_eq_dup({List.length(&2, U32, Msg.drop_n(Nat.sub(Nat.sub(List.length(&2, U32, ct), 32n), 16n), Msg.drop_n(32n, ct))) == 16n : Nat},
    Validated.count_at_least(48n, ct), True{}, hge48,
    hge48a => hge48b => ct_tag_len_16.go(ct, hge48a, hge48b))

def encrypted_parse_step_recip.ok(+wire: +List<U32>, +env: Msg.EncryptedEnvelope, +rest: +List<U32>, +rest1: +List<U32>, +version: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>,
  hok_r1: {Msg.valid_encryption_recipient(recipient) == True{} : Bool},
  hok_r2: {Msg.valid_encryption_recipient(recipient) == True{} : Bool},
  hge80a: {Validated.count_at_least(80n, Msg.drop_n(33n, rest1)) == True{} : Bool},
  hge48_ct1: {Validated.count_at_least(48n, Msg.drop_n(32n, Msg.drop_n(33n, rest1))) == True{} : Bool},
  hge48_ct2: {Validated.count_at_least(48n, Msg.drop_n(32n, Msg.drop_n(33n, rest1))) == True{} : Bool},
  hge48_ct3: {Validated.count_at_least(48n, Msg.drop_n(32n, Msg.drop_n(33n, rest1))) == True{} : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hvslice: {version == Msg.take_n(4n, wire) : +List<U32>},
  hvkind: EncryptedVersionWitness<version>,
  hwrest: {List.append(&2, U32, version, rest) == wire : +List<U32>},
  hrest: {List.append(&2, U32, sender, rest1) == rest : +List<U32>},
  hslen: {List.length(&2, U32, sender) == 33n : Nat},
  hsval: {Msg.valid_encryption_recipient(sender) == True{} : Bool},
  hreq: {recipient == Msg.take_n(33n, rest1) : +List<U32>},
  hdone: {Msg.parse_encrypted.recipient_gate(True{}, rest1, sender, recipient, version) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  EncryptedParseWitness<wire, env>:
  +rest2 = Msg.drop_n(33n, rest1)
  +kid = Msg.take_n(32n, rest2)
  +ct = Msg.drop_n(32n, rest2)
  hrlen = valid_encryption_recipient_len_33(recipient, hok_r1)
  hge32_r2 = count_at_least_add_left(32n, 48n, rest2, hge80a)
  hklen = take_n_len(32n, rest2, hge32_r2)
  hct_min = count_at_least_implies_is_le(48n, ct, hge48_ct1)
  +n_body = Nat.sub(Nat.sub(List.length(&2, U32, ct), 32n), 16n)
  +iv = Msg.take_n(32n, ct)
  +body_tag = Msg.drop_n(32n, ct)
  +body = Msg.take_n(n_body, body_tag)
  +tag = Msg.drop_n(n_body, body_tag)
  hiv_len = take_n_len(32n, ct, count_at_least_add_left(32n, 16n, ct, hge48_ct2))
  htag_len = ct_tag_len_16(ct, hge48_ct3)
  hct_eq = Equal.trans(+List<U32>,
    List.append(&2, U32, iv, List.append(&2, U32, body, tag)),
    List.append(&2, U32, iv, body_tag),
    ct,
    Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, iv, r), List.append(&2, U32, body, tag), body_tag, take_drop_append(n_body, body_tag)),
    take_drop_append(32n, ct))
  hrest2_eq = take_drop_append(32n, rest2)
  hrest1_eq = Equal.trans(+List<U32>,
    List.append(&2, U32, recipient, List.append(&2, U32, kid, ct)),
    List.append(&2, U32, Msg.take_n(33n, rest1), rest2),
    rest1,
    Equal.trans(+List<U32>,
      List.append(&2, U32, recipient, List.append(&2, U32, kid, ct)),
      List.append(&2, U32, Msg.take_n(33n, rest1), List.append(&2, U32, kid, ct)),
      List.append(&2, U32, Msg.take_n(33n, rest1), rest2),
      Equal.cong(+List<U32>, +List<U32>, rr => List.append(&2, U32, rr, List.append(&2, U32, kid, ct)), recipient, Msg.take_n(33n, rest1), hreq),
      Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, Msg.take_n(33n, rest1), r), List.append(&2, U32, kid, ct), rest2, hrest2_eq)),
    take_drop_append(33n, rest1))
  hwire_r = Equal.trans(+List<U32>,
    List.append(&2, U32, version, List.append(&2, U32, sender, List.append(&2, U32, recipient, List.append(&2, U32, kid, ct)))),
    List.append(&2, U32, version, List.append(&2, U32, sender, rest1)),
    wire,
    Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, version, List.append(&2, U32, sender, r)),
      List.append(&2, U32, recipient, List.append(&2, U32, kid, ct)), rest1, hrest1_eq),
    Equal.trans(+List<U32>,
      List.append(&2, U32, version, List.append(&2, U32, sender, rest1)),
      List.append(&2, U32, version, rest),
      wire,
      Equal.cong(+List<U32>, +List<U32>, r => List.append(&2, U32, version, r), List.append(&2, U32, sender, rest1), rest, hrest),
      hwrest))
  hwire = Equal.trans(+List<U32>,
    List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, version, sender), recipient), kid), ct),
    List.append(&2, U32, version, List.append(&2, U32, sender, List.append(&2, U32, recipient, List.append(&2, U32, kid, ct)))),
    wire,
    reassoc_5(version, sender, recipient, kid, ct),
    hwire_r)
  henv = Equal.sym(Msg.EncryptedEnvelope, Msg.EncryptedEnvelope{version, sender, recipient, kid, ct}, env,
    done_encrypted_inj(Msg.EncryptedEnvelope{version, sender, recipient, kid, ct}, env, hdone))
  EncryptedParseWitness{version, sender, recipient, kid, ct, iv, body, tag, henv, hvslice, hvkind, hwire, hct_eq, {==}, {==}, {==}, hiv_len, htag_len, hct_min, hbok, hslen, hrlen, hklen, hsval, hok_r2}

def encrypted_parse_step_recip(+wire: +List<U32>, +env: Msg.EncryptedEnvelope, +rest: +List<U32>, +rest1: +List<U32>, +version: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>,
  +ok_r: Bool, hok_r: {Msg.valid_encryption_recipient(recipient) == ok_r : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hvslice: {version == Msg.take_n(4n, wire) : +List<U32>},
  hvkind: EncryptedVersionWitness<version>,
  hwrest: {List.append(&2, U32, version, rest) == wire : +List<U32>},
  hrest: {List.append(&2, U32, sender, rest1) == rest : +List<U32>},
  hge113: {Validated.count_at_least(113n, rest1) == True{} : Bool},
  hslen: {List.length(&2, U32, sender) == 33n : Nat},
  hsval: {Msg.valid_encryption_recipient(sender) == True{} : Bool},
  hreq: {recipient == Msg.take_n(33n, rest1) : +List<U32>},
  hdone: {Msg.parse_encrypted.recipient_gate(ok_r, rest1, sender, recipient, version) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  EncryptedParseWitness<wire, env>:
  match ok_r:
    case False{}:
      absurd_fail_encrypted(EncryptedParseWitness<wire, env>, Msg.BadIdentityKey{}, env, hdone)
    case True{}:
      +rest2 = Msg.drop_n(33n, rest1)
      +ct = Msg.drop_n(32n, rest2)
      with_bool_eq_dup(EncryptedParseWitness<wire, env>, Msg.valid_encryption_recipient(recipient), True{}, hok_r, hok_r1 => hok_r2 =>
        with_bool_eq_dup(EncryptedParseWitness<wire, env>, Validated.count_at_least(80n, rest2), True{}, count_at_least_drop(33n, 80n, rest1, hge113), hge80a => hge80b =>
          with_bool_eq_dup3(EncryptedParseWitness<wire, env>, Validated.count_at_least(48n, ct), True{}, count_at_least_drop(32n, 48n, rest2, hge80b), hge48_ct1 => hge48_ct2 => hge48_ct3 =>
            encrypted_parse_step_recip.ok(wire, env, rest, rest1, version, sender, recipient, hok_r1, hok_r2, hge80a, hge48_ct1, hge48_ct2, hge48_ct3, hbok, hvslice, hvkind, hwrest, hrest, hslen, hsval, hreq, hdone))))

def encrypted_parse_step_sender.ok(+wire: +List<U32>, +env: Msg.EncryptedEnvelope, +rest: +List<U32>, +version: +List<U32>, +sender: +List<U32>,
  hok_s1: {Msg.valid_encryption_recipient(sender) == True{} : Bool},
  hok_s2: {Msg.valid_encryption_recipient(sender) == True{} : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hvslice: {version == Msg.take_n(4n, wire) : +List<U32>},
  hvkind: EncryptedVersionWitness<version>,
  hwrest: {List.append(&2, U32, version, rest) == wire : +List<U32>},
  hge146: {Validated.count_at_least(146n, rest) == True{} : Bool},
  hseq: {sender == Msg.take_n(33n, rest) : +List<U32>},
  hdone: {Msg.parse_encrypted.sender_gate(True{}, rest, sender, version) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  EncryptedParseWitness<wire, env>:
  +rest1 = Msg.drop_n(33n, rest)
  +recipient = Msg.take_n(33n, rest1)
  hslen = valid_encryption_recipient_len_33(sender, hok_s1)
  hge113 = count_at_least_drop(33n, 113n, rest, hge146)
  hrest = Equal.trans(+List<U32>,
    List.append(&2, U32, sender, rest1),
    List.append(&2, U32, Msg.take_n(33n, rest), rest1),
    rest,
    Equal.cong(+List<U32>, +List<U32>, s => List.append(&2, U32, s, rest1), sender, Msg.take_n(33n, rest), hseq),
    take_drop_append(33n, rest))
  encrypted_parse_step_recip(wire, env, rest, rest1, version, sender, recipient, Msg.valid_encryption_recipient(recipient), {==}, hbok, hvslice, hvkind, hwrest, hrest, hge113, hslen, hok_s2, {==}, hdone)

def encrypted_parse_step_sender(+wire: +List<U32>, +env: Msg.EncryptedEnvelope, +rest: +List<U32>, +version: +List<U32>, +sender: +List<U32>,
  +ok_s: Bool, hok_s: {Msg.valid_encryption_recipient(sender) == ok_s : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hvslice: {version == Msg.take_n(4n, wire) : +List<U32>},
  hvkind: EncryptedVersionWitness<version>,
  hwrest: {List.append(&2, U32, version, rest) == wire : +List<U32>},
  hge146: {Validated.count_at_least(146n, rest) == True{} : Bool},
  hseq: {sender == Msg.take_n(33n, rest) : +List<U32>},
  hdone: {Msg.parse_encrypted.sender_gate(ok_s, rest, sender, version) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  EncryptedParseWitness<wire, env>:
  match ok_s:
    case False{}:
      absurd_fail_encrypted(EncryptedParseWitness<wire, env>, Msg.BadIdentityKey{}, env, hdone)
    case True{}:
      with_bool_eq_dup(EncryptedParseWitness<wire, env>, Msg.valid_encryption_recipient(sender), True{}, hok_s, hok_s1 => hok_s2 =>
        encrypted_parse_step_sender.ok(wire, env, rest, version, sender, hok_s1, hok_s2, hbok, hvslice, hvkind, hwrest, hge146, hseq, hdone))

def encrypted_parse_step_len(+wire: +List<U32>, +env: Msg.EncryptedEnvelope, +rest: +List<U32>, +version: +List<U32>,
  +ok98: Bool, +ok146: Bool,
  h98: {Validated.count_at_least(98n, rest) == ok98 : Bool},
  h146: {Validated.count_at_least(146n, rest) == ok146 : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hvslice: {version == Msg.take_n(4n, wire) : +List<U32>},
  hvkind: EncryptedVersionWitness<version>,
  hwrest: {List.append(&2, U32, version, rest) == wire : +List<U32>},
  hdone: {Msg.parse_encrypted.len_gate(ok98, ok146, rest, version) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  EncryptedParseWitness<wire, env>:
  match ok98:
    case False{}:
      absurd_fail_encrypted(EncryptedParseWitness<wire, env>, Msg.ShortInput{}, env, hdone)
    case True{}:
      match ok146:
        case False{}:
          absurd_fail_encrypted(EncryptedParseWitness<wire, env>, Msg.BadCiphertext{}, env, hdone)
        case True{}:
          +sender = Msg.take_n(33n, rest)
          encrypted_parse_step_sender(wire, env, rest, version, sender, Msg.valid_encryption_recipient(sender), {==}, hbok, hvslice, hvkind, hwrest, h146, {==}, hdone)

def encrypted_parse_step_ver(+wire: +List<U32>, +env: Msg.EncryptedEnvelope,
  +brc: Bool, +sdk: Bool,
  hbrc: {Msg.version_ok(Msg.take_n(4n, wire), Msg.encrypted_version_brc()) == brc : Bool},
  hsdk: {Msg.version_ok(Msg.take_n(4n, wire), Msg.encrypted_version_sdk()) == sdk : Bool},
  hbok: {Validated.bytes_ok(wire) == True{} : Bool},
  hdone: {Msg.parse_encrypted.version_pick(brc, sdk, wire) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  EncryptedParseWitness<wire, env>:
  match brc:
    case True{}:
      +rest = Msg.drop_n(4n, wire)
      +hwrest = version_ok_4_exact(16, 51, 66, 66, wire, {==}, {==}, {==}, {==}, hbrc)
      +hvslice = Equal.trans(+List<U32>,
        Msg.encrypted_version_brc(),
        Msg.take_n(4n, List.append(&2, U32, Msg.encrypted_version_brc(), rest)),
        Msg.take_n(4n, wire),
        Equal.sym(+List<U32>, Msg.take_n(4n, List.append(&2, U32, Msg.encrypted_version_brc(), rest)), Msg.encrypted_version_brc(),
          take_n_append_exact(4n, Msg.encrypted_version_brc(), rest, {==})),
        Equal.cong(+List<U32>, +List<U32>, w => Msg.take_n(4n, w), List.append(&2, U32, Msg.encrypted_version_brc(), rest), wire, hwrest))
      encrypted_parse_step_len(wire, env, rest, Msg.encrypted_version_brc(), Validated.count_at_least(98n, rest), Validated.count_at_least(146n, rest), {==}, {==}, hbok, hvslice, EncryptedVersionBrc{{==}}, hwrest, hdone)
    case False{}:
      match sdk:
        case True{}:
          +rest = Msg.drop_n(4n, wire)
          +hwrest = version_ok_4_exact(66, 66, 16, 51, wire, {==}, {==}, {==}, {==}, hsdk)
          +hvslice = Equal.trans(+List<U32>,
            Msg.encrypted_version_sdk(),
            Msg.take_n(4n, List.append(&2, U32, Msg.encrypted_version_sdk(), rest)),
            Msg.take_n(4n, wire),
            Equal.sym(+List<U32>, Msg.take_n(4n, List.append(&2, U32, Msg.encrypted_version_sdk(), rest)), Msg.encrypted_version_sdk(),
              take_n_append_exact(4n, Msg.encrypted_version_sdk(), rest, {==})),
            Equal.cong(+List<U32>, +List<U32>, w => Msg.take_n(4n, w), List.append(&2, U32, Msg.encrypted_version_sdk(), rest), wire, hwrest))
          encrypted_parse_step_len(wire, env, rest, Msg.encrypted_version_sdk(), Validated.count_at_least(98n, rest), Validated.count_at_least(146n, rest), {==}, {==}, hbok, hvslice, EncryptedVersionSdk{{==}}, hwrest, hdone)
        case False{}:
          absurd_fail_encrypted(EncryptedParseWitness<wire, env>, Msg.BadVersion{}, env, hdone)

def encrypted_parse_step_bytes(+wire: +List<U32>, +env: Msg.EncryptedEnvelope,
  +bok: Bool, hbok: {Validated.bytes_ok(wire) == bok : Bool},
  hdone: {Msg.parse_encrypted.bytes(bok, wire) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  EncryptedParseWitness<wire, env>:
  match bok:
    case False{}:
      absurd_fail_encrypted(EncryptedParseWitness<wire, env>, Msg.BadIdentityKey{}, env, hdone)
    case True{}:
      encrypted_parse_step_ver(wire, env,
        Msg.version_ok(Msg.take_n(4n, wire), Msg.encrypted_version_brc()),
        Msg.version_ok(Msg.take_n(4n, wire), Msg.encrypted_version_sdk()),
        {==}, {==}, hbok, hdone)

def encrypted_parse_sound(+wire: +List<U32>, +env: Msg.EncryptedEnvelope,
  hdone: {Msg.parse_encrypted(wire) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  EncryptedParseWitness<wire, env>:
  encrypted_parse_step_bytes(wire, env, Validated.bytes_ok(wire), {==}, hdone)

def encrypted_parse_serialize.witness(+wire: +List<U32>, +env: Msg.EncryptedEnvelope, witness: EncryptedParseWitness<wire, env>) ->
  {Msg.serialize_encrypted(env) == wire : +List<U32>}:
  match witness:
    case EncryptedParseWitness{+version, +sender, +recipient, +key_id, +ciphertext, _, _, _, env_eq, _, _, wire_eq, _, _, _, _, _, _, _, _, _, _, _, _, _}:
      +parsed : Msg.EncryptedEnvelope = Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}
      Equal.trans(+List<U32>, Msg.serialize_encrypted(env), Msg.serialize_encrypted(parsed), wire,
        Equal.cong(Msg.EncryptedEnvelope, +List<U32>, record => Msg.serialize_encrypted(record), env, parsed, env_eq), wire_eq)

def encrypted_parse_serialize(+wire: +List<U32>, +env: Msg.EncryptedEnvelope,
  hdone: {Msg.parse_encrypted(wire) == Done{env} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}) ->
  {Msg.serialize_encrypted(env) == wire : +List<U32>}:
  encrypted_parse_serialize.witness(wire, env, encrypted_parse_sound(wire, env, hdone))

# ------------------------------------------------------------------------------
# 4. BRC-78 Encrypted Envelope Reverse Theorem (both accepted version words)
# ------------------------------------------------------------------------------

def encrypted_payload_roundtrip.fin(+version: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>, +key_id: +List<U32>, +ciphertext: +List<U32>,
  hs_vr2: {Msg.valid_encryption_recipient(sender) == True{} : Bool},
  hr_vr2: {Msg.valid_encryption_recipient(recipient) == True{} : Bool},
  hslen2: {List.length(&2, U32, sender) == 33n : Nat},
  hslen3: {List.length(&2, U32, sender) == 33n : Nat},
  hrlen2: {List.length(&2, U32, recipient) == 33n : Nat},
  hrlen3: {List.length(&2, U32, recipient) == 33n : Nat},
  hklen2: {List.length(&2, U32, key_id) == 32n : Nat},
  hklen3: {List.length(&2, U32, key_id) == 32n : Nat},
  hge146_r1: {Validated.count_at_least(146n, List.append(&2, U32, sender, List.append(&2, U32, recipient, List.append(&2, U32, key_id, ciphertext)))) == True{} : Bool},
  hge146_r2: {Validated.count_at_least(146n, List.append(&2, U32, sender, List.append(&2, U32, recipient, List.append(&2, U32, key_id, ciphertext)))) == True{} : Bool}) ->
  {Msg.parse_encrypted.payload(List.append(&2, U32, sender, List.append(&2, U32, recipient, List.append(&2, U32, key_id, ciphertext))), version)
   == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  +rest2 = List.append(&2, U32, key_id, ciphertext)
  +rest1 = List.append(&2, U32, recipient, rest2)
  +rest = List.append(&2, U32, sender, rest1)
  hge98_r = count_at_least_add_left(98n, 48n, rest, hge146_r1)
  htake_s = take_n_append_exact(33n, sender, rest1, hslen2)
  hdrop_s = drop_n_append_exact(33n, sender, rest1, hslen3)
  htake_r = take_n_append_exact(33n, recipient, rest2, hrlen2)
  hdrop_r = drop_n_append_exact(33n, recipient, rest2, hrlen3)
  htake_k = take_n_append_exact(32n, key_id, ciphertext, hklen2)
  hdrop_k = drop_n_append_exact(32n, key_id, ciphertext, hklen3)
  s_len98 = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.len_gate(b, Validated.count_at_least(146n, rest), rest, version), Validated.count_at_least(98n, rest), True{}, hge98_r)
  s_len146 = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.len_gate(True{}, b, rest, version), Validated.count_at_least(146n, rest), True{}, hge146_r2)
  s_take_s = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, s => Msg.parse_encrypted.sender_gate(Msg.valid_encryption_recipient(s), rest, s, version), Msg.take_n(33n, rest), sender, htake_s)
  s_ok_s = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.sender_gate(b, rest, sender, version), Msg.valid_encryption_recipient(sender), True{}, hs_vr2)
  s_drop_s = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, r1 => Msg.parse_encrypted.recipient_gate(Msg.valid_encryption_recipient(Msg.take_n(33n, r1)), r1, sender, Msg.take_n(33n, r1), version), Msg.drop_n(33n, rest), rest1, hdrop_s)
  s_take_r = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, rec => Msg.parse_encrypted.recipient_gate(Msg.valid_encryption_recipient(rec), rest1, sender, rec, version), Msg.take_n(33n, rest1), recipient, htake_r)
  s_ok_r = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.recipient_gate(b, rest1, sender, recipient, version), Msg.valid_encryption_recipient(recipient), True{}, hr_vr2)
  s_drop_r = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, r2 => Done{Msg.EncryptedEnvelope{version, sender, recipient, Msg.take_n(32n, r2), Msg.drop_n(32n, r2)}}, Msg.drop_n(33n, rest1), rest2, hdrop_r)
  s_take_k = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, kk => Done{Msg.EncryptedEnvelope{version, sender, recipient, kk, Msg.drop_n(32n, rest2)}}, Msg.take_n(32n, rest2), key_id, htake_k)
  s_drop_k = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, cc => Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, cc}}, Msg.drop_n(32n, rest2), ciphertext, hdrop_k)
  Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
    Msg.parse_encrypted.payload(rest, version),
    Msg.parse_encrypted.sender_gate(True{}, rest, sender, version),
    Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}},
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
      Msg.parse_encrypted.payload(rest, version),
      Msg.parse_encrypted.fields(rest, version),
      Msg.parse_encrypted.sender_gate(True{}, rest, sender, version),
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
        Msg.parse_encrypted.payload(rest, version),
        Msg.parse_encrypted.len_gate(True{}, Validated.count_at_least(146n, rest), rest, version),
        Msg.parse_encrypted.fields(rest, version),
        s_len98, s_len146),
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
        Msg.parse_encrypted.fields(rest, version),
        Msg.parse_encrypted.sender_gate(Msg.valid_encryption_recipient(sender), rest, sender, version),
        Msg.parse_encrypted.sender_gate(True{}, rest, sender, version),
        s_take_s, s_ok_s)),
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
      Msg.parse_encrypted.sender_gate(True{}, rest, sender, version),
      Msg.parse_encrypted.recipient_gate(True{}, rest1, sender, recipient, version),
      Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}},
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
        Msg.parse_encrypted.sender_gate(True{}, rest, sender, version),
        Msg.parse_encrypted.recipient_gate(Msg.valid_encryption_recipient(recipient), rest1, sender, recipient, version),
        Msg.parse_encrypted.recipient_gate(True{}, rest1, sender, recipient, version),
        Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
          Msg.parse_encrypted.sender_gate(True{}, rest, sender, version),
          Msg.parse_encrypted.recipient_gate(Msg.valid_encryption_recipient(Msg.take_n(33n, rest1)), rest1, sender, Msg.take_n(33n, rest1), version),
          Msg.parse_encrypted.recipient_gate(Msg.valid_encryption_recipient(recipient), rest1, sender, recipient, version),
          s_drop_s, s_take_r),
        s_ok_r),
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
        Msg.parse_encrypted.recipient_gate(True{}, rest1, sender, recipient, version),
        Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, Msg.drop_n(32n, rest2)}},
        Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}},
        Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
          Msg.parse_encrypted.recipient_gate(True{}, rest1, sender, recipient, version),
          Done{Msg.EncryptedEnvelope{version, sender, recipient, Msg.take_n(32n, rest2), Msg.drop_n(32n, rest2)}},
          Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, Msg.drop_n(32n, rest2)}},
          s_drop_r, s_take_k),
        s_drop_k)))

def encrypted_payload_roundtrip(+version: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>, +key_id: +List<U32>, +ciphertext: +List<U32>,
  hs_vr: {Msg.valid_encryption_recipient(sender) == True{} : Bool},
  hr_vr: {Msg.valid_encryption_recipient(recipient) == True{} : Bool},
  hk_len: {List.length(&2, U32, key_id) == 32n : Nat},
  hct_le: {Nat.is_le(48n, List.length(&2, U32, ciphertext)) == True{} : Bool}) ->
  {Msg.parse_encrypted.payload(List.append(&2, U32, sender, List.append(&2, U32, recipient, List.append(&2, U32, key_id, ciphertext))), version)
   == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  +rest2 = List.append(&2, U32, key_id, ciphertext)
  +rest1 = List.append(&2, U32, recipient, rest2)
  +rest = List.append(&2, U32, sender, rest1)
  with_bool_eq_dup({Msg.parse_encrypted.payload(rest, version) == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}, Msg.valid_encryption_recipient(sender), True{}, hs_vr, hs_vr1 => hs_vr2 =>
    with_bool_eq_dup({Msg.parse_encrypted.payload(rest, version) == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}, Msg.valid_encryption_recipient(recipient), True{}, hr_vr, hr_vr1 => hr_vr2 =>
      with_nat_eq_dup3({Msg.parse_encrypted.payload(rest, version) == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}, List.length(&2, U32, sender), 33n, valid_encryption_recipient_len_33(sender, hs_vr1), hslen1 => hslen2 => hslen3 =>
        with_nat_eq_dup3({Msg.parse_encrypted.payload(rest, version) == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}, List.length(&2, U32, recipient), 33n, valid_encryption_recipient_len_33(recipient, hr_vr1), hrlen1 => hrlen2 => hrlen3 =>
          with_nat_eq_dup3({Msg.parse_encrypted.payload(rest, version) == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}, List.length(&2, U32, key_id), 32n, hk_len, hklen1 => hklen2 => hklen3 =>
            with_bool_eq_dup({Msg.parse_encrypted.payload(rest, version) == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}, Validated.count_at_least(146n, rest), True{},
              count_at_least_append_exact(33n, 113n, sender, rest1, hslen1,
                count_at_least_append_exact(33n, 80n, recipient, rest2, hrlen1,
                  count_at_least_append_exact(32n, 48n, key_id, ciphertext, hklen1, is_le_implies_count_at_least(48n, ciphertext, hct_le)))),
              hge146_r1 => hge146_r2 =>
                encrypted_payload_roundtrip.fin(version, sender, recipient, key_id, ciphertext, hs_vr2, hr_vr2, hslen2, hslen3, hrlen2, hrlen3, hklen2, hklen3, hge146_r1, hge146_r2)))))))

def encrypted_parse_after_version(+version: +List<U32>, +rest: +List<U32>,
  hv: EncryptedVersionWitness<version>,
  hbok: {Validated.bytes_ok(rest) == True{} : Bool}) ->
  {Msg.parse_encrypted(List.append(&2, U32, version, rest)) == Msg.parse_encrypted.payload(rest, version) : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  match hv:
    case EncryptedVersionBrc{eq_brc}:
      +heq = Equal.sym(+List<U32>, version, Msg.encrypted_version_brc(), eq_brc)
      %heq : {Msg.parse_encrypted(List.append(&2, U32, _, rest)) == Msg.parse_encrypted.payload(rest, _) : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}
      +wire = List.append(&2, U32, Msg.encrypted_version_brc(), rest)
      +hwok = bytes_ok_append(Msg.encrypted_version_brc(), rest, {==}, hbok)
      +s1 = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.bytes(b, wire), Validated.bytes_ok(wire), True{}, hwok)
      +s2 = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, t => Msg.parse_encrypted.version_pick(Msg.version_ok(t, Msg.encrypted_version_brc()), Msg.version_ok(t, Msg.encrypted_version_sdk()), wire), Msg.take_n.go(0n, rest, Msg.encrypted_version_brc()), Msg.encrypted_version_brc(), take_n_zero_acc(rest, Msg.encrypted_version_brc()))
      +s3 = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, r => Msg.parse_encrypted.payload(r, Msg.encrypted_version_brc()), Msg.drop_n(0n, rest), rest, drop_n_zero(rest))
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
        Msg.parse_encrypted(wire),
        Msg.parse_encrypted.payload(Msg.drop_n(0n, rest), Msg.encrypted_version_brc()),
        Msg.parse_encrypted.payload(rest, Msg.encrypted_version_brc()),
        Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
          Msg.parse_encrypted(wire),
          Msg.parse_encrypted.bytes(True{}, wire),
          Msg.parse_encrypted.payload(Msg.drop_n(0n, rest), Msg.encrypted_version_brc()),
          s1, s2),
        s3)
    case EncryptedVersionSdk{eq_sdk}:
      +heq = Equal.sym(+List<U32>, version, Msg.encrypted_version_sdk(), eq_sdk)
      %heq : {Msg.parse_encrypted(List.append(&2, U32, _, rest)) == Msg.parse_encrypted.payload(rest, _) : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}
      +wire = List.append(&2, U32, Msg.encrypted_version_sdk(), rest)
      +hwok = bytes_ok_append(Msg.encrypted_version_sdk(), rest, {==}, hbok)
      +s1 = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.bytes(b, wire), Validated.bytes_ok(wire), True{}, hwok)
      +s2 = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, t => Msg.parse_encrypted.version_pick(Msg.version_ok(t, Msg.encrypted_version_brc()), Msg.version_ok(t, Msg.encrypted_version_sdk()), wire), Msg.take_n.go(0n, rest, Msg.encrypted_version_sdk()), Msg.encrypted_version_sdk(), take_n_zero_acc(rest, Msg.encrypted_version_sdk()))
      +s3 = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, r => Msg.parse_encrypted.payload(r, Msg.encrypted_version_sdk()), Msg.drop_n(0n, rest), rest, drop_n_zero(rest))
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
        Msg.parse_encrypted(wire),
        Msg.parse_encrypted.payload(Msg.drop_n(0n, rest), Msg.encrypted_version_sdk()),
        Msg.parse_encrypted.payload(rest, Msg.encrypted_version_sdk()),
        Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
          Msg.parse_encrypted(wire),
          Msg.parse_encrypted.bytes(True{}, wire),
          Msg.parse_encrypted.payload(Msg.drop_n(0n, rest), Msg.encrypted_version_sdk()),
          s1, s2),
        s3)

def encrypted_serialize_parse_roundtrip(+version: +List<U32>, +sender: +List<U32>, +recipient: +List<U32>, +key_id: +List<U32>, +ciphertext: +List<U32>,
  hv: EncryptedVersionWitness<version>,
  hs_ok: {Validated.bytes_ok(sender) == True{} : Bool},
  hr_ok: {Validated.bytes_ok(recipient) == True{} : Bool},
  hk_ok: {Validated.bytes_ok(key_id) == True{} : Bool},
  hc_ok: {Validated.bytes_ok(ciphertext) == True{} : Bool},
  hs_vr: {Msg.valid_encryption_recipient(sender) == True{} : Bool},
  hr_vr: {Msg.valid_encryption_recipient(recipient) == True{} : Bool},
  hk_len: {List.length(&2, U32, key_id) == 32n : Nat},
  hct_le: {Nat.is_le(48n, List.length(&2, U32, ciphertext)) == True{} : Bool}) ->
  {Msg.parse_encrypted(Msg.serialize_encrypted(Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}))
   == Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  +rest = List.append(&2, U32, sender, List.append(&2, U32, recipient, List.append(&2, U32, key_id, ciphertext)))
  +wire_r = List.append(&2, U32, version, rest)
  +wire = Msg.serialize_encrypted(Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext})
  +hwire_eq = reassoc_5(version, sender, recipient, key_id, ciphertext)
  +hbok_rest = bytes_ok_append(sender, List.append(&2, U32, recipient, List.append(&2, U32, key_id, ciphertext)), hs_ok,
    bytes_ok_append(recipient, List.append(&2, U32, key_id, ciphertext), hr_ok,
      bytes_ok_append(key_id, ciphertext, hk_ok, hc_ok)))
  Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
    Msg.parse_encrypted(wire),
    Msg.parse_encrypted(wire_r),
    Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}},
    Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, w => Msg.parse_encrypted(w), wire, wire_r, hwire_eq),
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
      Msg.parse_encrypted(wire_r),
      Msg.parse_encrypted.payload(rest, version),
      Done{Msg.EncryptedEnvelope{version, sender, recipient, key_id, ciphertext}},
      encrypted_parse_after_version(version, rest, hv, hbok_rest),
      encrypted_payload_roundtrip(version, sender, recipient, key_id, ciphertext, hs_vr, hr_vr, hk_len, hct_le)))

# ------------------------------------------------------------------------------
# 5. BRC-78 Framing Boundaries (preceding identity validation)
# ------------------------------------------------------------------------------

def encrypted_short_body_rejected(+version: +List<U32>, +body: +List<U32>,
  hv: EncryptedVersionWitness<version>,
  hbok: {Validated.bytes_ok(body) == True{} : Bool},
  hlt98: {Validated.count_at_least(98n, body) == False{} : Bool}) ->
  {Msg.parse_encrypted(List.append(&2, U32, version, body)) == Fail{Msg.ShortInput{}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
    Msg.parse_encrypted(List.append(&2, U32, version, body)),
    Msg.parse_encrypted.payload(body, version),
    Fail{Msg.ShortInput{}},
    encrypted_parse_after_version(version, body, hv, hbok),
    Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.len_gate(b, Validated.count_at_least(146n, body), body, version),
      Validated.count_at_least(98n, body), False{}, hlt98))

def encrypted_short_ciphertext_rejected(+version: +List<U32>, +body: +List<U32>,
  hv: EncryptedVersionWitness<version>,
  hbok: {Validated.bytes_ok(body) == True{} : Bool},
  hge98: {Validated.count_at_least(98n, body) == True{} : Bool},
  hlt146: {Validated.count_at_least(146n, body) == False{} : Bool}) ->
  {Msg.parse_encrypted(List.append(&2, U32, version, body)) == Fail{Msg.BadCiphertext{}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  +s1 = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.len_gate(b, Validated.count_at_least(146n, body), body, version),
    Validated.count_at_least(98n, body), True{}, hge98)
  +s2 = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.len_gate(True{}, b, body, version),
    Validated.count_at_least(146n, body), False{}, hlt146)
  Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
    Msg.parse_encrypted(List.append(&2, U32, version, body)),
    Msg.parse_encrypted.payload(body, version),
    Fail{Msg.BadCiphertext{}},
    encrypted_parse_after_version(version, body, hv, hbok),
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
      Msg.parse_encrypted.payload(body, version),
      Msg.parse_encrypted.len_gate(True{}, Validated.count_at_least(146n, body), body, version),
      Fail{Msg.BadCiphertext{}},
      s1, s2))

# ------------------------------------------------------------------------------
# 6. Universal BRC-78 Anyone-Sender Rejections (parse, decrypt, encrypt)
# ------------------------------------------------------------------------------

def parse_encrypted_anyone_sender_rejected.go(+version: +List<U32>, +tail: +List<U32>,
  hv: EncryptedVersionWitness<version>,
  htok: {Validated.bytes_ok(tail) == True{} : Bool},
  hge146a: {Validated.count_at_least(146n, List.append(&2, U32, Msg.anyone_public_key(), tail)) == True{} : Bool},
  hge146b: {Validated.count_at_least(146n, List.append(&2, U32, Msg.anyone_public_key(), tail)) == True{} : Bool}) ->
  {Msg.parse_encrypted(List.append(&2, U32, version, List.append(&2, U32, Msg.anyone_public_key(), tail))) == Fail{Msg.BadIdentityKey{}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  +rest = List.append(&2, U32, Msg.anyone_public_key(), tail)
  hbok_rest = bytes_ok_append(Msg.anyone_public_key(), tail, {==}, htok)
  hge98 = count_at_least_add_left(98n, 48n, rest, hge146a)
  htake_s = take_n_append_exact(33n, Msg.anyone_public_key(), tail, {==})
  s1 = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.len_gate(b, Validated.count_at_least(146n, rest), rest, version), Validated.count_at_least(98n, rest), True{}, hge98)
  s2 = Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, b => Msg.parse_encrypted.len_gate(True{}, b, rest, version), Validated.count_at_least(146n, rest), True{}, hge146b)
  s3 = Equal.cong(+List<U32>, Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>, s => Msg.parse_encrypted.sender_gate(Msg.valid_encryption_recipient(s), rest, s, version), Msg.take_n(33n, rest), Msg.anyone_public_key(), htake_s)
  Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
    Msg.parse_encrypted(List.append(&2, U32, version, rest)),
    Msg.parse_encrypted.payload(rest, version),
    Fail{Msg.BadIdentityKey{}},
    encrypted_parse_after_version(version, rest, hv, hbok_rest),
    Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
      Msg.parse_encrypted.payload(rest, version),
      Msg.parse_encrypted.fields(rest, version),
      Fail{Msg.BadIdentityKey{}},
      Equal.trans(Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>,
        Msg.parse_encrypted.payload(rest, version),
        Msg.parse_encrypted.len_gate(True{}, Validated.count_at_least(146n, rest), rest, version),
        Msg.parse_encrypted.fields(rest, version),
        s1, s2),
      s3))

def parse_encrypted_anyone_sender_rejected(+version: +List<U32>, +tail: +List<U32>,
  hv: EncryptedVersionWitness<version>,
  htok: {Validated.bytes_ok(tail) == True{} : Bool},
  hge113: {Validated.count_at_least(113n, tail) == True{} : Bool}) ->
  {Msg.parse_encrypted(List.append(&2, U32, version, List.append(&2, U32, Msg.anyone_public_key(), tail))) == Fail{Msg.BadIdentityKey{}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  +rest = List.append(&2, U32, Msg.anyone_public_key(), tail)
  with_bool_eq_dup(
    {Msg.parse_encrypted(List.append(&2, U32, version, rest)) == Fail{Msg.BadIdentityKey{}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>},
    Validated.count_at_least(146n, rest), True{},
    count_at_least_append_exact(33n, 113n, Msg.anyone_public_key(), tail, {==}, hge113),
    hge146a => hge146b => parse_encrypted_anyone_sender_rejected.go(version, tail, hv, htok, hge146a, hge146b))

def decrypt_encrypted_anyone_sender_rejected(+version: +List<U32>, +recipient: +List<U32>, +key_id: +List<U32>, +ciphertext: +List<U32>, +recipient_priv: +List<U32>) ->
  {Msg.decrypt_encrypted(Msg.EncryptedEnvelope{version, Msg.anyone_public_key(), recipient, key_id, ciphertext}, recipient_priv) == Fail{Msg.BadIdentityKey{}} : Result<&2, &2, Msg.MsgError, Msg.DecryptedEnvelope>}:
  +env : Msg.EncryptedEnvelope = Msg.EncryptedEnvelope{version, Msg.anyone_public_key(), recipient, key_id, ciphertext}
  +b1 = Bool.not(Msg.bytes_eq(recipient_priv, Msg.one_priv_bytes()))
  +b2 = Msg.valid_encryption_recipient(recipient)
  Equal.cong(Bool, Result<&2, &2, Msg.MsgError, Msg.DecryptedEnvelope>, ok => Msg.decrypt_encrypted.checked(ok, env, recipient_priv),
    (b1 && b2) && False{}, False{}, and_false_right(b1 && b2))

def encrypt_encrypted_anyone_sender_rejected.go(+ok_r: Bool, +plaintext: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>) ->
  {Msg.encrypt_encrypted.recipient(ok_r, plaintext, Msg.one_priv_bytes(), recipient_pub_sec, key_id, iv) == Fail{Msg.BadIdentityKey{}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  match ok_r:
    case False{}:
      {==}
    case True{}:
      {==}

def encrypt_encrypted_anyone_sender_rejected(+plaintext: +List<U32>, +recipient_pub_sec: +List<U32>, +key_id: +List<U32>, +iv: +List<U32>) ->
  {Msg.encrypt_encrypted(plaintext, Msg.one_priv_bytes(), recipient_pub_sec, key_id, iv) == Fail{Msg.BadIdentityKey{}} : Result<&2, &2, Msg.MsgError, Msg.EncryptedEnvelope>}:
  encrypt_encrypted_anyone_sender_rejected.go(Msg.valid_encryption_recipient(recipient_pub_sec), plaintext, recipient_pub_sec, key_id, iv)

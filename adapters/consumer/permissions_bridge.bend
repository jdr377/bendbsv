import Base
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/primitives/cursor.bend as Cursor
import ../../pkgs/primitives/compactsize.bend as CompactSize
import ../../pkgs/protocols/modules.bend as Modulos
import ../../pkgs/protocols/permissions.bend as Perms
import ../../pkgs/wallet/method_types.bend as Methods
import ../../pkgs/wallet/permissions.bend as WP
import ../../pkgs/wallet/permissions116.bend as WP116

# ==============================================================================
# BRC-116 / BRC-73 consumer bridge (OP_BRC116 = 75, bsv-av1e.65)
# Pure Bend exact-end wire codec + evaluator over pkgs/wallet/permissions.bend.
# ==============================================================================

def append(a: +List<U32>, b: +List<U32>) -> +List<U32>:
  List.append(&2, U32, a, b)

def str_to_utf8.go(s: String) -> +List<U32>:
  match s:
    case SNil{}: Nil{}
    case SCon{Chr{c}, rest}: Con{c, str_to_utf8.go(rest)}

def varint_u32(+v: U32) -> +List<U32>:
  CompactSize.encode(U64.U64{v, 0})

def varint_nat(+n: Nat) -> +List<U32>:
  varint_u32(U32.from_nat(n))

def framed(+bs: +List<U32>) -> +List<U32>:
  append(varint_nat(List.length(&2, U32, bs)), bs)

def framed_list.body(xs: +List<+List<U32>>) -> +List<U32>:
  match xs:
    case Nil{}: Nil{}
    case h <> t: append(framed(h), framed_list.body(t))

def framed_list(+xs: +List<+List<U32>>) -> +List<U32>:
  append(varint_nat(List.length(&2, +List<U32>, xs)), framed_list.body(xs))

def u32_le(+v: U32) -> +List<U32>:
  [U32.and(v, 255), U32.and(U32.shrn(v, 8n), 255), U32.and(U32.shrn(v, 16n), 255), U32.and(U32.shrn(v, 24n), 255)]

def u64_le(v: U64.U64) -> +List<U32>:
  match v:
    case U64.U64{lo, hi}:
      append(u32_le(lo), u32_le(hi))

def read_u32_le(a: U32, b: U32, c: U32, d: U32) -> U32:
  U32.or(a, U32.or(U32.shln(b, 8n), U32.or(U32.shln(c, 16n), U32.shln(d, 24n))))

def read_u64_le(bs: +List<U32>) -> Maybe<&2, U64.U64>:
  match bs:
    case [a, b, c, d, e, f, g, h]:
      Some{U64.U64{read_u32_le(a, b, c, d), read_u32_le(e, f, g, h)}}
    case _:
      None{}

def encode_ledger.body(xs: +List<WP.OriginatorSpend>) -> +List<U32>:
  match xs:
    case Nil{}: Nil{}
    case WP.OriginatorSpend{orig, sats} <> t:
      append(framed(orig), append(u64_le(sats), encode_ledger.body(t)))

def encode_ledger(+xs: +List<WP.OriginatorSpend>) -> +List<U32>:
  append(varint_nat(List.length(&2, WP.OriginatorSpend, xs)), encode_ledger.body(xs))

# --- Bounded exact-end cursor readers (status codes: 1 bad-arg, 17 limit, 29 invalid) ---

def rd_exact.go(r: Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>) -> Result<&2, &2, U32, Cursor.CursorExact>:
  match r:
    case Done{c}: Done{c}
    case Fail{Cursor.ResourceLimit{}}: Fail{17}
    case Fail{_}: Fail{29}

def rd_exact(limit: U32, n: U32, cur: Cursor.Cursor) -> Result<&2, &2, U32, Cursor.CursorExact>:
  rd_exact.go(Cursor.read_exact_with_limit(limit, n, cur))

def rd_u8.go(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, Cursor.CursorU32>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{[b], rest}}: Done{Cursor.CursorU32{b, rest}}
    case Done{_}: Fail{29}

def rd_u8(cur: Cursor.Cursor) -> Result<&2, &2, U32, Cursor.CursorU32>:
  rd_u8.go(rd_exact(1, 1, cur))

type CursorU64 is Data:
  CursorU64{value: U64.U64, rest: Cursor.Cursor}

def rd_u64.val(mv: Maybe<&2, U64.U64>, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorU64>:
  match mv:
    case Some{v}: Done{CursorU64{v, rest}}
    case None{}: Fail{29}

def rd_u64.go(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorU64>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{bs, rest}}: rd_u64.val(read_u64_le(bs), rest)

def rd_u64(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorU64>:
  rd_u64.go(rd_exact(8, 8, cur))

def rd_varint.range(ok: Bool, v: U32, rest: Cursor.Cursor) -> Result<&2, &2, U32, Cursor.CursorU32>:
  match ok:
    case True{}: Done{Cursor.CursorU32{v, rest}}
    case False{}: Fail{17}

def rd_varint.go(r: Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, limit: U32) -> Result<&2, &2, U32, Cursor.CursorU32>:
  match r:
    case Done{CompactSize.CompactOut{U64.U64{+lo, hi}, rest}}:
      rd_varint.range(U32.is_eq(hi, 0) && U32.is_le(lo, limit), lo, rest)
    case Fail{_}:
      Fail{29}

def rd_varint(limit: U32, cur: Cursor.Cursor) -> Result<&2, &2, U32, Cursor.CursorU32>:
  rd_varint.go(CompactSize.decode(cur), limit)

def rd_blob.go(limit: U32, r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, Cursor.CursorExact>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: rd_exact(limit, n, rest)

def rd_blob(+limit: U32, cur: Cursor.Cursor) -> Result<&2, &2, U32, Cursor.CursorExact>:
  rd_blob.go(limit, rd_varint(limit, cur))

def require_eof(cur: Cursor.Cursor) -> Result<&2, &2, U32, Unit>:
  match cur:
    case Cursor.Cursor{Nil{}}: Done{Unit{}}
    case _: Fail{4}

def rd_bool.chk(is0: Bool, is1: Bool) -> Result<&2, &2, U32, Bool>:
  match is0 is1:
    case True{} _: Done{False{}}
    case _ True{}: Done{True{}}
    case _ _: Fail{29}

type CursorBool is Data:
  CursorBool{value: Bool, rest: Cursor.Cursor}

def rd_bool.wrap(r: Result<&2, &2, U32, Bool>, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorBool>:
  match r:
    case Fail{e}: Fail{e}
    case Done{b}: Done{CursorBool{b, rest}}

def rd_bool.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorBool>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{+b, rest}}:
      rd_bool.wrap(rd_bool.chk(U32.is_eq(b, 0), U32.is_eq(b, 1)), rest)

def rd_bool(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorBool>:
  rd_bool.go(rd_u8(cur))

# --- Method index decoder (0..27) ---

def pick_m(ok: Bool, m: Methods.Method, alt: Result<&2, &2, U32, Methods.Method>) -> Result<&2, &2, U32, Methods.Method>:
  match ok:
    case True{}: Done{m}
    case False{}: alt

def decode_method.d2(+idx: U32) -> Result<&2, &2, U32, Methods.Method>:
  r = pick_m(U32.is_eq(idx, 27), Methods.GetVersion{}, Fail{29})
  r = pick_m(U32.is_eq(idx, 26), Methods.GetNetwork{}, r)
  r = pick_m(U32.is_eq(idx, 25), Methods.GetHeaderForHeight{}, r)
  r = pick_m(U32.is_eq(idx, 24), Methods.GetHeight{}, r)
  r = pick_m(U32.is_eq(idx, 23), Methods.WaitForAuthentication{}, r)
  r = pick_m(U32.is_eq(idx, 22), Methods.IsAuthenticated{}, r)
  r = pick_m(U32.is_eq(idx, 21), Methods.DiscoverByAttributes{}, r)
  r = pick_m(U32.is_eq(idx, 20), Methods.DiscoverByIdentityKey{}, r)
  r = pick_m(U32.is_eq(idx, 19), Methods.RelinquishCertificate{}, r)
  r = pick_m(U32.is_eq(idx, 18), Methods.ProveCertificate{}, r)
  r = pick_m(U32.is_eq(idx, 17), Methods.ListCertificates{}, r)
  r = pick_m(U32.is_eq(idx, 16), Methods.AcquireCertificate{}, r)
  r = pick_m(U32.is_eq(idx, 15), Methods.VerifySignature{}, r)
  pick_m(U32.is_eq(idx, 14), Methods.CreateSignature{}, r)

def decode_method(+idx: U32) -> Result<&2, &2, U32, Methods.Method>:
  r = decode_method.d2(idx)
  r = pick_m(U32.is_eq(idx, 13), Methods.VerifyHmac{}, r)
  r = pick_m(U32.is_eq(idx, 12), Methods.CreateHmac{}, r)
  r = pick_m(U32.is_eq(idx, 11), Methods.Decrypt{}, r)
  r = pick_m(U32.is_eq(idx, 10), Methods.Encrypt{}, r)
  r = pick_m(U32.is_eq(idx, 9), Methods.RevealSpecificKeyLinkage{}, r)
  r = pick_m(U32.is_eq(idx, 8), Methods.RevealCounterpartyKeyLinkage{}, r)
  r = pick_m(U32.is_eq(idx, 7), Methods.GetPublicKey{}, r)
  r = pick_m(U32.is_eq(idx, 6), Methods.RelinquishOutput{}, r)
  r = pick_m(U32.is_eq(idx, 5), Methods.ListOutputs{}, r)
  r = pick_m(U32.is_eq(idx, 4), Methods.InternalizeAction{}, r)
  r = pick_m(U32.is_eq(idx, 3), Methods.ListActions{}, r)
  r = pick_m(U32.is_eq(idx, 2), Methods.AbortAction{}, r)
  r = pick_m(U32.is_eq(idx, 1), Methods.SignAction{}, r)
  pick_m(U32.is_eq(idx, 0), Methods.CreateAction{}, r)

# --- Counterparty & Blobs decoders ---

type CursorCp is Data:
  CursorCp{value: Perms.Counterparty, rest: Cursor.Cursor}

def rd_cp.key(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorCp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{k, rest}}: Done{CursorCp{Perms.CpKey{k}, rest}}

def rd_cp.tag_b(is0: Bool, is1: Bool, is2: Bool, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorCp>:
  match is0 is1 is2:
    case True{} _ _: Done{CursorCp{Perms.CpSelf{}, rest}}
    case _ True{} _: Done{CursorCp{Perms.CpAnyone{}, rest}}
    case _ _ True{}: rd_cp.key(rd_blob(65, rest))
    case _ _ _: Fail{29}

def rd_cp.tag(+tag: U32, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorCp>:
  rd_cp.tag_b(U32.is_eq(tag, 0), U32.is_eq(tag, 1), U32.is_eq(tag, 2), rest)

def rd_cp.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorCp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{tag, rest}}: rd_cp.tag(tag, rest)

def rd_cp(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorCp>:
  rd_cp.go(rd_u8(cur))

type CursorBlobs is Data:
  CursorBlobs{items: +List<+List<U32>>, rest: Cursor.Cursor}

def rd_blobs.k(ex: Cursor.CursorExact, k: +List<U32> -> Cursor.Cursor -> Result<&2, &2, U32, CursorBlobs>) -> Result<&2, &2, U32, CursorBlobs>:
  match ex:
    case Cursor.CursorExact{bs, rest}: k(bs, rest)

def rd_blobs.n(n: Nat, cur: Cursor.Cursor, acc: +List<+List<U32>>) -> Result<&2, &2, U32, CursorBlobs>:
  match n:
    case 0n: Done{CursorBlobs{List.reverse(&2, +List<U32>, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, Cursor.CursorExact, CursorBlobs, rd_blob(512, cur), ex =>
        rd_blobs.k(ex, bs => rest => rd_blobs.n(p, rest, Con{bs, acc})))

def rd_blobs.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorBlobs>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: rd_blobs.n(U32.to_nat(n), rest, Nil{})

def rd_blobs(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorBlobs>:
  rd_blobs.go(rd_varint(256, cur))

# --- OperationScope decoder ---

type CursorOp is Data:
  CursorOp{value: WP.OperationScope, rest: Cursor.Cursor}

def rd_op.crypto_cp(+lvl: U32, +name: +List<U32>, r: Result<&2, &2, U32, CursorCp>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorCp{cp, rest}}: Done{CursorOp{WP.CryptoOp{Perms.ProtocolId{lvl, name}, cp}, rest}}

def rd_op.crypto_name(+lvl: U32, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{name, rest}}: rd_op.crypto_cp(lvl, name, rd_cp(rest))

def rd_op.crypto_lvl(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{lvl, rest}}: rd_op.crypto_name(lvl, rd_blob(512, rest))

def rd_op.basket(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{b, rest}}: Done{CursorOp{WP.BasketOp{b}, rest}}

def rd_op.cert_fs(+ct: +List<U32>, +ver: +List<U32>, r: Result<&2, &2, U32, CursorBlobs>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBlobs{fs, rest}}: Done{CursorOp{WP.CertificateOp{ct, ver, fs}, rest}}

def rd_op.cert_ver(+ct: +List<U32>, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{ver, rest}}: rd_op.cert_fs(ct, ver, rd_blobs(rest))

def rd_op.cert_ct(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{ct, rest}}: rd_op.cert_ver(ct, rd_blob(256, rest))

def rd_op.spend(r: Result<&2, &2, U32, CursorU64>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorU64{sats, rest}}: Done{CursorOp{WP.SpendOp{sats}, rest}}

def rd_op.tag_b(is0: Bool, is1: Bool, is2: Bool, is3: Bool, is4: Bool, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorOp>:
  match is0 is1 is2 is3 is4:
    case True{} _ _ _ _: rd_op.crypto_lvl(rd_u8(rest))
    case _ True{} _ _ _: rd_op.basket(rd_blob(512, rest))
    case _ _ True{} _ _: rd_op.cert_ct(rd_blob(256, rest))
    case _ _ _ True{} _: rd_op.spend(rd_u64(rest))
    case _ _ _ _ True{}: Done{CursorOp{WP.StatusOp{}, rest}}
    case _ _ _ _ _: Fail{29}

def rd_op.tag(+tag: U32, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorOp>:
  rd_op.tag_b(U32.is_eq(tag, 0), U32.is_eq(tag, 1), U32.is_eq(tag, 2), U32.is_eq(tag, 3), U32.is_eq(tag, 4), rest)

def rd_op.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorOp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{tag, rest}}: rd_op.tag(tag, rest)

def rd_op(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorOp>:
  rd_op.go(rd_u8(cur))

def parse_op_exact.eof(op: WP.OperationScope, r: Result<&2, &2, U32, Unit>) -> Result<&2, &2, U32, WP.OperationScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Unit{}}: Done{op}

def parse_op_exact.go(r: Result<&2, &2, U32, CursorOp>) -> Result<&2, &2, U32, WP.OperationScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorOp{op, rest}}: parse_op_exact.eof(op, require_eof(rest))

def parse_op_exact(bs: +List<U32>) -> Result<&2, &2, U32, WP.OperationScope>:
  parse_op_exact.go(rd_op(Cursor.Cursor{bs}))

# --- TokenScope & WalletGrant64 decoders ---

type CursorScope is Data:
  CursorScope{value: Perms.TokenScope, rest: Cursor.Cursor}

def rd_scope.proto_cp(+lvl: U32, +name: +List<U32>, r: Result<&2, &2, U32, CursorCp>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorCp{cp, rest}}: Done{CursorScope{Perms.ProtocolToken{lvl, name, cp}, rest}}

def rd_scope.proto_name(+lvl: U32, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{name, rest}}: rd_scope.proto_cp(lvl, name, rd_cp(rest))

def rd_scope.proto_lvl(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{lvl, rest}}: rd_scope.proto_name(lvl, rd_blob(512, rest))

def rd_scope.basket(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{b, rest}}: Done{CursorScope{Perms.BasketToken{b}, rest}}

def rd_scope.cert_ver(+ct: +List<U32>, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{ver, rest}}: Done{CursorScope{Perms.CertificateToken{ct, ver}, rest}}

def rd_scope.cert_ct(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{ct, rest}}: rd_scope.cert_ver(ct, rd_blob(256, rest))

def rd_scope.certf_fs(+ct: +List<U32>, +ver: +List<U32>, r: Result<&2, &2, U32, CursorBlobs>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBlobs{fs, rest}}: Done{CursorScope{Perms.CertificateFieldsToken{ct, ver, fs}, rest}}

def rd_scope.certf_ver(+ct: +List<U32>, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{ver, rest}}: rd_scope.certf_fs(ct, ver, rd_blobs(rest))

def rd_scope.certf_ct(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{ct, rest}}: rd_scope.certf_ver(ct, rd_blob(256, rest))

def rd_scope.spend(r: Result<&2, &2, U32, CursorU64>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorU64{amt, rest}}: Done{CursorScope{Perms.SpendingToken{amt}, rest}}

def rd_scope.tag_b(is0: Bool, is1: Bool, is2: Bool, is3: Bool, is4: Bool, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorScope>:
  match is0 is1 is2 is3 is4:
    case True{} _ _ _ _: rd_scope.proto_lvl(rd_u8(rest))
    case _ True{} _ _ _: rd_scope.basket(rd_blob(512, rest))
    case _ _ True{} _ _: rd_scope.cert_ct(rd_blob(256, rest))
    case _ _ _ True{} _: rd_scope.certf_ct(rd_blob(256, rest))
    case _ _ _ _ True{}: rd_scope.spend(rd_u64(rest))
    case _ _ _ _ _: Fail{29}

def rd_scope.tag(+tag: U32, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorScope>:
  rd_scope.tag_b(U32.is_eq(tag, 0), U32.is_eq(tag, 1), U32.is_eq(tag, 2), U32.is_eq(tag, 3), U32.is_eq(tag, 4), rest)

def rd_scope.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorScope>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{tag, rest}}: rd_scope.tag(tag, rest)

def rd_scope(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorScope>:
  rd_scope.go(rd_u8(cur))

type CursorGrant is Data:
  CursorGrant{value: WP116.WalletGrant64, rest: Cursor.Cursor}

def rd_grant.sc(rev: Bool, +exp: U64.U64, +orig: +List<U32>, r: Result<&2, &2, U32, CursorScope>) -> Result<&2, &2, U32, CursorGrant>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorScope{sc, rest}}: Done{CursorGrant{WP116.WalletGrant64{orig, exp, sc, rev}, rest}}

def rd_grant.orig(rev: Bool, +exp: U64.U64, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorGrant>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{orig, rest}}: rd_grant.sc(rev, exp, orig, rd_scope(rest))

def rd_grant.exp(rev: Bool, r: Result<&2, &2, U32, CursorU64>) -> Result<&2, &2, U32, CursorGrant>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorU64{exp, rest}}: rd_grant.orig(rev, exp, rd_blob(512, rest))

def rd_grant.rev(r: Result<&2, &2, U32, CursorBool>) -> Result<&2, &2, U32, CursorGrant>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBool{rev, rest}}: rd_grant.exp(rev, rd_u64(rest))

def rd_grant(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorGrant>:
  rd_grant.rev(rd_bool(cur))

type CursorGrants is Data:
  CursorGrants{items: +List<WP116.WalletGrant64>, rest: Cursor.Cursor}

def rd_grants.k(cg: CursorGrant, k: WP116.WalletGrant64 -> Cursor.Cursor -> Result<&2, &2, U32, CursorGrants>) -> Result<&2, &2, U32, CursorGrants>:
  match cg:
    case CursorGrant{g, rest}: k(g, rest)

def rd_grants.n(n: Nat, cur: Cursor.Cursor, acc: +List<WP116.WalletGrant64>) -> Result<&2, &2, U32, CursorGrants>:
  match n:
    case 0n: Done{CursorGrants{List.reverse(&2, WP116.WalletGrant64, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, CursorGrant, CursorGrants, rd_grant(cur), cg =>
        rd_grants.k(cg, g => rest => rd_grants.n(p, rest, Con{g, acc})))

def parse_grants.eof(gs: +List<WP116.WalletGrant64>, r: Result<&2, &2, U32, Unit>) -> Result<&2, &2, U32, +List<WP116.WalletGrant64>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Unit{}}: Done{gs}

def parse_grants.n(r: Result<&2, &2, U32, CursorGrants>) -> Result<&2, &2, U32, +List<WP116.WalletGrant64>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorGrants{gs, rest}}: parse_grants.eof(gs, require_eof(rest))

def parse_grants.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, +List<WP116.WalletGrant64>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: parse_grants.n(rd_grants.n(U32.to_nat(n), rest, Nil{}))

def parse_grants(bs: +List<U32>) -> Result<&2, &2, U32, +List<WP116.WalletGrant64>>:
  parse_grants.go(rd_varint(256, Cursor.Cursor{bs}))

# --- ApprovalEvent list decoder ---

type CursorEvent is Data:
  CursorEvent{value: WP.ApprovalEvent, rest: Cursor.Cursor}

def rd_event.op(app: Bool, m: Methods.Method, +orig: +List<U32>, +nonce: +List<U32>, r: Result<&2, &2, U32, CursorOp>) -> Result<&2, &2, U32, CursorEvent>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorOp{op, rest}}: Done{CursorEvent{WP.ApprovalEvent{orig, app, op, m, nonce}, rest}}

def rd_event.nonce(app: Bool, m: Methods.Method, +orig: +List<U32>, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorEvent>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{nonce, rest}}: rd_event.op(app, m, orig, nonce, rd_op(rest))

def rd_event.orig(app: Bool, m: Methods.Method, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorEvent>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{orig, rest}}: rd_event.nonce(app, m, orig, rd_blob(256, rest))

def rd_event.m(app: Bool, r: Result<&2, &2, U32, Methods.Method>, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorEvent>:
  match r:
    case Fail{e}: Fail{e}
    case Done{m}: rd_event.orig(app, m, rd_blob(512, rest))

def rd_event.midx(app: Bool, r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorEvent>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{idx, rest}}: rd_event.m(app, decode_method(idx), rest)

def rd_event.app(r: Result<&2, &2, U32, CursorBool>) -> Result<&2, &2, U32, CursorEvent>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBool{app, rest}}: rd_event.midx(app, rd_u8(rest))

def rd_event(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorEvent>:
  rd_event.app(rd_bool(cur))

type CursorEvents is Data:
  CursorEvents{items: +List<WP.ApprovalEvent>, rest: Cursor.Cursor}

def rd_events.k(ce: CursorEvent, k: WP.ApprovalEvent -> Cursor.Cursor -> Result<&2, &2, U32, CursorEvents>) -> Result<&2, &2, U32, CursorEvents>:
  match ce:
    case CursorEvent{e, rest}: k(e, rest)

def rd_events.n(n: Nat, cur: Cursor.Cursor, acc: +List<WP.ApprovalEvent>) -> Result<&2, &2, U32, CursorEvents>:
  match n:
    case 0n: Done{CursorEvents{List.reverse(&2, WP.ApprovalEvent, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, CursorEvent, CursorEvents, rd_event(cur), ce =>
        rd_events.k(ce, e => rest => rd_events.n(p, rest, Con{e, acc})))

def parse_events.eof(es: +List<WP.ApprovalEvent>, r: Result<&2, &2, U32, Unit>) -> Result<&2, &2, U32, +List<WP.ApprovalEvent>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Unit{}}: Done{es}

def parse_events.n(r: Result<&2, &2, U32, CursorEvents>) -> Result<&2, &2, U32, +List<WP.ApprovalEvent>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorEvents{es, rest}}: parse_events.eof(es, require_eof(rest))

def parse_events.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, +List<WP.ApprovalEvent>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: parse_events.n(rd_events.n(U32.to_nat(n), rest, Nil{}))

def parse_events(bs: +List<U32>) -> Result<&2, &2, U32, +List<WP.ApprovalEvent>>:
  parse_events.go(rd_varint(256, Cursor.Cursor{bs}))

# --- RegistryEntry list decoder ---

def decode_ns.b(is0: Bool, is1: Bool, is2: Bool) -> Result<&2, &2, U32, Modulos.ExtensionNamespace>:
  match is0 is1 is2:
    case True{} _ _: Done{Modulos.ProtocolScheme{}}
    case _ True{} _: Done{Modulos.BasketScheme{}}
    case _ _ True{}: Done{Modulos.LabelScheme{}}
    case _ _ _: Fail{29}

def decode_ns(+b: U32) -> Result<&2, &2, U32, Modulos.ExtensionNamespace>:
  decode_ns.b(U32.is_eq(b, 0), U32.is_eq(b, 1), U32.is_eq(b, 2))

def decode_cat.b(is0: Bool, is1: Bool, is2: Bool) -> Result<&2, &2, U32, Modulos.SchemeCategory>:
  match is0 is1 is2:
    case True{} _ _: Done{Modulos.AssetScheme{}}
    case _ True{} _: Done{Modulos.InfrastructureScheme{}}
    case _ _ True{}: Done{Modulos.ReservedScheme{}}
    case _ _ _: Fail{29}

def decode_cat(+b: U32) -> Result<&2, &2, U32, Modulos.SchemeCategory>:
  decode_cat.b(U32.is_eq(b, 0), U32.is_eq(b, 1), U32.is_eq(b, 2))

type CursorReg is Data:
  CursorReg{value: Modulos.RegistryEntry, rest: Cursor.Cursor}

def rd_reg.sid(ns: Modulos.ExtensionNamespace, cat: Modulos.SchemeCategory, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorReg>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{sid, rest}}: Done{CursorReg{Modulos.RegistryEntry{ns, sid, cat}, rest}}

def rd_reg.cat(ns: Modulos.ExtensionNamespace, r: Result<&2, &2, U32, Modulos.SchemeCategory>, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorReg>:
  match r:
    case Fail{e}: Fail{e}
    case Done{cat}: rd_reg.sid(ns, cat, rd_blob(64, rest))

def rd_reg.cat_b(ns: Modulos.ExtensionNamespace, r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorReg>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{cb, rest}}: rd_reg.cat(ns, decode_cat(cb), rest)

def rd_reg.ns(r: Result<&2, &2, U32, Modulos.ExtensionNamespace>, rest: Cursor.Cursor) -> Result<&2, &2, U32, CursorReg>:
  match r:
    case Fail{e}: Fail{e}
    case Done{ns}: rd_reg.cat_b(ns, rd_u8(rest))

def rd_reg.ns_b(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorReg>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{nb, rest}}: rd_reg.ns(decode_ns(nb), rest)

def rd_reg(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorReg>:
  rd_reg.ns_b(rd_u8(cur))

type CursorRegs is Data:
  CursorRegs{items: +List<Modulos.RegistryEntry>, rest: Cursor.Cursor}

def rd_regs.k(cr: CursorReg, k: Modulos.RegistryEntry -> Cursor.Cursor -> Result<&2, &2, U32, CursorRegs>) -> Result<&2, &2, U32, CursorRegs>:
  match cr:
    case CursorReg{entry, rest}: k(entry, rest)

def rd_regs.n(n: Nat, cur: Cursor.Cursor, acc: +List<Modulos.RegistryEntry>) -> Result<&2, &2, U32, CursorRegs>:
  match n:
    case 0n: Done{CursorRegs{List.reverse(&2, Modulos.RegistryEntry, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, CursorReg, CursorRegs, rd_reg(cur), cr =>
        rd_regs.k(cr, entry => rest => rd_regs.n(p, rest, Con{entry, acc})))

def parse_regs.eof(rs: +List<Modulos.RegistryEntry>, r: Result<&2, &2, U32, Unit>) -> Result<&2, &2, U32, +List<Modulos.RegistryEntry>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Unit{}}: Done{rs}

def parse_regs.n(r: Result<&2, &2, U32, CursorRegs>) -> Result<&2, &2, U32, +List<Modulos.RegistryEntry>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorRegs{rs, rest}}: parse_regs.eof(rs, require_eof(rest))

def parse_regs.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, +List<Modulos.RegistryEntry>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: parse_regs.n(rd_regs.n(U32.to_nat(n), rest, Nil{}))

def parse_regs(bs: +List<U32>) -> Result<&2, &2, U32, +List<Modulos.RegistryEntry>>:
  parse_regs.go(rd_varint(256, Cursor.Cursor{bs}))

# --- OriginatorSpend ledger decoder ---

type CursorSpend is Data:
  CursorSpend{value: WP.OriginatorSpend, rest: Cursor.Cursor}

def rd_spend.sats(+orig: +List<U32>, r: Result<&2, &2, U32, CursorU64>) -> Result<&2, &2, U32, CursorSpend>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorU64{sats, rest}}: Done{CursorSpend{WP.OriginatorSpend{orig, sats}, rest}}

def rd_spend.orig(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorSpend>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{orig, rest}}: rd_spend.sats(orig, rd_u64(rest))

def rd_spend(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorSpend>:
  rd_spend.orig(rd_blob(512, cur))

type CursorLedger is Data:
  CursorLedger{items: +List<WP.OriginatorSpend>, rest: Cursor.Cursor}

def rd_ledger.k(cs: CursorSpend, k: WP.OriginatorSpend -> Cursor.Cursor -> Result<&2, &2, U32, CursorLedger>) -> Result<&2, &2, U32, CursorLedger>:
  match cs:
    case CursorSpend{s, rest}: k(s, rest)

def rd_ledger.n(n: Nat, cur: Cursor.Cursor, acc: +List<WP.OriginatorSpend>) -> Result<&2, &2, U32, CursorLedger>:
  match n:
    case 0n: Done{CursorLedger{List.reverse(&2, WP.OriginatorSpend, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, CursorSpend, CursorLedger, rd_spend(cur), cs =>
        rd_ledger.k(cs, s => rest => rd_ledger.n(p, rest, Con{s, acc})))

def parse_ledger.eof(ls: +List<WP.OriginatorSpend>, r: Result<&2, &2, U32, Unit>) -> Result<&2, &2, U32, +List<WP.OriginatorSpend>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Unit{}}: Done{ls}

def parse_ledger.n(r: Result<&2, &2, U32, CursorLedger>) -> Result<&2, &2, U32, +List<WP.OriginatorSpend>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorLedger{ls, rest}}: parse_ledger.eof(ls, require_eof(rest))

def parse_ledger.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, +List<WP.OriginatorSpend>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: parse_ledger.n(rd_ledger.n(U32.to_nat(n), rest, Nil{}))

def parse_ledger(bs: +List<U32>) -> Result<&2, &2, U32, +List<WP.OriginatorSpend>>:
  parse_ledger.go(rd_varint(256, Cursor.Cursor{bs}))

# --- Whitelist & ManifestPermissions decoder (field[7]) ---

type CursorWl is Data:
  CursorWl{value: Perms.WhitelistEntry, rest: Cursor.Cursor}

def rd_wl.name(cp: Perms.Counterparty, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorWl>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{name, rest}}: Done{CursorWl{Perms.WhitelistEntry{cp, name}, rest}}

def rd_wl.cp(r: Result<&2, &2, U32, CursorCp>) -> Result<&2, &2, U32, CursorWl>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorCp{cp, rest}}: rd_wl.name(cp, rd_blob(512, rest))

def rd_wl(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorWl>:
  rd_wl.cp(rd_cp(cur))

type CursorWls is Data:
  CursorWls{items: +List<Perms.WhitelistEntry>, rest: Cursor.Cursor}

def rd_wls.k(cw: CursorWl, k: Perms.WhitelistEntry -> Cursor.Cursor -> Result<&2, &2, U32, CursorWls>) -> Result<&2, &2, U32, CursorWls>:
  match cw:
    case CursorWl{w, rest}: k(w, rest)

def rd_wls.n(n: Nat, cur: Cursor.Cursor, acc: +List<Perms.WhitelistEntry>) -> Result<&2, &2, U32, CursorWls>:
  match n:
    case 0n: Done{CursorWls{List.reverse(&2, Perms.WhitelistEntry, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, CursorWl, CursorWls, rd_wl(cur), cw =>
        rd_wls.k(cw, w => rest => rd_wls.n(p, rest, Con{w, acc})))

def rd_wls.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorWls>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: rd_wls.n(U32.to_nat(n), rest, Nil{})

def rd_wls(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorWls>:
  rd_wls.go(rd_varint(256, cur))

type CursorMProto is Data:
  CursorMProto{value: WP116.ManifestProtocol, rest: Cursor.Cursor}

def rd_mproto.cp(+lvl: U32, +name: +List<U32>, r: Result<&2, &2, U32, CursorCp>) -> Result<&2, &2, U32, CursorMProto>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorCp{cp, rest}}: Done{CursorMProto{WP116.ManifestProtocol{Perms.ProtocolId{lvl, name}, Some{cp}}, rest}}

def rd_mproto.has_cp(+lvl: U32, +name: +List<U32>, r: Result<&2, &2, U32, CursorBool>) -> Result<&2, &2, U32, CursorMProto>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBool{False{}, rest}}: Done{CursorMProto{WP116.ManifestProtocol{Perms.ProtocolId{lvl, name}, None{}}, rest}}
    case Done{CursorBool{True{}, rest}}: rd_mproto.cp(lvl, name, rd_cp(rest))

def rd_mproto.name(+lvl: U32, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorMProto>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{name, rest}}: rd_mproto.has_cp(lvl, name, rd_bool(rest))

def rd_mproto.lvl(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorMProto>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{lvl, rest}}: rd_mproto.name(lvl, rd_blob(512, rest))

def rd_mproto(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorMProto>:
  rd_mproto.lvl(rd_u8(cur))

type CursorMProtos is Data:
  CursorMProtos{items: +List<WP116.ManifestProtocol>, rest: Cursor.Cursor}

def rd_mprotos.k(cm: CursorMProto, k: WP116.ManifestProtocol -> Cursor.Cursor -> Result<&2, &2, U32, CursorMProtos>) -> Result<&2, &2, U32, CursorMProtos>:
  match cm:
    case CursorMProto{mp, rest}: k(mp, rest)

def rd_mprotos.n(n: Nat, cur: Cursor.Cursor, acc: +List<WP116.ManifestProtocol>) -> Result<&2, &2, U32, CursorMProtos>:
  match n:
    case 0n: Done{CursorMProtos{List.reverse(&2, WP116.ManifestProtocol, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, CursorMProto, CursorMProtos, rd_mproto(cur), cm =>
        rd_mprotos.k(cm, mp => rest => rd_mprotos.n(p, rest, Con{mp, acc})))

def rd_mprotos.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorMProtos>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: rd_mprotos.n(U32.to_nat(n), rest, Nil{})

def rd_mprotos(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorMProtos>:
  rd_mprotos.go(rd_varint(256, cur))

type CursorMCert is Data:
  CursorMCert{value: WP116.ManifestCert, rest: Cursor.Cursor}

def rd_mcert.fs(+ct: +List<U32>, +ver: +List<U32>, r: Result<&2, &2, U32, CursorBlobs>) -> Result<&2, &2, U32, CursorMCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBlobs{fs, rest}}: Done{CursorMCert{WP116.ManifestCert{ct, ver, fs}, rest}}

def rd_mcert.ver(+ct: +List<U32>, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorMCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{ver, rest}}: rd_mcert.fs(ct, ver, rd_blobs(rest))

def rd_mcert.ct(r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorMCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{ct, rest}}: rd_mcert.ver(ct, rd_blob(256, rest))

def rd_mcert(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorMCert>:
  rd_mcert.ct(rd_blob(256, cur))

type CursorMCerts is Data:
  CursorMCerts{items: +List<WP116.ManifestCert>, rest: Cursor.Cursor}

def rd_mcerts.k(cm: CursorMCert, k: WP116.ManifestCert -> Cursor.Cursor -> Result<&2, &2, U32, CursorMCerts>) -> Result<&2, &2, U32, CursorMCerts>:
  match cm:
    case CursorMCert{mc, rest}: k(mc, rest)

def rd_mcerts.n(n: Nat, cur: Cursor.Cursor, acc: +List<WP116.ManifestCert>) -> Result<&2, &2, U32, CursorMCerts>:
  match n:
    case 0n: Done{CursorMCerts{List.reverse(&2, WP116.ManifestCert, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, CursorMCert, CursorMCerts, rd_mcert(cur), cm =>
        rd_mcerts.k(cm, mc => rest => rd_mcerts.n(p, rest, Con{mc, acc})))

def rd_mcerts.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorMCerts>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: rd_mcerts.n(U32.to_nat(n), rest, Nil{})

def rd_mcerts(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorMCerts>:
  rd_mcerts.go(rd_varint(256, cur))

type CursorPid is Data:
  CursorPid{value: Perms.ProtocolId, rest: Cursor.Cursor}

def rd_pid.name(+lvl: U32, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, CursorPid>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{name, rest}}: Done{CursorPid{Perms.ProtocolId{lvl, name}, rest}}

def rd_pid.lvl(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorPid>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{lvl, rest}}: rd_pid.name(lvl, rd_blob(512, rest))

def rd_pid(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorPid>:
  rd_pid.lvl(rd_u8(cur))

type CursorPids is Data:
  CursorPids{items: +List<Perms.ProtocolId>, rest: Cursor.Cursor}

def rd_pids.k(cp: CursorPid, k: Perms.ProtocolId -> Cursor.Cursor -> Result<&2, &2, U32, CursorPids>) -> Result<&2, &2, U32, CursorPids>:
  match cp:
    case CursorPid{pid, rest}: k(pid, rest)

def rd_pids.n(n: Nat, cur: Cursor.Cursor, acc: +List<Perms.ProtocolId>) -> Result<&2, &2, U32, CursorPids>:
  match n:
    case 0n: Done{CursorPids{List.reverse(&2, Perms.ProtocolId, acc), cur}}
    case 1n+p:
      Result.bind(&2, &2, U32, CursorPid, CursorPids, rd_pid(cur), cp =>
        rd_pids.k(cp, pid => rest => rd_pids.n(p, rest, Con{pid, acc})))

def rd_pids.go(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, CursorPids>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{n, rest}}: rd_pids.n(U32.to_nat(n), rest, Nil{})

def rd_pids(cur: Cursor.Cursor) -> Result<&2, &2, U32, CursorPids>:
  rd_pids.go(rd_varint(256, cur))

type PolicyExtra is Data:
  PolicyExtra{whitelist: +List<Perms.WhitelistEntry>, manifest: Maybe<&2, WP116.ManifestPermissions>}

def parse_extra.eof(pe: PolicyExtra, r: Result<&2, &2, U32, Unit>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Unit{}}: Done{pe}

def parse_extra.cp_protos(+wl: +List<Perms.WhitelistEntry>, +gp: +List<WP116.ManifestProtocol>, +gb: +List<+List<U32>>, +gc: +List<WP116.ManifestCert>, +gs: Maybe<&2, U64.U64>, r: Result<&2, &2, U32, CursorPids>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorPids{cp_protos, rest}}:
      parse_extra.eof(PolicyExtra{wl, Some{WP116.ManifestPermissions{gp, gb, gc, gs, cp_protos}}}, require_eof(rest))

def parse_extra.spend_amt(+wl: +List<Perms.WhitelistEntry>, +gp: +List<WP116.ManifestProtocol>, +gb: +List<+List<U32>>, +gc: +List<WP116.ManifestCert>, r: Result<&2, &2, U32, CursorU64>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorU64{amt, rest}}:
      parse_extra.cp_protos(wl, gp, gb, gc, Some{amt}, rd_pids(rest))

def parse_extra.has_spend(+wl: +List<Perms.WhitelistEntry>, +gp: +List<WP116.ManifestProtocol>, +gb: +List<+List<U32>>, +gc: +List<WP116.ManifestCert>, r: Result<&2, &2, U32, CursorBool>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBool{False{}, rest}}:
      parse_extra.cp_protos(wl, gp, gb, gc, None{}, rd_pids(rest))
    case Done{CursorBool{True{}, rest}}:
      parse_extra.spend_amt(wl, gp, gb, gc, rd_u64(rest))

def parse_extra.certs(+wl: +List<Perms.WhitelistEntry>, +gp: +List<WP116.ManifestProtocol>, +gb: +List<+List<U32>>, r: Result<&2, &2, U32, CursorMCerts>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorMCerts{gc, rest}}:
      parse_extra.has_spend(wl, gp, gb, gc, rd_bool(rest))

def parse_extra.baskets(+wl: +List<Perms.WhitelistEntry>, +gp: +List<WP116.ManifestProtocol>, r: Result<&2, &2, U32, CursorBlobs>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBlobs{gb, rest}}:
      parse_extra.certs(wl, gp, gb, rd_mcerts(rest))

def parse_extra.protos(+wl: +List<Perms.WhitelistEntry>, r: Result<&2, &2, U32, CursorMProtos>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorMProtos{gp, rest}}:
      parse_extra.baskets(wl, gp, rd_blobs(rest))

def parse_extra.has_m(+wl: +List<Perms.WhitelistEntry>, r: Result<&2, &2, U32, CursorBool>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorBool{False{}, rest}}:
      parse_extra.eof(PolicyExtra{wl, None{}}, require_eof(rest))
    case Done{CursorBool{True{}, rest}}:
      parse_extra.protos(wl, rd_mprotos(rest))

def parse_extra.wls(r: Result<&2, &2, U32, CursorWls>) -> Result<&2, &2, U32, PolicyExtra>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorWls{wl, rest}}:
      parse_extra.has_m(wl, rd_bool(rest))

def parse_extra(bs: +List<U32>) -> Result<&2, &2, U32, PolicyExtra>:
  parse_extra.wls(rd_wls(Cursor.Cursor{bs}))

# --- Meta decoder (field[1]) ---

type RequestMeta is Data:
  RequestMeta{
    method: Methods.Method,
    privileged: Bool,
    is_admin: Bool,
    seeking_disabled: Bool,
    grouped_enabled: Bool,
    pact_enabled: Bool,
    seek_permission: Maybe<&2, Bool>,
    now64: U64.U64,
    originator: +List<U32>
  }

def decode_seek.b(is0: Bool, is1: Bool, is2: Bool) -> Result<&2, &2, U32, Maybe<&2, Bool>>:
  match is0 is1 is2:
    case True{} _ _: Done{None{}}
    case _ True{} _: Done{Some{True{}}}
    case _ _ True{}: Done{Some{False{}}}
    case _ _ _: Fail{29}

def decode_seek(+bits: U32) -> Result<&2, &2, U32, Maybe<&2, Bool>>:
  decode_seek.b(U32.is_eq(bits, 0), U32.is_eq(bits, 1), U32.is_eq(bits, 2))

def parse_meta.eof(rm: RequestMeta, r: Result<&2, &2, U32, Unit>) -> Result<&2, &2, U32, RequestMeta>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Unit{}}: Done{rm}

def parse_meta.orig(m: Methods.Method, priv: Bool, adm: Bool, sdis: Bool, grp: Bool, pact: Bool, seek: Maybe<&2, Bool>, +now64: U64.U64, r: Result<&2, &2, U32, Cursor.CursorExact>) -> Result<&2, &2, U32, RequestMeta>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorExact{orig, rest}}:
      parse_meta.eof(RequestMeta{m, priv, adm, sdis, grp, pact, seek, now64, orig}, require_eof(rest))

def parse_meta.now(m: Methods.Method, priv: Bool, adm: Bool, sdis: Bool, grp: Bool, pact: Bool, seek: Maybe<&2, Bool>, r: Result<&2, &2, U32, CursorU64>) -> Result<&2, &2, U32, RequestMeta>:
  match r:
    case Fail{e}: Fail{e}
    case Done{CursorU64{now64, rest}}:
      parse_meta.orig(m, priv, adm, sdis, grp, pact, seek, now64, rd_blob(512, rest))

def parse_meta.seek(m: Methods.Method, +flags: U32, r: Result<&2, &2, U32, Maybe<&2, Bool>>, rest: Cursor.Cursor) -> Result<&2, &2, U32, RequestMeta>:
  match r:
    case Fail{e}: Fail{e}
    case Done{seek}:
      priv = U32.is_eq(U32.and(flags, 1), 1)
      adm = U32.is_eq(U32.and(flags, 2), 2)
      sdis = U32.is_eq(U32.and(flags, 4), 4)
      grp = U32.is_eq(U32.and(flags, 8), 8)
      pact = U32.is_eq(U32.and(flags, 16), 16)
      parse_meta.now(m, priv, adm, sdis, grp, pact, seek, rd_u64(rest))

def parse_meta.flags_hi(hi_zero: Bool, m: Methods.Method, +flags: U32, rest: Cursor.Cursor) -> Result<&2, &2, U32, RequestMeta>:
  match hi_zero:
    case False{}: Fail{29}
    case True{}: parse_meta.seek(m, flags, decode_seek(U32.and(U32.shrn(flags, 5n), 3)), rest)

def parse_meta.flags(m: Methods.Method, r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, RequestMeta>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{+flags, rest}}:
      parse_meta.flags_hi(U32.is_eq(U32.and(flags, 128), 0), m, flags, rest)

def parse_meta.m(r: Result<&2, &2, U32, Methods.Method>, rest: Cursor.Cursor) -> Result<&2, &2, U32, RequestMeta>:
  match r:
    case Fail{e}: Fail{e}
    case Done{m}: parse_meta.flags(m, rd_u8(rest))

def parse_meta.midx(r: Result<&2, &2, U32, Cursor.CursorU32>) -> Result<&2, &2, U32, RequestMeta>:
  match r:
    case Fail{e}: Fail{e}
    case Done{Cursor.CursorU32{idx, rest}}: parse_meta.m(decode_method(idx), rest)

def parse_meta(bs: +List<U32>) -> Result<&2, &2, U32, RequestMeta>:
  parse_meta.midx(rd_u8(Cursor.Cursor{bs}))

# --- Outcome encoder ---

def decision_code(+d: WP.WalletDecision) -> U32:
  match d:
    case WP.PermitAuthorized{_}: 0
    case WP.PermitDenied{_}: 1
    case WP.PermitPromptRequired{_}: 2
    case WP.PermitUnknownExtension{_}: 3

def decision_reason(+d: WP.WalletDecision) -> String:
  match d:
    case WP.PermitAuthorized{r}: r
    case WP.PermitDenied{r}: r
    case WP.PermitPromptRequired{r}: r
    case WP.PermitUnknownExtension{r}: r

def route_code(+rt: WP116.PromptRoute) -> U32:
  match rt:
    case WP116.RouteNone{}: 0
    case WP116.RouteRenewal{}: 1
    case WP116.RoutePact{_}: 2
    case WP116.RoutePeerGrouped{_}: 3
    case WP116.RouteGrouped{}: 4
    case WP116.RouteIndividual{}: 5

def route_missing(+rt: WP116.PromptRoute) -> +List<+List<U32>>:
  match rt:
    case WP116.RoutePact{ms}: ms
    case WP116.RoutePeerGrouped{ms}: ms
    case _: Nil{}

def encode_outcome(o: WP116.Brc116Outcome) -> +List<U32>:
  match o:
    case WP116.Brc116Outcome{+dec, +rt, +ledger}:
      0 <> decision_code(dec) <> route_code(rt) <>
        append(framed(str_to_utf8.go(decision_reason(dec))),
          append(framed_list(route_missing(rt)), encode_ledger(ledger)))

# --- Top-level OP_BRC116 = 75 dispatcher ---

def eval_sub0.step6(rm: RequestMeta, op: WP.OperationScope, gs: +List<WP116.WalletGrant64>, es: +List<WP.ApprovalEvent>, regs: +List<Modulos.RegistryEntry>, led: +List<WP.OriginatorSpend>, re: Result<&2, &2, U32, PolicyExtra>) -> +List<U32>:
  match rm re:
    case _ Fail{e}: [e]
    case RequestMeta{m, priv, adm, sdis, grp, pact, seek, now64, orig} Done{PolicyExtra{wl, man}}:
      encode_outcome(WP116.evaluate_brc116_u64(orig, m, op, priv, seek, adm, sdis, grp, pact, gs, es, now64, regs, led, wl, man))

def eval_sub0.step5(rm: RequestMeta, op: WP.OperationScope, gs: +List<WP116.WalletGrant64>, es: +List<WP.ApprovalEvent>, regs: +List<Modulos.RegistryEntry>, rl: Result<&2, &2, U32, +List<WP.OriginatorSpend>>, extra_b: +List<U32>) -> +List<U32>:
  match rl:
    case Fail{e}: [e]
    case Done{led}: eval_sub0.step6(rm, op, gs, es, regs, led, parse_extra(extra_b))

def eval_sub0.step4(rm: RequestMeta, op: WP.OperationScope, gs: +List<WP116.WalletGrant64>, es: +List<WP.ApprovalEvent>, rr: Result<&2, &2, U32, +List<Modulos.RegistryEntry>>, led_b: +List<U32>, extra_b: +List<U32>) -> +List<U32>:
  match rr:
    case Fail{e}: [e]
    case Done{regs}: eval_sub0.step5(rm, op, gs, es, regs, parse_ledger(led_b), extra_b)

def eval_sub0.step3(rm: RequestMeta, op: WP.OperationScope, gs: +List<WP116.WalletGrant64>, re: Result<&2, &2, U32, +List<WP.ApprovalEvent>>, reg_b: +List<U32>, led_b: +List<U32>, extra_b: +List<U32>) -> +List<U32>:
  match re:
    case Fail{e}: [e]
    case Done{es}: eval_sub0.step4(rm, op, gs, es, parse_regs(reg_b), led_b, extra_b)

def eval_sub0.step2(rm: RequestMeta, op: WP.OperationScope, rg: Result<&2, &2, U32, +List<WP116.WalletGrant64>>, ev_b: +List<U32>, reg_b: +List<U32>, led_b: +List<U32>, extra_b: +List<U32>) -> +List<U32>:
  match rg:
    case Fail{e}: [e]
    case Done{gs}: eval_sub0.step3(rm, op, gs, parse_events(ev_b), reg_b, led_b, extra_b)

def eval_sub0.step1(rm: RequestMeta, rop: Result<&2, &2, U32, WP.OperationScope>, g_b: +List<U32>, ev_b: +List<U32>, reg_b: +List<U32>, led_b: +List<U32>, extra_b: +List<U32>) -> +List<U32>:
  match rop:
    case Fail{e}: [e]
    case Done{op}: eval_sub0.step2(rm, op, parse_grants(g_b), ev_b, reg_b, led_b, extra_b)

def eval_sub0(rm: Result<&2, &2, U32, RequestMeta>, op_b: +List<U32>, g_b: +List<U32>, ev_b: +List<U32>, reg_b: +List<U32>, led_b: +List<U32>, extra_b: +List<U32>) -> +List<U32>:
  match rm:
    case Fail{e}: [e]
    case Done{meta}: eval_sub0.step1(meta, parse_op_exact(op_b), g_b, ev_b, reg_b, led_b, extra_b)

def call_brc116(args: +List<+List<U32>>) -> +List<U32>:
  match args:
    case [[0], meta_b, op_b, grants_b, events_b, reg_b, ledger_b, extra_b]:
      eval_sub0(parse_meta(meta_b), op_b, grants_b, events_b, reg_b, ledger_b, extra_b)
    case _:
      [1]

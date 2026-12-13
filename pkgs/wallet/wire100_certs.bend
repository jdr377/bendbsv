import Base
import ../primitives/validated.bend as Validated
import ../primitives/cursor.bend as Cursor
import ./wire100_base.bend as W

# ==============================================================================
# BRC-100 Wallet Wire Method Codecs: Certificates, Discovery & Meta (Calls 17-28)
# Authority: ReferenceRepos/BRCs/wallet/0100.md lines 2264-2554.
# ==============================================================================

type WireCert is Data:
  WireCert{
    cert_type: +List<U32>,
    serial_number: +List<U32>,
    subject: +List<U32>,
    certifier: +List<U32>,
    revocation_outpoint: W.WireOutpoint,
    fields: +List<W.WireKv>,
    signature: +List<U32>
  }

type OutCert is Data:
  OutCert{val: WireCert, rest: Cursor.Cursor}

type WireRevealer is Data:
  RevealerCertifier{}
  RevealerPubKey{pub: +List<U32>}

type OutRevealer is Data:
  OutRevealer{val: WireRevealer, rest: Cursor.Cursor}

type WireAcqProto is Data:
  AcqDirect{
    serial_number: +List<U32>,
    revocation_outpoint: W.WireOutpoint,
    signature: +List<U32>,
    revealer: WireRevealer,
    keyring_for_subject: +List<W.WireKv>
  }
  AcqIssuance{certifier_url: +List<U32>}

type WireAcquireCertReq is Data:
  WireAcquireCertReq{
    cert_type: +List<U32>,
    certifier: +List<U32>,
    fields: +List<W.WireKv>,
    priv: W.WirePrivParams,
    proto: WireAcqProto
  }

type WireListCertsReq is Data:
  WireListCertsReq{
    certifiers: +List<+List<U32>>,
    types: +List<+List<U32>>,
    limit: Maybe<&2, U32>,
    offset: Maybe<&2, U32>,
    priv: W.WirePrivParams
  }

type WireListCertsResp is Data:
  WireListCertsResp{total: U32, certificates: +List<WireCert>}

type WireProveCertReq is Data:
  WireProveCertReq{
    cert: WireCert,
    fields_to_reveal: +List<+List<U32>>,
    verifier: +List<U32>,
    priv: W.WirePrivParams
  }

type WireRelinquishCertReq is Data:
  WireRelinquishCertReq{cert_type: +List<U32>, serial_number: +List<U32>, certifier: +List<U32>}

type WireCertifierInfo is Data:
  WireCertifierInfo{name: +List<U32>, icon_url: +List<U32>, description: +List<U32>, trust: U32}

type OutCertifierInfo is Data:
  OutCertifierInfo{val: WireCertifierInfo, rest: Cursor.Cursor}

type WireDiscoveredCert is Data:
  WireDiscoveredCert{
    cert: WireCert,
    info: WireCertifierInfo,
    public_keyring: +List<W.WireKv>,
    decrypted_fields: +List<W.WireKv>
  }

type OutDiscoveredCert is Data:
  OutDiscoveredCert{val: WireDiscoveredCert, rest: Cursor.Cursor}

type WireDiscoveryResp is Data:
  WireDiscoveryResp{total: U32, certificates: +List<WireDiscoveredCert>}

type WireDiscoverKeyReq is Data:
  WireDiscoverKeyReq{identity_key: +List<U32>, limit: Maybe<&2, U32>, offset: Maybe<&2, U32>, seek: Maybe<&2, Bool>}

type WireDiscoverAttrReq is Data:
  WireDiscoverAttrReq{attributes: +List<W.WireKv>, limit: Maybe<&2, U32>, offset: Maybe<&2, U32>, seek: Maybe<&2, Bool>}

type WireNetwork is Data:
  NetMainnet{}
  NetTestnet{}

# --- Shared helpers ---

def eof_val(A: Data, r: Result<&2, &2, W.WireError, Unit>, val: A) -> Result<&2, &2, W.WireError, A>:
  match r:
    case Fail{e}: Fail{e}
    case Done{_}: Done{val}

def rev_certs_go(+xs: +List<WireCert>, acc: +List<WireCert>) -> +List<WireCert>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_certs_go(t, h <> acc)

def rev_disc_go(+xs: +List<WireDiscoveredCert>, acc: +List<WireDiscoveredCert>) -> +List<WireDiscoveredCert>:
  match xs:
    case Nil{}: acc
    case h <> t: rev_disc_go(t, h <> acc)

# --- Certificate binary codec (BRC-100 lines 2351-2362) ---

def dec_cert_sig_prefixed(r: Result<&2, &2, W.WireError, W.OutBytes>, ct: +List<U32>, sn: +List<U32>, su: +List<U32>, cf: +List<U32>, rv: W.WireOutpoint, fs: +List<W.WireKv>) -> Result<&2, &2, W.WireError, OutCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{sig, rest}}: Done{OutCert{WireCert{ct, sn, su, cf, rv, fs, sig}, rest}}

def dec_cert_sig_tail(prefixed: Bool, rest: Cursor.Cursor, ct: +List<U32>, sn: +List<U32>, su: +List<U32>, cf: +List<U32>, rv: W.WireOutpoint, fs: +List<W.WireKv>) -> Result<&2, &2, W.WireError, OutCert>:
  match prefixed:
    case True{}: dec_cert_sig_prefixed(W.read_varint_bytes(rest), ct, sn, su, cf, rv, fs)
    case False{}:
      Done{OutCert{WireCert{ct, sn, su, cf, rv, fs, W.remaining_bytes(rest)}, Cursor.Cursor{[]}}}

def dec_cert_fields(r: Result<&2, &2, W.WireError, W.OutKvMap>, prefixed: Bool, ct: +List<U32>, sn: +List<U32>, su: +List<U32>, cf: +List<U32>, rv: W.WireOutpoint) -> Result<&2, &2, W.WireError, OutCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKvMap{fs, rest}}: dec_cert_sig_tail(prefixed, rest, ct, sn, su, cf, rv, fs)

def dec_cert_rev(r: Result<&2, &2, W.WireError, W.OutOutpoint>, prefixed: Bool, ct: +List<U32>, sn: +List<U32>, su: +List<U32>, cf: +List<U32>) -> Result<&2, &2, W.WireError, OutCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOutpoint{rv, rest}}: dec_cert_fields(W.read_kv_map(True{}, rest), prefixed, ct, sn, su, cf, rv)

def dec_cert_cf(r: Result<&2, &2, W.WireError, W.OutBytes>, prefixed: Bool, ct: +List<U32>, sn: +List<U32>, su: +List<U32>) -> Result<&2, &2, W.WireError, OutCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{cf, rest}}: dec_cert_rev(W.read_outpoint(rest), prefixed, ct, sn, su, cf)

def dec_cert_su(r: Result<&2, &2, W.WireError, W.OutBytes>, prefixed: Bool, ct: +List<U32>, sn: +List<U32>) -> Result<&2, &2, W.WireError, OutCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{su, rest}}: dec_cert_cf(W.read_pubkey33(rest), prefixed, ct, sn, su)

def dec_cert_sn(r: Result<&2, &2, W.WireError, W.OutBytes>, prefixed: Bool, ct: +List<U32>) -> Result<&2, &2, W.WireError, OutCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{sn, rest}}: dec_cert_su(W.read_pubkey33(rest), prefixed, ct, sn)

def dec_cert_ct(r: Result<&2, &2, W.WireError, W.OutBytes>, prefixed: Bool) -> Result<&2, &2, W.WireError, OutCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ct, rest}}: dec_cert_sn(W.read_fixed32(rest), prefixed, ct)

def read_cert(prefixed: Bool, c: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutCert>:
  dec_cert_ct(W.read_fixed32(c), prefixed)

def dec_cert_blob_res(r: Result<&2, &2, W.WireError, OutCert>) -> Result<&2, &2, W.WireError, WireCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutCert{cert, rest}}: eof_val(WireCert, W.require_eof(rest), cert)

def dec_cert_blob_open(r: Result<&2, &2, W.WireError, Cursor.Cursor>) -> Result<&2, &2, W.WireError, WireCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{c}: dec_cert_blob_res(read_cert(False{}, c))

def decode_cert_blob(+bs: +List<U32>) -> Result<&2, &2, W.WireError, WireCert>:
  dec_cert_blob_open(W.open_cursor(bs))

def write_raw_sig_ok(ok: Bool, sig: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case True{}: Done{sig}
    case False{}: Fail{W.WireBadByte{}}

def write_cert_sig(prefixed: Bool, +sig: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match prefixed:
    case True{}: W.write_varint_bytes(sig)
    case False{}: write_raw_sig_ok(Validated.bytes_ok(sig), sig)

def write_cert(prefixed: Bool, cert: WireCert) -> Result<&2, &2, W.WireError, +List<U32>>:
  match cert:
    case WireCert{ct, sn, su, cf, rv, fs, sig}:
      W.cat2(
        W.cat4(W.write_fixed32(ct), W.write_fixed32(sn), W.write_pubkey33(su), W.write_pubkey33(cf)),
        W.cat3(W.write_outpoint(rv), W.write_kv_map(True{}, fs), write_cert_sig(prefixed, sig)))

def write_cert_blob_res(r: Result<&2, &2, W.WireError, +List<U32>>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{bs}: W.write_varint_bytes(bs)

def write_cert_blob_prefixed(cert: WireCert) -> Result<&2, &2, W.WireError, +List<U32>>:
  write_cert_blob_res(write_cert(False{}, cert))

# --- Call 17: acquireCertificate ---

def read_rev_tail(r: Result<&2, &2, W.WireError, W.OutBytes>, b: U32) -> Result<&2, &2, W.WireError, OutRevealer>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{tail32, rest}}: Done{OutRevealer{RevealerPubKey{b <> tail32}, rest}}

def read_rev_byte(is11: Bool, is_sec: Bool, b: U32, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutRevealer>:
  match is11 is_sec:
    case True{} _: Done{OutRevealer{RevealerCertifier{}, rest}}
    case False{} True{}: read_rev_tail(W.read_fixed32(rest), b)
    case False{} False{}: Fail{W.WireBadFlag{}}

def read_revealer_res(r: Result<&2, &2, W.WireError, W.OutU8>) -> Result<&2, &2, W.WireError, OutRevealer>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+b, rest}}: read_rev_byte(U32.is_eq(b, 11), (U32.is_eq(b, 2) || U32.is_eq(b, 3)), b, rest)

def read_revealer(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutRevealer>:
  read_revealer_res(W.read_u8(c))

def write_revealer(rv: WireRevealer) -> Result<&2, &2, W.WireError, +List<U32>>:
  match rv:
    case RevealerCertifier{}: Done{[11]}
    case RevealerPubKey{pub}: W.write_pubkey33(pub)

def dec_acq_dir_kr(r: Result<&2, &2, W.WireError, W.OutKvMap>, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>, priv: W.WirePrivParams, sn: +List<U32>, rv: W.WireOutpoint, sig: +List<U32>, rev: WireRevealer) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKvMap{kr, rest}}:
      eof_val(WireAcquireCertReq, W.require_eof(rest), WireAcquireCertReq{ct, cf, fs, priv, AcqDirect{sn, rv, sig, rev, kr}})

def dec_acq_dir_rev(r: Result<&2, &2, W.WireError, OutRevealer>, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>, priv: W.WirePrivParams, sn: +List<U32>, rv: W.WireOutpoint, sig: +List<U32>) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutRevealer{rev, rest}}: dec_acq_dir_kr(W.read_kv_map(False{}, rest), ct, cf, fs, priv, sn, rv, sig, rev)

def dec_acq_dir_sig(r: Result<&2, &2, W.WireError, W.OutBytes>, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>, priv: W.WirePrivParams, sn: +List<U32>, rv: W.WireOutpoint) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{sig, rest}}: dec_acq_dir_rev(read_revealer(rest), ct, cf, fs, priv, sn, rv, sig)

def dec_acq_dir_rv(r: Result<&2, &2, W.WireError, W.OutOutpoint>, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>, priv: W.WirePrivParams, sn: +List<U32>) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOutpoint{rv, rest}}: dec_acq_dir_sig(W.read_varint_bytes(rest), ct, cf, fs, priv, sn, rv)

def dec_acq_dir_sn(r: Result<&2, &2, W.WireError, W.OutBytes>, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>, priv: W.WirePrivParams) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{sn, rest}}: dec_acq_dir_rv(W.read_outpoint(rest), ct, cf, fs, priv, sn)

def dec_acq_iss_url(r: Result<&2, &2, W.WireError, W.OutBytes>, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>, priv: W.WirePrivParams) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{url, rest}}: eof_val(WireAcquireCertReq, W.require_eof(rest), WireAcquireCertReq{ct, cf, fs, priv, AcqIssuance{url}})

def dec_acq_proto_flag(is1: Bool, is2: Bool, rest: Cursor.Cursor, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>, priv: W.WirePrivParams) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match is1 is2:
    case True{} _: dec_acq_dir_sn(W.read_fixed32(rest), ct, cf, fs, priv)
    case False{} True{}: dec_acq_iss_url(W.read_utf8(rest), ct, cf, fs, priv)
    case False{} False{}: Fail{W.WireBadFlag{}}

def dec_acq_proto(r: Result<&2, &2, W.WireError, W.OutU8>, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>, priv: W.WirePrivParams) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+p, rest}}: dec_acq_proto_flag(U32.is_eq(p, 1), U32.is_eq(p, 2), rest, ct, cf, fs, priv)

def dec_acq_priv(r: Result<&2, &2, W.WireError, W.OutPrivParams>, ct: +List<U32>, cf: +List<U32>, fs: +List<W.WireKv>) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutPrivParams{priv, rest}}: dec_acq_proto(W.read_u8(rest), ct, cf, fs, priv)

def dec_acq_fs(r: Result<&2, &2, W.WireError, W.OutKvMap>, ct: +List<U32>, cf: +List<U32>) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKvMap{fs, rest}}: dec_acq_priv(W.read_priv_params(rest), ct, cf, fs)

def dec_acq_cf(r: Result<&2, &2, W.WireError, W.OutBytes>, ct: +List<U32>) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{cf, rest}}: dec_acq_fs(W.read_kv_map(True{}, rest), ct, cf)

def dec_acq_ct(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ct, rest}}: dec_acq_cf(W.read_pubkey33(rest), ct)

def decode_acquire_cert_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireAcquireCertReq>:
  dec_acq_ct(W.read_fixed32(c))

def encode_acq_proto(p: WireAcqProto) -> Result<&2, &2, W.WireError, +List<U32>>:
  match p:
    case AcqDirect{sn, rv, sig, rev, kr}:
      W.cat2(
        W.cat4(Done{[1]}, W.write_fixed32(sn), W.write_outpoint(rv), W.write_varint_bytes(sig)),
        W.cat2(write_revealer(rev), W.write_kv_map(False{}, kr)))
    case AcqIssuance{url}:
      W.cat2(Done{[2]}, W.write_utf8(url))

def encode_acquire_cert_req(req: WireAcquireCertReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireAcquireCertReq{ct, cf, fs, priv, proto}:
      W.cat2(
        W.cat4(W.write_fixed32(ct), W.write_pubkey33(cf), W.write_kv_map(True{}, fs), W.write_priv_params(priv)),
        encode_acq_proto(proto))

def decode_acquire_cert_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireCert>:
  dec_cert_blob_res(read_cert(False{}, c))

def encode_acquire_cert_resp(cert: WireCert) -> Result<&2, &2, W.WireError, +List<U32>>:
  write_cert(False{}, cert)

# --- Call 18: listCertificates ---

def dec_lc_priv(r: Result<&2, &2, W.WireError, W.OutPrivParams>, cfs: +List<+List<U32>>, ts: +List<+List<U32>>, lim: Maybe<&2, U32>, off: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireListCertsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutPrivParams{priv, rest}}: eof_val(WireListCertsReq, W.require_eof(rest), WireListCertsReq{cfs, ts, lim, off, priv})

def dec_lc_off(r: Result<&2, &2, W.WireError, W.OutOptU32>, cfs: +List<+List<U32>>, ts: +List<+List<U32>>, lim: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireListCertsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{off, rest}}: dec_lc_priv(W.read_priv_params(rest), cfs, ts, lim, off)

def dec_lc_lim(r: Result<&2, &2, W.WireError, W.OutOptU32>, cfs: +List<+List<U32>>, ts: +List<+List<U32>>) -> Result<&2, &2, W.WireError, WireListCertsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{lim, rest}}: dec_lc_off(W.read_opt_varint_u32(rest), cfs, ts, lim)

def dec_lc_ts(r: Result<&2, &2, W.WireError, W.OutBytesList>, cfs: +List<+List<U32>>) -> Result<&2, &2, W.WireError, WireListCertsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytesList{ts, rest}}: dec_lc_lim(W.read_opt_varint_u32(rest), cfs, ts)

def dec_lc_cfs(r: Result<&2, &2, W.WireError, W.OutBytesList>) -> Result<&2, &2, W.WireError, WireListCertsReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytesList{cfs, rest}}: dec_lc_ts(W.read_fixed32_list(rest), cfs)

def decode_list_certs_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireListCertsReq>:
  dec_lc_cfs(W.read_pubkey33_list(c))

def encode_list_certs_req(req: WireListCertsReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireListCertsReq{cfs, ts, lim, off, priv}:
      W.cat2(
        W.cat4(W.write_pubkey33_list(cfs), W.write_fixed32_list(ts), Done{W.write_opt_varint_u32(lim)}, Done{W.write_opt_varint_u32(off)}),
        W.write_priv_params(priv))

type CertListSt is Data:
  CertListGo{c: Cursor.Cursor, acc: +List<WireCert>, count: U32}
  CertListDone{acc: +List<WireCert>, count: U32}
  CertListErr{e: W.WireError}

def lc_step_cert(r: Result<&2, &2, W.WireError, WireCert>, rest: Cursor.Cursor, acc: +List<WireCert>, count: U32) -> CertListSt:
  match r:
    case Fail{e}: CertListErr{e}
    case Done{cert}: CertListGo{rest, cert <> acc, (count + 1 : U32)}

def lc_step_bytes(r: Result<&2, &2, W.WireError, W.OutBytes>, acc: +List<WireCert>, count: U32) -> CertListSt:
  match r:
    case Fail{e}: CertListErr{e}
    case Done{W.OutBytes{bs, rest}}: lc_step_cert(decode_cert_blob(bs), rest, acc, count)

def lc_step_eof(c: Cursor.Cursor, acc: +List<WireCert>, count: U32) -> CertListSt:
  match c:
    case Cursor.Cursor{Nil{}}: CertListDone{acc, count}
    case Cursor.Cursor{h <> t}: lc_step_bytes(W.read_varint_bytes(Cursor.Cursor{h <> t}), acc, count)

def lc_finish_check(ok: Bool, total: U32, acc: +List<WireCert>) -> Result<&2, &2, W.WireError, WireListCertsResp>:
  match ok:
    case True{}: Done{WireListCertsResp{total, rev_certs_go(acc, [])}}
    case False{}: Fail{W.WireBadCount{}}

def lc_resp_loop(fuel: Nat, +total: U32, st: CertListSt) -> Result<&2, &2, W.WireError, WireListCertsResp>:
  match fuel st:
    case _ CertListErr{e}: Fail{e}
    case _ CertListDone{acc, count}: lc_finish_check(W.u32_le_limit(count, total), total, acc)
    case 0n CertListGo{_, _, _}: Fail{W.WireResourceLimit{}}
    case 1n+p CertListGo{c, acc, count}: lc_resp_loop(p, total, lc_step_eof(c, acc, count))

def dec_lc_resp_total(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, WireListCertsResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{total, rest}}: lc_resp_loop(U32.to_nat((W.max_wire_items() + 1 : U32)), total, CertListGo{rest, [], 0})

def decode_list_certs_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireListCertsResp>:
  dec_lc_resp_total(W.read_varint_u32(c))

def encode_cert_blobs(+xs: +List<WireCert>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: W.cat2(write_cert_blob_prefixed(h), encode_cert_blobs(t))

def encode_lc_resp_ok(ok: Bool, total: U32, xs: +List<WireCert>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case False{}: Fail{W.WireBadCount{}}
    case True{}: W.cat2(Done{W.write_varint_u32(total)}, encode_cert_blobs(xs))

def encode_list_certs_resp(resp: WireListCertsResp) -> Result<&2, &2, W.WireError, +List<U32>>:
  match resp:
    case WireListCertsResp{+total, +xs}:
      +cnt = U32.from_nat(List.length(&2, WireCert, xs))
      encode_lc_resp_ok(W.u32_le_limit(cnt, total) && W.u32_le_limit(cnt, W.max_wire_items()), total, xs)

# --- Call 19: proveCertificate ---

def dec_pc_priv(r: Result<&2, &2, W.WireError, W.OutPrivParams>, cert: WireCert, ftr: +List<+List<U32>>, ver: +List<U32>) -> Result<&2, &2, W.WireError, WireProveCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutPrivParams{priv, rest}}: eof_val(WireProveCertReq, W.require_eof(rest), WireProveCertReq{cert, ftr, ver, priv})

def dec_pc_ver(r: Result<&2, &2, W.WireError, W.OutBytes>, cert: WireCert, ftr: +List<+List<U32>>) -> Result<&2, &2, W.WireError, WireProveCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ver, rest}}: dec_pc_priv(W.read_priv_params(rest), cert, ftr, ver)

def dec_pc_ftr(r: Result<&2, &2, W.WireError, W.OutBytesList>, cert: WireCert) -> Result<&2, &2, W.WireError, WireProveCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytesList{ftr, rest}}: dec_pc_ver(W.read_pubkey33(rest), cert, ftr)

def dec_pc_cert(r: Result<&2, &2, W.WireError, OutCert>) -> Result<&2, &2, W.WireError, WireProveCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutCert{cert, rest}}: dec_pc_ftr(W.read_utf8_list(rest), cert)

def decode_prove_cert_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireProveCertReq>:
  dec_pc_cert(read_cert(True{}, c))

def encode_prove_cert_req(req: WireProveCertReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireProveCertReq{cert, ftr, ver, priv}:
      W.cat4(write_cert(True{}, cert), W.write_utf8_list(ftr), W.write_pubkey33(ver), W.write_priv_params(priv))

def dec_pc_resp_kr(r: Result<&2, &2, W.WireError, W.OutKvMap>) -> Result<&2, &2, W.WireError, +List<W.WireKv>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKvMap{kr, rest}}: eof_val(+List<W.WireKv>, W.require_eof(rest), kr)

def decode_prove_cert_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, +List<W.WireKv>>:
  dec_pc_resp_kr(W.read_kv_map(False{}, c))

def encode_prove_cert_resp(kr: +List<W.WireKv>) -> Result<&2, &2, W.WireError, +List<U32>>:
  W.write_kv_map(False{}, kr)

# --- Call 20: relinquishCertificate ---

def dec_rc_cf(r: Result<&2, &2, W.WireError, W.OutBytes>, ct: +List<U32>, sn: +List<U32>) -> Result<&2, &2, W.WireError, WireRelinquishCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{cf, rest}}: eof_val(WireRelinquishCertReq, W.require_eof(rest), WireRelinquishCertReq{ct, sn, cf})

def dec_rc_sn(r: Result<&2, &2, W.WireError, W.OutBytes>, ct: +List<U32>) -> Result<&2, &2, W.WireError, WireRelinquishCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{sn, rest}}: dec_rc_cf(W.read_pubkey33(rest), ct, sn)

def dec_rc_ct(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireRelinquishCertReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ct, rest}}: dec_rc_sn(W.read_fixed32(rest), ct)

def decode_relinquish_cert_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireRelinquishCertReq>:
  dec_rc_ct(W.read_fixed32(c))

def encode_relinquish_cert_req(req: WireRelinquishCertReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireRelinquishCertReq{ct, sn, cf}:
      W.cat3(W.write_fixed32(ct), W.write_fixed32(sn), W.write_pubkey33(cf))

# --- Calls 21 & 22: discoverByIdentityKey & discoverByAttributes ---

def dec_dk_seek(r: Result<&2, &2, W.WireError, W.OutOptBool>, ik: +List<U32>, lim: Maybe<&2, U32>, off: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireDiscoverKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: eof_val(WireDiscoverKeyReq, W.require_eof(rest), WireDiscoverKeyReq{ik, lim, off, seek})

def dec_dk_off(r: Result<&2, &2, W.WireError, W.OutOptU32>, ik: +List<U32>, lim: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireDiscoverKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{off, rest}}: dec_dk_seek(W.read_opt_bool(rest), ik, lim, off)

def dec_dk_lim(r: Result<&2, &2, W.WireError, W.OutOptU32>, ik: +List<U32>) -> Result<&2, &2, W.WireError, WireDiscoverKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{lim, rest}}: dec_dk_off(W.read_opt_varint_u32(rest), ik, lim)

def dec_dk_ik(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, WireDiscoverKeyReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{ik, rest}}: dec_dk_lim(W.read_opt_varint_u32(rest), ik)

def decode_discover_key_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireDiscoverKeyReq>:
  dec_dk_ik(W.read_pubkey33(c))

def encode_discover_key_req(req: WireDiscoverKeyReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireDiscoverKeyReq{ik, lim, off, seek}:
      W.cat4(W.write_pubkey33(ik), Done{W.write_opt_varint_u32(lim)}, Done{W.write_opt_varint_u32(off)}, Done{W.write_opt_bool(seek)})

def dec_da_seek(r: Result<&2, &2, W.WireError, W.OutOptBool>, attrs: +List<W.WireKv>, lim: Maybe<&2, U32>, off: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireDiscoverAttrReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptBool{seek, rest}}: eof_val(WireDiscoverAttrReq, W.require_eof(rest), WireDiscoverAttrReq{attrs, lim, off, seek})

def dec_da_off(r: Result<&2, &2, W.WireError, W.OutOptU32>, attrs: +List<W.WireKv>, lim: Maybe<&2, U32>) -> Result<&2, &2, W.WireError, WireDiscoverAttrReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{off, rest}}: dec_da_seek(W.read_opt_bool(rest), attrs, lim, off)

def dec_da_lim(r: Result<&2, &2, W.WireError, W.OutOptU32>, attrs: +List<W.WireKv>) -> Result<&2, &2, W.WireError, WireDiscoverAttrReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutOptU32{lim, rest}}: dec_da_off(W.read_opt_varint_u32(rest), attrs, lim)

def dec_da_attrs(r: Result<&2, &2, W.WireError, W.OutKvMap>) -> Result<&2, &2, W.WireError, WireDiscoverAttrReq>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKvMap{attrs, rest}}: dec_da_lim(W.read_opt_varint_u32(rest), attrs)

def decode_discover_attr_req(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireDiscoverAttrReq>:
  dec_da_attrs(W.read_kv_map(True{}, c))

def encode_discover_attr_req(req: WireDiscoverAttrReq) -> Result<&2, &2, W.WireError, +List<U32>>:
  match req:
    case WireDiscoverAttrReq{attrs, lim, off, seek}:
      W.cat4(W.write_kv_map(True{}, attrs), Done{W.write_opt_varint_u32(lim)}, Done{W.write_opt_varint_u32(off)}, Done{W.write_opt_bool(seek)})

# Discovery response
def dec_cinfo_trust_ok(ok: Bool, name: +List<U32>, icon: +List<U32>, desc: +List<U32>, trust: U32, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutCertifierInfo>:
  match ok:
    case True{}: Done{OutCertifierInfo{WireCertifierInfo{name, icon, desc, trust}, rest}}
    case False{}: Fail{W.WireInvalidValue{}}

def dec_cinfo_trust(r: Result<&2, &2, W.WireError, W.OutU8>, name: +List<U32>, icon: +List<U32>, desc: +List<U32>) -> Result<&2, &2, W.WireError, OutCertifierInfo>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+t, rest}}: dec_cinfo_trust_ok(W.in_range(t, 1, 10), name, icon, desc, t, rest)

def dec_cinfo_desc(r: Result<&2, &2, W.WireError, W.OutBytes>, name: +List<U32>, icon: +List<U32>) -> Result<&2, &2, W.WireError, OutCertifierInfo>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{desc, rest}}: dec_cinfo_trust(W.read_u8(rest), name, icon, desc)

def dec_cinfo_icon(r: Result<&2, &2, W.WireError, W.OutBytes>, name: +List<U32>) -> Result<&2, &2, W.WireError, OutCertifierInfo>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{icon, rest}}: dec_cinfo_desc(W.read_utf8(rest), name, icon)

def dec_cinfo_name(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, OutCertifierInfo>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{name, rest}}: dec_cinfo_icon(W.read_utf8(rest), name)

def read_certifier_info(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutCertifierInfo>:
  dec_cinfo_name(W.read_utf8(c))

def write_cinfo_trust(ok: Bool, trust: U32) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case True{}: Done{[trust]}
    case False{}: Fail{W.WireInvalidValue{}}

def write_certifier_info(ci: WireCertifierInfo) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ci:
    case WireCertifierInfo{name, icon, desc, +trust}:
      W.cat4(W.write_utf8(name), W.write_utf8(icon), W.write_utf8(desc), write_cinfo_trust(W.in_range(trust, 1, 10), trust))

def dec_dc_df(r: Result<&2, &2, W.WireError, W.OutKvMap>, cert: WireCert, info: WireCertifierInfo, pkr: +List<W.WireKv>) -> Result<&2, &2, W.WireError, OutDiscoveredCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKvMap{df, rest}}: Done{OutDiscoveredCert{WireDiscoveredCert{cert, info, pkr, df}, rest}}

def dec_dc_pkr(r: Result<&2, &2, W.WireError, W.OutKvMap>, cert: WireCert, info: WireCertifierInfo) -> Result<&2, &2, W.WireError, OutDiscoveredCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutKvMap{pkr, rest}}: dec_dc_df(W.read_kv_map(True{}, rest), cert, info, pkr)

def dec_dc_info(r: Result<&2, &2, W.WireError, OutCertifierInfo>, cert: WireCert) -> Result<&2, &2, W.WireError, OutDiscoveredCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{OutCertifierInfo{info, rest}}: dec_dc_pkr(W.read_kv_map(False{}, rest), cert, info)

def dec_dc_cert(r: Result<&2, &2, W.WireError, WireCert>, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutDiscoveredCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{cert}: dec_dc_info(read_certifier_info(rest), cert)

def dec_dc_bytes(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, OutDiscoveredCert>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{bs, rest}}: dec_dc_cert(decode_cert_blob(bs), rest)

def read_discovered_cert(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, OutDiscoveredCert>:
  dec_dc_bytes(W.read_varint_bytes(c))

type DiscListSt is Data:
  DiscGo{c: Cursor.Cursor, acc: +List<WireDiscoveredCert>, count: U32}
  DiscDone{acc: +List<WireDiscoveredCert>, count: U32}
  DiscErr{e: W.WireError}

def disc_step_res(r: Result<&2, &2, W.WireError, OutDiscoveredCert>, acc: +List<WireDiscoveredCert>, count: U32) -> DiscListSt:
  match r:
    case Fail{e}: DiscErr{e}
    case Done{OutDiscoveredCert{item, rest}}: DiscGo{rest, item <> acc, (count + 1 : U32)}

def disc_step_eof(c: Cursor.Cursor, acc: +List<WireDiscoveredCert>, count: U32) -> DiscListSt:
  match c:
    case Cursor.Cursor{Nil{}}: DiscDone{acc, count}
    case Cursor.Cursor{h <> t}: disc_step_res(read_discovered_cert(Cursor.Cursor{h <> t}), acc, count)

def disc_finish_check(ok: Bool, total: U32, acc: +List<WireDiscoveredCert>) -> Result<&2, &2, W.WireError, WireDiscoveryResp>:
  match ok:
    case True{}: Done{WireDiscoveryResp{total, rev_disc_go(acc, [])}}
    case False{}: Fail{W.WireBadCount{}}

def disc_resp_loop(fuel: Nat, +total: U32, st: DiscListSt) -> Result<&2, &2, W.WireError, WireDiscoveryResp>:
  match fuel st:
    case _ DiscErr{e}: Fail{e}
    case _ DiscDone{acc, count}: disc_finish_check(W.u32_le_limit(count, total), total, acc)
    case 0n DiscGo{_, _, _}: Fail{W.WireResourceLimit{}}
    case 1n+p DiscGo{c, acc, count}: disc_resp_loop(p, total, disc_step_eof(c, acc, count))

def dec_disc_resp_total(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, WireDiscoveryResp>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{total, rest}}: disc_resp_loop(U32.to_nat((W.max_wire_items() + 1 : U32)), total, DiscGo{rest, [], 0})

def decode_discovery_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireDiscoveryResp>:
  dec_disc_resp_total(W.read_varint_u32(c))

def encode_discovered_cert(dc: WireDiscoveredCert) -> Result<&2, &2, W.WireError, +List<U32>>:
  match dc:
    case WireDiscoveredCert{cert, info, pkr, df}:
      W.cat4(write_cert_blob_prefixed(cert), write_certifier_info(info), W.write_kv_map(False{}, pkr), W.write_kv_map(True{}, df))

def encode_discovered_list(+xs: +List<WireDiscoveredCert>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match xs:
    case Nil{}: Done{[]}
    case h <> t: W.cat2(encode_discovered_cert(h), encode_discovered_list(t))

def encode_disc_resp_ok(ok: Bool, total: U32, xs: +List<WireDiscoveredCert>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case False{}: Fail{W.WireBadCount{}}
    case True{}: W.cat2(Done{W.write_varint_u32(total)}, encode_discovered_list(xs))

def encode_discovery_resp(resp: WireDiscoveryResp) -> Result<&2, &2, W.WireError, +List<U32>>:
  match resp:
    case WireDiscoveryResp{+total, +xs}:
      +cnt = U32.from_nat(List.length(&2, WireDiscoveredCert, xs))
      encode_disc_resp_ok(W.u32_le_limit(cnt, total) && W.u32_le_limit(cnt, W.max_wire_items()), total, xs)

# --- Calls 23-28: isAuthenticated, waitForAuthentication, getHeight, getHeaderForHeight, getNetwork, getVersion ---

def decode_empty(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, Unit>:
  W.require_eof(c)

def dec_bool_eof(r: Result<&2, &2, W.WireError, W.OutBool>) -> Result<&2, &2, W.WireError, Bool>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBool{b, rest}}: eof_val(Bool, W.require_eof(rest), b)

def decode_is_auth_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, Bool>:
  dec_bool_eof(W.read_bool(c))

def encode_is_auth_resp(b: Bool) -> Result<&2, &2, W.WireError, +List<U32>>:
  Done{W.write_bool(b)}

def dec_u32_eof(r: Result<&2, &2, W.WireError, W.OutU32>) -> Result<&2, &2, W.WireError, U32>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU32{v, rest}}: eof_val(U32, W.require_eof(rest), v)

def decode_u32_only(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, U32>:
  dec_u32_eof(W.read_varint_u32(c))

def encode_u32_only(+v: U32) -> Result<&2, &2, W.WireError, +List<U32>>:
  Done{W.write_varint_u32(v)}

def dec_hdr80_eof(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{h, rest}}: eof_val(+List<U32>, W.require_eof(rest), h)

def decode_header80_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, +List<U32>>:
  dec_hdr80_eof(W.read_fixed_bytes(80, c))

def encode_hdr80_ok(ok: Bool, bs: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case True{}: Done{bs}
    case False{}: Fail{W.WireBadLength{}}

def encode_header80_resp(+bs: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  encode_hdr80_ok(U32.is_eq(U32.from_nat(List.length(&2, U32, bs)), 80) && Validated.bytes_ok(bs), bs)

def dec_net_byte(is0: Bool, is1: Bool, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireNetwork>:
  match is0 is1:
    case True{} _: eof_val(WireNetwork, W.require_eof(rest), NetMainnet{})
    case False{} True{}: eof_val(WireNetwork, W.require_eof(rest), NetTestnet{})
    case False{} False{}: Fail{W.WireBadFlag{}}

def dec_net_res(r: Result<&2, &2, W.WireError, W.OutU8>) -> Result<&2, &2, W.WireError, WireNetwork>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutU8{+b, rest}}: dec_net_byte(U32.is_eq(b, 0), U32.is_eq(b, 1), rest)

def decode_get_network_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, WireNetwork>:
  dec_net_res(W.read_u8(c))

def encode_get_network_resp(n: WireNetwork) -> Result<&2, &2, W.WireError, +List<U32>>:
  match n:
    case NetMainnet{}: Done{[0]}
    case NetTestnet{}: Done{[1]}

def version_len_ok(+bs: +List<U32>) -> Bool:
  W.in_range(U32.from_nat(List.length(&2, U32, bs)), 7, 30)

def dec_ver_ok(ok: Bool, bs: +List<U32>, rest: Cursor.Cursor) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case False{}: Fail{W.WireBadLength{}}
    case True{}: eof_val(+List<U32>, W.require_eof(rest), bs)

def dec_ver_res(r: Result<&2, &2, W.WireError, W.OutBytes>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{W.OutBytes{+bs, rest}}: dec_ver_ok(version_len_ok(bs), bs, rest)

def decode_get_version_resp(c: Cursor.Cursor) -> Result<&2, &2, W.WireError, +List<U32>>:
  dec_ver_res(W.read_utf8(c))

def enc_ver_ok(ok: Bool, bs: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  match ok:
    case False{}: Fail{W.WireBadLength{}}
    case True{}: W.write_utf8(bs)

def encode_get_version_resp(+bs: +List<U32>) -> Result<&2, &2, W.WireError, +List<U32>>:
  enc_ver_ok(version_len_ok(bs), bs)

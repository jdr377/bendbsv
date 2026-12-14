import Base
import ../../library.bend as Library
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/transactions/outpoint.bend as Outpoint
import ../../pkgs/transactions/tx_bytes.bend as TxBytes
import ../../pkgs/transactions/ef_bytes.bend as EfBytes
import ../../pkgs/transactions/validate.bend as TxValidate
import ../../pkgs/transactions/beef_validate.bend as BeefValidate
import ../../pkgs/merkle/spv.bend as Spv
import ../../pkgs/merkle/spv_package.bend as SpvPackage
import ../../pkgs/script/interpreter.bend as Interpreter
import ../../pkgs/script/templates.bend as Templates
import ../../pkgs/crypto/brc43_contract.bend as Brc43
import ../../pkgs/wallet/coin_select_v1.bend as CoinSelectV1
import ../../pkgs/wallet/coin_random.bend as CoinRandom
import ../../pkgs/wallet/tx_builder.bend as TxBuilder
import ../../pkgs/wallet/actions100.bend as Actions
import ../../pkgs/wallet/queries100.bend as Queries100
import ../../pkgs/wallet/permissions.bend as Permissions
import ../../pkgs/protocols/common.bend as Common
import ../../pkgs/protocols/messages_real.bend as Messages
import ../../pkgs/protocols/certificates_real.bend as Certificates
import ../../pkgs/protocols/auth.bend as Auth
import ../../pkgs/protocols/auth_real.bend as AuthReal
import ../../pkgs/protocols/bsv21_validate.bend as Bsv21Validate

# ==============================================================================
# Unified End-to-End Verification Core (bsv-plan-e2e-fixtures)
#
# Compiled into BOTH:
#   1. Public JS/ESM module (`e2e_core.mjs`, run in Node 22 via run_e2e_esm.mjs)
#   2. Public Native C binary (`e2e_native`, via e2e_native.bend -> C -> Clang 18,
#      executed under both +RTS --threads 1 and +RTS --threads 4)
#
# Runs the exact same real-parameter end-to-end scenarios, single-field security
# mutations, and distinct non-success controls across both builds so downstream
# callers have byte-for-byte parity evidence across C and JS exports.
# ==============================================================================

# ==============================================================================
# 1. Shared formatting & binary decode helpers
# ==============================================================================

def nib_char.pick(+n: U32, small: Bool) -> Char:
  match small:
    case True{}:
      Chr{U32.add(48, n)}
    case False{}:
      Chr{U32.add(87, n)}

def nib_char(+n: U32) -> Char:
  nib_char.pick(n, U32.is_lt(n, 10))

def hex_of(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +b <> t:
      SCon{nib_char(U32.shrn(b, 4n)), SCon{nib_char(U32.mod(b, 16)), hex_of(t)}}

def u32_dec.go(fuel: Nat, is_zero: Bool, +v: U32, +acc: String) -> String:
  match fuel:
    case 0n:
      acc
    case 1n+p:
      match is_zero:
        case True{}:
          acc
        case False{}:
          +q = U32.div(v, 10)
          +r = U32.mod(v, 10)
          u32_dec.go(p, U32.is_eq(q, 0), q, SCon{Chr{U32.add(48, r)}, acc})

def u32_str.pick(is_zero: Bool, +v: U32) -> String:
  match is_zero:
    case True{}:
      "0"
    case False{}:
      u32_dec.go(10n, False{}, v, SNil{})

def u32_str(+v: U32) -> String:
  u32_str.pick(U32.is_eq(v, 0), v)

def u64_str(+v: U64.U64) -> String:
  match v:
    case U64.U64{lo, hi}:
      u32_str(lo) ++ "_" ++ u32_str(hi)

def bytes_to_str(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      SNil{}
    case +h <> t:
      SCon{Chr{h}, bytes_to_str(t)}

def le32(+bs: +List<U32>) -> U32:
  Bsv21Validate.le32_scan(bs, 0, 1)

def read_u64_le.go(pair: Bsv21Validate.PairBytes) -> U64.U64:
  match pair:
    case Bsv21Validate.PairBytes{lo_bs, hi_bs}:
      U64.U64{le32(lo_bs), le32(hi_bs)}

def read_u64_le(+bs: +List<U32>) -> U64.U64:
  read_u64_le.go(Bsv21Validate.take_keep(bs, 4n))

def parse_one_header.p6(pair: Bsv21Validate.PairBytes, ver: U32, +prev: +List<U32>, +mr: +List<U32>, ts: U32, bits: U32) -> Spv.BlockHeader:
  match pair:
    case Bsv21Validate.PairBytes{nonce_bs, _}:
      Spv.BlockHeader{ver, prev, mr, ts, bits, le32(nonce_bs)}

def parse_one_header.p5(pair: Bsv21Validate.PairBytes, ver: U32, +prev: +List<U32>, +mr: +List<U32>, ts: U32) -> Spv.BlockHeader:
  match pair:
    case Bsv21Validate.PairBytes{bits_bs, r}:
      parse_one_header.p6(Bsv21Validate.take_keep(r, 4n), ver, prev, mr, ts, le32(bits_bs))

def parse_one_header.p4(pair: Bsv21Validate.PairBytes, ver: U32, +prev: +List<U32>, +mr: +List<U32>) -> Spv.BlockHeader:
  match pair:
    case Bsv21Validate.PairBytes{ts_bs, r}:
      parse_one_header.p5(Bsv21Validate.take_keep(r, 4n), ver, prev, mr, le32(ts_bs))

def parse_one_header.p3(pair: Bsv21Validate.PairBytes, ver: U32, +prev: +List<U32>) -> Spv.BlockHeader:
  match pair:
    case Bsv21Validate.PairBytes{mr, r}:
      parse_one_header.p4(Bsv21Validate.take_keep(r, 4n), ver, prev, mr)

def parse_one_header.p2(pair: Bsv21Validate.PairBytes, ver: U32) -> Spv.BlockHeader:
  match pair:
    case Bsv21Validate.PairBytes{prev, r}:
      parse_one_header.p3(Bsv21Validate.take_keep(r, 32n), ver, prev)

def parse_one_header.p1(pair: Bsv21Validate.PairBytes) -> Spv.BlockHeader:
  match pair:
    case Bsv21Validate.PairBytes{ver_bs, r}:
      parse_one_header.p2(Bsv21Validate.take_keep(r, 32n), le32(ver_bs))

def parse_one_header(+bs: +List<U32>) -> Spv.BlockHeader:
  parse_one_header.p1(Bsv21Validate.take_keep(bs, 4n))

type HdrIter is Data:
  HdrIterNext{rest: +List<U32>, acc: +List<Spv.BlockHeader>}

def hdr_step(p1: Bsv21Validate.PairBytes, +acc: +List<Spv.BlockHeader>) -> HdrIter:
  match p1:
    case Bsv21Validate.PairBytes{hdr_bs, rest}:
      HdrIterNext{rest, Con{parse_one_header(hdr_bs), acc}}

def parse_headers.go(fuel: Nat, it: HdrIter) -> +List<Spv.BlockHeader>:
  match fuel:
    case 0n:
      match it:
        case HdrIterNext{_, acc}:
          List.reverse(&2, Spv.BlockHeader, acc)
    case 1n+p:
      match it:
        case HdrIterNext{bs, acc}:
          match bs:
            case Nil{}:
              List.reverse(&2, Spv.BlockHeader, acc)
            case _:
              parse_headers.go(p, hdr_step(Bsv21Validate.take_keep(bs, 80n), acc))

def parse_chain_view.base(pair: Bsv21Validate.PairBytes, +anch: Spv.AnchorOption) -> Spv.ChainView:
  match pair:
    case Bsv21Validate.PairBytes{base_bs, hdrs_bs}:
      Spv.ChainView{anch, read_u64_le(base_bs), parse_headers.go(64n, HdrIterNext{hdrs_bs, Nil{}})}

def parse_chain_view.anch_id(pair: Bsv21Validate.PairBytes, +ah: U64.U64) -> Spv.ChainView:
  match pair:
    case Bsv21Validate.PairBytes{aid, rest}:
      parse_chain_view.base(Bsv21Validate.take_keep(rest, 8n), Spv.Anchor{Spv.TrustedAnchor{ah, aid}})

def parse_chain_view.anch_h(pair: Bsv21Validate.PairBytes) -> Spv.ChainView:
  match pair:
    case Bsv21Validate.PairBytes{ah_bs, rest}:
      parse_chain_view.anch_id(Bsv21Validate.take_keep(rest, 32n), read_u64_le(ah_bs))

def parse_chain_view.flag(has_anch: Bool, +rest: +List<U32>) -> Spv.ChainView:
  match has_anch:
    case True{}:
      parse_chain_view.anch_h(Bsv21Validate.take_keep(rest, 8n))
    case False{}:
      parse_chain_view.base(Bsv21Validate.take_keep(rest, 8n), Spv.NoAnchor{})

def parse_chain_view(+bs: +List<U32>) -> Spv.ChainView:
  match bs:
    case Nil{}:
      Spv.ChainView{Spv.NoAnchor{}, U64.U64{0, 0}, Nil{}}
    case +flag <> rest:
      parse_chain_view.flag(U32.is_eq(flag, 1), rest)

def default_spv_policy(budget: Nat, min_fee: U64.U64) -> SpvPackage.PackagePolicy:
  SpvPackage.PackagePolicy{
    Interpreter.Policy{False{}, True{}, True{}, True{}},
    budget,
    SpvPackage.UnspecifiedFinality{},
    min_fee,
    True{},
    False{}
  }

def spv_err_str(e: SpvPackage.PackageError) -> String:
  match e:
    case SpvPackage.WireFailure{_}:
      "WireFailure"
    case SpvPackage.AtomicFailure{_}:
      "AtomicFailure"
    case SpvPackage.GraphFailure{ge}:
      match ge:
        case BeefValidate.MissingDependency{}:
          "Graph:MissingDependency"
        case BeefValidate.Spv{_}:
          "Graph:Spv"
        case BeefValidate.ConflictingOutpoint{}:
          "Graph:ConflictingOutpoint"
        case _:
          "Graph:Other"
    case SpvPackage.UntrustedAnchor{}:
      "UntrustedAnchor"
    case SpvPackage.MissingRecords{}:
      "MissingRecords"
    case SpvPackage.MissingParentOutput{}:
      "MissingParentOutput"
    case SpvPackage.ValueFailure{_}:
      "ValueFailure"
    case SpvPackage.FeeOverflow{}:
      "FeeOverflow"
    case SpvPackage.InsufficientInputValue{}:
      "InsufficientInputValue"
    case SpvPackage.FeeBelowPolicy{}:
      "FeeBelowPolicy"
    case SpvPackage.MissingFinalityContext{}:
      "MissingFinalityContext"
    case SpvPackage.NonFinal{}:
      "NonFinal"
    case SpvPackage.ScriptMalformed{_, _}:
      "ScriptMalformed"
    case SpvPackage.ScriptInvalid{_, fail}:
      match fail:
        case Interpreter.Signature{_}:
          "ScriptInvalid:Signature"
        case Interpreter.FalseFinalTop{}:
          "ScriptInvalid:FalseFinalTop"
        case _:
          "ScriptInvalid:Other"
    case SpvPackage.ScriptUnsupported{_, what}:
      match what:
        case Interpreter.MissingContext{}:
          "ScriptUnsupported:MissingContext"
        case Interpreter.Opcode{op}:
          "ScriptUnsupported:Opcode:" ++ u32_str(op)
    case SpvPackage.ScriptBudgetExceeded{_}:
      "ScriptBudgetExceeded"
    case SpvPackage.SubjectFeeNotPositive{}:
      "SubjectFeeNotPositive"
    case SpvPackage.MinedSubjectMissingSpendEvidence{}:
      "MinedSubjectMissingSpendEvidence"
    case SpvPackage.PaymentTermsLocktimeMismatch{}:
      "PaymentTermsLocktimeMismatch"
    case SpvPackage.PaymentTermsSequenceMismatch{_}:
      "PaymentTermsSequenceMismatch"
    case SpvPackage.PaymentTermsSequenceCountMismatch{}:
      "PaymentTermsSequenceCountMismatch"
    case SpvPackage.EmptyPaymentExpectation{}:
      "EmptyPaymentExpectation"
    case SpvPackage.PaymentScriptMismatch{_}:
      "PaymentScriptMismatch"
    case SpvPackage.PaymentAmountShort{_}:
      "PaymentAmountShort"

# ==============================================================================
# 2. Scenario 1: Signed Tx -> Raw (BRC-12) -> EF (BRC-30) -> Atomic/BEEF ->
#                BUMP/PoW Header (BRC-9/67/74) -> Source-Output & Script Spend
# ==============================================================================

def s1_spv_eq(eq: Bool, +spv_txid: +List<U32>, +fee: U64.U64) -> String:
  match eq:
    case True{}:
      "OK:TX_EF_SPV:" ++ hex_of(spv_txid) ++ ":" ++ u64_str(fee)
    case False{}:
      "ERR:SpvTxidMismatch"

def s1_spv_res(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>, +raw_txid: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "ERR:Spv:" ++ spv_err_str(e)
    case Done{SpvPackage.FullSpvVerified{+spv_txid, fee}}:
      s1_spv_eq(Bsv21Validate.bytes_eq(spv_txid, raw_txid), spv_txid, fee)

def s1_spv_run(is_atomic: Bool, +pkg_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy, +raw_txid: +List<U32>) -> String:
  match is_atomic:
    case True{}:
      s1_spv_res(SpvPackage.verify_atomic_spv(pkg_bs, view, pol), raw_txid)
    case False{}:
      s1_spv_res(SpvPackage.verify_beef_spv(pkg_bs, view, pol), raw_txid)

def s1_ef_check(rt_match: Bool, +txid_match: Bool, +is_atomic: Bool, +pkg_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy, +raw_txid: +List<U32>) -> String:
  match rt_match:
    case False{}:
      "ERR:EfRoundtripMismatch"
    case True{}:
      match txid_match:
        case False{}:
          "ERR:EfTxidMismatch"
        case True{}:
          s1_spv_run(is_atomic, pkg_bs, view, pol, raw_txid)

def s1_ef_res(r: Result<&2, &2, EfBytes.EfWireError, EfBytes.ExtendedTransactionBytes>, +ef_bs: +List<U32>, +raw_txid: +List<U32>, +is_atomic: Bool, +pkg_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match r:
    case Fail{_}:
      "ERR:EfWire"
    case Done{+ef}:
      s1_ef_check(
        Bsv21Validate.bytes_eq(EfBytes.serialize(ef), ef_bs),
        Bsv21Validate.bytes_eq(EfBytes.txid(ef), raw_txid),
        is_atomic,
        pkg_bs,
        view,
        pol,
        raw_txid
      )

def s1_raw_rt(rt_ok: Bool, +raw_txid: +List<U32>, +ef_bs: +List<U32>, +is_atomic: Bool, +pkg_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match rt_ok:
    case False{}:
      "ERR:TxRoundtripMismatch"
    case True{}:
      s1_ef_res(EfBytes.deserialize_checked(ef_bs), ef_bs, raw_txid, is_atomic, pkg_bs, view, pol)

def s1_raw_res(r: Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>, +raw_bs: +List<U32>, +ef_bs: +List<U32>, +is_atomic: Bool, +pkg_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match r:
    case Fail{_}:
      "ERR:TxWire"
    case Done{+tx}:
      s1_raw_rt(Bsv21Validate.bytes_eq(TxBytes.serialize(tx), raw_bs), TxBytes.txid(tx), ef_bs, is_atomic, pkg_bs, view, pol)

def s1_pol.go(p1: Bsv21Validate.PairBytes, +mode: U32, +raw_bs: +List<U32>, +ef_bs: +List<U32>, +pkg_bs: +List<U32>, +view_bs: +List<U32>) -> String:
  match p1:
    case Bsv21Validate.PairBytes{bud_bs, fee_bs}:
      +pol = default_spv_policy(U32.to_nat(le32(bud_bs)), read_u64_le(fee_bs))
      s1_raw_res(TxBytes.deserialize_checked(raw_bs), raw_bs, ef_bs, U32.is_eq(mode, 1), pkg_bs, parse_chain_view(view_bs), pol)

def s1_pol(+raw_bs: +List<U32>, +ef_bs: +List<U32>, +pkg_bs: +List<U32>, +view_bs: +List<U32>, +pol_bs: +List<U32>) -> String:
  match pol_bs:
    case +mode <> r0:
      s1_pol.go(Bsv21Validate.take_keep(r0, 4n), mode, raw_bs, ef_bs, pkg_bs, view_bs)
    case Nil{}:
      "ERR:BadArgs"

def run_s1(+args: +List<+List<U32>>) -> String:
  match args:
    case raw_bs <> ef_bs <> pkg_bs <> view_bs <> pol_bs <> Nil{}:
      s1_pol(raw_bs, ef_bs, pkg_bs, view_bs, pol_bs)
    case _:
      "ERR:BadArgs"

# ==============================================================================
# 3. Scenario 2: BRC-42 / BRC-43 Key Derivation & ECDH Symmetry
# ==============================================================================

def s2_sym_pick(eq: Bool, +pub_a: +List<U32>) -> String:
  match eq:
    case True{}:
      "OK:BRC43_SYM:" ++ hex_of(pub_a)
    case False{}:
      "ERR:KeyMismatch"

def s2_sym_res(ra: Result<&2, &2, Common.Diagnostic, +List<U32>>, rb: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> String:
  match ra rb:
    case Fail{_} _:
      "ERR:DeriveSenderFailed"
    case _ Fail{_}:
      "ERR:DeriveReceiverFailed"
    case Done{+pa} Done{+pb}:
      s2_sym_pick(Bsv21Validate.bytes_eq(pa, pb), pa)

def s2_priv_res(r: Result<&2, &2, Common.Diagnostic, Brc43.DerivationResult>) -> String:
  match r:
    case Fail{_}:
      "ERR:DeriveFailed"
    case Done{Brc43.NotPermitted{_}}:
      "ERR:NotPermitted"
    case Done{Brc43.ChildPrivate{k}}:
      "OK:BRC43_PRIV:" ++ hex_of(k)
    case Done{Brc43.ChildPublic{k}}:
      "OK:BRC43_PUB:" ++ hex_of(k)

def s2_inv_run.pick(is_sym: Bool, +inv: Brc43.Invoice43, +sender_priv: +List<U32>, +sender_pub: +List<U32>, +recv_priv: +List<U32>, +recv_pub: +List<U32>) -> String:
  match is_sym:
    case True{}:
      s2_sym_res(
        Brc43.derive_public_key_with_target(sender_priv, inv, Brc43.Explicit{recv_pub}, False{}),
        Brc43.derive_public_key_with_target(recv_priv, inv, Brc43.Explicit{sender_pub}, True{})
      )
    case False{}:
      s2_priv_res(Brc43.derive_child(sender_priv, inv, Brc43.Explicit{recv_pub}, Brc43.Private{}))

def s2_inv_run(mode: U32, +inv: Brc43.Invoice43, +sender_priv: +List<U32>, +sender_pub: +List<U32>, +recv_priv: +List<U32>, +recv_pub: +List<U32>) -> String:
  s2_inv_run.pick(U32.is_eq(mode, 0), inv, sender_priv, sender_pub, recv_priv, recv_pub)

def s2_make_inv(lr: Result<&2, &2, Common.Diagnostic, Brc43.SecurityLevel>, pr: Result<&2, &2, Common.Diagnostic, Brc43.ProtocolName>, kr: Result<&2, &2, Common.Diagnostic, Common.KeyId>, +mode: U32, +sender_priv: +List<U32>, +sender_pub: +List<U32>, +recv_priv: +List<U32>, +recv_pub: +List<U32>) -> String:
  match lr:
    case Fail{_}:
      "ERR:BadLevel"
    case Done{lvl}:
      match pr:
        case Fail{_}:
          "ERR:BadProtocol"
        case Done{pname}:
          match kr:
            case Fail{_}:
              "ERR:BadKeyId"
            case Done{kid}:
              s2_inv_run(mode, Brc43.Invoice43{lvl, pname, kid}, sender_priv, sender_pub, recv_priv, recv_pub)

def s2_head(+mode: U32, +lvl_bs: +List<U32>, +proto_bs: +List<U32>, +kid_bs: +List<U32>, +sender_priv: +List<U32>, +sender_pub: +List<U32>, +recv_priv: +List<U32>, +recv_pub: +List<U32>) -> String:
  s2_make_inv(
    Brc43.parse_security_level(bytes_to_str(lvl_bs)),
    Brc43.make_protocol_name(bytes_to_str(proto_bs)),
    Brc43.make_key_id(bytes_to_str(kid_bs)),
    mode,
    sender_priv,
    sender_pub,
    recv_priv,
    recv_pub
  )

def run_s2.m(+mode_bs: +List<U32>, +lvl_bs: +List<U32>, +proto_bs: +List<U32>, +kid_bs: +List<U32>, +sp: +List<U32>, +spub: +List<U32>, +rp: +List<U32>, +rpub: +List<U32>) -> String:
  match mode_bs:
    case +m <> _:
      s2_head(m, lvl_bs, proto_bs, kid_bs, sp, spub, rp, rpub)
    case Nil{}:
      "ERR:BadArgs"

def run_s2(+args: +List<+List<U32>>) -> String:
  match args:
    case mode_bs <> lvl_bs <> proto_bs <> kid_bs <> sp <> spub <> rp <> rpub <> Nil{}:
      run_s2.m(mode_bs, lvl_bs, proto_bs, kid_bs, sp, spub, rp, rpub)
    case _:
      "ERR:BadArgs"

# ==============================================================================
# 4. Scenario 3: BRC-100 Action Lifecycle (internalize -> create -> conflict ->
#                abort -> re-create -> sign with real Script/SPV -> BRC-112 balance)
# ==============================================================================

def action_err_str(e: Actions.ActionError) -> String:
  match e:
    case Actions.DuplicateReference{}:
      "DuplicateReference"
    case Actions.UnknownReference{}:
      "UnknownReference"
    case Actions.ReleasedReference{}:
      "ReleasedReference"
    case Actions.OutpointAlreadyReserved{}:
      "OutpointAlreadyReserved"
    case Actions.OutpointNotSpendable{}:
      "OutpointNotSpendable"
    case Actions.DuplicateReservedInput{}:
      "DuplicateReservedInput"
    case Actions.InvalidBeef{pe}:
      "InvalidBeef:" ++ spv_err_str(pe)
    case Actions.InvalidDraftTransaction{}:
      "InvalidDraftTransaction"
    case Actions.ScriptVerificationFailed{pe}:
      "ScriptVerificationFailed:" ++ spv_err_str(pe)
    case Actions.InvalidSendWith{}:
      "InvalidSendWith"
    case Actions.InvalidTransition{}:
      "InvalidTransition"
    case Actions.InvalidRemittance{_}:
      "InvalidRemittance"
    case Actions.OutputIndexOutOfRange{}:
      "OutputIndexOutOfRange"
    case Actions.Brc29Mismatch{}:
      "Brc29Mismatch"

def status_is_unspent(st: Actions.OutputStatus) -> Bool:
  match st:
    case Actions.Unspent{}:
      True{}
    case _:
      False{}

def basket_or_default(mb: Maybe<&2, +List<U32>>) -> +List<U32>:
  match mb:
    case Some{b}:
      b
    case None{}:
      [100, 101, 102, 97, 117, 108, 116]

def tracked_to_query_rows(+outs: +List<Actions.TrackedOutput>) -> +List<Queries100.OutputRow>:
  match outs:
    case Nil{}:
      Nil{}
    case Actions.TrackedOutput{Outpoint.Outpoint{txid, vout}, sats, _, mb, tags, _, st} <> rest:
      Con{Queries100.OutputRow{txid, vout, basket_or_default(mb), tags, sats, status_is_unspent(st), U64.U64{1000, 0}}, tracked_to_query_rows(rest)}

def s3_query_res(qo: Queries100.QueryOutcome, +signed_txid: +List<U32>, +fee: U64.U64) -> String:
  match qo:
    case Queries100.BalanceOk{bal}:
      "OK:WALLET_FULL:" ++ hex_of(signed_txid) ++ ":" ++ u64_str(fee) ++ ":" ++ u64_str(bal)
    case _:
      "ERR:QueryFailed"

def s3_query_balance(+state: Actions.WalletState, +signed_txid: +List<U32>, +fee: U64.U64) -> String:
  match state:
    case Actions.WalletState{_, _, outs, _}:
      +rows = tracked_to_query_rows(outs)
      +bal_b : +List<U32> = [98, 97, 108, 97, 110, 99, 101, 32, 100, 101, 102, 97, 117, 108, 116]
      +none_tags : Maybe<&2, +List<+List<U32>>> = None{}
      +none_time : Maybe<&2, U64.U64> = None{}
      +filt : Queries100.OutputFilter = Queries100.OutFilter{Some{bal_b}, none_tags, Queries100.TagAny{}, none_time, none_time}
      +q : Queries100.ListOutputsQuery = Queries100.Query100{filt, 100, 0, Permissions.PermitAuthorized{"e2e"}}
      s3_query_res(Queries100.query_100_outputs(q, rows), signed_txid, fee)

def s3_sign_after_abort_check(r: Result<&2, &2, Actions.ActionError, Actions.SignOutcome>) -> String:
  match r:
    case Fail{e}:
      "ERR:SignAfterAbort:" ++ action_err_str(e)
    case Done{_}:
      "ERR:UnexpectedSignAfterAbort"

def s3_sign_res(r: Result<&2, &2, Actions.ActionError, Actions.SignOutcome>) -> String:
  match r:
    case Fail{e}:
      "ERR:Sign:" ++ action_err_str(e)
    case Done{Actions.SignOutcome{st2, Actions.SignResult{_, txid, _, fee, _}}}:
      s3_query_balance(st2, txid, fee)

def s3_recreate_res(r: Result<&2, &2, Actions.ActionError, Actions.CreateOutcome>, +unlock_bs: +List<U32>, +pol: SpvPackage.PackagePolicy) -> String:
  match r:
    case Fail{e}:
      "ERR:ReCreate:" ++ action_err_str(e)
    case Done{Actions.CreateOutcome{st2, _}}:
      +sp : Actions.InputSpend = Actions.InputSpend{0, unlock_bs, None{}}
      s3_sign_res(Actions.sign_action(st2, [114, 101, 102, 50], Con{sp, Nil{}}, pol, False{}, Nil{}))

def s3_abort_mode(is_m2: Bool, +st_aborted: Actions.WalletState, +draft_tx: TxBytes.TransactionBytes, +src: TxValidate.SourceOutput, +op: Outpoint.Outpoint, +unlock_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match is_m2:
    case True{}:
      +sp : Actions.InputSpend = Actions.InputSpend{0, unlock_bs, None{}}
      s3_sign_after_abort_check(Actions.sign_action(st_aborted, [114, 101, 102, 49], Con{sp, Nil{}}, pol, False{}, Nil{}))
    case False{}:
      +def_b : +List<U32> = [100, 101, 102, 97, 117, 108, 116]
      +new_out : Actions.DraftOutputSpec = Actions.DraftOutputSpec{0, Some{def_b}, Nil{}, None{}}
      +none_beef : Maybe<&2, +List<U32>> = None{}
      s3_recreate_res(
        Actions.create_action(st_aborted, [114, 101, 102, 50], draft_tx, Con{src, Nil{}}, Con{op, Nil{}}, Con{new_out, Nil{}}, none_beef, view, pol, False{}, Nil{}),
        unlock_bs,
        pol
      )

def s3_abort_res(r: Result<&2, &2, Actions.ActionError, Actions.WalletState>, +mode: U32, +draft_tx: TxBytes.TransactionBytes, +src: TxValidate.SourceOutput, +op: Outpoint.Outpoint, +unlock_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match r:
    case Fail{e}:
      "ERR:Abort:" ++ action_err_str(e)
    case Done{st_aborted}:
      s3_abort_mode(U32.is_eq(mode, 2), st_aborted, draft_tx, src, op, unlock_bs, view, pol)

def s3_conflict_mode(is_m1: Bool, +e: Actions.ActionError, +mode: U32, +st_after_c1: Actions.WalletState, +draft_tx: TxBytes.TransactionBytes, +src: TxValidate.SourceOutput, +op: Outpoint.Outpoint, +unlock_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match is_m1:
    case True{}:
      "ERR:Conflict:" ++ action_err_str(e)
    case False{}:
      s3_abort_res(Actions.abort_action(st_after_c1, [114, 101, 102, 49]), mode, draft_tx, src, op, unlock_bs, view, pol)

def s3_conflict_res(r: Result<&2, &2, Actions.ActionError, Actions.CreateOutcome>, +mode: U32, +st_after_c1: Actions.WalletState, +draft_tx: TxBytes.TransactionBytes, +src: TxValidate.SourceOutput, +op: Outpoint.Outpoint, +unlock_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match r:
    case Done{_}:
      "ERR:ConflictNotCaught"
    case Fail{e}:
      s3_conflict_mode(U32.is_eq(mode, 1), e, mode, st_after_c1, draft_tx, src, op, unlock_bs, view, pol)

def s3_create1_res(r: Result<&2, &2, Actions.ActionError, Actions.CreateOutcome>, +mode: U32, +draft_tx: TxBytes.TransactionBytes, +src: TxValidate.SourceOutput, +op: Outpoint.Outpoint, +unlock_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match r:
    case Fail{e}:
      "ERR:Create1:" ++ action_err_str(e)
    case Done{Actions.CreateOutcome{+st1, _}}:
      +none_beef : Maybe<&2, +List<U32>> = None{}
      s3_conflict_res(
        Actions.create_action(st1, [114, 101, 102, 88], draft_tx, Con{src, Nil{}}, Con{op, Nil{}}, Nil{}, none_beef, view, pol, False{}, Nil{}),
        mode,
        st1,
        draft_tx,
        src,
        op,
        unlock_bs,
        view,
        pol
      )

def s3_draft_parsed(r: Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>, +mode: U32, +st_int: Actions.WalletState, +src: TxValidate.SourceOutput, +op: Outpoint.Outpoint, +unlock_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match r:
    case Fail{_}:
      "ERR:BadDraftTx"
    case Done{+draft_tx}:
      +none_beef : Maybe<&2, +List<U32>> = None{}
      s3_create1_res(
        Actions.create_action(st_int, [114, 101, 102, 49], draft_tx, Con{src, Nil{}}, Con{op, Nil{}}, Nil{}, none_beef, view, pol, False{}, Nil{}),
        mode,
        draft_tx,
        src,
        op,
        unlock_bs,
        view,
        pol
      )

def s3_int_res(r: Result<&2, &2, Actions.ActionError, Actions.InternalizeOutcome>, +mode: U32, +draft_bs: +List<U32>, +unlock_bs: +List<U32>, +view: Spv.ChainView, +pol: SpvPackage.PackagePolicy) -> String:
  match r:
    case Fail{e}:
      "ERR:Internalize:" ++ action_err_str(e)
    case Done{Actions.InternalizeOutcome{+st_int, _, _}}:
      match st_int:
        case Actions.WalletState{_, _, outs, _}:
          match outs:
            case Actions.TrackedOutput{Outpoint.Outpoint{+src_txid, +src_vout}, sats, lock_script, _, _, _, _} <> _:
              +op : Outpoint.Outpoint = Outpoint.Outpoint{src_txid, src_vout}
              +src : TxValidate.SourceOutput = TxValidate.SourceOutput{src_txid, Con{TxBytes.TxOutBytes{U64.to_le_bytes(sats), lock_script}, Nil{}}}
              s3_draft_parsed(TxBytes.deserialize_checked(draft_bs), mode, st_int, src, op, unlock_bs, view, pol)
            case Nil{}:
              "ERR:NoInternalizedOutput"

def s3_run(mode: U32, +atomic_bs: +List<U32>, +view_bs: +List<U32>, +wallet_priv: +List<U32>, +sender_pub: +List<U32>, +draft_bs: +List<U32>, +unlock_bs: +List<U32>) -> String:
  +empty_st : Actions.WalletState = Actions.WalletState{Nil{}, Nil{}, Nil{}, Nil{}}
  +view = parse_chain_view(view_bs)
  +pol = default_spv_policy(256n, U64.U64{0, 0})
  +spec : Actions.InternalizeOutputSpec = Actions.InternalizeOutputSpec{0, Actions.WalletPayment{"e2e-pfx", "e2e-sfx", sender_pub}}
  s3_int_res(Actions.internalize_action(empty_st, atomic_bs, view, pol, wallet_priv, Con{spec, Nil{}}), mode, draft_bs, unlock_bs, view, pol)

def run_s3.m(+mode_bs: +List<U32>, +atomic_bs: +List<U32>, +view_bs: +List<U32>, +wpriv: +List<U32>, +spub: +List<U32>, +draft_bs: +List<U32>, +unlock_bs: +List<U32>) -> String:
  match mode_bs:
    case +m <> _:
      s3_run(m, atomic_bs, view_bs, wpriv, spub, draft_bs, unlock_bs)
    case Nil{}:
      "ERR:BadArgs"

def run_s3(+args: +List<+List<U32>>) -> String:
  match args:
    case mode_bs <> atomic_bs <> view_bs <> wpriv <> spub <> draft_bs <> unlock_bs <> Nil{}:
      run_s3.m(mode_bs, atomic_bs, view_bs, wpriv, spub, draft_bs, unlock_bs)
    case _:
      "ERR:BadArgs"

# ==============================================================================
# 5. Scenario 4: BRC-221 Order-Independent Grouped Private Coin Selection &
#                TxBuilder Funding
# ==============================================================================

def s4_build_err(e: TxBuilder.BuildError) -> String:
  match e:
    case TxBuilder.InvalidRecipient{}:
      "InvalidRecipient"
    case TxBuilder.InvalidSource{}:
      "InvalidSource"
    case TxBuilder.InvalidChange{}:
      "InvalidChange"
    case TxBuilder.AmountOutOfRange{}:
      "AmountOutOfRange"
    case TxBuilder.SizeLimit{}:
      "SizeLimit"
    case TxBuilder.SelectionFailed{se}:
      match se:
        case CoinRandom.InsufficientFunds{}:
          "SelectionFailed:InsufficientFunds"
        case _:
          "SelectionFailed:Other"
    case TxBuilder.FundingLimit{}:
      "FundingLimit"
    case TxBuilder.InvalidDistribution{}:
      "InvalidDistribution"
    case TxBuilder.UnfundedDistribution{}:
      "UnfundedDistribution"

def s4_funding_of(+cands: +List<CoinSelectV1.Candidate>) -> +List<TxBuilder.FundingInput>:
  match cands:
    case Nil{}:
      Nil{}
    case +c <> rest:
      Con{TxBuilder.FundingInput{c, TxBuilder.fixture_script(), 107, 4294967295}, s4_funding_of(rest)}

def s4_pair_check.gate(all_ok: Bool, +txa: +List<U32>, +inp: U64.U64, +outp: U64.U64, +fee: U64.U64, +chg: U64.U64) -> String:
  match all_ok:
    case True{}:
      "OK:COIN_SELECT:" ++ hex_of(txa) ++ ":" ++ u64_str(inp) ++ ":" ++ u64_str(outp) ++ ":" ++ u64_str(fee) ++ ":" ++ u64_str(chg)
    case False{}:
      "ERR:InvariantMismatch"

def s4_check_drafts(+da: TxBuilder.Draft, +raw_b: TxBytes.TransactionBytes, +rate: U32) -> String:
  match da:
    case TxBuilder.Draft{+raw_a, +ef_a, +inp, +outp, +fee, +ssz, +chg}:
      +txa = TxBytes.txid(raw_a)
      +txb = TxBytes.txid(raw_b)
      +da2 : TxBuilder.Draft = TxBuilder.Draft{raw_a, ef_a, inp, outp, fee, ssz, chg}
      +ok = Bsv21Validate.bytes_eq(EfBytes.txid(ef_a), txa) && TxBuilder.sufficient(Done{da2}, rate) && Bsv21Validate.bytes_eq(txa, txb)
      s4_pair_check.gate(ok, txa, inp, outp, fee, chg)

def s4_check_both(ra: Result<&2, &2, TxBuilder.BuildError, TxBuilder.Draft>, rb: Result<&2, &2, TxBuilder.BuildError, TxBuilder.Draft>, +rate: U32) -> String:
  match ra:
    case Fail{e}:
      "ERR:Build:" ++ s4_build_err(e)
    case Done{+da}:
      match rb:
        case Fail{e}:
          "ERR:BuildPerm:" ++ s4_build_err(e)
        case Done{TxBuilder.Draft{raw_b, _, _, _, _, _, _}}:
          s4_check_drafts(da, raw_b, rate)

def s4_dup_cands() -> +List<CoinSelectV1.Candidate>:
  Con{CoinRandom.brc221_cand_alpha(), Con{CoinRandom.brc221_cand_alpha(), Nil{}}}

def s4_run.pick(is_m0: Bool, +pol: TxBuilder.BuildPolicy, +recips: +List<TxBuilder.Recipient>, +rate: U32, +secret: +List<U32>) -> String:
  match is_m0:
    case True{}:
      +ra = TxBuilder.build(secret, s4_funding_of(CoinRandom.brc221_spec_six()), recips, pol)
      +rb = TxBuilder.build(secret, s4_funding_of(CoinRandom.brc221_scrambled_six()), recips, pol)
      s4_check_both(ra, rb, rate)
    case False{}:
      +ra = TxBuilder.build(secret, s4_funding_of(s4_dup_cands()), recips, pol)
      s4_check_both(ra, ra, rate)

def s4_run(mode: U32, +target: U64.U64, +rate: U32, +secret: +List<U32>) -> String:
  +pol : TxBuilder.BuildPolicy = TxBuilder.BuildPolicy{1, 0, rate, U64.U64{546, 0}, Some{TxBuilder.fixture_script()}, 8n}
  +recips : +List<TxBuilder.Recipient> = Con{TxBuilder.Recipient{target, TxBuilder.fixture_script()}, Nil{}}
  s4_run.pick(U32.is_eq(mode, 0), pol, recips, rate, secret)

def run_s4.m(+mode_bs: +List<U32>, +tgt_bs: +List<U32>, +rate_bs: +List<U32>, +secret: +List<U32>) -> String:
  match mode_bs:
    case +m <> _:
      s4_run(m, read_u64_le(tgt_bs), le32(rate_bs), secret)
    case Nil{}:
      "ERR:BadArgs"

def run_s4(+args: +List<+List<U32>>) -> String:
  match args:
    case mode_bs <> tgt_bs <> rate_bs <> secret <> Nil{}:
      run_s4.m(mode_bs, tgt_bs, rate_bs, secret)
    case _:
      "ERR:BadArgs"

# ==============================================================================
# 6. Scenario 5: BRC-77/78 Messages & BRC-52/53 Certificates
# ==============================================================================

def msg_err_str(e: Messages.MsgError) -> String:
  match e:
    case Messages.BadVersion{}:
      "BadVersion"
    case Messages.ShortInput{}:
      "ShortInput"
    case Messages.BadIdentityKey{}:
      "BadIdentityKey"
    case Messages.MissingRecipient{}:
      "MissingRecipient"
    case Messages.BadSignature{}:
      "BadSignature"
    case Messages.BadCiphertext{}:
      "BadCiphertext"
    case Messages.WrongRecipient{}:
      "WrongRecipient"
    case Messages.CryptoBackend{}:
      "CryptoBackend"
    case Messages.BadKeyId{}:
      "BadKeyId"
    case Messages.MissingDependency{}:
      "MissingDependency"

def s5_signed_ver(r: Result<&2, &2, Messages.MsgError, Messages.AuthenticatedSigned>) -> String:
  match r:
    case Fail{e}:
      "ERR:Msg:" ++ msg_err_str(e)
    case Done{_}:
      "OK:BRC77_SIGNED"

def s5_signed_parse(r: Result<&2, &2, Messages.MsgError, Messages.SignedEnvelope>, +msg: +List<U32>, +rpriv: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "ERR:Msg:" ++ msg_err_str(e)
    case Done{env}:
      s5_signed_ver(Messages.verify_signed(msg, env, rpriv))

def s5_enc_dec(r: Result<&2, &2, Messages.MsgError, Messages.DecryptedEnvelope>) -> String:
  match r:
    case Fail{e}:
      "ERR:Msg:" ++ msg_err_str(e)
    case Done{Messages.DecryptedEnvelope{_, pt}}:
      "OK:BRC78_DEC:" ++ hex_of(pt)

def s5_enc_parse(r: Result<&2, &2, Messages.MsgError, Messages.EncryptedEnvelope>, +rpriv: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "ERR:Msg:" ++ msg_err_str(e)
    case Done{env}:
      s5_enc_dec(Messages.decrypt_encrypted(env, rpriv))

def s5_cert_trust(st: Certificates.TrustStatus) -> String:
  match st:
    case Certificates.Trusted{}:
      "OK:BRC52_TRUSTED"
    case Certificates.Untrusted{}:
      "ERR:Cert:Untrusted"
    case Certificates.Revoked{}:
      "ERR:Cert:Revoked"
    case Certificates.UnknownRevocation{}:
      "MISSING_CONTEXT:Cert:UnknownRevocation"
    case Certificates.DisabledRevocationPolicyRequired{}:
      "MISSING_CONTEXT:Cert:DisabledRevocationPolicyRequired"

def s5_revocation_view(observation: +List<U32>) -> Certificates.RevocationView:
  match observation:
    case status <> vout <> txid:
      +state = Bool.pick(Certificates.RevocationOutpointState, U32.is_eq(status, 1), Certificates.OutpointSpent{}, Certificates.OutpointUnspent{})
      Certificates.RevocationView{[Certificates.RevocationObservation{txid, vout, state}], Nil{}}
    case _:
      Certificates.RevocationView{Nil{}, Nil{}}

def s5_cert_sig(sig: Certificates.SigValidity, +has_pol: Bool, +cert: Certificates.Certificate, +trusted: +List<+List<U32>>, evidence: +List<U32>) -> String:
  match sig:
    case Certificates.SigInvalid{}:
      "ERR:Cert:SigInvalid"
    case Certificates.SigValid{}:
      match has_pol:
        case False{}:
          "MISSING_CONTEXT:Cert:NoTrustPolicy"
        case True{}:
          s5_cert_trust(Certificates.trust_status(cert, Certificates.OutpointTrustPolicy{trusted, s5_revocation_view(evidence)}))

def s5_cert_parse(r: Result<&2, &2, Certificates.RevealError, Certificates.Certificate>, +has_pol: Bool, +trusted: +List<+List<U32>>, evidence: +List<U32>) -> String:
  match r:
    case Fail{_}:
      "ERR:Cert:Parse"
    case Done{+cert}:
      s5_cert_sig(Certificates.verify_certificate_signature(cert), has_pol, cert, trusted, evidence)

def s5_nonempty_list(+bs: +List<U32>) -> +List<+List<U32>>:
  match bs:
    case Nil{}:
      Nil{}
    case _:
      Con{bs, Nil{}}

def s5_flag_bool(+bs: +List<U32>) -> Bool:
  match bs:
    case +f <> _:
      U32.is_eq(f, 1)
    case Nil{}:
      False{}

def s5_dispatch(is0: Bool, +is1: Bool, +a1: +List<U32>, +a2: +List<U32>, +a3: +List<U32>, +a4: +List<U32>) -> String:
  match is0:
    case True{}:
      s5_signed_parse(Messages.parse_signed(a1), a2, a3)
    case False{}:
      match is1:
        case True{}:
          s5_enc_parse(Messages.parse_encrypted(a1), a2)
        case False{}:
          s5_cert_parse(Certificates.parse_certificate_binary(a1), s5_flag_bool(a2), s5_nonempty_list(a3), a4)

def run_s5.m(+mode_bs: +List<U32>, +a1: +List<U32>, +a2: +List<U32>, +a3: +List<U32>, +a4: +List<U32>) -> String:
  match mode_bs:
    case +m <> _:
      s5_dispatch(U32.is_eq(m, 0), U32.is_eq(m, 1), a1, a2, a3, a4)
    case Nil{}:
      "ERR:BadArgs"

def run_s5(+args: +List<+List<U32>>) -> String:
  match args:
    case mode_bs <> a1 <> a2 <> a3 <> a4 <> Nil{}:
      run_s5.m(mode_bs, a1, a2, a3, a4)
    case _:
      "ERR:BadArgs"

# ==============================================================================
# 7. Scenario 6: BRC-103/104 Mutual Auth Handshake + Authenticated HTTP Request
# ==============================================================================

def auth_err_str(e: AuthReal.AuthRealError) -> String:
  match e:
    case AuthReal.InvalidVersion{}:
      "InvalidVersion"
    case AuthReal.InvalidIdentityKey{}:
      "InvalidIdentityKey"
    case AuthReal.IdentityMismatch{}:
      "IdentityMismatch"
    case AuthReal.InvalidNonce{}:
      "InvalidNonce"
    case AuthReal.NonceEchoMismatch{}:
      "NonceEchoMismatch"
    case AuthReal.ReplayedNonce{}:
      "ReplayedNonce"
    case AuthReal.SessionNotFound{}:
      "SessionNotFound"
    case AuthReal.SessionNotAuthenticated{}:
      "SessionNotAuthenticated"
    case AuthReal.SessionExpired{}:
      "SessionExpired"
    case AuthReal.ClockViolation{}:
      "ClockViolation"
    case AuthReal.InvalidSignature{}:
      "InvalidSignature"
    case AuthReal.InvalidTranscript{}:
      "InvalidTranscript"
    case _:
      "Other"

def s6_verify_replay_res(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>) -> String:
  match r:
    case Fail{e}:
      "ERR:AuthReplay:" ++ auth_err_str(e)
    case Done{_}:
      "ERR:ReplayNotCaught"

def s6_ver_res(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.AuthenticatedHttpRequest>, +is_replay: Bool, +srv_priv: +List<U32>, +time2: AuthReal.TimePolicy, +req_v: Auth.HttpRequestAuth, +ver: +List<U32>, +peer_pub: +List<U32>, +mn: +List<U32>, +yn: +List<U32>, +sig: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "ERR:Auth:" ++ auth_err_str(e)
    case Done{AuthReal.AuthenticatedHttpRequest{srv_st2, _, _}}:
      match is_replay:
        case False{}:
          "OK:AUTH_HTTP"
        case True{}:
          s6_verify_replay_res(AuthReal.verify_http_request(srv_st2, time2, srv_priv, req_v, ver, peer_pub, mn, yn, sig))

def s6_signed_http(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.SignedHttpRequest>, +is_replay: Bool, +srv_st: AuthReal.AuthState, +srv_priv: +List<U32>, +time_ver: AuthReal.TimePolicy, +req_ver: Auth.HttpRequestAuth, +claimed_pub: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "ERR:AuthSign:" ++ auth_err_str(e)
    case Done{AuthReal.SignedHttpRequest{_, AuthReal.GeneralMsg{+ver, _, +mn, +yn, _, +sig}, _}}:
      s6_ver_res(
        AuthReal.verify_http_request(srv_st, time_ver, srv_priv, req_ver, ver, claimed_pub, mn, yn, sig),
        is_replay,
        srv_priv,
        time_ver,
        req_ver,
        ver,
        claimed_pub,
        mn,
        yn,
        sig
      )

def s6_cli_resp(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialResponseOut>, +is_replay: Bool, +srv_st: AuthReal.AuthState, +cli_priv: +List<U32>, +srv_priv: +List<U32>, +time1: AuthReal.TimePolicy, +time_ver: AuthReal.TimePolicy, +cli_nonce: +List<U32>, +msg_nonce: +List<U32>, +req_sign: Auth.HttpRequestAuth, +req_ver: Auth.HttpRequestAuth, +claimed_pub: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "ERR:AuthCliResp:" ++ auth_err_str(e)
    case Done{AuthReal.InitialResponseOut{cli_st2, _, _}}:
      s6_signed_http(
        AuthReal.sign_http_request(cli_st2, time1, cli_priv, cli_nonce, msg_nonce, req_sign),
        is_replay,
        srv_st,
        srv_priv,
        time_ver,
        req_ver,
        claimed_pub
      )

def s6_srv_req(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.InitialRequestOut>, +is_replay: Bool, +cli_st: AuthReal.AuthState, +cli_priv: +List<U32>, +srv_priv: +List<U32>, +time1: AuthReal.TimePolicy, +time_ver: AuthReal.TimePolicy, +cli_nonce: +List<U32>, +msg_nonce: +List<U32>, +req_sign: Auth.HttpRequestAuth, +req_ver: Auth.HttpRequestAuth, +claimed_pub: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "ERR:AuthSrvReq:" ++ auth_err_str(e)
    case Done{AuthReal.InitialRequestOut{srv_st1, resp}}:
      s6_cli_resp(
        AuthReal.receive_initial_response(cli_st, time1, cli_priv, resp),
        is_replay,
        srv_st1,
        cli_priv,
        srv_priv,
        time1,
        time_ver,
        cli_nonce,
        msg_nonce,
        req_sign,
        req_ver,
        claimed_pub
      )

def s6_cli_init(r: Result<&2, &2, AuthReal.AuthRealError, AuthReal.HandshakeStartOut>, +is_replay: Bool, +cli_priv: +List<U32>, +srv_priv: +List<U32>, +time1: AuthReal.TimePolicy, +time_ver: AuthReal.TimePolicy, +cli_nonce: +List<U32>, +srv_nonce: +List<U32>, +msg_nonce: +List<U32>, +req_sign: Auth.HttpRequestAuth, +req_ver: Auth.HttpRequestAuth, +claimed_pub: +List<U32>) -> String:
  match r:
    case Fail{e}:
      "ERR:AuthCliInit:" ++ auth_err_str(e)
    case Done{AuthReal.HandshakeStartOut{cli_st1, init_req}}:
      +empty_srv = AuthReal.empty_state()
      +empty_pol = AuthReal.empty_cert_policy()
      s6_srv_req(
        AuthReal.receive_initial_request(empty_srv, time1, srv_priv, srv_nonce, init_req, empty_pol, Nil{}),
        is_replay,
        cli_st1,
        cli_priv,
        srv_priv,
        time1,
        time_ver,
        cli_nonce,
        msg_nonce,
        req_sign,
        req_ver,
        claimed_pub
      )

def s6_run(is_replay: Bool, +cli_priv: +List<U32>, +srv_priv: +List<U32>, +claimed_pub: +List<U32>, +body_sign: +List<U32>, +body_ver: +List<U32>, +ver_time_now: U64.U64) -> String:
  +t1 : AuthReal.TimePolicy = AuthReal.TimePolicy{U64.U64{1000, 0}, U64.U64{600, 0}, U64.U64{30, 0}}
  +tv : AuthReal.TimePolicy = AuthReal.TimePolicy{ver_time_now, U64.U64{600, 0}, U64.U64{30, 0}}
  +cn : +List<U32> = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
  +sn : +List<U32> = [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]
  +mn : +List<U32> = [3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]
  +rid : +List<U32> = [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4]
  +meth : +List<U32> = [80, 79, 83, 84]
  +path : +List<U32> = [47, 112, 97, 121]
  +req_s : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, path, None{}, Nil{}, Some{body_sign}}
  +req_v : Auth.HttpRequestAuth = Auth.HttpRequestAuth{rid, meth, path, None{}, Nil{}, Some{body_ver}}
  +none_peer : Maybe<&2, +List<U32>> = None{}
  s6_cli_init(
    AuthReal.initiate_handshake(AuthReal.empty_state(), t1, cli_priv, cn, none_peer, AuthReal.empty_cert_policy()),
    is_replay,
    cli_priv,
    srv_priv,
    t1,
    tv,
    cn,
    sn,
    mn,
    req_s,
    req_v,
    claimed_pub
  )

def run_s6.m(+mode_bs: +List<U32>, +cp: +List<U32>, +sp: +List<U32>, +clpub: +List<U32>, +bs: +List<U32>, +bv: +List<U32>, +tn: +List<U32>) -> String:
  match mode_bs:
    case +m <> _:
      s6_run(U32.is_eq(m, 1), cp, sp, clpub, bs, bv, read_u64_le(tn))
    case Nil{}:
      "ERR:BadArgs"

def run_s6(+args: +List<+List<U32>>) -> String:
  match args:
    case mode_bs <> cp <> sp <> clpub <> bs <> bv <> tn <> Nil{}:
      run_s6.m(mode_bs, cp, sp, clpub, bs, bv, tn)
    case _:
      "ERR:BadArgs"

# ==============================================================================
# 8. Scenario 7: BSV-21 / 1Color Supplied Validity Proof & Anti-Indexer Boundary
# ==============================================================================

def bsv21_err_str(e: Bsv21Validate.Bsv21ValidError) -> String:
  match e:
    case Bsv21Validate.BadEnvelope{}:
      "BadEnvelope"
    case Bsv21Validate.AtomicBeefForbidden{}:
      "AtomicBeefForbidden"
    case Bsv21Validate.BadBeefWire{_}:
      "BadBeefWire"
    case Bsv21Validate.BeefGraphInvalid{_}:
      "BeefGraphInvalid"
    case Bsv21Validate.UntrustedSpvAnchor{_}:
      "UntrustedSpvAnchor"
    case Bsv21Validate.MissingSubjectTx{}:
      "MissingSubjectTx"
    case Bsv21Validate.SubjectOutOfRange{}:
      "SubjectOutOfRange"
    case Bsv21Validate.NotBsv21Output{}:
      "NotBsv21Output"
    case Bsv21Validate.InvalidOperation{}:
      "InvalidOperation"
    case Bsv21Validate.DuplicateInput{}:
      "DuplicateInput"
    case Bsv21Validate.CycleDetected{}:
      "CycleDetected"
    case Bsv21Validate.MissingAncestry{}:
      "MissingAncestry"
    case Bsv21Validate.ConservationViolation{}:
      "ConservationViolation"
    case Bsv21Validate.MissingAuthority{}:
      "MissingAuthority"
    case Bsv21Validate.AmountOverflow{}:
      "AmountOverflow"
    case Bsv21Validate.ResourceLimit{}:
      "ResourceLimit"
    case Bsv21Validate.BasketIneligible{}:
      "BasketIneligible"
    case Bsv21Validate.UnverifiedClaimRejected{}:
      "UnverifiedClaimRejected"

def s7_rep_str(r: Result<&2, &2, Bsv21Validate.Bsv21ValidError, Bsv21Validate.ProofReport>) -> String:
  match r:
    case Fail{e}:
      "ERR:Bsv21:" ++ bsv21_err_str(e)
    case Done{Bsv21Validate.ProofReport{_, _, _, n_rec, n_anc, _, _, _, subjs}}:
      match subjs:
        case Bsv21Validate.ProvenSubject{_, Bsv21Validate.TokenId{tid, tv}, _, amt, _} <> _:
          "OK:BSV21:" ++ u32_str(U32.from_nat(n_rec)) ++ ":" ++ u32_str(U32.from_nat(n_anc)) ++ ":" ++ hex_of(tid) ++ "_" ++ u32_str(tv) ++ ":" ++ u64_str(amt)
        case Nil{}:
          "ERR:Bsv21:Empty"

def s7_run(is_claim: Bool, +pkt: +List<U32>, +view_bs: +List<U32>) -> String:
  match is_claim:
    case True{}:
      +claim : Bsv21Validate.IndexerClaim = Bsv21Validate.IndexerClaim{"indexer", Bsv21Validate.OutpointKey{Nil{}, 0}, Bsv21Validate.TokenId{Nil{}, 0}, U64.U64{10000, 0}, True{}}
      s7_rep_str(Bsv21Validate.evaluate_indexer_claim(claim))
    case False{}:
      +ctx : Bsv21Validate.ProofContext = Bsv21Validate.ProofContext{parse_chain_view(view_bs), Nil{}, True{}, 1024n}
      s7_rep_str(Bsv21Validate.verify_bsv21_packet(pkt, Nil{}, ctx))

def run_s7.m(+mode_bs: +List<U32>, +pkt: +List<U32>, +view_bs: +List<U32>) -> String:
  match mode_bs:
    case +m <> _:
      s7_run(U32.is_eq(m, 1), pkt, view_bs)
    case Nil{}:
      "ERR:BadArgs"

def run_s7(+args: +List<+List<U32>>) -> String:
  match args:
    case mode_bs <> pkt <> view_bs <> Nil{}:
      run_s7.m(mode_bs, pkt, view_bs)
    case _:
      "ERR:BadArgs"

# ==============================================================================
# 9. Scenario 8: Public Library v2 Metadata & Unsupported Diagnostic Surface
# ==============================================================================

def s8_unsup(d: Library.LibraryDiagnostic) -> String:
  match d:
    case Library.Unsupported{why}:
      "UNSUPPORTED:" ++ why

def s8_cap_res(m: Maybe<Library.Capability>) -> String:
  match m:
    case Some{Library.Capability{code, brc, _, _, _, _}}:
      "OK:LIB_V" ++ u32_str(Library.library_version()) ++ ":CAP_" ++ u32_str(code) ++ "_BRC" ++ u32_str(brc)
    case None{}:
      s8_unsup(Library.unsupported("capability-not-in-v2-surface"))

def run_s8(+args: +List<+List<U32>>) -> String:
  match args:
    case code_bs <> Nil{}:
      s8_cap_res(Library.capability(le32(code_bs)))
    case _:
      "ERR:BadArgs"

# ==============================================================================
# 10. Top-level sum-type dispatch & shared run_line (called by BOTH C and JS!)
# ==============================================================================

type E2eOp is Data:
  OpTxEfSpv{}
  OpBrc43{}
  OpWallet{}
  OpCoinSelect{}
  OpMsgCert{}
  OpAuth{}
  OpBsv21{}
  OpLibMeta{}
  OpUnknown{}

def parse_op(cap: String) -> E2eOp:
  match cap:
    case "e2e_tx_ef_spv_script":
      OpTxEfSpv{}
    case "e2e_brc43_derive":
      OpBrc43{}
    case "e2e_wallet_lifecycle":
      OpWallet{}
    case "e2e_coin_select":
      OpCoinSelect{}
    case "e2e_messages_certs":
      OpMsgCert{}
    case "e2e_auth_session":
      OpAuth{}
    case "e2e_bsv21_proof":
      OpBsv21{}
    case "e2e_library_meta":
      OpLibMeta{}
    case _:
      OpUnknown{}

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect(+id: String, +got: String, evalue: String) -> (String & Bool):
  verdict_go(id, String.eq(got, evalue), "mismatch:" ++ got)

def hex_copy(parsed: Maybe<List<U32>>) -> Maybe<+List<U32>>:
  match parsed:
    case None{}:
      None{}
    case Some{bytes}:
      Some{Common.byte_list_copy(bytes)}

def decode_args.cons(head: Maybe<+List<U32>>, tail: Maybe<+List<+List<U32>>>) -> Maybe<+List<+List<U32>>>:
  match head tail:
    case Some{bytes} Some{rest}:
      Some{bytes <> rest}
    case _ _:
      None{}

def decode_args(+args: +List<String>) -> Maybe<+List<+List<U32>>>:
  match args:
    case Nil{}:
      Some{Nil{}}
    case h <> rest:
      decode_args.cons(hex_copy(Bytes.from_hex(h)), decode_args(rest))

def eval_op(op: E2eOp, +args: +List<+List<U32>>) -> String:
  match op:
    case OpTxEfSpv{}:
      run_s1(args)
    case OpBrc43{}:
      run_s2(args)
    case OpWallet{}:
      run_s3(args)
    case OpCoinSelect{}:
      run_s4(args)
    case OpMsgCert{}:
      run_s5(args)
    case OpAuth{}:
      run_s6(args)
    case OpBsv21{}:
      run_s7(args)
    case OpLibMeta{}:
      run_s8(args)
    case OpUnknown{}:
      "ERR:UnsupportedCapability"

def decoded(r: Maybe<+List<+List<U32>>>, +op: E2eOp, +id: String, +expected: String) -> (String & Bool):
  match r:
    case None{}:
      verdict_go(id, False{}, "bad-hex")
    case Some{args}:
      expect(id, eval_op(op, args), expected)

def run_fields.expect(kind: String, +id: String, +cap: String, +args: +List<String>, +expected: String) -> (String & Bool):
  match kind:
    case "value":
      decoded(decode_args(args), parse_op(cap), id, expected)
    case _:
      verdict_go(id, False{}, "unknown-expected-kind")

def run_fields.header(fields: +List<String>, +kind: String, +expected: String) -> (String & Bool):
  match fields:
    case id <> cap <> args:
      run_fields.expect(kind, id, cap, args, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_fields(fields: +List<String>) -> (String & Bool):
  match fields:
    case expected <> kind <> tail:
      run_fields.header(List.reverse(&2, String, tail), kind, expected)
    case _:
      ("FAIL bad-line malformed", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(List.reverse(&2, String, split_pipe(strip_lf(line))))

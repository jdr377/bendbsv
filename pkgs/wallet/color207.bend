import Base
import ../protocols/features.bend as Features
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/hash.bend as Hash
import ../crypto/brc43_contract.bend as Keys
import ../crypto/brc42_contract.bend as Bkds
import ../crypto/ecdsa_limb.bend as Ecdsa
import ../crypto/der.bend as Der
import ../crypto/scalar256.bend as Scalar
import ../protocols/common.bend as Common
import ../protocols/onecolor.bend as Color
import ../script/templates.bend as Script
import ../script/sighash.bend as SH
import ../transactions/tx_bytes.bend as Tx
import ../transactions/outpoint.bend as OP
import ./coin_select_v1.bend as Candidates
import ./tx_builder.bend as Builder
import ./nosend_tokens177.bend as Tokens

# BRC-207 Appendix A baseline, one fixed-supply binary deploy at output 0.
# This is a trusted wallet adapter boundary. The host resolves authenticated
# chain + current topic membership and unreserved status for the exact deploy.
# No app-supplied permission, admission, root or change nonce is authoritative.
type Owner is Data:
  Owner{root: +List<U32>, peer: +List<U32>, prefix: +List<U32>, suffix: +List<U32>}

type Holding is Data:
  Holding{id: +List<U32>, sat: U64.U64, units: U64.U64, locking: +List<U32>, sec: +List<U32>}

type Action is Data:
  ListOutputs{}
  CreateAction{payment: +List<U32>, change_prefix: +List<U32>, change_suffix: +List<U32>, cash_prefix: +List<U32>, cash_suffix: +List<U32>, fee: U64.U64}

def ensure(ok: Bool, why: String) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{Common.Invalid{why}}

def or_b(a: Bool, b: Bool) -> Bool:
  match a:
    case True{}: True{}
    case False{}: b

def whitespace(+cp: U32) -> Bool:
  a = or_b(Common.in_u32(cp, 9, 13), U32.is_eq(cp, 32))
  b = or_b(U32.is_eq(cp, 133), U32.is_eq(cp, 160))
  c = or_b(U32.is_eq(cp, 5760), Common.in_u32(cp, 8192, 8202))
  d = or_b(Common.in_u32(cp, 8232, 8233), U32.is_eq(cp, 8239))
  e = or_b(U32.is_eq(cp, 8287), U32.is_eq(cp, 12288))
  or_b(or_b(a, b), or_b(c, or_b(d, e)))

def nonce_chars(xs: +List<U32>, seen: Bool) -> Bool:
  match xs:
    case Nil{}: seen
    case h <> t: Bool.not(whitespace(h)) && nonce_chars(t, True{})

def nonce_valid(r: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match r:
    case Fail{_}: False{}
    case Done{xs}: nonce_chars(xs, False{})

def nonce(+bs: +List<U32>) -> Bool:
  Common.exactly_n_or_less(140n, bs) && Common.bytes_ok(bs) && nonce_valid(Common.utf8_decode(bs))

def tag(id: +List<U32>) -> String:
  match id:
    case Nil{}: "issue"
    case _: Color.hex_of_bytes(Bytes.reverse(id), "") ++ "v0"

def basket(id: +List<U32>) -> +List<U32>:
  Keys.codepoints("p color " ++ tag(id))

# This reserved BRC-98 prefix is deliberately inaccessible through generic
# BRC-43 make_protocol_name. Construct only the canonical module spelling.
def protocol(+id: +List<U32>, +prefix: +List<U32>, +suffix: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Keys.Invoice43>:
  do Result<&2, &2, Common.Diagnostic, Keys.Invoice43>:
    _ : Unit <- ensure(nonce(prefix) && nonce(suffix), "invalid remittance")
    +name : String = "p color " ++ tag(id) ++ " " ++ Color.hex_of_bytes(prefix, "") ++ " " ++ Color.hex_of_bytes(suffix, "")
    +encoded : +List<U32> = Keys.codepoints(name)
    _ : Unit <- ensure(Common.exactly_n_or_less(280n, encoded), "oversize protocol")
    key : Common.KeyId <- Keys.make_key_id("color")
    return Keys.Invoice43{Keys.Level2{}, Keys.ProtocolName{name, encoded}, key}

def issue_invoice(o: Owner) -> Result<&2, &2, Common.Diagnostic, Keys.Invoice43>:
  match o:
    case Owner{_, _, a, b}: protocol([], a, b)

def public_key(o: Owner, inv: Keys.Invoice43, local: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match o:
    case Owner{root, +peer, _, _}:
      do Result<&2, &2, Common.Diagnostic, +List<U32>>:
        _ : Unit <- ensure(Common.sec_compressed_ok(peer), "invalid compressed peer")
        key : +List<U32> <- Keys.derive_public_key_with_target(root, inv, Keys.Explicit{peer}, local)
        return key

def check_protocol(+inv: Keys.Invoice43, requested: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match inv:
    case Keys.Invoice43{_, Keys.ProtocolName{_, name}, _}:
      ensure(Common.bytes_eq(name, requested), "protocol alias")

def get_public_key(+o: Owner, requested: +List<U32>, local: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  do Result<&2, &2, Common.Diagnostic, +List<U32>>:
    +inv : Keys.Invoice43 <- issue_invoice(o)
    _ : Unit <- check_protocol(inv, requested)
    key : +List<U32> <- public_key(o, inv, local)
    return key

def lock(pub: +List<U32>) -> +List<U32>:
  Script.p2pkh_lock_bytes(Script.P2pkhLock{Script.hash160_of(pub)})

def source(tx: Result<&2, &2, Tx.TxWireError, Tx.TransactionBytes>) -> Result<&2, &2, Common.Diagnostic, Tx.TxOutBytes>:
  match tx:
    case Done{Tx.TransactionBytes{_, _, out <> _, _}}: Done{out}
    case _: Fail{Common.Invalid{"missing deploy"}}

def fixed(r: Result<&2, &2, Color.OneColorError, Color.CoinParse>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match r:
    case Done{Color.CoinParse{Color.DeployFixed{Color.TokenAmount{units}}, None{}}}: Done{units}
    case _: Fail{Common.Unsupported{"expected fixed deploy without profile payload"}}

def satoshis(s: Maybe<U64.U64>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match s:
    case Some{value}: Done{value}
    case None{}: Fail{Common.Invalid{"missing carrier amount"}}

def owned(out: Tx.TxOutBytes, id: +List<U32>, +o: Owner) -> Result<&2, &2, Common.Diagnostic, Holding>:
  match out:
    case Tx.TxOutBytes{amount, +script}:
      do Result<&2, &2, Common.Diagnostic, Holding>:
        +units : U64.U64 <- fixed(Color.coin_check(script))
        +sat : U64.U64 <- satoshis(U64.from_le_bytes(amount))
        _ : Unit <- ensure(Tx.money_in_range(sat) && Tokens.recognized(script), "unsupported custody script")
        inv : Keys.Invoice43 <- issue_invoice(o)
        +sec : +List<U32> <- public_key(o, inv, True{})
        _ : Unit <- ensure(Common.bytes_eq(List.drop(&2, U32, script, Nat.sub(List.length(&2, U32, script), 25n)), lock(sec)), "not owned")
        return Holding{id, sat, units, script, sec}

def admitted(ok: Bool) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ok:
    case True{}: Done{Unit{}}
    case False{}: Fail{Common.MissingDependency{"current unspent baseline admission"}}

def inspect(o: Owner, requested: +List<U32>, +raw: +List<U32>, admission: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Holding>:
  do Result<&2, &2, Common.Diagnostic, Holding>:
    +id : +List<U32> = Hash.hash256(raw)
    _ : Unit <- ensure(Common.bytes_eq(requested, basket(id)), "wrong basket")
    _ : Unit <- admitted(Common.bytes_eq(admission, id))
    out : Tx.TxOutBytes <- source(Tx.deserialize_transaction(raw))
    holding : Holding <- owned(out, id, o)
    return holding

def destination(r: Result<&2, &2, Color.OneColorError, Color.CoinParse>, id: +List<U32>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match r:
    case Done{Color.CoinParse{Color.Value{Color.CoinId{txid, vout}, Color.TokenAmount{units}}, None{}}}:
      do Result<&2, &2, Common.Diagnostic, U64.U64>:
        _ : Unit <- ensure(U32.is_eq(vout, 0) && Common.bytes_eq(id, txid), "wrong asset")
        return units
    case _: Fail{Common.Unsupported{"expected unprofiled value output"}}

def difference(r: Result<&2, &2, U64.AmountError, U64.U64>) -> Result<&2, &2, Common.Diagnostic, U64.U64>:
  match r:
    case Done{+v}:
      do Result<&2, &2, Common.Diagnostic, U64.U64>:
        _ : Unit <- ensure(Bool.not(U64.is_zero(v)), "positive change required")
        return v
    case Fail{_}: Fail{Common.Invalid{"insufficient value"}}

def small_push(small: Bool, n: U32) -> +List<U32>:
  match small:
    case True{}: [U32.add(80, n)]
    case False{}: [1, n]

def positive_sign(low: Bool, be: +List<U32>) -> +List<U32>:
  match low:
    case True{}: Bytes.reverse(be)
    case False{}: Bytes.reverse(0 <> be)

def positive_bytes(be: +List<U32>) -> +List<U32>:
  match be:
    case Nil{}: []
    case 0 <> t: positive_bytes(t)
    case +h <> t: positive_sign(U32.is_lt(h, 128), h <> t)

def amount_push(le: +List<U32>) -> +List<U32>:
  match le:
    case +n <> Nil{}: small_push(U32.is_le(n, 16), n)
    case _: Script.push_data(le)

def change_script(id: +List<U32>, units: U64.U64, sec: +List<U32>) -> +List<U32>:
  amount = amount_push(positive_bytes(U64.to_be_bytes(units)))
  32 <> List.append(&2, U32, id, List.append(&2, U32, amount, 109 <> lock(sec)))

def actual_draft(r: Result<&2, &2, Builder.BuildError, Builder.Draft>) -> Result<&2, &2, Common.Diagnostic, Tx.TransactionBytes>:
  match r:
    case Done{Builder.Draft{raw, _, _, _, _, _, _}}: Done{raw}
    case _: Fail{Common.Invalid{"cannot fund transfer"}}

def create_draft(+id: +List<U32>, +sat: U64.U64, locking: +List<U32>, payment: +List<U32>, change: +List<U32>, ordinary: +List<U32>, fee: U64.U64) -> Result<&2, &2, Common.Diagnostic, Tx.TransactionBytes>:
  do Result<&2, &2, Common.Diagnostic, Tx.TransactionBytes>:
    net : U64.U64 <- difference(U64.sub(sat, fee))
    cash : U64.U64 <- difference(U64.sub(net, Builder.word(2)))
    input : Builder.FundingInput = Builder.FundingInput{Candidates.Cand{id, 0, sat, id}, locking, 107, 4294967295}
    targets : +List<Builder.Recipient> = [Builder.Recipient{Builder.word(1), payment}, Builder.Recipient{Builder.word(1), change}, Builder.Recipient{cash, ordinary}]
    policy : Builder.BuildPolicy = Builder.BuildPolicy{1, 0, 0, Builder.word(1), None{}, 1n}
    tx : Tx.TransactionBytes <- actual_draft(Builder.build_required(id, [input], [], targets, policy))
    return tx

def signed_bytes(r: Result<&2, &2, Der.DerError, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{der}: Done{der}
    case _: Fail{Common.Invalid{"signature encoding"}}

def signature(r: Maybe<Scalar.Scalar256>, s: Maybe<Scalar.Scalar256>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r s:
    case Some{x} Some{y}: signed_bytes(Der.der_encode(Der.DerSig{x, y}))
    case _ _: Fail{Common.Invalid{"signature scalar"}}

def signed(r: Result<&2, &2, Ecdsa.EcdsaSignError, Ecdsa.EcdsaSignature>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{Ecdsa.EcdsaSignature{a, b}}: signature(Scalar.secret_from_bytes(a), Scalar.secret_from_bytes(b))
    case _: Fail{Common.Invalid{"signing failed"}}

def issue_secret(owner: Owner, inv: Keys.Invoice43) -> Result<&2, &2, Common.Diagnostic, Keys.DerivationResult>:
  match owner:
    case Owner{root, peer, _, _}: Keys.derive_child(root, inv, Keys.Explicit{peer}, Keys.Private{})

def sign_digest(owner: Owner, derived: Keys.DerivationResult, digest: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match owner derived:
    case Owner{root, _, _, _} Keys.ChildPrivate{sk}: signed(Bkds.sign.child(root, digest, sk))
    case _ _: Fail{Common.Invalid{"private derivation failed"}}

def checked_digest(r: Result<&2, &2, SH.SighashError, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Done{d}: Done{d}
    case _: Fail{Common.Invalid{"transaction digest"}}

def signature_output(out: Tx.TxOutBytes) -> Result<&2, &2, Common.Diagnostic, SH.Output>:
  match out:
    case Tx.TxOutBytes{bytes, script}:
      do Result<&2, &2, Common.Diagnostic, SH.Output>:
        sat : U64.U64 <- satoshis(U64.from_le_bytes(bytes))
        return SH.Output{sat, script}

# Match the final builder output, including positions. SIGHASH_ALL|FORKID
# commits the complete colored prevout script, not just its P2PKH suffix.
def sign_action(tx: Tx.TransactionBytes, +o: Owner, h: Holding, paid: U64.U64, returned: U64.U64) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match tx h:
    case Tx.TransactionBytes{+ver, [Tx.TxInBytes{OP.Outpoint{+txid, 0}, Nil{}, +seq}], [+a, +b, +c], +time} Holding{id, sat, units, script, +sec}:
      do Result<&2, &2, Common.Diagnostic, +List<U32>>:
        _ : Unit <- ensure(Common.bytes_eq(id, txid), "source mismatch")
        first : SH.Output <- signature_output(a)
        second : SH.Output <- signature_output(b)
        third : SH.Output <- signature_output(c)
        +digest : +List<U32> <- checked_digest(SH.sighash_digest(ver, time, [SH.Input{txid, 0, seq}], [first, second, third], 0, script, sat, 65))
        invoice : Keys.Invoice43 <- issue_invoice(o)
        secret : Keys.DerivationResult <- issue_secret(o, invoice)
        +der : +List<U32> <- sign_digest(o, secret, digest)
        _ : Unit <- Color.verify_signed_onecolor_transfer(Color.CoinId{txid, 0}, [Color.TokenAmount{units}], [Color.TokenAmount{paid}, Color.TokenAmount{returned}], [], digest, der, sec)
        unlock : +List<U32> <- Script.p2pkh_unlock_bytes_der(True{}, Done{der}, 65, sec)
        input : Tx.TxInBytes = Tx.TxInBytes{OP.Outpoint{txid, 0}, unlock, seq}
        return Tx.serialize(Tx.TransactionBytes{ver, [input], [a, b, c], time})
    case _ _: Fail{Common.Invalid{"unexpected transfer shape"}}

def plan(+owner: Owner, +h: Holding, +payment: +List<U32>, a: +List<U32>, b: +List<U32>, +ca: +List<U32>, +cb: +List<U32>, fee: U64.U64) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match owner h:
    case Owner{+root, _, _, _} Holding{+id, sat, units, locking, _}:
      do Result<&2, &2, Common.Diagnostic, +List<U32>>:
        _ : Unit <- ensure(Tokens.recognized(payment), "expected P2PKH destination")
        +paid : U64.U64 <- destination(Color.coin_check(payment), id)
        +rest : U64.U64 <- difference(U64.sub(units, paid))
        inv : Keys.Invoice43 <- protocol(id, a, b)
        sec : +List<U32> <- Keys.derive_public_key_with_target(root, inv, Keys.Anyone{}, True{})
        +change : +List<U32> = change_script(id, rest, sec)
        _ : U64.U64 <- destination(Color.coin_check(change), id)
        cash_name : Keys.ProtocolName <- Keys.make_protocol_name("3241645161d8")
        _ : Unit <- ensure(nonce(ca) && nonce(cb), "invalid BRC-29 change remittance")
        cash_id : Common.KeyId <- Common.key_id_or_invalid(List.append(&2, U32, ca, 32 <> cb))
        cash_inv : Keys.Invoice43 = Keys.Invoice43{Keys.Level2{}, cash_name, cash_id}
        cash : +List<U32> <- Keys.derive_public_key_with_target(root, cash_inv, Keys.Anyone{}, True{})
        draft : Tx.TransactionBytes <- create_draft(id, sat, locking, payment, change, lock(cash), fee)
        raw : +List<U32> <- sign_action(draft, owner, h, paid, rest)
        return raw

def dispatch(owner: Owner, h: Holding, action: Action) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match h action:
    case Holding{id, sat, units, script, _} ListOutputs{}:
      Done{List.append(&2, U32, id, List.append(&2, U32, U64.to_le_bytes(sat), List.append(&2, U32, U64.to_le_bytes(units), script)))}
    case _ CreateAction{payment, a, b, ca, cb, fee}: plan(owner, h, payment, a, b, ca, cb, fee)

def execute(+o: Owner, requested: +List<U32>, raw: +List<U32>, admission: +List<U32>, action: Action) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  do Result<&2, &2, Common.Diagnostic, +List<U32>>:
    holding : Holding <- inspect(o, requested, raw, admission)
    result : +List<U32> <- dispatch(o, holding, action)
    return result

# BRC-205 validates the entire attribute section before using this value.
def discover(version: +List<U32>) -> Bool:
  Features.has_attribute(version, Keys.codepoints("brc207-color=4"))

import Base
import ../pkgs/primitives/bytes.bend as Bytes
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/transactions/tx_bytes.bend as TxBytes
import ../pkgs/wallet/amounts.bend as Amounts
import ../pkgs/wallet/interface100.bend as Interface100
import ../pkgs/wallet/permissions.bend as WP
import ../pkgs/wallet/queries100.bend as Queries100
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/merkle/spv_package.bend as SpvPackage
import ../pkgs/script/interpreter.bend as Interpreter
import ../pkgs/protocols/asm.bend as Asm
import ../cli/verify_core.bend as VerifyCore

# examples/native.bend -- library v2 cross-target parity driver (bsv-plan-native-esm)
#
# Exercises the v2 public stack natively (high-word 64-bit arithmetic, empty
# collections, checked transaction trailing-byte rejection, BRC-46 wide baskets,
# BRC-100 HTTPS label validation, SpvPackage unanchored rejection, and VerifyCore
# checked tx validation) and prints deterministic case=... out=... lines matched
# byte-for-byte against examples/esm.mjs under both +RTS --threads 1 and 4.

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def show_bool(b: Bool) -> String:
  match b:
    case True{}:
      "true"
    case False{}:
      "false"

def show_u64_add(r: Result<&2, &2, U64.AmountError, U64.U64>) -> String:
  match r:
    case Done{u}:
      hex_bs(U64.to_le_bytes(u))
    case Fail{U64.Overflow{}}:
      "fail:Overflow"
    case Fail{U64.Underflow{}}:
      "fail:Underflow"

def show_tx_err(e: TxBytes.TxWireError) -> String:
  match e:
    case TxBytes.Truncated{}:
      "fail:Truncated"
    case TxBytes.Trailing{}:
      "fail:Trailing"
    case TxBytes.NonMinimal{}:
      "fail:NonMinimal"
    case TxBytes.TooLong{}:
      "fail:TooLong"
    case TxBytes.Unsupported{}:
      "fail:Unsupported"
    case TxBytes.BadByte{}:
      "fail:BadByte"

def show_tx(r: Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      show_tx_err(e)

def show_wide(r: Result<&2, &2, Amounts.AmountsError, U64.U64>) -> String:
  match r:
    case Done{u}:
      hex_bs(U64.to_le_bytes(u))
    case Fail{Amounts.AmountOverflow{}}:
      "fail:AmountOverflow"
    case Fail{Amounts.ConflictingOutpoint{_, _}}:
      "fail:ConflictingOutpoint"
    case Fail{Amounts.NameInvalid{}}:
      "fail:NameInvalid"
    case Fail{Amounts.BasketNotFound{}}:
      "fail:BasketNotFound"
    case Fail{Amounts.MoveSourceMissing{}}:
      "fail:MoveSourceMissing"

def show_spv_pkg(r: Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{SpvPackage.WireFailure{_}}:
      "fail:WireFailure"
    case Fail{SpvPackage.UntrustedAnchor{}}:
      "fail:UntrustedAnchor"
    case Fail{_}:
      "fail:Other"

def show_outcome(o: VerifyCore.VerifyOutcome) -> String:
  match o:
    case VerifyCore.VerifyOutcome{out, scope, detail}:
      out ++ ":" ++ scope ++ ":" ++ detail

def show_asm_enc(r: Result<&2, &2, Asm.AsmError, String>) -> String:
  match r:
    case Done{s}:
      s
    case Fail{_}:
      "fail:AsmError"

def show_asm_dec(r: Result<&2, &2, Asm.AsmError, +List<U32>>) -> String:
  match r:
    case Done{bs}:
      hex_bs(bs)
    case Fail{_}:
      "fail:AsmError"

def show_query_balance(q: Queries100.QueryOutcome) -> String:
  match q:
    case Queries100.BalanceOk{sats}:
      hex_bs(U64.to_le_bytes(sats))
    case Queries100.OutcomeOk{_, _, _}:
      "fail:OutcomeOk"
    case Queries100.QueryDenied{_}:
      "fail:QueryDenied"
    case Queries100.QueryError{_}:
      "fail:QueryError"

def spendable_query() -> Queries100.QueryOutcome:
  Queries100.query_100_outputs(
    Queries100.Query100{
      Queries100.OutFilter{Some{[98, 97, 108, 97, 110, 99, 101, 32, 98]}, None{}, Queries100.TagAny{}, None{}, None{}},
      10,
      0,
      WP.PermitAuthorized{"ok"}
    },
    [
      Queries100.OutputRow{[1, 2, 3, 4], 0, [98], [], U64.U64{500, 1}, True{}, U64.U64{10, 0}},
      Queries100.OutputRow{[5, 6, 7, 8], 1, [98], [], U64.U64{999, 9}, False{}, U64.U64{10, 0}}
    ]
  )

def tx_with_trailing() -> +List<U32>:
  # Minimal valid-shape empty-io raw tx bytes: ver=1, 0 inputs, 0 outputs, locktime=0, plus 1 trailing byte 0x00
  [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def hi_wallet() -> Amounts.WideWallet:
  # High-word wide wallet: 0x00000001_80000000 + 0x00000002_80000000 = 0x00000004_00000000
  Amounts.WideWallet{[
    Amounts.WideBasket{"savings", [
      Amounts.WideCandidate{[1, 2, 3, 4], 0, U64.U64{2147483648, 1}, [118, 172]},
      Amounts.WideCandidate{[5, 6, 7, 8], 1, U64.U64{2147483648, 2}, [118, 172]}
    ]}
  ]}

def empty_wallet() -> Amounts.WideWallet:
  Amounts.WideWallet{[]}

def spv_unanchored() -> Result<&2, &2, SpvPackage.PackageError, SpvPackage.PackageResult>:
  SpvPackage.verify_beef_spv([], Spv.ChainView{Spv.NoAnchor{}, U64.U64{0, 0}, []}, SpvPackage.PackagePolicy{Interpreter.Policy{False{}, True{}, True{}, True{}}, 100n, SpvPackage.UnspecifiedFinality{}, U64.U64{0, 0}, True{}, False{}})

def main() -> IO(Unit):
  IO.bind(Unit, Unit, IO.print("case=v2.queries100.spendable_balance out=" ++ show_query_balance(spendable_query()) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=v2.u64.overflow_invalid out=" ++ show_u64_add(U64.add(U64.U64{4294967295, 4294967295}, U64.U64{1, 0})) ++ "\n"), u02 =>
  IO.bind(Unit, Unit, IO.print("case=v2.bytes.reverse_empty out=" ++ hex_bs(Bytes.reverse([])) ++ "\n"), u03 =>
  IO.bind(Unit, Unit, IO.print("case=v2.tx.checked_empty_invalid out=" ++ show_tx(TxBytes.deserialize_checked([])) ++ "\n"), u04 =>
  IO.bind(Unit, Unit, IO.print("case=v2.tx.checked_trailing_invalid out=" ++ show_tx(TxBytes.deserialize_checked(tx_with_trailing())) ++ "\n"), u05 =>
  IO.bind(Unit, Unit, IO.print("case=v2.amounts.wide_hiword_sum out=" ++ show_wide(Amounts.wide_balance(hi_wallet())) ++ "\n"), u06 =>
  IO.bind(Unit, Unit, IO.print("case=v2.amounts.empty_wallet_zero out=" ++ show_wide(Amounts.wide_balance(empty_wallet())) ++ "\n"), u07 =>
  IO.bind(Unit, Unit, IO.print("case=v2.amounts.normalize_brc46 out=" ++ Amounts.normalize_brc46_name("  Savings  ") ++ "\n"), u08 =>
  IO.bind(Unit, Unit, IO.print("case=v2.interface100.https_short_ok out=" ++ show_bool(Interface100.https_url_ok("https://a.io")) ++ "\n"), u09 =>
  IO.bind(Unit, Unit, IO.print("case=v2.interface100.https_bad_hyphen out=" ++ show_bool(Interface100.https_url_ok("https://-a.io")) ++ "\n"), u10 =>
  IO.bind(Unit, Unit, IO.print("case=v2.spv_package.unanchored_reject out=" ++ show_spv_pkg(spv_unanchored()) ++ "\n"), u11 =>
  IO.bind(Unit, Unit, IO.print("case=v2.verify_core.tx_trailing_invalid out=" ++ show_outcome(VerifyCore.verify_tx(tx_with_trailing())) ++ "\n"), u12 =>
  IO.bind(Unit, Unit, IO.print("case=v2.asm.encode_false out=" ++ show_asm_enc(Asm.asm_encode([0])) ++ "\n"), u13 =>
  IO.bind(Unit, Unit, IO.print("case=v2.asm.encode_true out=" ++ show_asm_enc(Asm.asm_encode([81])) ++ "\n"), u14 =>
  IO.bind(Unit, Unit, IO.print("case=v2.asm.decode_alias_zero_one out=" ++ show_asm_dec(Asm.asm_decode("OP_0 OP_1")) ++ "\n"), u15 =>
  IO.exit(0))))))))))))))))

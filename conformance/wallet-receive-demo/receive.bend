import Base
import ../../pkgs/merkle/spv.bend as Spv
import ../../pkgs/merkle/spv_package.bend as Package
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/protocols/common.bend as Common
import ../../pkgs/script/interpreter.bend as Script
import ../../pkgs/script/templates.bend as Templates
import ../../pkgs/wallet/actions100.bend as Actions
import ../../pkgs/wallet/interface100.bend as Wallet
import ../../pkgs/wallet/permissions.bend as Permission

# Public fixture scalars only. This is an in-memory context for the local demo.
def wallet(last: U32) -> Wallet.WalletEngineContext:
  key : +List<U32> = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
  chain : Spv.ChainView = Spv.ChainView{Spv.NoAnchor{}, U64.U64{0, 0}, []}
  script : Script.Policy = Script.Policy{False{}, False{}, True{}, True{}}
  policy : Package.PackagePolicy = Package.PackagePolicy{script, 200n, Package.UnspecifiedFinality{}, U64.U64{0, 0}, True{}, False{}}
  Wallet.WalletEngineContext{key, [], Actions.empty_wallet_state(), chain, policy, None{}, [], [], Permission.PermitAuthorized{"offline fixture"}}

def public_key(outcome: Wallet.EngineOutcome) -> Maybe<String>:
  match outcome:
    case Wallet.EngineOutcome{_, Wallet.RespGetPublicKey{Wallet.GetPublicKeyResult{key}}, _}:
      Some{key}
    case _:
      None{}

def identity(ctx: Wallet.WalletEngineContext) -> Maybe<String>:
  args : Wallet.GetPublicKeyArgs = Wallet.GetPublicKeyArgs{None{}, None{}, None{}, None{}, None{}, None{}, Some{True{}}, None{}}
  public_key(Wallet.execute_engine(ctx, Wallet.ReqGetPublicKey{args}))

def child.decoded(cp: Result<&2, &2, Common.Diagnostic, +List<U32>>, ctx: Wallet.WalletEngineContext, key_id: String, for_self: Bool) -> Maybe<String>:
  match cp:
    case Done{sec}:
      protocol : Wallet.WalletProtocol = Wallet.WalletProtocol{2, [51, 50, 52, 49, 54, 52, 53, 49, 54, 49, 100, 56]}
      args : Wallet.GetPublicKeyArgs = Wallet.GetPublicKeyArgs{Some{protocol}, Some{key_id}, Some{Wallet.Explicit{sec}}, None{}, None{}, None{}, None{}, Some{for_self}}
      public_key(Wallet.execute_engine(ctx, Wallet.ReqGetPublicKey{args}))
    case Fail{_}:
      None{}

def child(ctx: Wallet.WalletEngineContext, counterparty: String, key_id: String, for_self: Bool) -> Maybe<String>:
  child.decoded(Wallet.hex_decode_eq(counterparty), ctx, key_id, for_self)

def transcript.decoded(sec_result: Result<&2, &2, Common.Diagnostic, +List<U32>>, receiver_id: String, sender_id: String, from_sender: String, from_receiver: String, wrong_suffix: String) -> String:
  match sec_result:
    case Done{sec}:
      script = Wallet.bytes_to_hex(Templates.p2pkh_lock_bytes(Templates.P2pkhLock{Templates.hash160_of(sec)}))
      receiver_id ++ "\n" ++ sender_id ++ "\n" ++ from_sender ++ "\n" ++ from_receiver ++ "\n" ++ wrong_suffix ++ "\n" ++ script
    case Fail{_}:
      "sender child hex decoding failed"

def transcript(+receiver_id: String, +sender_id: String, derived: Maybe<String>, self_key: Maybe<String>, altered: Maybe<String>) -> String:
  match derived self_key altered:
    case Some{+from_sender} Some{from_receiver} Some{wrong_suffix}:
      transcript.decoded(Wallet.hex_decode_eq(from_sender), receiver_id, sender_id, from_sender, from_receiver, wrong_suffix)
    case _ _ _:
      "payment key derivation failed"

def derive(+receiver: Wallet.WalletEngineContext, sender: Wallet.WalletEngineContext, r_id: Maybe<String>, s_id: Maybe<String>) -> String:
  match r_id s_id:
    case Some{+receiver_id} Some{+sender_id}:
      from_sender from_receiver = child(sender, receiver_id, "cHJlZjAx c3VmZjAy", False{}) child(receiver, sender_id, "cHJlZjAx c3VmZjAy", True{})
      wrong_suffix = child(receiver, sender_id, "cHJlZjAx d3Jvbmc=", True{})
      transcript(receiver_id, sender_id, from_sender, from_receiver, wrong_suffix)
    case _ _:
      "identity derivation failed"

def demo() -> String:
  +receiver = wallet(17)
  +sender = wallet(29)
  derive(receiver, sender, identity(receiver), identity(sender))

def main() -> IO(Unit):
  do IO<Unit>:
    IO.print(demo())
    return Unit{}

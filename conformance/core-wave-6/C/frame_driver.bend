import Base
import ../../../pkgs/primitives/hash.bend as Hash
import ../../../pkgs/transactions/tx_frame.bend as Frame

# Track-local consumer-style driver for Wave-6 Track C (C06).
# Mirrors adapters/consumer/bridge.bend conventions: frame_eval takes a list
# of byte fields [[mode], input] and answers a status byte plus payload:
#   mode 0  decode exact    success: [0] ++ txid(32) ++ declared_len_be(4)
#                              ++ leftover_len_be(4) ++ leftover ++ payload
#   mode 1  decode stream   (same envelope; leftover is the unconsumed suffix)
#   mode 2  encode raw      success: [0] ++ framed bytes (proto 0x02BF)
#   failure (any mode):     [code] alone, codes:
#     1 bad-argument   2 bad-byte        3 truncated-header  4 trailing
#     5 bad-magic      6 bad-frame-vers. 7 bad-reserved      8 truncated-payload
#     9 resource-limit 10 txid-mismatch  11 bad-payload
# This file is the track-local stand-in for a production consumer op; the
# proposed production op number/codes are recorded in README.md for the
# integrator. Production bridge.bend is intentionally untouched here.

def frame_err_code(+e: Frame.TxFrameError) -> +List<U32>:
  match e:
    case Frame.BadByte{}:
      [2]
    case Frame.TruncatedHeader{}:
      [3]
    case Frame.TrailingBytes{}:
      [4]
    case Frame.BadMagic{}:
      [5]
    case Frame.BadFrameVersion{}:
      [6]
    case Frame.BadReserved{}:
      [7]
    case Frame.TruncatedPayload{}:
      [8]
    case Frame.ResourceLimitExceeded{}:
      [9]
    case Frame.TxidMismatch{}:
      [10]
    case Frame.BadPayload{_}:
      [11]

def be_len(+bs: +List<U32>) -> +List<U32>:
  Hash.put_u32_be(U32.from_nat(List.length(&2, U32, bs)))

def exact_done(r: Result<&2, &2, Frame.TxFrameError, Frame.TxFrame>) -> +List<U32>:
  match r:
    case Fail{e}:
      frame_err_code(e)
    case Done{fr}:
      match fr:
        case Frame.TxFrame{_, +txid, +payload, _}:
          0 <> List.append(&2, U32, txid,
            List.append(&2, U32, be_len(payload),
              List.append(&2, U32, [0, 0, 0, 0], payload)))

def stream_done(r: Result<&2, &2, Frame.TxFrameError, Frame.TxFrameStream>) -> +List<U32>:
  match r:
    case Fail{e}:
      frame_err_code(e)
    case Done{st}:
      match st:
        case Frame.TxFrameStream{fr, +leftover}:
          match fr:
            case Frame.TxFrame{_, +txid, +payload, _}:
              0 <> List.append(&2, U32, txid,
                List.append(&2, U32, be_len(payload),
                  List.append(&2, U32, be_len(leftover),
                    List.append(&2, U32, leftover, payload))))

def encode_done(r: Result<&2, &2, Frame.TxFrameError, +List<U32>>) -> +List<U32>:
  match r:
    case Fail{e}:
      frame_err_code(e)
    case Done{+framed}:
      0 <> framed

def dispatch_mode(is0: Bool, is1: Bool, is2: Bool, +input: +List<U32>) -> +List<U32>:
  match is0 is1 is2:
    case True{} _ _:
      exact_done(Frame.decode_frame_exact(input))
    case _ True{} _:
      stream_done(Frame.decode_frame_stream(input))
    case _ _ True{}:
      encode_done(Frame.encode_frame_raw(input))
    case _ _ _:
      [1]

def frame_eval(fields: +List<+List<U32>>) -> +List<U32>:
  match fields:
    case [[+mode], +input]:
      dispatch_mode(U32.is_eq(mode, 0), U32.is_eq(mode, 1), U32.is_eq(mode, 2), input)
    case _:
      [1]

def bridge_status(result: +List<U32>) -> String:
  match result:
    case status <> _:
      U32.show(status)
    case Nil{}:
      "invalid bridge result"

def main() -> IO(Unit):
  do IO<Unit>:
    IO.print(bridge_status(frame_eval([[0]])))
    return Unit{}

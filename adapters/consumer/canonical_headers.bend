import Base
import ../../pkgs/primitives/u64.bend as U64
import ../../pkgs/merkle/spv.bend as Spv

# Shared wire decoding for canonical header contexts in both consumer bridges.
def canonical_record(height: Maybe<U64.U64>, id: +List<U32>, header: Result<&2, &2, Spv.SpvError, Spv.BlockHeader>, rest: Maybe<&2, +List<Spv.CanonicalHeader>>) -> Maybe<&2, +List<Spv.CanonicalHeader>>:
  match height header rest:
    case Some{h} Done{value} Some{tail}:
      Some{Spv.CanonicalHeader{h, id, value} <> tail}
    case _ _ _:
      None{}

def canonical_records(fields: +List<+List<U32>>) -> Maybe<&2, +List<Spv.CanonicalHeader>>:
  match fields:
    case Nil{}:
      Some{[]}
    case height <> id <> header <> rest:
      canonical_record(U64.from_le_bytes(height), id, Spv.parse_header(header), canonical_records(rest))
    case _:
      None{}

import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/merkle/header_chain.bend as HC

def block_work(bits: U32) -> Result<&2, &2, HC.HeaderChainError, HC.U256>:
  HC.block_work(bits)

def u256_to_be_bytes(x: HC.U256) -> +List<U32>:
  HC.u256_to_be_bytes(x)

def u256_from_be_bytes(bs: +List<U32>) -> Maybe<HC.U256>:
  HC.u256_from_be_bytes(bs)

def genesis_tip() -> HC.ChainTip:
  HC.genesis_tip()

def extend_tip_raw(tip: HC.ChainTip, raw_headers: +List<+List<U32>>) -> Result<&2, &2, HC.HeaderChainError, HC.BatchResult>:
  HC.extend_tip_raw(tip, raw_headers)

def compare_fork_raw(ancestor: HC.ChainTip, current_raw: +List<+List<U32>>, candidate_raw: +List<+List<U32>>) -> Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>:
  HC.compare_fork_raw(ancestor, current_raw, candidate_raw)

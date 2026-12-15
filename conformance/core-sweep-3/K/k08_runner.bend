import Base
import ../../../pkgs/primitives/u64.bend as U64
import ../../../pkgs/merkle/spv.bend as Spv
import ../../../pkgs/merkle/header_chain.bend as HC

# Thin conversion-only runner for the W3-K08 confirmation-policy lane.
# Forwards to production HC symbols unchanged; no policy beyond the
# caller-supplied required threshold (LOCAL POLICY in header_chain.bend).

def u256_to_be_bytes(x: HC.U256) -> +List<U32>:
  HC.u256_to_be_bytes(x)

def u256_from_be_bytes(bs: +List<U32>) -> Maybe<HC.U256>:
  HC.u256_from_be_bytes(bs)

def extend_tip_raw(tip: HC.ChainTip, raw_headers: +List<+List<U32>>) -> Result<&2, &2, HC.HeaderChainError, HC.BatchResult>:
  HC.extend_tip_raw(tip, raw_headers)

def compare_fork_raw(ancestor: HC.ChainTip, current_raw: +List<+List<U32>>, candidate_raw: +List<+List<U32>>) -> Result<&2, &2, HC.HeaderChainError, HC.ForkDecision>:
  HC.compare_fork_raw(ancestor, current_raw, candidate_raw)

def confirmations(tip: HC.ChainTip, subject_height: U64.U64, required: U64.U64) -> HC.ConfirmationVerdict:
  HC.confirmations_verdict(tip, subject_height, required)

def extend_and_confirm(tip: HC.ChainTip, raw_headers: +List<+List<U32>>, subject_height: U64.U64, required: U64.U64) -> Result<&2, &2, HC.HeaderChainError, HC.ConfirmationVerdict>:
  HC.extend_tip_and_confirm_raw(tip, raw_headers, subject_height, required)

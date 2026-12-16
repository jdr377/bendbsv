import Base
import ../../../library.bend as Library
import ../../../pkgs/protocols/receive_discovery.bend as Rcv
import ../../../pkgs/primitives/u64.bend as U64

# S06 trace runner (Worker C, coordinator-fixed type imports) — thin typed
# wrappers over the PUBLIC library surface only (Library.receive_discovery_*,
# cap 1010), so compiling this proves a fresh caller can
# drive the BRC-155 transitions through library.bend. Type annotations use
# the direct pkgs import (Rcv) because Bend type names do not resolve
# through the nested Library.ReceiveDiscovery path; every call goes
# through the flat Library.receive_discovery_* wrappers so a missing
# library export fails this compile. Every callee signature is copied from
# pkgs/protocols/receive_discovery.bend:
#   counter:460 allocate_next:479 discover:415 unsee:422 adopt_receipt:639
#   adopt_delivery:646 can_discover:379 decide_delivery:322
#   decide_delivery_str:438 finish_delivery:343 commit_delivery:336
# State threading, serialization and credit assertions live in driver.mjs
# (host lane); Bend owns every state decision.

def s06_initial_receipt() -> Rcv.ReceiptState:
  Rcv.ReceiptState{U64.U64{0, 0}, Nil{}}

def s06_counter(+state: Rcv.ReceiptState) -> U64.U64:
  Library.receive_discovery_counter(state)

def s06_allocate(+state: Rcv.ReceiptState) -> Rcv.AllocateOutcome:
  Library.receive_discovery_allocate(state)

def s06_discover(+state: Rcv.ReceiptState, +index: U64.U64, +op: +List<U32>, result: Rcv.Ingestion) -> Rcv.ReceiptState:
  Library.receive_discovery_discover(state, index, op, result)

def s06_unsee(state: Rcv.ReceiptState, index: U64.U64, +op: +List<U32>) -> Rcv.ReceiptState:
  Library.receive_discovery_unsee(state, index, op)

def s06_can_discover(state: Rcv.ReceiptState, +index: U64.U64, +op: +List<U32>) -> Bool:
  Library.receive_discovery_can_discover(state, index, op)

def s06_adopt_receipt(saved: Bool, +candidate: Rcv.ReceiptState, +live: Rcv.ReceiptState) -> Rcv.ReceiptState:
  Library.receive_discovery_adopt_receipt(saved, candidate, live)

def s06_adopt_delivery(saved: Bool, +candidate: Rcv.DiscoverySourceState, +live: Rcv.DiscoverySourceState) -> Rcv.DiscoverySourceState:
  Library.receive_discovery_adopt_delivery(saved, candidate, live)

def s06_decide_str(+event: Rcv.DeliveredEvent, +state: Rcv.DiscoverySourceState) -> String:
  Library.receive_discovery_decide_str(event, state)

def s06_finish(+event: Rcv.DeliveredEvent, +state: Rcv.DiscoverySourceState, result: Rcv.Ingestion) -> Rcv.DiscoverySourceState:
  Library.receive_discovery_finish(event, state, result)

def s06_commit(decision: Rcv.DeliveryDecision, +state: Rcv.DiscoverySourceState) -> Rcv.DiscoverySourceState:
  Library.receive_discovery_commit(decision, state)

# Sweep 10 opcode registry (T02, coordinator-owned)

One registry for every consumer operation number. Producers and consumers must
agree exactly; a duplicate number or a mismatched dispatch constant fails
`check_opcode_registry.py`. Reserved numbers are recorded here but must NOT
appear in any producer/consumer surface until their lane lands (no advertising
unimplemented operations). Existing public numbers are never renumbered.

| Op | Name | Surface | Status |
|---|---|---|---|
| 1–30 | consumer raw/receipt/crypto/header ops | `consumer.mjs`, `bridge.bend` | shipped (unchanged) |
| 31 | OP_HTTP402 | — | RESERVED (T27, worker-f patch; not advertised) |
| 32–36 | BRC43/BRC77/BRC78 | wallet | shipped (unchanged) |
| 37–56 | wallet actions/queries/wire100/cert | wallet | shipped (unchanged) |
| 57 | OP_WALLET_RECEIVE_DISCOVER | wallet RCV1 | shipped (unchanged) |
| 58 | OP_WALLET_RECEIVE_ADOPT | wallet RCV1 | shipped (unchanged) |
| 59 | OP_WALLET_RECEIVE_ALLOCATE | wallet RCV1 | shipped (unchanged) |
| 60 | OP_WALLET_RECEIVE_UNSEE | wallet RCV1 | shipped (unchanged) |
| 61 | OP_WALLET_RECEIVE_DECIDE | wallet DSV1/EVT1 (`receiveDecide`) | implemented Sweep 10 T15 |
| 62 | OP_WALLET_RECEIVE_FINISH | wallet DSV1/EVT1 (`receiveFinish`) | implemented Sweep 10 T15 |
| 63 | OP_WALLET_RECEIVE_PRUNE | wallet RCV1 (`receivePrune`) | implemented Sweep 10 T16 |
| 64 | OP_WALLET_RECEIVE_DEEP_RESURRECT | wallet RCV1 (`receiveDeepResurrect`) | implemented Sweep 10 T16 |
| 65 | OP_WALLET_RECEIVE_RECOVER | wallet RCV1 (`receiveRecover`) | implemented Sweep 10 T16 |
| 66 | OP_PAY_IDENT | — | RESERVED (T18 PeerPay/DID; W9 proposal 61 superseded) |
| 67 | OP_CHIRP_URI | — | RESERVED (T19 CHIRP; W9 proposal 62 superseded) |
| 68 | OP_WALLET_DOCUMENT | - | RESERVED (T23 BRC-38 document; W9 proposal 63 superseded) |
| 69 | OP_WALLET_RECEIVE_GAP | wallet RCV1/GAP1 (`receiveGap`) | implemented Sweep 18 (incremental BRC-155 gap completion) |
| 70 | OP_BUMP | consumer (`consumer.mjs`, `bridge.bend`, `bendbsv_bump_*`) | implemented `bsv-av1e.52` (BRC-74 standalone BUMP validate/combine/toJson/fromJson/trim) |
| 71 | OP_BRC3 | wallet (`wallet.mjs`, `wallet_bridge.bend`, `bendbsv_brc3_*`) | implemented `bsv-av1e.57` (BRC-3 digital signature creation and verification via Interface100) |
| 72 | OP_BRC2 | wallet (`wallet.mjs`, `wallet_bridge.bend`, `bendbsv_brc2_*`) | implemented `bsv-av1e.58` (BRC-2 data encryption, decryption, and HMAC via Interface100) |
| 73 | OP_BRC103 | wallet (`wallet_brc103.mjs`, `wallet_bridge.bend`, `bendbsv_brc103`) | implemented `bsv-av1e.62` (BRC-103 mutual auth & cert exchange over AST1) |
| 74 | OP_BRC104 | wallet (`wallet_brc104.mjs`, `wallet_bridge.bend`, `bendbsv_brc104`) | implemented `bsv-av1e.63` (BRC-104 HTTP transport for BRC-103) |
| 75 | OP_BRC116 | wallet (`wallet_brc116.mjs`, `wallet_bridge.bend`, `bendbsv_brc116`) | implemented `bsv-av1e.65` (BRC-116/73 permissions, PACT, DSAP & manifest routing) |
| 76 | OP_BRC69_LINKAGE | wallet (`wallet_brc69.mjs`, `wallet_bridge.bend`, `bendbsv_brc69_linkage`) | implemented `bsv-av1e.66` (BRC-69/72/94/97 key linkage provers & verifiers) |
| 77 | OP_SPV_KNOWN | consumer (`consumer.mjs`, `bridge.bend`, `bendbsv_verify_spv_with_known`) | implemented `bsv-av1e.67` (BRC-96 agreed-parent BEEF V2 / Atomic SPV verification) |

Collision history: W9 `consumer/N21-N23-FINDINGS.md` proposed 61–65 for receive
decide/finish/prune/deep/recover; W9 `peerpay/proposed-consumer-patch.md`
separately proposed 61–63 for PayIdent/CHIRP/WalletDocument. Both must not be
pasted. This registry keeps 61–65 for receive (first proposed, demo-critical)
and moves the peerpay family to 66–68. HTTP402 keeps the W9-proposed free
slot 31. Operation numbers, suboperations (e.g. OP_HD/OP_SCRIPT style) and
typed status codes are separate namespaces.

Consistency surfaces checked by `check_opcode_registry.py`:
`adapters/consumer/protocol.h` enum, `wallet_bridge.bend` dispatch constants,
`wallet.mjs` constants, `wallet_worker.c` valid_count cases, `host.c`
`execute_raw` op uses, `bendbsv.h` symbols, `capabilities.json` opcodes/symbols.

import Base

# BRC-12 transaction input reference: 32-byte wire-order txid and U32 index.
type Outpoint is Data:
  Outpoint{txid: +List<U32>, vout: U32}

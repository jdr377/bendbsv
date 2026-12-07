import Base
import ../pkgs/transactions/tx_bytes.bend as TxBytes

# The ESM surface exposes the original checked result and every record field.
def decode_raw(+wire: +List<U32>) -> Result<&2, &2, TxBytes.TxWireError, TxBytes.TransactionBytes>:
  TxBytes.deserialize_checked(wire)
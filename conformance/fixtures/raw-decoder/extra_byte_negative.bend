import Base
import ../../../pkgs/transactions/raw_payload_spec.bend as Model
import ../../../pkgs/transactions/tx_bytes.bend as Wire

# RD-01 through RD-04. The amount occupies bytes 6 through 13. The script
# length is zero and the locktime is four bytes.
def record() -> Wire.TransactionBytes:
  Wire.TransactionBytes{1, [], [Wire.TxOutBytes{[1,2,3,4,5,6,7,8], []}], 2}

def spans() -> Model.PayloadSpans:
  Model.PayloadSpans{[1,0,0,0], [0], [], [1], [Model.OutputSpans{[0]}], [2,0,0,0]}

law consumes_exact_payload:
  {Model.holds([1,0,0,0,0,1,1,2,3,4,5,6,7,8,0,2,0,0,0], record(), spans()) == True{} : Bool}

def consumes_exact_payload():
  {==}

# Deliberately false control. The model may not consume the added final FF.
law accepts_extra_byte:
  {Model.holds([1,0,0,0,0,1,1,2,3,4,5,6,7,8,0,2,0,0,0,255], record(), spans()) == True{} : Bool}

def accepts_extra_byte():
  {==}
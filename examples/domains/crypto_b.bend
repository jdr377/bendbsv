import Base
import ../../pkgs/primitives/bytes.bend as Bytes
import ../../pkgs/primitives/fe256.bend as Fe256
import ../../pkgs/crypto/aes_gcm.bend as AesGcm

def hex_bs(+bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case h <> t:
      Bytes.byte_hex(h) ++ hex_bs(t)

def limb_bytes(+x: U32) -> +List<U32>:
  [U32.and(x, 255), U32.and(U32.shrn(x, 8n), 255), U32.and(U32.shrn(x, 16n), 255), U32.and(U32.shrn(x, 24n), 255)]

def limb8_bytes(l0: U32, l1: U32, l2: U32, l3: U32, l4: U32, l5: U32, l6: U32, l7: U32) -> +List<U32>:
  List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, List.append(&2, U32, limb_bytes(l0), limb_bytes(l1)), limb_bytes(l2)), limb_bytes(l3)), limb_bytes(l4)), limb_bytes(l5)), limb_bytes(l6)), limb_bytes(l7))

def hex32(f: Fe256.Fe256) -> String:
  match f:
    case Fe256.Fe256{l0, l1, l2, l3, l4, l5, l6, l7}:
      hex_bs(limb8_bytes(l0, l1, l2, l3, l4, l5, l6, l7))

def show_aes_enc(r: Result<&2, &2, AesGcm.GcmError, AesGcm.GcmBundle>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{_}:
      "encrypt-fail"

def show_aes_dec(r: Result<&2, &2, AesGcm.GcmError, +List<U32>>) -> String:
  match r:
    case Fail{_}:
      "tamper-rejected"
    case Done{_}:
      "tamper-accepted"

def show_aes_tamper(r: Result<&2, &2, AesGcm.GcmError, AesGcm.GcmBundle>, iv: +List<U32>, key: +List<U32>) -> String:
  match r:
    case Done{AesGcm.GcmBundle{ct, _}}:
      show_aes_dec(AesGcm.aes_gcm_decrypt(ct, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], iv, key, []))
    case Fail{_}:
      "encrypt-fail"

def aes_iv() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 7, 8, 9, 10]

def aes_key() -> +List<U32>:
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

def aes_pt() -> +List<U32>:
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]

def main() -> IO(Unit):
  +iv = aes_iv()
  +key = aes_key()
  +r = AesGcm.aes_gcm_encrypt(aes_pt(), iv, key, [])
  IO.bind(Unit, Unit, IO.print("case=aes_gcm.encrypt.roundtrip out=" ++ show_aes_enc(r) ++ "\n"), u01 =>
  IO.bind(Unit, Unit, IO.print("case=aes_gcm.decrypt.roundtrip out=" ++ show_aes_tamper(r, iv, key) ++ "\n"), u02 =>
  IO.bind(Unit, Unit, IO.print("case=fe256.p256.limb0 out=" ++ hex32(Fe256.p256()) ++ "\n"), u03 =>
  IO.exit(0))))

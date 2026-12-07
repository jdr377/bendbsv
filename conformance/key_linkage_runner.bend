import Base
import ../pkgs/crypto/brc43_contract.bend as Brc43
import ../pkgs/crypto/key_linkage.bend as KL

def nibble_hex(n: U32) -> String:
  match n:
    case 0: "0"
    case 1: "1"
    case 2: "2"
    case 3: "3"
    case 4: "4"
    case 5: "5"
    case 6: "6"
    case 7: "7"
    case 8: "8"
    case 9: "9"
    case 10: "a"
    case 11: "b"
    case 12: "c"
    case 13: "d"
    case 14: "e"
    case _: "f"

def byte_hex(+b: U32) -> String:
  String.concat([nibble_hex(U32.and(U32.shrn(b, 4n), 15)), nibble_hex(U32.and(b, 15))])

def bytes_hex(bs: +List<U32>) -> String:
  match bs:
    case Nil{}:
      ""
    case +h <> t:
      String.concat([byte_hex(h), bytes_hex(t)])

def level_of(tag: U32) -> Brc43.SecurityLevel:
  match tag:
    case 0:
      Brc43.Level0{}
    case 1:
      Brc43.Level1{}
    case _:
      Brc43.Level2{}

def fmt_err(e: KL.KeyLinkError) -> String:
  String.concat(["err:", KL.error_str(e)])

def fixture_brc2_decrypt.go(r: Result<&2, &2, KL.KeyLinkError, +List<U32>>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{pt}:
      String.concat(["ok:", bytes_hex(pt)])

def fixture_brc2_decrypt(+priv: +List<U32>, +pub: +List<U32>, +inv: +List<U32>, +ct: +List<U32>) -> String:
  fixture_brc2_decrypt.go(KL.brc2_decrypt(priv, pub, inv, ct))

def fixture_schnorr_prove.go(r: Result<&2, &2, KL.KeyLinkError, KL.RevealedProofBundle>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{KL.RevealedProofBundle{a_sec, s_sec, proof}}:
      String.concat(["ok:", bytes_hex(a_sec), ":", bytes_hex(s_sec), ":", bytes_hex(KL.serialize_schnorr_proof(proof))])

def fixture_schnorr_prove(+priv: +List<U32>, +cp: +List<U32>, +nonce: +List<U32>) -> String:
  fixture_schnorr_prove.go(KL.schnorr_prove(priv, cp, nonce))

def fixture_verify_bytes.go(r: Result<&2, &2, KL.KeyLinkError, KL.VerifiedCounterpartyLinkage>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{KL.VerifiedCounterpartyLinkage{_, _, _, e_bytes}}:
      String.concat(["ok:", bytes_hex(e_bytes)])

def fixture_verify_bytes(+a_sec: +List<U32>, +b_sec: +List<U32>, +s_sec: +List<U32>, +proof_bytes: +List<U32>) -> String:
  fixture_verify_bytes.go(KL.verify_counterparty_linkage_bytes(a_sec, b_sec, s_sec, proof_bytes))

def fixture_cp_rev.child(r: Result<&2, &2, KL.KeyLinkError, +List<U32>>, +s_sec: +List<U32>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{child_pub}:
      String.concat(["ok:", bytes_hex(s_sec), ":", bytes_hex(child_pub)])

def fixture_cp_rev.inv(ri: Result<&2, &2, KL.KeyLinkError, Brc43.Invoice43>, v: KL.VerifiedCounterpartyLinkage, +prover: +List<U32>, +s_sec: +List<U32>) -> String:
  match ri:
    case Fail{e}:
      fmt_err(e)
    case Done{inv}:
      fixture_cp_rev.child(KL.derive_child_public_from_verified(v, prover, inv), s_sec)

def fixture_cp_rev.go(r: Result<&2, &2, KL.KeyLinkError, KL.VerifiedCounterpartyLinkage>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{KL.VerifiedCounterpartyLinkage{+a_sec, +b_sec, +s_sec, +e_bs}}:
      fixture_cp_rev.inv(KL.make_invoice43_local(Brc43.Level2{}, "social", "4"), KL.VerifiedCounterpartyLinkage{a_sec, b_sec, s_sec, e_bs}, a_sec, s_sec)

def fixture_cp_revelation(+v_priv: +List<U32>, +prover: +List<U32>, +verifier: +List<U32>, +cp: +List<U32>, +rev_time: String, +enc_link: +List<U32>, +enc_proof: +List<U32>) -> String:
  fixture_cp_rev.go(KL.decrypt_and_verify_counterparty_revelation(v_priv, KL.CounterpartyRevelation{prover, verifier, cp, rev_time, enc_link, enc_proof}))

def fixture_spec_rev.child(r: Result<&2, &2, KL.KeyLinkError, +List<U32>>, +offset: +List<U32>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{child_pub}:
      String.concat(["unverified:", bytes_hex(offset), ":", bytes_hex(child_pub)])

def fixture_spec_rev.go(r: Result<&2, &2, KL.KeyLinkError, KL.UnverifiedSpecificLinkage>) -> String:
  match r:
    case Fail{e}:
      fmt_err(e)
    case Done{KL.UnverifiedSpecificLinkage{+prover, _, _, +offset, _}}:
      fixture_spec_rev.child(KL.derive_child_public_from_offset(offset, prover), offset)

def fixture_spec_revelation(+v_priv: +List<U32>, +prover: +List<U32>, +verifier: +List<U32>, +cp: +List<U32>, +level_tag: U32, +proto: String, +key_id: String, +enc_link: +List<U32>, +enc_proof: +List<U32>) -> String:
  fixture_spec_rev.go(KL.decrypt_and_check_specific_revelation(v_priv, KL.SpecificRevelation{prover, verifier, cp, level_of(level_tag), proto, key_id, enc_link, enc_proof}))

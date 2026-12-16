import Base
import ../pkgs/protocols/inscriptions.bend as Insc

# Contract-boundary runner for the inscriptions suites (bsv-plan-cat-inscriptions).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# The pinned constants are byte-identical to the BRC texts:
#   BRC-160: envelope grammar (0160.md); BRC-217: the two OP_RETURN forms
#   and Case A/B verifier vectors (0217.md); BRC-370: public reveal (3.1/3.4),
#   targeted grant (4.1/4.2, Case B signed range bytes) and BIE1 wrap (4.4,
#   Case C) (0370.md). Local BRC text wins over ts-stack behavior.

def strip_lf(+s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_lf(rest)}

def split_pipe_go(+s: String, +acc: String, +fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.append(&2, String, fields, [acc])
    case SCon{Chr{124}, rest}:
      split_pipe_go(rest, SNil{}, List.append(&2, String, fields, [acc]))
    case SCon{c, rest}:
      split_pipe_go(rest, acc ++ SCon{c, SNil{}}, fields)

def split_pipe(+s: String) -> +List<String>:
  split_pipe_go(s, SNil{}, Nil{})

def result_tag(e: Insc.InscriptionError) -> String:
  match e:
    case Insc.NotAnEnvelope{}:
      "NotAnEnvelope"
    case Insc.BadEnvelopeOrder{}:
      "BadEnvelopeOrder"
    case Insc.BadFieldTag{}:
      "BadFieldTag"
    case Insc.BadContentType{}:
      "BadContentType"
    case Insc.BadEnvelopeContent{}:
      "BadEnvelopeContent"
    case Insc.BadParent{}:
      "BadParent"
    case Insc.MissingReturn{}:
      "MissingReturn"
    case Insc.StrandedReturn{}:
      "StrandedReturn"
    case Insc.BadSectionOrder{}:
      "BadSectionOrder"
    case Insc.BadMinimalPush{}:
      "BadMinimalPush"
    case Insc.BadAuthorPrefix{}:
      "BadAuthorPrefix"
    case Insc.BadSigningAddress{}:
      "BadSigningAddress"
    case Insc.BadAlgorithm{}:
      "BadAlgorithm"
    case Insc.BadSignatureBytes{}:
      "BadSignatureBytes"
    case Insc.BadSignatureHeader{}:
      "BadSignatureHeader"
    case Insc.BadSignatureLowS{}:
      "BadSignatureLowS"
    case Insc.SignatureRecoveryFailed{}:
      "SignatureRecoveryFailed"
    case Insc.SignatureVerificationFailed{}:
      "SignatureVerificationFailed"
    case Insc.SigningAddressMismatch{}:
      "SigningAddressMismatch"
    case Insc.BadSelector{}:
      "BadSelector"
    case Insc.ScriptParseFailed{}:
      "ScriptParseFailed"
    case Insc.BadPublicReveal{}:
      "BadPublicReveal"
    case Insc.BadRevealPush{}:
      "BadRevealPush"
    case Insc.BadScriptId{}:
      "BadScriptId"
    case Insc.BadDataKey{}:
      "BadDataKey"
    case Insc.BadOutpointText{}:
      "BadOutpointText"
    case Insc.BadGrantMagic{}:
      "BadGrantMagic"
    case Insc.BadGrantVersion{}:
      "BadGrantVersion"
    case Insc.BadGrantHex{}:
      "BadGrantHex"
    case Insc.BadOwnerKey{}:
      "BadOwnerKey"
    case Insc.BadRecipientKey{}:
      "BadRecipientKey"
    case Insc.BadGrantTimestamp{}:
      "BadGrantTimestamp"
    case Insc.BadGrantSignature{}:
      "BadGrantSignature"
    case Insc.BadGrantLength{}:
      "BadGrantLength"
    case Insc.BadWrapEncoding{}:
      "BadWrapEncoding"
    case Insc.MissingDependency{}:
      "MissingDependency"

def envelope_result_tag(r: Result<&2, &2, Insc.InscriptionError, Insc.Envelope>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def transcript_result_tag(r: Result<&2, &2, Insc.InscriptionError, Insc.Transcript>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def reveal_result_tag(r: Result<&2, &2, Insc.InscriptionError, Insc.PublicReveal>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def grant_result_tag(r: Result<&2, &2, Insc.InscriptionError, Insc.Grant>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

# Wave 7 P01: exact-payload grant comparison. grant_ok() is the independently
# fixed Case B grant (copied field-for-field from the BRC-370 Case B law input);
# every returned field must equal it, not merely the Done tag.
def grant_bool_tag(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "payload-mismatch"

def grant_fields_ok(magic: String, v: U32, key_commitment: String, outpoint: String, owner: String, recipient: String, script_id: String, ts: String, sig: String, wrap: String) -> Bool:
  String.eq(magic, "TKRG1") && U32.is_eq(v, 1) && String.eq(key_commitment, "759c4f37b144f98eabcd42bc03aea46cc4b26894e6cf7ca5ff5265b3fe788df7") && String.eq(outpoint, "abababababababababababababababababababababababababababababababab:0") && String.eq(owner, "0288b121a146a47c669a068f4393c5f31db931649b6781678775c2a88295dfcf5f") && String.eq(recipient, "025a802d3f17d2bfa777b5025e8c1a245863d2b446d8ab9476b7455f3a8299e356") && String.eq(script_id, "0e5d1c0f30460fb85e7a72c994284831167273d6274de8f538f80e65100eeaca") && String.eq(ts, "1730000000000") && String.eq(sig, "30440220798faf2dd6a77957f79566b9eb7df1b2ecee65293651ec4eec79feb00db0e761022041775713b4387d92fc85753d1a9db605084cfb12e8cf1d00b8244a885b7a1f0f") && String.eq(wrap, "QklFMQPG0+/I43vcAZMXpJOu0YJkE7oLxTwbzTehmPJBSRn6UaPXlgd06BKxPH3p5Vv7MA5YI8ba0g0halnKDXrT4lcSDMH+724CBWFByxROMAYQSUXP8dpoQO/46N1P/Nu8uD1bDQDjKLUcX/pAeZXO4fqx8pc+GtZTUZX/3m/odMJhaayMkoehse9kkrpl7MC8EPFn8io3RflNyFAktETeOd8y3+EPhdpHIQL8VJcAygMOfB0OF6LTkylWoA8Yjz4uFgw25RUwb41eH5D4SLzjxVDeyftVFFFTXH2FX3v4D7S9HA==")

def grant_exact_tag(r: Result<&2, &2, Insc.InscriptionError, Insc.Grant>) -> String:
  match r:
    case Done{Insc.Grant{magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap}}:
      grant_bool_tag(grant_fields_ok(magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap))
    case Fail{e}:
      result_tag(e)

def grant_mismatch_control(r: Result<&2, &2, Insc.InscriptionError, Insc.Grant>, +want_ts: String) -> String:
  match r:
    case Done{Insc.Grant{magic, v, key_commitment, outpoint, owner, recipient, script_id, ts, sig, wrap}}:
      grant_bool_tag(String.eq(magic, "TKRG1") && U32.is_eq(v, 1) && String.eq(key_commitment, "759c4f37b144f98eabcd42bc03aea46cc4b26894e6cf7ca5ff5265b3fe788df7") && String.eq(outpoint, "abababababababababababababababababababababababababababababababab:0") && String.eq(owner, "0288b121a146a47c669a068f4393c5f31db931649b6781678775c2a88295dfcf5f") && String.eq(recipient, "025a802d3f17d2bfa777b5025e8c1a245863d2b446d8ab9476b7455f3a8299e356") && String.eq(script_id, "0e5d1c0f30460fb85e7a72c994284831167273d6274de8f538f80e65100eeaca") && String.eq(ts, want_ts) && String.eq(sig, "30440220798faf2dd6a77957f79566b9eb7df1b2ecee65293651ec4eec79feb00db0e761022041775713b4387d92fc85753d1a9db605084cfb12e8cf1d00b8244a885b7a1f0f") && String.eq(wrap, "QklFMQPG0+/I43vcAZMXpJOu0YJkE7oLxTwbzTehmPJBSRn6UaPXlgd06BKxPH3p5Vv7MA5YI8ba0g0halnKDXrT4lcSDMH+724CBWFByxROMAYQSUXP8dpoQO/46N1P/Nu8uD1bDQDjKLUcX/pAeZXO4fqx8pc+GtZTUZX/3m/odMJhaayMkoehse9kkrpl7MC8EPFn8io3RflNyFAktETeOd8y3+EPhdpHIQL8VJcAygMOfB0OF6LTkylWoA8Yjz4uFgw25RUwb41eH5D4SLzjxVDeyftVFFFTXH2FX3v4D7S9HA=="))
    case Fail{e}:
      result_tag(e)


def wrap_result_tag(r: Result<&2, &2, Insc.InscriptionError, Insc.Bie1Blob>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def port_tag(p: Insc.InscriptionPort) -> String:
  match p:
    case Insc.Unavailable{}:
      "Unavailable"
    case Insc.Available{}:
      "Available"

def needed_result_tag(r: Result<&2, &2, Insc.InscriptionError, Unit>) -> String:
  match r:
    case Fail{e}:
      result_tag(e)
    case Done{_}:
      "ok"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def env_bytes() -> +List<U32>:
  [0, 99, 3, 111, 114, 100, 81, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104]

def alias_bytes() -> +List<U32>:
  [0, 99, 3, 111, 114, 100, 1, 1, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 1, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104]

def parent_bytes() -> +List<U32>:
  [0, 99, 3, 111, 114, 100, 81, 24, 97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 111, 99, 116, 101, 116, 45, 115, 116, 114, 101, 97, 109, 83, 36, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 171, 0, 0, 0, 0, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104]

def no_ct_bytes() -> +List<U32>:
  [0, 99, 3, 111, 114, 100, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104]

def case_a_bytes() -> +List<U32>:
  [118, 169, 20, 30, 70, 92, 180, 45, 222, 54, 238, 234, 197, 196, 166, 135, 69, 178, 105, 168, 68, 214, 102, 136, 172, 0, 99, 3, 111, 114, 100, 81, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104, 106, 34, 49, 80, 117, 81, 97, 55, 75, 54, 50, 77, 105, 75, 67, 116, 115, 115, 83, 76, 75, 121, 49, 107, 104, 53, 54, 87, 87, 85, 55, 77, 116, 85, 82, 53, 3, 83, 69, 84, 3, 97, 112, 112, 3, 97, 112, 112, 4, 116, 121, 112, 101, 3, 111, 114, 100, 4, 110, 97, 109, 101, 3, 79, 110, 101, 1, 124, 34, 49, 53, 80, 99, 105, 72, 71, 50, 50, 83, 78, 76, 81, 74, 88, 77, 111, 83, 85, 97, 87, 86, 105, 55, 87, 83, 113, 99, 55, 104, 67, 102, 118, 97, 34, 49, 67, 104, 101, 53, 116, 119, 69, 106, 77, 81, 90, 102, 52, 104, 101, 106, 115, 114, 90, 56, 103, 107, 112, 54, 83, 71, 71, 84, 77, 104, 88, 112, 66, 13, 66, 73, 84, 67, 79, 73, 78, 95, 69, 67, 68, 83, 65, 65, 32, 33, 60, 45, 50, 181, 142, 179, 162, 194, 129, 60, 185, 9, 219, 213, 198, 107, 48, 135, 126, 248, 134, 40, 128, 48, 78, 232, 187, 62, 183, 170, 183, 98, 116, 32, 75, 124, 11, 80, 143, 240, 42, 172, 210, 110, 177, 253, 253, 62, 37, 138, 252, 90, 164, 228, 28, 52, 123, 228, 231, 55, 40, 7, 126, 2, 45, 49]

def case_b_bytes() -> +List<U32>:
  [118, 169, 20, 30, 70, 92, 180, 45, 222, 54, 238, 234, 197, 196, 166, 135, 69, 178, 105, 168, 68, 214, 102, 136, 172, 0, 99, 3, 111, 114, 100, 81, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104, 106, 34, 49, 53, 80, 99, 105, 72, 71, 50, 50, 83, 78, 76, 81, 74, 88, 77, 111, 83, 85, 97, 87, 86, 105, 55, 87, 83, 113, 99, 55, 104, 67, 102, 118, 97, 34, 49, 67, 104, 101, 53, 116, 119, 69, 106, 77, 81, 90, 102, 52, 104, 101, 106, 115, 114, 90, 56, 103, 107, 112, 54, 83, 71, 71, 84, 77, 104, 88, 112, 66, 13, 66, 73, 84, 67, 79, 73, 78, 95, 69, 67, 68, 83, 65, 65, 32, 63, 189, 64, 85, 3, 225, 184, 192, 69, 156, 183, 102, 3, 227, 161, 130, 33, 152, 116, 84, 201, 48, 7, 160, 230, 146, 125, 148, 116, 200, 40, 242, 84, 91, 157, 8, 187, 208, 249, 230, 38, 230, 204, 13, 111, 153, 175, 117, 163, 66, 180, 111, 139, 23, 38, 89, 152, 233, 206, 131, 37, 252, 73, 237, 2, 45, 49]

def stranded_bytes() -> +List<U32>:
  [118, 169, 20, 30, 70, 92, 180, 45, 222, 54, 238, 234, 197, 196, 166, 135, 69, 178, 105, 168, 68, 214, 102, 136, 172, 0, 99, 3, 111, 114, 100, 81, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104, 0, 106, 34, 49, 80, 117, 81, 97, 55, 75, 54, 50, 77, 105, 75, 67, 116, 115, 115, 83, 76, 75, 121, 49, 107, 104, 53, 54, 87, 87, 85, 55, 77, 116, 85, 82, 53, 3, 83, 69, 84, 3, 97, 112, 112, 3, 97, 112, 112, 4, 116, 121, 112, 101, 3, 111, 114, 100, 4, 110, 97, 109, 101, 3, 79, 110, 101, 1, 124, 34, 49, 53, 80, 99, 105, 72, 71, 50, 50, 83, 78, 76, 81, 74, 88, 77, 111, 83, 85, 97, 87, 86, 105, 55, 87, 83, 113, 99, 55, 104, 67, 102, 118, 97, 34, 49, 67, 104, 101, 53, 116, 119, 69, 106, 77, 81, 90, 102, 52, 104, 101, 106, 115, 114, 90, 56, 103, 107, 112, 54, 83, 71, 71, 84, 77, 104, 88, 112, 66, 13, 66, 73, 84, 67, 79, 73, 78, 95, 69, 67, 68, 83, 65, 65, 32, 33, 60, 45, 50, 181, 142, 179, 162, 194, 129, 60, 185, 9, 219, 213, 198, 107, 48, 135, 126, 248, 134, 40, 128, 48, 78, 232, 187, 62, 183, 170, 183, 98, 116, 32, 75, 124, 11, 80, 143, 240, 42, 172, 210, 110, 177, 253, 253, 62, 37, 138, 252, 90, 164, 228, 28, 52, 123, 228, 231, 55, 40, 7, 126, 2, 45, 49]

def reversed_bytes() -> +List<U32>:
  [118, 169, 20, 30, 70, 92, 180, 45, 222, 54, 238, 234, 197, 196, 166, 135, 69, 178, 105, 168, 68, 214, 102, 136, 172, 0, 99, 3, 111, 114, 100, 81, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104, 106, 34, 49, 80, 117, 81, 97, 55, 75, 54, 50, 77, 105, 75, 67, 116, 115, 115, 83, 76, 75, 121, 49, 107, 104, 53, 54, 87, 87, 85, 55, 77, 116, 85, 82, 53, 3, 83, 69, 84, 3, 97, 112, 112, 3, 97, 112, 112, 4, 116, 121, 112, 101, 3, 111, 114, 100, 4, 110, 97, 109, 101, 3, 79, 110, 101, 1, 124, 34, 49, 53, 80, 99, 105, 72, 71, 50, 50, 83, 78, 76, 81, 74, 88, 77, 111, 83, 85, 97, 87, 86, 105, 55, 87, 83, 113, 99, 55, 104, 67, 102, 118, 97, 13, 66, 73, 84, 67, 79, 73, 78, 95, 69, 67, 68, 83, 65, 34, 49, 67, 104, 101, 53, 116, 119, 69, 106, 77, 81, 90, 102, 52, 104, 101, 106, 115, 114, 90, 56, 103, 107, 112, 54, 83, 71, 71, 84, 77, 104, 88, 112, 66, 65, 32, 33, 60, 45, 50, 181, 142, 179, 162, 194, 129, 60, 185, 9, 219, 213, 198, 107, 48, 135, 126, 248, 134, 40, 128, 48, 78, 232, 187, 62, 183, 170, 183, 98, 116, 32, 75, 124, 11, 80, 143, 240, 42, 172, 210, 110, 177, 253, 253, 62, 37, 138, 252, 90, 164, 228, 28, 52, 123, 228, 231, 55, 40, 7, 126, 2, 45, 49]

def bad_selector_bytes() -> +List<U32>:
  [118, 169, 20, 30, 70, 92, 180, 45, 222, 54, 238, 234, 197, 196, 166, 135, 69, 178, 105, 168, 68, 214, 102, 136, 172, 0, 99, 3, 111, 114, 100, 81, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110, 0, 13, 104, 101, 108, 108, 111, 32, 111, 114, 100, 105, 110, 97, 108, 104, 106, 34, 49, 80, 117, 81, 97, 55, 75, 54, 50, 77, 105, 75, 67, 116, 115, 115, 83, 76, 75, 121, 49, 107, 104, 53, 54, 87, 87, 85, 55, 77, 116, 85, 82, 53, 3, 83, 69, 84, 3, 97, 112, 112, 3, 97, 112, 112, 4, 116, 121, 112, 101, 3, 111, 114, 100, 4, 110, 97, 109, 101, 3, 79, 110, 101, 1, 124, 34, 49, 53, 80, 99, 105, 72, 71, 50, 50, 83, 78, 76, 81, 74, 88, 77, 111, 83, 85, 97, 87, 86, 105, 55, 87, 83, 113, 99, 55, 104, 67, 102, 118, 97, 34, 49, 67, 104, 101, 53, 116, 119, 69, 106, 77, 81, 90, 102, 52, 104, 101, 106, 115, 114, 90, 56, 103, 107, 112, 54, 83, 71, 71, 84, 77, 104, 88, 112, 66, 13, 66, 73, 84, 67, 79, 73, 78, 95, 69, 67, 68, 83, 65, 65, 32, 33, 60, 45, 50, 181, 142, 179, 162, 194, 129, 60, 185, 9, 219, 213, 198, 107, 48, 135, 126, 248, 134, 40, 128, 48, 78, 232, 187, 62, 183, 170, 183, 98, 116, 32, 75, 124, 11, 80, 143, 240, 42, 172, 210, 110, 177, 253, 253, 62, 37, 138, 252, 90, 164, 228, 28, 52, 123, 228, 231, 55, 40, 7, 126, 2, 45, 50]

def reveal_bytes() -> +List<U32>:
  [0, 106, 6, 84, 75, 79, 82, 86, 49, 32, 14, 93, 28, 15, 48, 70, 15, 184, 94, 122, 114, 201, 148, 40, 72, 49, 22, 114, 115, 214, 39, 77, 232, 245, 56, 248, 14, 101, 16, 14, 234, 202, 32, 174, 29, 170, 168, 199, 27, 28, 152, 219, 233, 255, 133, 195, 153, 91, 29, 62, 178, 223, 225, 35, 206, 30, 204, 34, 53, 145, 230, 165, 162, 27, 156, 66, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 58, 48]

def trailing_bytes() -> +List<U32>:
  [0, 106, 6, 84, 75, 79, 82, 86, 49, 32, 14, 93, 28, 15, 48, 70, 15, 184, 94, 122, 114, 201, 148, 40, 72, 49, 22, 114, 115, 214, 39, 77, 232, 245, 56, 248, 14, 101, 16, 14, 234, 202, 32, 174, 29, 170, 168, 199, 27, 28, 152, 219, 233, 255, 133, 195, 153, 91, 29, 62, 178, 223, 225, 35, 206, 30, 204, 34, 53, 145, 230, 165, 162, 27, 156, 66, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 97, 98, 58, 48, 81]

def bad_outpoint_bytes() -> +List<U32>:
  [0, 106, 6, 84, 75, 79, 82, 86, 49, 32, 14, 93, 28, 15, 48, 70, 15, 184, 94, 122, 114, 201, 148, 40, 72, 49, 22, 114, 115, 214, 39, 77, 232, 245, 56, 248, 14, 101, 16, 14, 234, 202, 32, 174, 29, 170, 168, 199, 27, 28, 152, 219, 233, 255, 133, 195, 153, 91, 29, 62, 178, 223, 225, 35, 206, 30, 204, 34, 53, 145, 230, 165, 162, 27, 156, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 65, 66, 58, 48]


def grant_ok() -> Insc.Grant:
  Insc.Grant{"TKRG1", 1, "759c4f37b144f98eabcd42bc03aea46cc4b26894e6cf7ca5ff5265b3fe788df7", "abababababababababababababababababababababababababababababababab:0", "0288b121a146a47c669a068f4393c5f31db931649b6781678775c2a88295dfcf5f", "025a802d3f17d2bfa777b5025e8c1a245863d2b446d8ab9476b7455f3a8299e356", "0e5d1c0f30460fb85e7a72c994284831167273d6274de8f538f80e65100eeaca", "1730000000000", "30440220798faf2dd6a77957f79566b9eb7df1b2ecee65293651ec4eec79feb00db0e761022041775713b4387d92fc85753d1a9db605084cfb12e8cf1d00b8244a885b7a1f0f", "QklFMQPG0+/I43vcAZMXpJOu0YJkE7oLxTwbzTehmPJBSRn6UaPXlgd06BKxPH3p5Vv7MA5YI8ba0g0halnKDXrT4lcSDMH+724CBWFByxROMAYQSUXP8dpoQO/46N1P/Nu8uD1bDQDjKLUcX/pAeZXO4fqx8pc+GtZTUZX/3m/odMJhaayMkoehse9kkrpl7MC8EPFn8io3RflNyFAktETeOd8y3+EPhdpHIQL8VJcAygMOfB0OF6LTkylWoA8Yjz4uFgw25RUwb41eH5D4SLzjxVDeyftVFFFTXH2FX3v4D7S9HA=="}

def grant_case_b_verdict() -> String:
  +r = Insc.grant_check(grant_ok())
  grant_bool_tag(String.eq(grant_exact_tag(r), "ok") && String.eq(grant_mismatch_control(r, "1730000000001"), "payload-mismatch"))

def grant_bad_magic() -> Insc.Grant:
  Insc.Grant{"TKRG0", 1, "759c4f37b144f98eabcd42bc03aea46cc4b26894e6cf7ca5ff5265b3fe788df7", "abababababababababababababababababababababababababababababababab:0", "0288b121a146a47c669a068f4393c5f31db931649b6781678775c2a88295dfcf5f", "025a802d3f17d2bfa777b5025e8c1a245863d2b446d8ab9476b7455f3a8299e356", "0e5d1c0f30460fb85e7a72c994284831167273d6274de8f538f80e65100eeaca", "1730000000000", "30440220798faf2dd6a77957f79566b9eb7df1b2ecee65293651ec4eec79feb00db0e761022041775713b4387d92fc85753d1a9db605084cfb12e8cf1d00b8244a885b7a1f0f", "QklFMQPG0+/I43vcAZMXpJOu0YJkE7oLxTwbzTehmPJBSRn6UaPXlgd06BKxPH3p5Vv7MA5YI8ba0g0halnKDXrT4lcSDMH+724CBWFByxROMAYQSUXP8dpoQO/46N1P/Nu8uD1bDQDjKLUcX/pAeZXO4fqx8pc+GtZTUZX/3m/odMJhaayMkoehse9kkrpl7MC8EPFn8io3RflNyFAktETeOd8y3+EPhdpHIQL8VJcAygMOfB0OF6LTkylWoA8Yjz4uFgw25RUwb41eH5D4SLzjxVDeyftVFFFTXH2FX3v4D7S9HA=="}

def grant_bad_ts() -> Insc.Grant:
  Insc.Grant{"TKRG1", 1, "759c4f37b144f98eabcd42bc03aea46cc4b26894e6cf7ca5ff5265b3fe788df7", "abababababababababababababababababababababababababababababababab:0", "0288b121a146a47c669a068f4393c5f31db931649b6781678775c2a88295dfcf5f", "025a802d3f17d2bfa777b5025e8c1a245863d2b446d8ab9476b7455f3a8299e356", "0e5d1c0f30460fb85e7a72c994284831167273d6274de8f538f80e65100eeaca", "017300000000000", "30440220798faf2dd6a77957f79566b9eb7df1b2ecee65293651ec4eec79feb00db0e761022041775713b4387d92fc85753d1a9db605084cfb12e8cf1d00b8244a885b7a1f0f", "QklFMQPG0+/I43vcAZMXpJOu0YJkE7oLxTwbzTehmPJBSRn6UaPXlgd06BKxPH3p5Vv7MA5YI8ba0g0halnKDXrT4lcSDMH+724CBWFByxROMAYQSUXP8dpoQO/46N1P/Nu8uD1bDQDjKLUcX/pAeZXO4fqx8pc+GtZTUZX/3m/odMJhaayMkoehse9kkrpl7MC8EPFn8io3RflNyFAktETeOd8y3+EPhdpHIQL8VJcAygMOfB0OF6LTkylWoA8Yjz4uFgw25RUwb41eH5D4SLzjxVDeyftVFFFTXH2FX3v4D7S9HA=="}

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "insc-envelope-ok":
      envelope_result_tag(Insc.envelope_check(env_bytes()))
    case "insc-envelope-alias-tags-ok":
      envelope_result_tag(Insc.envelope_check(alias_bytes()))
    case "insc-envelope-parent-36-ok":
      envelope_result_tag(Insc.envelope_check(parent_bytes()))
    case "insc-envelope-missing-content-type":
      envelope_result_tag(Insc.envelope_check(no_ct_bytes()))
    case "insc-transcript-case-a-ok":
      transcript_result_tag(Insc.transcript_check(case_a_bytes()))
    case "insc-transcript-case-b-ok":
      transcript_result_tag(Insc.transcript_check(case_b_bytes()))
    case "insc-transcript-stranded":
      transcript_result_tag(Insc.transcript_check(stranded_bytes()))
    case "insc-transcript-reversed-order":
      transcript_result_tag(Insc.transcript_check(reversed_bytes()))
    case "insc-transcript-bad-selector":
      transcript_result_tag(Insc.transcript_check(bad_selector_bytes()))
    case "insc-reveal-public-ok":
      reveal_result_tag(Insc.reveal_public_check(reveal_bytes()))
    case "insc-reveal-public-trailing":
      reveal_result_tag(Insc.reveal_public_check(trailing_bytes()))
    case "insc-reveal-public-bad-outpoint":
      reveal_result_tag(Insc.reveal_public_check(bad_outpoint_bytes()))
    case "insc-grant-case-b-ok":
      grant_case_b_verdict()
    case "insc-grant-bad-magic":
      grant_result_tag(Insc.grant_check(grant_bad_magic()))
    case "insc-grant-bad-ts":
      grant_result_tag(Insc.grant_check(grant_bad_ts()))
    case "insc-wrap-case-c-ok":
      wrap_result_tag(Insc.wrap_shape("QklFMQPG0+/I43vcAZMXpJOu0YJkE7oLxTwbzTehmPJBSRn6UaPXlgd06BKxPH3p5Vv7MA5YI8ba0g0halnKDXrT4lcSDMH+724CBWFByxROMAYQSUXP8dpoQO/46N1P/Nu8uD1bDQDjKLUcX/pAeZXO4fqx8pc+GtZTUZX/3m/odMJhaayMkoehse9kkrpl7MC8EPFn8io3RflNyFAktETeOd8y3+EPhdpHIQL8VJcAygMOfB0OF6LTkylWoA8Yjz4uFgw25RUwb41eH5D4SLzjxVDeyftVFFFTXH2FX3v4D7S9HA=="))
    case "insc-wrap-bad-prefix":
      wrap_result_tag(Insc.wrap_shape("WElFMQICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgMDAwMDAwMDAwMDAwMDAwMEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBA=="))
    case "insc-ecdsa-recovery-port-unavailable":
      port_tag(Insc.ecdsa_recovery_port_availability())
    case "insc-key-release-port-unavailable":
      port_tag(Insc.key_release_port_availability())
    case "insc-needed-backend-missing":
      needed_result_tag(Insc.needed_backend_result())
    case _:
      "UNKNOWN-CAPABILITY"

def run_fields(r: +List<String>) -> (String & Bool):
  match r:
    case +id <> +r1:
      match r1:
        case +cap <> +rest:
          match rest:
            case +kind <> +ev:
              match ev:
                case +value <> Nil{}:
                  expect_value(id, pick_verdicts(cap), value)
                case _:
                  verdict_go(id, False{}, "too-many-fields")
            case _:
              verdict_go(id, False{}, "missing-value")
        case _:
          verdict_go(id, False{}, "short-line")
    case _:
      ("FAIL bad-line empty", False{})

def run_line(+line: String) -> (String & Bool):
  run_fields(split_pipe(line))

def result_line(fails: Nat) -> String:
  match fails:
    case 0n:
      "RESULT ok\n"
    case _:
      "RESULT fail\n"

def exit_code(fails: Nat) -> U32:
  match fails:
    case 0n:
      0
    case _:
      1

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +passes: Nat, +fails: Nat) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), u => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (file2, r):
              match r:
                case Done{raw}:
                  match raw:
                    case SNil{}:
                      IO.bind(Unit, Unit, IO.print(result_line(fails)), u => IO.exit(exit_code(fails)))
                    case _:
                      fixture_loop(p, Some{run_line(strip_lf(raw))}, (file2, Done{SNil{}}), passes, fails)
                case Fail{_}:
                  IO.exit(2)
        case Some{v}:
          match v:
            case (verdict_line, is_pass):
              match is_pass:
                case True{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, (passes + 1n : Nat), fails)))
                case False{}:
                  match pair:
                    case (file2, _):
                      IO.bind(Unit, Unit, IO.print(verdict_line ++ "\n"), u =>
                        IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file2, 65536), pair2 => fixture_loop(p, None{}, pair2, passes, (fails + 1n : Nat))))


def run_file(r: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match r:
    case Done{f}:
      IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(f, 65536),
              pair => fixture_loop(65536n, None{}, pair, 0n, 0n))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), u => IO.exit(2))


def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: inscriptions_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: inscriptions_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))

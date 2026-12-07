import Base
import ../pkgs/protocols/outpoint_metadata.bend as Om
import ../pkgs/primitives/u64.bend as U64

# Contract-boundary runner for the outpoint-metadata suite
# (bsv-plan-cat-outpoint-metadata).
# Line: <id>|<capability>|<expected.kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# The envelope fixtures are §14.1-derived from the pinned local BRC-39 text;
# see conformance/fixtures/outpoint-metadata/generate_contract_fixtures.py.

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

def result_tag(e: Om.OutpointMetaError) -> String:
  match e:
    case Om.BadOutpoint{}:
      "BadOutpoint"
    case Om.BadBasketName{}:
      "BadBasketName"
    case Om.BadTxPayload{}:
      "BadTxPayload"
    case Om.BadExportHeader{}:
      "BadExportHeader"
    case Om.BadTimestamp{}:
      "BadTimestamp"
    case Om.BadEnvelopeMagic{}:
      "BadEnvelopeMagic"
    case Om.UnsupportedEnvelopeVersion{}:
      "UnsupportedEnvelopeVersion"
    case Om.UnsupportedProtector{}:
      "UnsupportedProtector"
    case Om.UnsupportedInnerFormat{}:
      "UnsupportedInnerFormat"
    case Om.UnsupportedKdfType{}:
      "UnsupportedKdfType"
    case Om.BadFlags{}:
      "BadFlags"
    case Om.BadSaltLength{}:
      "BadSaltLength"
    case Om.BadNonceLength{}:
      "BadNonceLength"
    case Om.BadArgon2Params{}:
      "BadArgon2Params"
    case Om.Argon2ParamsOutOfBounds{}:
      "Argon2ParamsOutOfBounds"
    case Om.ReservedBytesNonZero{}:
      "ReservedBytesNonZero"
    case Om.TruncatedEnvelope{}:
      "TruncatedEnvelope"
    case Om.BadEnvelopeByte{}:
      "BadEnvelopeByte"
    case Om.BadOffsetOrder{}:
      "BadOffsetOrder"
    case Om.BadCursor{}:
      "BadCursor"
    case Om.IdMapConflict{}:
      "IdMapConflict"
    case Om.OutpointMismatch{}:
      "OutpointMismatch"
    case Om.MissingDependency{}:
      "MissingDependency"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

# --- pinned constants ---

def txid_a() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def txid_b() -> +List<U32>:
  [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]

def txid_31() -> +List<U32>:
  [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

def u64u(lo: U32) -> U64.U64:
  U64.U64{lo, 0}

# A §14.1-derived synthetic assembly (BRC-39): the published 33-byte header
# + the published 32-byte salt + the published 32-byte nonce
# + the published first 16 bytes of ciphertext + the published 16-byte
# authentication tag. NOT the canonical 987-byte Vector 1 file.
def env_vector1() -> +List<U32>:
  [87, 68, 65, 84, 1, 1, 38, 1, 0, 32, 32, 0, 0, 0, 7, 0, 2, 0, 0, 1, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 220, 97, 174, 213, 175, 5, 217, 134, 0, 55, 13, 253, 177, 191, 254, 179, 125, 90, 214, 209, 254, 135, 35, 237, 81, 13, 226, 220, 132, 246, 154, 87]

# The full BRC-39 §14.2 artifact, exactly as published in the pinned BRC text
# ("a file written by Wallet Toolbox 2.14.4", 987 bytes,
# SHA-256 6343ecc88ba3f38228e419fa1803be78a178e13f0f059537b395d9de472f6e6f;
# byte-exact against ReferenceRepos/BRCs/outpoints/0039.md). No decryption
# is implied by this lane; authentication is a host port duty.
def env_toolbox_vector2() -> +List<U32>:
  [87, 68, 65, 84, 1, 1, 38, 1, 0, 32, 32, 0, 0, 0, 7, 0, 2, 0, 0, 1, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 161, 204, 181, 69, 33, 236, 115, 162, 244, 254, 165, 196, 15, 178, 136, 170, 97, 76, 205, 196, 94, 120, 60, 91, 218, 96, 159, 124, 70, 251, 109, 100, 118, 206, 119, 113, 176, 130, 66, 40, 31, 157, 167, 16, 236, 246, 209, 200, 169, 66, 195, 231, 84, 163, 212, 46, 141, 32, 130, 229, 151, 118, 140, 92, 63, 198, 132, 218, 203, 120, 56, 140, 51, 155, 38, 33, 253, 221, 124, 190, 235, 122, 208, 11, 226, 93, 87, 204, 82, 12, 231, 23, 248, 234, 102, 31, 219, 210, 145, 153, 80, 159, 94, 98, 88, 38, 240, 49, 88, 84, 61, 95, 203, 127, 134, 234, 200, 22, 230, 57, 181, 27, 206, 132, 206, 199, 96, 120, 156, 186, 117, 195, 204, 106, 11, 15, 210, 16, 98, 31, 69, 220, 168, 24, 195, 158, 189, 172, 86, 243, 1, 108, 6, 134, 158, 190, 8, 220, 10, 44, 189, 235, 57, 196, 113, 57, 195, 138, 51, 95, 255, 159, 156, 28, 82, 209, 156, 138, 77, 93, 71, 122, 15, 147, 33, 164, 6, 156, 208, 202, 86, 33, 211, 225, 77, 150, 83, 221, 87, 16, 145, 159, 248, 100, 128, 107, 227, 103, 35, 253, 57, 186, 131, 49, 55, 49, 90, 65, 189, 135, 238, 193, 200, 149, 212, 248, 5, 178, 245, 7, 126, 162, 89, 133, 87, 160, 217, 196, 30, 104, 169, 120, 237, 82, 99, 245, 62, 250, 240, 20, 108, 202, 157, 181, 219, 121, 164, 224, 225, 76, 230, 212, 133, 129, 225, 102, 35, 200, 112, 0, 224, 43, 60, 89, 8, 96, 83, 236, 133, 68, 37, 23, 40, 19, 140, 182, 194, 131, 242, 145, 9, 69, 234, 187, 198, 106, 145, 53, 143, 154, 69, 52, 232, 89, 192, 156, 4, 244, 30, 132, 24, 5, 128, 201, 85, 91, 71, 224, 95, 222, 125, 63, 254, 134, 42, 60, 229, 88, 231, 220, 165, 62, 41, 81, 115, 135, 173, 115, 66, 212, 254, 231, 241, 37, 83, 204, 82, 81, 207, 167, 255, 228, 250, 171, 226, 130, 52, 216, 187, 19, 125, 254, 215, 29, 251, 221, 65, 60, 114, 170, 102, 223, 45, 124, 187, 55, 140, 182, 38, 174, 181, 69, 206, 47, 7, 8, 101, 210, 182, 240, 119, 132, 204, 112, 220, 152, 117, 251, 181, 176, 91, 189, 106, 82, 244, 117, 97, 201, 232, 61, 38, 24, 10, 74, 4, 209, 39, 254, 115, 42, 83, 67, 84, 112, 55, 190, 116, 145, 65, 221, 119, 221, 233, 183, 88, 171, 102, 175, 84, 135, 24, 49, 7, 143, 86, 226, 187, 220, 232, 72, 86, 160, 18, 168, 245, 151, 175, 227, 169, 73, 145, 255, 92, 226, 200, 119, 112, 119, 63, 100, 56, 231, 31, 161, 41, 149, 211, 13, 200, 182, 181, 238, 219, 183, 192, 81, 172, 4, 43, 244, 150, 228, 244, 187, 247, 86, 156, 208, 255, 119, 10, 166, 242, 94, 132, 166, 15, 52, 140, 254, 149, 60, 77, 218, 239, 72, 18, 142, 201, 97, 178, 136, 193, 112, 161, 178, 61, 135, 240, 34, 63, 27, 190, 153, 151, 254, 207, 110, 165, 110, 115, 128, 194, 211, 55, 252, 226, 216, 173, 231, 41, 23, 11, 66, 71, 60, 13, 45, 97, 210, 229, 76, 165, 3, 6, 176, 14, 61, 52, 128, 205, 176, 189, 162, 103, 108, 137, 133, 92, 146, 236, 218, 32, 229, 19, 71, 16, 132, 131, 231, 76, 180, 137, 1, 7, 76, 179, 111, 171, 243, 28, 52, 8, 122, 220, 224, 40, 246, 64, 188, 242, 44, 159, 240, 199, 209, 155, 198, 194, 126, 61, 123, 187, 185, 154, 209, 255, 150, 59, 45, 1, 216, 106, 166, 167, 251, 197, 4, 250, 227, 48, 171, 192, 117, 48, 151, 244, 1, 226, 154, 27, 67, 15, 85, 80, 139, 53, 164, 144, 138, 180, 25, 216, 68, 7, 234, 161, 99, 9, 113, 163, 171, 152, 131, 55, 50, 229, 248, 230, 36, 243, 108, 233, 249, 150, 10, 166, 142, 118, 90, 141, 133, 25, 6, 198, 255, 51, 99, 240, 170, 137, 99, 241, 185, 106, 234, 231, 222, 52, 176, 68, 9, 143, 53, 160, 131, 37, 212, 32, 224, 113, 182, 96, 188, 157, 239, 176, 177, 9, 134, 71, 125, 209, 61, 63, 67, 108, 134, 191, 125, 245, 3, 36, 101, 168, 35, 32, 71, 225, 64, 220, 28, 34, 112, 105, 33, 122, 55, 124, 245, 154, 185, 79, 13, 187, 236, 174, 187, 217, 77, 246, 219, 110, 254, 229, 16, 211, 157, 164, 37, 208, 63, 22, 11, 159, 232, 22, 153, 216, 130, 236, 25, 172, 94, 166, 87, 230, 220, 187, 200, 67, 236, 4, 100, 44, 54, 122, 50, 100, 191, 46, 213, 190, 96, 106, 145, 76, 45, 153, 85, 44, 66, 216, 103, 43, 101, 216, 236, 162, 221, 21, 209, 108, 204, 137, 99, 252, 72, 170, 249, 164, 65, 44, 136, 244, 83, 171, 5, 173, 179, 122, 227, 184, 181, 205, 35, 251, 31, 37, 16, 106, 181, 224, 52, 133, 156, 147, 73, 88, 97, 12, 19, 179, 145, 234, 108, 134, 31, 13, 189, 25, 79, 251, 231, 16, 34, 205, 147, 116, 42, 7, 130, 126, 73, 125, 251, 44, 183, 185, 18, 96, 120, 231, 51, 100, 52, 75, 116, 161, 29, 174, 212, 119, 217, 168, 209, 240, 123, 49, 189, 67, 254, 152, 144, 102, 224, 5, 105, 183, 26, 254, 221, 164, 253, 95, 78, 74, 238, 110, 187, 236, 100, 152, 142, 169, 174, 181, 16, 198, 23, 234, 91, 38, 226]

def replace_at.go(+xs: +List<U32>, +i: Nat, +v: U32, +acc: +List<U32>) -> +List<U32>:
  match xs:
    case Nil{}:
      List.reverse(&2, U32, acc)
    case +h <> t:
      match i:
        case 0n:
          List.append(&2, U32, List.append(&2, U32, List.reverse(&2, U32, acc), [v]), t)
        case 1n+p:
          replace_at.go(t, p, v, h <> acc)

def replace_at(+xs: +List<U32>, +i: Nat, +v: U32) -> +List<U32>:
  replace_at.go(xs, i, v, Nil{})

def assoc_a() -> Om.BasketAssociation:
  Om.BasketAssociation{txid_a(), 3, u64u(500), "default", Some{"derivation-prefix:abc123,suffix:def456"}, [1, 2, 3]}

def row_a() -> Om.WalletOutputRow:
  Om.WalletOutputRow{u64u(11), u64u(1), u64u(42), u64u(2), True{}, False{}, 3, u64u(1234), txid_a(), Some{"note"}, None{}}

def delta_a() -> Om.OutputDelta:
  Om.OutputDelta{u64u(11), u64u(42), 3, u64u(999), txid_a()}

def twelve_zeros() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def eleven_zeros() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def twelve_true() -> +List<Bool>:
  [True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}]

def eleven_true() -> +List<Bool>:
  [True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}]

def one_false_twelve() -> +List<Bool>:
  [True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, True{}, False{}]

def offsets_ok() -> +List<Om.SyncOffset>:
  [Om.SyncOffset{"provenTx", 0}, Om.SyncOffset{"outputBasket", 0}, Om.SyncOffset{"outputTag", 0}, Om.SyncOffset{"txLabel", 0}, Om.SyncOffset{"transaction", 0}, Om.SyncOffset{"output", 0}, Om.SyncOffset{"txLabelMap", 0}, Om.SyncOffset{"outputTagMap", 0}, Om.SyncOffset{"certificate", 0}, Om.SyncOffset{"certificateField", 0}, Om.SyncOffset{"commission", 0}, Om.SyncOffset{"provenTxReq", 0}]

def offsets_reversed() -> +List<Om.SyncOffset>:
  [Om.SyncOffset{"outputBasket", 0}, Om.SyncOffset{"provenTx", 0}, Om.SyncOffset{"outputTag", 0}, Om.SyncOffset{"txLabel", 0}, Om.SyncOffset{"transaction", 0}, Om.SyncOffset{"output", 0}, Om.SyncOffset{"txLabelMap", 0}, Om.SyncOffset{"outputTagMap", 0}, Om.SyncOffset{"certificate", 0}, Om.SyncOffset{"certificateField", 0}, Om.SyncOffset{"commission", 0}, Om.SyncOffset{"provenTxReq", 0}]

def offsets_missing() -> +List<Om.SyncOffset>:
  [Om.SyncOffset{"provenTx", 0}, Om.SyncOffset{"outputBasket", 0}, Om.SyncOffset{"outputTag", 0}, Om.SyncOffset{"txLabel", 0}, Om.SyncOffset{"transaction", 0}, Om.SyncOffset{"output", 0}, Om.SyncOffset{"txLabelMap", 0}, Om.SyncOffset{"outputTagMap", 0}, Om.SyncOffset{"certificate", 0}, Om.SyncOffset{"certificateField", 0}, Om.SyncOffset{"commission", 0}]

def run_assoc_res(r: Result<&2, &2, Om.OutpointMetaError, Om.BasketAssociation>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_row_res(r: Result<&2, &2, Om.OutpointMetaError, Om.WalletOutputRow>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_header_res(r: Result<&2, &2, Om.OutpointMetaError, Om.ExportHeader>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_env_res(r: Result<&2, &2, Om.OutpointMetaError, Om.EnvelopeHeader>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_unit_res(r: Result<&2, &2, Om.OutpointMetaError, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_cursor_res(r: Result<&2, &2, Om.OutpointMetaError, Om.SyncCursor>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_idmap_res(r: Result<&2, &2, Om.OutpointMetaError, Om.IdMapEntry>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      result_tag(e)

def run_cycle_res(r: Result<&2, &2, Om.OutpointMetaError, Bool>) -> String:
  match r:
    case Done{b}:
      match b:
        case True{}:
          "true"
        case False{}:
          "false"
    case Fail{e}:
      result_tag(e)

def run_ts_res(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "BadTimestamp"

def port_go(p: Om.OutpointMetaPort) -> String:
  match p:
    case Om.Unavailable{}:
      "Unavailable"
    case Om.Available{}:
      "Available"

def pick_verdicts(+cap: String) -> String:
  match cap:
    case "om-association-ok":
      run_assoc_res(Om.basket_association(txid_a(), 3, u64u(500), "default", Some{"derivation-prefix:abc123,suffix:def456"}, [1, 2, 3]))
    case "om-association-bad-txid":
      run_assoc_res(Om.basket_association(txid_31(), 3, u64u(500), "default", Some{"derivation-prefix:abc123,suffix:def456"}, [1, 2, 3]))
    case "om-association-bad-basket":
      run_assoc_res(Om.basket_association(txid_a(), 3, u64u(500), "", Some{"derivation-prefix:abc123,suffix:def456"}, [1, 2, 3]))
    case "om-association-empty-payload":
      run_assoc_res(Om.basket_association(txid_a(), 3, u64u(500), "default", Some{"derivation-prefix:abc123,suffix:def456"}, Nil{}))
    case "om-association-update-matching":
      run_assoc_res(Om.apply_association_update(assoc_a(), Om.AssociationUpdate{txid_a(), 3, "savings", Some{"new-instructions"}}))
    case "om-association-update-mismatch-txid":
      run_assoc_res(Om.apply_association_update(assoc_a(), Om.AssociationUpdate{txid_b(), 3, "savings", Some{"new-instructions"}}))
    case "om-association-update-mismatch-vout":
      run_assoc_res(Om.apply_association_update(assoc_a(), Om.AssociationUpdate{txid_a(), 4, "savings", Some{"new-instructions"}}))
    case "om-row-ok":
      run_row_res(Om.wallet_output_row(u64u(11), u64u(1), u64u(42), u64u(2), True{}, False{}, 3, u64u(1234), txid_a(), Some{"note"}, None{}))
    case "om-row-bad-txid":
      run_row_res(Om.wallet_output_row(u64u(11), u64u(1), u64u(42), u64u(2), True{}, False{}, 3, u64u(1234), txid_31(), Some{"note"}, None{}))
    case "om-row-update-matching":
      run_row_res(Om.apply_row_update(row_a(), Om.WalletOutputUpdate{txid_a(), 3, False{}, Some{u64u(99)}, Some{"relabelled"}}))
    case "om-row-update-mismatch":
      run_row_res(Om.apply_row_update(row_a(), Om.WalletOutputUpdate{txid_a(), 4, False{}, Some{u64u(99)}, Some{"relabelled"}}))
    case "om-export-header-ok":
      run_header_res(Om.export_header(u64u(38), "User Wallet Data Format", u64u(1)))
    case "om-export-header-bad-version":
      run_header_res(Om.export_header(u64u(38), "User Wallet Data Format", u64u(2)))
    case "om-export-header-bad-brc":
      run_header_res(Om.export_header(u64u(39), "User Wallet Data Format", u64u(1)))
    case "om-timestamp-ok":
      run_ts_res(Om.valid_timestamp("2026-04-23T20:00:00.000Z"))
    case "om-timestamp-bad-month":
      run_ts_res(Om.valid_timestamp("2026-13-23T20:00:00.000Z"))
    case "om-envelope-vector1-ok":
      run_env_res(Om.parse_envelope(env_vector1()))
    case "om-envelope-in-bounds-ok":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 14n, 8)))
    case "om-envelope-bad-magic":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 3n, 88)))
    case "om-envelope-bad-version":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 4n, 2)))
    case "om-envelope-bad-protector":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 5n, 2)))
    case "om-envelope-bad-inner-format":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 6n, 39)))
    case "om-envelope-bad-kdf":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 7n, 2)))
    case "om-envelope-bad-flags":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 8n, 1)))
    case "om-envelope-salt-too-short":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 9n, 7)))
    case "om-envelope-bad-nonce-length":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 10n, 0)))
    case "om-envelope-iterations-zero":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 14n, 0)))
    case "om-envelope-hash-31":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 20n, 31)))
    case "om-envelope-memory-below-8x-parallelism":
      run_env_res(Om.parse_envelope(replace_at(replace_at(replace_at(replace_at(env_vector1(), 16n, 0), 17n, 0), 18n, 31), 19n, 4)))
    case "om-envelope-iterations-out-of-bounds":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 14n, 15)))
    case "om-envelope-memory-out-of-bounds":
      run_env_res(Om.parse_envelope(replace_at(replace_at(replace_at(env_vector1(), 15n, 0), 16n, 4), 18n, 1)))
    case "om-envelope-parallelism-out-of-bounds":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 19n, 5)))
    case "om-envelope-reserved-nonzero":
      run_env_res(Om.parse_envelope(replace_at(env_vector1(), 32n, 1)))
    case "om-envelope-truncated":
      run_env_res(Om.parse_envelope(Om.take_n(10n, env_vector1())))
    case "om-offsets-ok":
      run_unit_res(Om.validate_offsets(offsets_ok()))
    case "om-offsets-reversed":
      run_unit_res(Om.validate_offsets(offsets_reversed()))
    case "om-offsets-missing":
      run_unit_res(Om.validate_offsets(offsets_missing()))
    case "om-cursor-ok":
      run_cursor_res(Om.sync_cursor(Some{"2026-04-23T12:34:56.789Z"}, twelve_zeros()))
    case "om-cursor-initial-ok":
      run_cursor_res(Om.sync_cursor(None{}, twelve_zeros()))
    case "om-cursor-bad-since":
      run_cursor_res(Om.sync_cursor(Some{"2026-13-45T99:99:99.999Z"}, twelve_zeros()))
    case "om-cursor-bad-counts":
      run_cursor_res(Om.sync_cursor(None{}, eleven_zeros()))
    case "om-idmap-conflict":
      run_idmap_res(Om.id_map_advance(Some{Om.IdMapEntry{u64u(7), u64u(9)}}, u64u(7), u64u(10)))
    case "om-idmap-repeat-ok":
      run_idmap_res(Om.id_map_advance(Some{Om.IdMapEntry{u64u(7), u64u(9)}}, u64u(7), u64u(9)))
    case "om-idmap-new-ok":
      run_idmap_res(Om.id_map_advance(None{}, u64u(7), u64u(9)))
    case "om-cycle-complete":
      run_cycle_res(Om.sync_cycle_complete(twelve_true()))
    case "om-cycle-incomplete":
      run_cycle_res(Om.sync_cycle_complete(one_false_twelve()))
    case "om-cycle-bad-length":
      run_cycle_res(Om.sync_cycle_complete(eleven_true()))
    case "om-merge-delta-ok":
      run_row_res(Om.merge_output_delta(row_a(), delta_a()))
    case "om-merge-delta-mismatch":
      run_row_res(Om.merge_output_delta(row_a(), Om.OutputDelta{u64u(11), u64u(42), 4, u64u(999), txid_a()}))
    case "om-envelope-vector2-ok":
      run_env_res(Om.parse_envelope(env_toolbox_vector2()))
    case "om-cursor-advance-complete-with-max":
      run_cursor_res(Om.sync_cursor_advance(Om.SyncCursor{Some{"2026-04-23T12:00:00.000Z"}, [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]}, True{}, Some{"2026-04-23T12:34:56.789Z"}))
    case "om-cursor-advance-complete-no-max":
      run_cursor_res(Om.sync_cursor_advance(Om.SyncCursor{Some{"2026-04-23T12:00:00.000Z"}, [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]}, True{}, None{}))
    case "om-cursor-advance-incomplete":
      run_cursor_res(Om.sync_cursor_advance(Om.SyncCursor{Some{"2026-04-23T12:00:00.000Z"}, [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]}, False{}, None{}))
    case "om-cursor-advance-bad-max":
      run_cursor_res(Om.sync_cursor_advance(Om.SyncCursor{Some{"2026-04-23T12:00:00.000Z"}, [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]}, True{}, Some{"2026-13-45T99:99:99.999Z"}))
    case "om-argon2id-port-unavailable":
      port_go(Om.argon2id_port_availability())
    case "om-crypto-backend-unavailable":
      run_unit_res(Om.needed_backend_result())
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
      IO.bind(Unit, Unit, IO.print("usage: outpoint_metadata_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: outpoint_metadata_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))



import Base
import ../../../pkgs/protocols/overlay_sessions.bend as Sessions
import ../../../pkgs/protocols/brc38_document.bend as Br38
import ../../../pkgs/protocols/outpoint_metadata.bend as Om
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/primitives/u64.bend as U64p

# S16 runner (Worker F sketch, coordinator-fixed scrutinee structure).
# Phase 1 only: every callee below already exists in pkgs/ today:
#   Sessions.packet_json_body_utf8 / packet_json_render_loop (PacketJson parser
#     with UTF-16 member ordering, dup-key reject, JSON string escapes)
#   Om.parse_envelope / export_header / valid_timestamp / argon2id_port_availability
# Phase 2 (coordinator lands pkgs/protocols/brc38_document.bend + a
# PacketBrc38 dialect, NOTES.md s5) adds s16_validate_brc38 /
# s16_canonical_brc38 wrappers over Br38Doc.*; until then validate_brc38 /
# canonical_brc38 fixture rows FAIL with field=missing-export by design.
# The counting stub lives HERE (conformance runner), never in pkgs/: it
# returns a fixed dummy key, records calls/kib at its call site, and this
# lane stops before GCM. No Argon2id, no NFC, no sealer/header serializer.

def s16_om_tag(e: Om.OutpointMetaError) -> String:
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

# --- JCS lane over the EXISTING generic PacketJson parser/renderer ---
# packet_json_body_utf8(PacketBrc192) sorts object members by UTF-16 code
# units (packet_json_key_cmp) and rejects duplicate keys (EQ arm of
# packet_json_add_member); packet_json_render_loop re-emits with
# Sessions.packet_json_string escapes (json_escape_control/json_escape_printable).
# KNOWN DIVERGENCE from jcs_oracle: PacketBrc192's decimal number path
# accepts integral fraction/exponent lexemes (1.0, 1e3) -- PacketBrc38
# dialect (Phase 2) must reject them. Values above 2^53-1 already reject.

def s16_render_str(r: Result<&2, &2, Sessions.PacketJsonError, String>) -> String:
  match r:
    case Fail{Sessions.PacketJsonInvalid{}}:
      "PacketJsonInvalid"
    case Fail{Sessions.PacketJsonLimit{}}:
      "PacketJsonLimit"
    case Done{text}:
      "ok:" ++ text

def s16_jcs_render_members(+members: +List<Sessions.PacketMember>) -> String:
  s16_render_str(Sessions.packet_json_render_loop(32768n, [Sessions.PacketRenderValue{Sessions.PacketObject{members}}], ""))

def s16_jcs_canonical_go(r: Result<&2, &2, Sessions.PacketJsonError, +List<Sessions.PacketMember>>) -> String:
  match r:
    case Fail{Sessions.PacketJsonInvalid{}}:
      "PacketJsonInvalid"
    case Fail{Sessions.PacketJsonLimit{}}:
      "PacketJsonLimit"
    case Done{+members}:
      s16_jcs_render_members(members)

def s16_jcs_canonical_str(+bytes: +List<U32>) -> String:
  # BRC-38 document domain: strict integers only (PacketBrc38 dialect,
  # Sweep 8 S16 Phase 2). Fraction/exponent lexemes reject here even
  # though the generic PacketBrc192 JCS lane accepts integral decimals.
  s16_jcs_canonical_go(Sessions.packet_json_body_utf8(Sessions.PacketBrc38{}, Common.utf8_decode(bytes)))

# --- BRC-38 SS4 header triple + SS5.1 timestamp shape (existing Om) ---

def s16_export_header_go(r: Result<&2, &2, Om.OutpointMetaError, Om.ExportHeader>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      s16_om_tag(e)

def s16_export_header_str(brc_lo: U32, title: String, ver_lo: U32) -> String:
  s16_export_header_go(Om.export_header(U64p.U64{brc_lo, 0}, title, U64p.U64{ver_lo, 0}))

def s16_timestamp_go(ok: Bool) -> String:
  match ok:
    case True{}:
      "ok"
    case False{}:
      "BadTimestamp"

def s16_timestamp_str(+s: String) -> String:
  s16_timestamp_go(Om.valid_timestamp(s))

# --- BRC-39 counting-KDF seam (test-runner stub only; see NOTES.md s6) ---
# Sequencing is structural: s16_stub_derive is called ONLY inside the
# Done{EnvelopeHeader} branch. Fail branch returns (tag, 0n, 0) and never
# reaches the stub call site, so calls/kib stay 0 for every SS14.3 row --
# including iter/mem = 0xFFFFFFFF hostile-cost headers, which this lane
# must never feed to a real KDF. password_nfc_utf8 is threaded for shape
# parity with a future production importer; NFC itself is a host duty and
# is NOT performed here (no normalizer in pkgs/, none added).

def s16_stub_key() -> +List<U32>:
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

def s16_stub_derive(+password_nfc_utf8: +List<U32>, +salt: +List<U32>, iterations: U32, memory_kib: U32, parallelism: U32) -> (+List<U32> & Nat & U32):
  (s16_stub_key(), 1n, memory_kib)

def s16_import_counting.derived(t: (+List<U32> & Nat & U32)) -> (String & Nat & U32):
  match t:
    case (_, calls, kib):
      ("derived", calls, kib)

def s16_import_counting.stubbed(+password_nfc_utf8: +List<U32>, +salt: +List<U32>, iterations: U32, memory_kib: U32, parallelism: U32) -> (String & Nat & U32):
  s16_import_counting.derived(s16_stub_derive(password_nfc_utf8, salt, iterations, memory_kib, parallelism))

def s16_import_counting.go(+password_nfc_utf8: +List<U32>, r: Result<&2, &2, Om.OutpointMetaError, Om.EnvelopeHeader>) -> (String & Nat & U32):
  match r:
    case Fail{e}:
      (s16_om_tag(e), 0n, 0)
    case Done{Om.EnvelopeHeader{_, _, _, _, _, iterations, memory_kib, parallelism, _, salt, _, _}}:
      s16_import_counting.stubbed(password_nfc_utf8, salt, iterations, memory_kib, parallelism)

def s16_import_counting(+bytes: +List<U32>, +password_nfc_utf8: +List<U32>) -> (String & Nat & U32):
  s16_import_counting.go(password_nfc_utf8, Om.parse_envelope(bytes))

def s16_envelope_parse_go(r: Result<&2, &2, Om.OutpointMetaError, Om.EnvelopeHeader>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      s16_om_tag(e)

def s16_envelope_parse_str(+bytes: +List<U32>) -> String:
  s16_envelope_parse_go(Om.parse_envelope(bytes))

def s16_argon2id_port_go(p: Om.OutpointMetaPort) -> String:
  match p:
    case Om.Available{}:
      "Available"
    case Om.Unavailable{}:
      "Unavailable"

def s16_argon2id_port_str() -> String:
  s16_argon2id_port_go(Om.argon2id_port_availability())

# --- BRC-38 document lane (Phase 2: Br38.validate_document/canonical) ---

def s16_br38_tag(e: Br38.Br38Error) -> String:
  match e:
    case Br38.BadDocument{}:
      "BadDocument"
    case Br38.BadExportHeader{}:
      "BadExportHeader"
    case Br38.BadTimestamp{}:
      "BadTimestamp"
    case Br38.MissingTable{}:
      "MissingTable"
    case Br38.UnknownTable{}:
      "UnknownTable"
    case Br38.MissingKey{}:
      "MissingKey"
    case Br38.DuplicateIdentity{}:
      "DuplicateIdentity"
    case Br38.UnsortedTable{}:
      "UnsortedTable"
    case Br38.DanglingReference{}:
      "DanglingReference"
    case Br38.SecretLikeField{}:
      "SecretLikeField"
    case Br38.UserMismatch{}:
      "UserMismatch"
    case Br38.WrongType{}:
      "WrongType"

def s16_validate_brc38_go(r: Result<&2, &2, Br38.Br38Error, Unit>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      "Fail:" ++ s16_br38_tag(e)

def s16_validate_brc38(+bytes: +List<U32>) -> String:
  s16_validate_brc38_go(Br38.validate_document(bytes))

def s16_canonical_brc38_go(r: Result<&2, &2, Br38.Br38Error, String>) -> String:
  match r:
    case Done{text}:
      "ok:" ++ text
    case Fail{e}:
      "Fail:" ++ s16_br38_tag(e)

def s16_canonical_brc38(+bytes: +List<U32>) -> String:
  s16_canonical_brc38_go(Br38.canonical_document(bytes))

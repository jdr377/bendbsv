import Base
import ../../../pkgs/protocols/overlay_sessions.bend as Sessions
import ../../../pkgs/protocols/outpoint_metadata.bend as Om
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/primitives/u64.bend as U64p

# S16 runner SKETCH -- UNRUN (Worker F). Coordinator: bend --check-only, then
# scripts/conformance.py --prepare-artifact, then driver.mjs (NOTES.md s7).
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

def s16_jcs_render_members(+members: +List<Sessions.PacketMember>) -> String:
  match Sessions.packet_json_render_loop(32768n, [Sessions.PacketRenderValue{Sessions.PacketObject{members}}], ""):
    case Fail{Sessions.PacketJsonInvalid{}}:
      "PacketJsonInvalid"
    case Fail{Sessions.PacketJsonLimit{}}:
      "PacketJsonLimit"
    case Done{text}:
      "ok:" ++ text

def s16_jcs_canonical_str(+bytes: +List<U32>) -> String:
  match Sessions.packet_json_body_utf8(Sessions.PacketBrc192{}, Common.utf8_decode(bytes)):
    case Fail{Sessions.PacketJsonInvalid{}}:
      "PacketJsonInvalid"
    case Fail{Sessions.PacketJsonLimit{}}:
      "PacketJsonLimit"
    case Done{+members}:
      s16_jcs_render_members(members)

# --- BRC-38 SS4 header triple + SS5.1 timestamp shape (existing Om) ---

def s16_export_header_str(brc_lo: U32, title: String, ver_lo: U32) -> String:
  match Om.export_header(U64p.U64{brc_lo, 0}, title, U64p.U64{ver_lo, 0}):
    case Done{_}:
      "ok"
    case Fail{e}:
      s16_om_tag(e)

def s16_timestamp_str(+s: String) -> String:
  match Om.valid_timestamp(s):
    case True{}:
      "ok"
    case False{}:
      "BadTimestamp"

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

def s16_import_counting(+bytes: +List<U32>, +password_nfc_utf8: +List<U32>) -> (String & Nat & U32):
  match Om.parse_envelope(bytes):
    case Fail{e}:
      (s16_om_tag(e), 0n, 0)
    case Done{Om.EnvelopeHeader{_, _, _, _, _, iterations, memory_kib, parallelism, _, salt, _, _}}:
      match s16_stub_derive(password_nfc_utf8, salt, iterations, memory_kib, parallelism):
        case (key, calls, kib):
          ("derived", calls, kib)

def s16_envelope_parse_str(+bytes: +List<U32>) -> String:
  match Om.parse_envelope(bytes):
    case Done{_}:
      "ok"
    case Fail{e}:
      s16_om_tag(e)

def s16_argon2id_port_str() -> String:
  match Om.argon2id_port_availability():
    case Om.Available{}:
      "Available"
    case Om.Unavailable{}:
      "Unavailable"

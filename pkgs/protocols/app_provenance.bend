import Base
import ./asm.bend as Text
import ./common.bend as Common
import ./overlay_sessions.bend as Json
import ../primitives/u64.bend as U64
import ../wallet/tx_builder.bend as WordProduct
import ../primitives/bytes.bend as Bytes
import ../primitives/hash.bend as Hash
import ../primitives/validated.bend as Checked
import ../script/binary.bend as Script

# BRC-102. Field names preserve the deployment-info.json schema.
type Network is Data:
  Mainnet{}
  Testnet{}

type Storage is Data:
  Mongo{}
  Knex{}

type TopicManager is Data:
  TopicManager{name: String, path: String}

type LookupService is Data:
  LookupService{name: String, serviceFactory: String, hydrateWith: Storage}

type Frontend is Data:
  Frontend{language: String, sourceDirectory: String}

type Contracts is Data:
  Contracts{language: String, baseDirectory: String}

type Config is Data:
  LARS{name: String, network: Maybe<&2, Network>, run: Maybe<&2, +List<String>>}
  CARS{name: String, network: Maybe<&2, Network>, CARSCloudURL: String, projectID: String, deploy: +List<String>, frontendHostingMethod: Maybe<&2, String>}

type DeploymentInfo is Data:
  DeploymentInfo{schema: String, schemaVersion: String, topicManagers: Maybe<&2, +List<TopicManager>>, lookupServices: Maybe<&2, +List<LookupService>>, frontend: Maybe<&2, Frontend>, contracts: Maybe<&2, Contracts>, configs: +List<Config>}

def deployment.validated(+info: DeploymentInfo, same_schema: Bool, supported: Bool, fields_ok: Bool) -> Result<&2, &2, Common.Diagnostic, DeploymentInfo>:
  match same_schema supported fields_ok:
    case False{} _ _:
      Fail{Common.Invalid{"BRC-102 schema must be bsv-app"}}
    case _ False{} _:
      Fail{Common.Unsupported{"BRC-102 schemaVersion is outside the 1.0 profile"}}
    case _ _ False{}:
      Fail{Common.Invalid{"BRC-102 deployment fields are inconsistent"}}
    case _ _ _:
      Done{info}

def module_path_ok(+path: String) -> Bool:
  Text.string_suffix(path, ".ts") && Bool.not(Text.string_prefix(path, "/")) && Bool.not(Text.string_prefix(path, "\\"))

def topic_name_absent(+topics: +List<TopicManager>, +name: String) -> Bool:
  match topics:
    case Nil{}:
      True{}
    case TopicManager{old, _} <> rest:
      Bool.not(Text.string_eq(old, name)) && topic_name_absent(rest, name)

def topic_map_ok(+topics: +List<TopicManager>) -> Bool:
  match topics:
    case Nil{}:
      True{}
    case TopicManager{name, path} <> rest:
      Text.string_prefix(name, "tm_") && module_path_ok(path) && topic_name_absent(rest, name) && topic_map_ok(rest)

def lookup_name_absent(+services: +List<LookupService>, +name: String) -> Bool:
  match services:
    case Nil{}:
      True{}
    case LookupService{old, _, _} <> rest:
      Bool.not(Text.string_eq(old, name)) && lookup_name_absent(rest, name)

def lookup_map_ok(+services: +List<LookupService>) -> Bool:
  match services:
    case Nil{}:
      True{}
    case LookupService{name, factory, _} <> rest:
      Text.string_prefix(name, "ls_") && module_path_ok(factory) && lookup_name_absent(rest, name) && lookup_map_ok(rest)

def topics_ok(topics: Maybe<&2, +List<TopicManager>>) -> Bool:
  match topics:
    case None{}:
      True{}
    case Some{entries}:
      topic_map_ok(entries)

def lookups_ok(services: Maybe<&2, +List<LookupService>>) -> Bool:
  match services:
    case None{}:
      True{}
    case Some{entries}:
      lookup_map_ok(entries)

# Validate the HTTP/HTTPS URI profile used in the BRC examples. URI comparison
# uses the supplied string bytes, without case folding or rewriting.
def uri.printable(+s: String) -> Bool:
  match s:
    case SNil{}:
      True{}
    case SCon{c, tail}:
      +n = Char.to_u32(c)
      (n > 32 : U32) && (n < 127 : U32) && Bool.not(U32.is_eq(n, 92)) && uri.printable(tail)

def uri.payload(+s: String) -> Bool:
  match s:
    case SNil{}:
      False{}
    case SCon{head, _}:
      +code = Char.to_u32(head)
      Bool.not(U32.is_eq(code, 47) || U32.is_eq(code, 63) || U32.is_eq(code, 35)) && uri.printable(s)

def cloud_uri.scheme(+s: String, http: Bool, https: Bool) -> Bool:
  match http https:
    case True{} _:
      uri.payload(Text.drop_string(s, 7n))
    case _ True{}:
      uri.payload(Text.drop_string(s, 8n))
    case _ _:
      False{}

def cloud_uri_ok(+s: String) -> Bool:
  cloud_uri.scheme(s, Text.string_prefix(s, "http://"), Text.string_prefix(s, "https://"))

def config_ok(cfg: Config) -> Bool:
  match cfg:
    case LARS{_, None{}, _}:
      False{}
    case LARS{_, Some{_}, _}:
      True{}
    case CARS{_, _, +uri, _, _, _}:
      cloud_uri_ok(uri)

def config_array_ok(+configs: +List<Config>) -> Bool:
  match configs:
    case Nil{}:
      True{}
    case config <> rest:
      config_ok(config) && config_array_ok(rest)

def validate_deployment(+info: DeploymentInfo) -> Result<&2, &2, Common.Diagnostic, DeploymentInfo>:
  match info:
    case DeploymentInfo{schema, version, topics, lookups, _, _, configs}:
      maps configs_ok = Bool.and(topics_ok(topics), lookups_ok(lookups)) config_array_ok(configs)
      deployment.validated(info, Text.string_eq(schema, "bsv-app"), Text.string_eq(version, "1.0"), maps && configs_ok)

def cloud_uri_matches(config: Config, supplied: String) -> Bool:
  match config:
    case LARS{_, _, _}:
      False{}
    case CARS{_, _, +uri, _, _, _}:
      cloud_uri_ok(uri) && Text.string_eq(uri, supplied)

# The next step takes an explicit deployment adapter and its actual effects.
def deployment_unavailable() -> Common.Diagnostic:
  Common.MissingDependency{"BRC-102 deployment/runtime adapter"}

# BRC-145. Keep display labels and trust inputs in distinct variants.
type Code is Data:
  FullCode{digest: +List<U32>}
  ShortLabel{prefix: +List<U32>}

def code.body(+bytes: +List<U32>, canonical: Bool, full: Bool, short: Bool) -> Result<&2, &2, Common.Diagnostic, Code>:
  match canonical full short:
    case True{} True{} _:
      Done{FullCode{bytes}}
    case True{} _ True{}:
      Done{ShortLabel{bytes}}
    case _ _ _:
      Fail{Common.Invalid{"BRC-145 code body must be 64 or 16 lowercase hex digits"}}

def hex_bytes(+bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      ""
    case byte <> tail:
      Bytes.byte_hex(byte) ++ hex_bytes(tail)

def code.decoded(+s: String, checked: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Result<&2, &2, Common.Diagnostic, Code>:
  match checked:
    case Done{+bytes}:
      code.body(bytes, Text.string_eq(hex_bytes(bytes), s), Checked.exactly_32(bytes), Common.byte_length_in(8n, 8n, bytes))
    case Fail{error}:
      Fail{error}

def code.read_body(+s: String) -> Result<&2, &2, Common.Diagnostic, Code>:
  code.decoded(s, Common.hex_decode(s))

def parse_code(+s: String) -> Result<&2, &2, Common.Diagnostic, Code>:
  match s:
    case SCon{'i', SCon{'k', SCon{'1', body}}}:
      code.read_body(body)
    case SCon{'i', SCon{'k', _}}:
      Fail{Common.Unsupported{"BRC-145 code version is not ik1"}}
    case _:
      Fail{Common.Invalid{"BRC-145 code prefix must start with ik"}}

def ascii_bytes(+s: String) -> +List<U32>:
  match s:
    case SNil{}:
      []
    case SCon{c, tail}:
      Char.to_u32(c) <> ascii_bytes(tail)

def anchor_from_normalized(+kind: +List<U32>, +data: +List<U32>, valid: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match valid:
    case False{}:
      Fail{Common.Invalid{"BRC-145 kind must be at most 255 UTF-8 octets and data must be octets"}}
    case True{}:
      Done{Hash.sha256(List.append(&2, U32,
        [105, 110, 107, 97, 110, 47, 118, 49, 0, U32.from_nat(List.length(&2, U32, kind))],
        List.append(&2, U32, kind, data)))}

# The NFC/assigned-code-point adapter owns preprocessing of human text.
# This entry point accepts its normalized UTF-8 kind and literal data octets.
def anchor_octets(+kind: +List<U32>, +data: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  kind_ok data_ok = Bool.and(Common.byte_length_in(0n, 255n, kind), Common.utf8_validate(kind)) Checked.bytes_ok(data)
  anchor_from_normalized(kind, data, kind_ok && data_ok)

def release_anchor(file_hash: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  anchor_octets([99, 111, 100, 101], ascii_bytes(hex_bytes(file_hash)))

def anchor_build(+file: +List<U32>, valid: Bool) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match valid:
    case False{}:
      Fail{Common.Invalid{"BRC-145 release file must contain octets"}}
    case True{}:
      release_anchor(Hash.sha256(file))

def build_anchor(+file: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  anchor_build(file, Checked.bytes_ok(file))

def check_anchor.match_digest(computed: Result<&2, &2, Common.Diagnostic, +List<U32>>, claimed: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match computed:
    case Fail{error}:
      Fail{error}
    case Done{digest}:
      Done{Text.bytes_eq(digest, claimed)}

def check_build.code(claim: Result<&2, &2, Common.Diagnostic, Code>, file: +List<U32>) -> Result<&2, &2, Common.Diagnostic, Bool>:
  match claim:
    case Fail{error}:
      Fail{error}
    case Done{ShortLabel{_}}:
      Fail{Common.Invalid{"BRC-145 short code is a display label"}}
    case Done{FullCode{digest}}:
      check_anchor.match_digest(build_anchor(file), digest)

def check_build(file: +List<U32>, code: String) -> Result<&2, &2, Common.Diagnostic, Bool>:
  check_build.code(parse_code(code), file)

# BRC-145 §6. Version is a positive U32 in this profile; a larger positive
# version needs an adapter with the same canonical decimal conversion.
def adopter_prefix_ok(+adopter: +List<U32>) -> Bool:
  match adopter:
    case 110 <> 107 <> 97 <> 110 <> 47 <> _:
      False{}
    case _:
      True{}

def adopter_printable(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match decoded:
    case Done{code_points}:
      Bool.not(Common.has_control_character(code_points))
    case Fail{_}:
      False{}

def fingerprint_checked(+adopter: +List<U32>, +payload: +List<U32>, adopter_ok: Bool, payload_ok: Bool, version: U32) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match adopter_ok payload_ok version:
    case False{} _ _:
      Fail{Common.Invalid{"BRC-145 adopter name violates the printable UTF-8 profile"}}
    case _ False{} _:
      Fail{Common.Invalid{"BRC-145 fingerprint payload must be octets"}}
    case _ _ 0:
      Fail{Common.Invalid{"BRC-145 fingerprint version must be positive"}}
    case _ _ next:
      +suffix = ascii_bytes("/inkan/v" ++ U32.show(next))
      +domain: +List<U32> = U32.from_nat(List.length(&2, U32, adopter)) <> List.append(&2, U32, adopter, suffix)
      Done{Hash.sha256(List.append(&2, U32, domain, 0 <> payload))}

def fingerprint_octets(+adopter: +List<U32>, version: U32, +payload: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  adopter_ok payload_ok = Bool.and(Common.byte_length_in(0n, 255n, adopter), adopter_prefix_ok(adopter) && adopter_printable(Common.utf8_decode(adopter))) Checked.bytes_ok(payload)
  fingerprint_checked(adopter, payload, adopter_ok, payload_ok, version)


# BRC-145 §7.1. This is the locking-script envelope before signed JSON, key,
# signature, and freshness validation.
type SignedEnvelope is Data:
  SignedEnvelope{record: +List<U32>, signature: +List<U32>, public_key: +List<U32>}

def signed_envelope.fields(record: +List<U32>, signature: +List<U32>, public_key: +List<U32>, valid: Bool) -> Result<&2, &2, Common.Diagnostic, SignedEnvelope>:
  match valid:
    case False{}:
      Fail{Common.Invalid{"BRC-145 malformed signed-record marker"}}
    case True{}:
      Done{SignedEnvelope{record, signature, public_key}}

def signed_envelope.parsed(parsed: Result<&2, &2, Script.ScriptError, Script.Script>) -> Result<&2, &2, Common.Diagnostic, SignedEnvelope>:
  match parsed:
    case Done{Script.Script{
      Script.ObjectCode{106, _, _}
      <> Script.Push{_, +marker, _, False{}}
      <> Script.Push{_, record, _, False{}}
      <> Script.Push{_, sig, _, False{}}
      <> Script.Push{_, key, _, False{}}
      <> Nil{}
    }}:
      signed_envelope.fields(record, sig, key, Text.bytes_eq(marker, [73, 78, 75, 65, 78, 67, 49]))
    case Fail{Script.ResourceLimit{}}:
      Fail{Common.ResourceLimit{"BRC-145 signed-record script exceeds parser budget"}}
    case _:
      Fail{Common.Invalid{"BRC-145 malformed signed-record data output"}}

def parse_signed_envelope(bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, SignedEnvelope>:
  signed_envelope.parsed(Script.parse_script(bytes))

# BRC-145 §§7.2–7.3. Clock seconds are measured from 0001-01-01T00:00:00Z
# in the proleptic Gregorian calendar, including dates before the Unix epoch.
type CanaryClock is Data:
  CanaryClock{utc_seconds_since_year_one: U64.U64, max_age_days: U32}

type CanaryStatus is Data:
  CanaryMalformed{}
  CanaryUnsupported{}
  CanaryInvalid{}
  CanaryStale{}
  CanaryOk{}

type CanaryDate is Data:
  CanaryDate{year: U32, month: U32, day: U32, hour: U32, minute: U32, second: U32}

def canary_digit(+c: U32) -> Bool:
  U32.is_ge(c, 48) && U32.is_le(c, 57)

def canary_digits_ok(codes: +List<U32>) -> Bool:
  match codes:
    case Nil{}: True{}
    case code <> rest: canary_digit(code) && canary_digits_ok(rest)

def canary_decimal(codes: +List<U32>, +number: U32) -> U32:
  match codes:
    case Nil{}: number
    case code <> rest: canary_decimal(rest, U32.add(U32.mul(number, 10), U32.sub(code, 48)))

def canary_leap(+year: U32) -> Bool:
  U32.is_eq(U32.mod(year, 4), 0) && (Bool.not(U32.is_eq(U32.mod(year, 100), 0)) || U32.is_eq(U32.mod(year, 400), 0))

def canary_month_days(month: U32, +leap: Bool) -> U32:
  match month:
    case 2: U32.add(28, U64.carry_bit(leap))
    case 4: 30
    case 6: 30
    case 9: 30
    case 11: 30
    case _: 31

def canary_month_start(month: U32) -> U32:
  match month:
    case 1: 0
    case 2: 31
    case 3: 59
    case 4: 90
    case 5: 120
    case 6: 151
    case 7: 181
    case 8: 212
    case 9: 243
    case 10: 273
    case 11: 304
    case _: 334

def canary_year_start(+year: U32) -> U32:
  +previous = U32.sub(year, 1)
  U32.sub(U32.add(U32.add(U32.mul(365, previous), U32.div(previous, 4)), U32.div(previous, 400)), U32.div(previous, 100))

def canary_date_seconds.date(ok: Bool, date: CanaryDate, leap: Bool) -> Maybe<&2, U64.U64>:
  match ok date:
    case False{} _: None{}
    case True{} CanaryDate{year, +month, day, hour, minute, second}:
      +leap_day = U64.carry_bit(leap && U32.is_gt(month, 2))
      +days = U32.add(U32.add(canary_year_start(year), canary_month_start(month)), U32.add(leap_day, U32.sub(day, 1)))
      +seconds = U32.add(U32.add(U32.mul(hour, 3600), U32.mul(minute, 60)), second)
      Some{WordProduct.add_exact(WordProduct.mul32(days, 86400), U64.U64{seconds, 0})}

def canary_date_seconds.fields(+year: U32, +month: U32, +day: U32, +hour: U32, +minute: U32, +second: U32) -> Maybe<&2, U64.U64>:
  +leap = canary_leap(year)
  +valid = U32.is_gt(year, 0) && U32.is_ge(month, 1) && U32.is_le(month, 12) && U32.is_ge(day, 1) &&
    U32.is_le(day, canary_month_days(month, leap)) && U32.is_lt(hour, 24) &&
    U32.is_lt(minute, 60) && U32.is_lt(second, 60)
  canary_date_seconds.date(valid, CanaryDate{year, month, day, hour, minute, second}, leap)

def canary_date_seconds.digits(ok: Bool, y: +List<U32>, m: +List<U32>, d: +List<U32>, h: +List<U32>, min: +List<U32>, sec: +List<U32>) -> Maybe<&2, U64.U64>:
  match ok:
    case False{}: None{}
    case True{}:
      canary_date_seconds.fields(canary_decimal(y, 0), canary_decimal(m, 0), canary_decimal(d, 0),
        canary_decimal(h, 0), canary_decimal(min, 0), canary_decimal(sec, 0))

def canary_date_seconds(codes: +List<U32>) -> Maybe<&2, U64.U64>:
  match codes:
    case [+y0, +y1, +y2, +y3, 45, +m0, +m1, 45, +d0, +d1, 84, +h0, +h1, 58, +i0, +i1, 58, +s0, +s1, 90]:
      canary_date_seconds.digits(canary_digits_ok([y0, y1, y2, y3, m0, m1, d0, d1, h0, h1, i0, i1, s0, s1]),
        [y0, y1, y2, y3], [m0, m1], [d0, d1], [h0, h1], [i0, i1], [s0, s1])
    case _: None{}

def canary_delta_ok(diff: Result<&2, &2, U64.AmountError, U64.U64>, limit: U64.U64) -> Bool:
  match diff:
    case Fail{_}: False{}
    case Done{delta}: Common.u64_le(delta, limit)

def canary_fresh(order: Cmp, +date: U64.U64, +now: U64.U64, max_days: U32) -> Bool:
  match order:
    case GT{}: canary_delta_ok(U64.sub(date, now), U64.U64{86400, 0})
    case _: canary_delta_ok(U64.sub(now, date), WordProduct.mul32(max_days, 86400))

def canary_fresh_status(ok: Bool) -> CanaryStatus:
  match ok:
    case True{}: CanaryOk{}
    case False{}: CanaryStale{}

def canary_signature_status(result: Result<&2, &2, Common.Diagnostic, Bool>, +date: U64.U64, clock: CanaryClock) -> CanaryStatus:
  match result clock:
    case Done{True{}} CanaryClock{+now, days}:
      canary_fresh_status(canary_fresh(U64.cmp_u64(date, now), date, now, days))
    case _ _: CanaryInvalid{}

def canary_verify_signature(ok: Bool, date: Maybe<&2, U64.U64>, +record: +List<U32>, +signature: +List<U32>, +public_key: +List<U32>, clock: CanaryClock) -> CanaryStatus:
  match ok date:
    case True{} Some{epoch}:
      canary_signature_status(Common.verify_der_ecdsa(Hash.sha256(record), signature, public_key, True{}), epoch, clock)
    case _ _: CanaryMalformed{}

def canary_canonical(utf8: Result<&2, &2, Common.Diagnostic, +List<U32>>, +record: +List<U32>) -> Bool:
  match utf8:
    case Done{bytes}: Common.bytes_eq(bytes, record)
    case Fail{_}: False{}

def canary_verify_canonical(canonical: Result<&2, &2, Json.PacketJsonError, String>, date: Maybe<&2, U64.U64>, +envelope: SignedEnvelope, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match canonical envelope:
    case Done{text} SignedEnvelope{+record, +sig, +key}:
      +same = canary_canonical(Common.utf8_encode(Json.json_codepoints(text)), record)
      Done{canary_verify_signature(same, date, record, sig, key, clock)}
    case Fail{Json.PacketJsonLimit{}} _: Fail{Common.ResourceLimit{"BRC-145 canonical record exceeds the JSON render budget"}}
    case Fail{_} _: Done{CanaryMalformed{}}

def canary_text_fits(room: Nat, text: String) -> Bool:
  match room text:
    case _ SNil{}: True{}
    case 0n SCon{_, _}: False{}
    case 1n+left SCon{_, rest}: canary_text_fits(left, rest)

def canary_hex_bounded(fits: Bool, text: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match fits:
    case True{}: Common.hex_decode(text)
    case False{}: Fail{Common.Invalid{"BRC-145 hex exceeds the field width"}}

def canary_hex_decode(room: Nat, +text: String) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  canary_hex_bounded(canary_text_fits(room, text), text)

def canary_block_hash(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match decoded:
    case Done{bytes}: Common.exactly_n(32n, bytes)
    case Fail{_}: False{}

def canary_v1_hash(ok: Bool, members: +List<Json.PacketMember>, date: Maybe<&2, U64.U64>, +envelope: SignedEnvelope, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match ok:
    case True{}:
      canary_verify_canonical(Json.packet_json_render_loop(32768n, [Json.PacketRenderValue{Json.PacketObject{members}}], ""), date, envelope, clock)
    case False{}: Done{CanaryMalformed{}}

def canary_v1_fields(+members: +List<Json.PacketMember>, +envelope: SignedEnvelope, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match members:
    case [
      Json.PacketMember{"block_hash", Json.PacketString{hash}},
      Json.PacketMember{"block_height", Json.PacketInteger{Json.PacketJsonInteger{_, False{}}}},
      Json.PacketMember{"date", Json.PacketString{date}},
      Json.PacketMember{"domain", Json.PacketString{_}},
      Json.PacketMember{"seq", Json.PacketInteger{Json.PacketJsonInteger{_, False{}}}},
      Json.PacketMember{"statement", Json.PacketString{_}},
      Json.PacketMember{"v", _}
    ]:
      canary_v1_hash(canary_block_hash(canary_hex_decode(64n, hash)), members, canary_date_seconds(Json.json_codepoints(date)), envelope, clock)
    case _: Done{CanaryMalformed{}}

def canary_version(version: Maybe<&2, Json.PacketJson>, +members: +List<Json.PacketMember>, +envelope: SignedEnvelope, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match version:
    case Some{Json.PacketInteger{Json.PacketJsonInteger{U64.U64{1, 0}, False{}}}}:
      canary_v1_fields(members, envelope, clock)
    case Some{Json.PacketInteger{_}}: Done{CanaryUnsupported{}}
    case Some{Json.PacketWideInteger{}}: Done{CanaryUnsupported{}}
    case _: Done{CanaryMalformed{}}

def canary_parse_result(parsed: Result<&2, &2, Json.PacketJsonError, +List<Json.PacketMember>>, +envelope: SignedEnvelope, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match parsed:
    case Done{+members}: canary_version(Json.packet_json_member(members, "v"), members, envelope, clock)
    case Fail{Json.PacketJsonLimit{}}: Fail{Common.ResourceLimit{"BRC-145 signed record exceeds the JSON parse budget"}}
    case Fail{_}: Done{CanaryMalformed{}}

def canary_parse_envelope(valid: Bool, record: +List<U32>, +envelope: SignedEnvelope, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match valid:
    case False{}: Done{CanaryMalformed{}}
    case True{}:
      canary_parse_result(Json.packet_json_body_utf8(Json.PacketBrc145{}, Common.utf8_decode(record)), envelope, clock)

def verify_signed_record(+envelope: SignedEnvelope, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match envelope:
    case SignedEnvelope{record, +sig, key}:
      canary_parse_envelope(Bool.not(Checked.count_at_least(73n, sig)) && Common.der_sig_ok(sig, False{}) &&
        Common.sec_compressed_ok(key), record, envelope, clock)

def canary_script_result(envelope: Result<&2, &2, Common.Diagnostic, SignedEnvelope>, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match envelope:
    case Done{signed}: verify_signed_record(signed, clock)
    case Fail{Common.ResourceLimit{reason}}: Fail{Common.ResourceLimit{reason}}
    case Fail{_}: Done{CanaryMalformed{}}

def verify_signed_output(script: +List<U32>, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  canary_script_result(parse_signed_envelope(script), clock)

def canary_hex_space(+c: U32) -> Bool:
  (U32.is_ge(c, 9) && U32.is_le(c, 13)) || U32.is_eq(c, 32) || U32.is_eq(c, 160) ||
    U32.is_eq(c, 5760) || (U32.is_ge(c, 8192) && U32.is_le(c, 8202)) ||
    U32.is_eq(c, 8232) || U32.is_eq(c, 8233) || U32.is_eq(c, 8239) || U32.is_eq(c, 8287) || U32.is_eq(c, 12288)

def canary_hex_head_space(text: String) -> Bool:
  match text:
    case SNil{}: False{}
    case SCon{Chr{code}, _}: canary_hex_space(code)

def canary_trim_prefix(text: String, space: Bool) -> String:
  match text space:
    case SCon{_, +rest} True{}: canary_trim_prefix(rest, canary_hex_head_space(rest))
    case _ _: text

def canary_trim(+text: String) -> String:
  +reversed = String.reverse(canary_trim_prefix(text, canary_hex_head_space(text)))
  String.reverse(canary_trim_prefix(reversed, canary_hex_head_space(reversed)))

def canary_two_hex(record: +List<U32>, sig: Result<&2, &2, Common.Diagnostic, +List<U32>>, key: Result<&2, &2, Common.Diagnostic, +List<U32>>, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  match sig key:
    case Done{signature} Done{public_key}: verify_signed_record(SignedEnvelope{record, signature, public_key}, clock)
    case _ _: Done{CanaryMalformed{}}

def verify_signed_record_hex(record: +List<U32>, signature: String, public_key: String, clock: CanaryClock) -> Result<&2, &2, Common.Diagnostic, CanaryStatus>:
  canary_two_hex(record, canary_hex_decode(144n, canary_trim(signature)), canary_hex_decode(66n, canary_trim(public_key)), clock)


def normalized_text_unavailable() -> Common.Diagnostic:
  Common.MissingDependency{"BRC-145 Unicode NFC and assigned-code-point adapter"}

def seal_verification_unavailable() -> Common.Diagnostic:
  Common.MissingDependency{"BRC-145 canonical seal PNG renderer and decoder"}

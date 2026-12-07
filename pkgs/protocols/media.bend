import Base
import ./common.bend as Common
import ../primitives/bytes.bend as Bytes
import ../primitives/u64.bend as U64
import ../primitives/validated.bend as Validated

# BRC-224 v0 manifest, resolution and component evidence.
# See planning/requirements/media.md for clause and policy boundaries.

type Decimal is Data:
  Decimal{whole: U32, nanos: U32}

type ChainReference is Data:
  ChainReference{txid: String, vout: Maybe<&2, U32>}

type Reference is Data:
  Reference{tx: Maybe<&2, ChainReference>, name: Maybe<&2, String>}

type Source is Data:
  Local{name: String}
  Chain{tx: ChainReference, name: Maybe<&2, String>}

type Cue is Data:
  Cue{time: Decimal, reference: Reference}

type Scene is Data:
  Scene{time: Decimal, source: Source}

type Timeline is Data:
  Timeline{audio: Maybe<&2, Source>, tempo: Maybe<&2, Decimal>, scenes: +List<Scene>}

type JsonManifest is Data:
  JsonManifest{bmf: U32, audio: Reference, tempo: Maybe<&2, Decimal>, scenes: +List<Cue>}

# Recognition of the optional "# key: value" headers and line boundaries is
# owned by the document adapter. The literal cue lines are checked here.
type CueManifest is Data:
  CueManifest{bmf: Maybe<&2, U32>, audio: Maybe<&2, String>, tempo: Maybe<&2, Decimal>, lines: +List<String>}

type Codec is Data:
  WebP{}
  FLAC{}
  MP3{}

# An adapter reports a candidate component, not proof of its provenance.
type Component is Data:
  Component{reference: Reference, codec: Codec, length: U64.U64}

# Local range records for frames/chunks exposed by a codec/container adapter.
# BRC-224 specifies no frame/chunk record format.
type MediaRange is Data:
  MediaRange{reference: Reference, offset: U64.U64, length: U64.U64}

def name_present(name: String) -> Bool:
  match name:
    case SNil{}:
      False{}
    case _:
      True{}

def optional_name_valid(name: Maybe<&2, String>) -> Bool:
  match name:
    case None{}:
      True{}
    case Some{s}:
      name_present(s)

def named_reference(name: String) -> Reference:
  Reference{None{}, Some{name}}

def checked_chain.name(tx: ChainReference, name: Maybe<&2, String>, valid: Bool) -> Result<&2, &2, Common.Diagnostic, Source>:
  match valid:
    case True{}:
      Done{Chain{tx, name}}
    case False{}:
      Fail{Common.Invalid{"empty media name"}}

def canonical_txid(bytes: +List<U32>) -> String:
  match bytes:
    case Nil{}:
      SNil{}
    case b <> rest:
      Bytes.byte_hex(b) ++ canonical_txid(rest)

def checked_chain.bytes(bytes: +List<U32>, vout: Maybe<&2, U32>, +name: Maybe<&2, String>, valid: Bool) -> Result<&2, &2, Common.Diagnostic, Source>:
  match valid:
    case True{}:
      checked_chain.name(ChainReference{canonical_txid(bytes), vout}, name, optional_name_valid(name))
    case False{}:
      Fail{Common.Invalid{"transaction ID must be 32 bytes"}}

def checked_chain(decoded: Result<&2, &2, Common.Diagnostic, +List<U32>>, vout: Maybe<&2, U32>, name: Maybe<&2, String>) -> Result<&2, &2, Common.Diagnostic, Source>:
  match decoded:
    case Done{+bytes}:
      checked_chain.bytes(bytes, vout, name, Validated.exactly_32(bytes) && Validated.bytes_ok(bytes))
    case Fail{err}:
      Fail{err}

def local_source(name: String, valid: Bool) -> Result<&2, &2, Common.Diagnostic, Source>:
  match valid:
    case True{}:
      Done{Local{name}}
    case False{}:
      Fail{Common.Invalid{"empty media name"}}

def resolve_reference(ref: Reference) -> Result<&2, &2, Common.Diagnostic, Source>:
  match ref:
    case Reference{Some{ChainReference{txid, vout}}, name}:
      checked_chain(Common.hex_decode(txid), vout, name)
    case Reference{None{}, Some{+name}}:
      local_source(name, name_present(name))
    case Reference{None{}, None{}}:
      Fail{Common.Invalid{"missing media reference"}}

def decimal_valid(d: Decimal) -> Bool:
  match d:
    case Decimal{_, nanos}:
      U32.is_lt(nanos, 1000000000)

def decimal_nondecreasing(order: Cmp, prev_nanos: U32, nanos: U32) -> Bool:
  match order:
    case LT{}:
      True{}
    case EQ{}:
      U32.is_le(prev_nanos, nanos)
    case GT{}:
      False{}

def decimal_le(prev: Decimal, next: Decimal) -> Bool:
  match prev next:
    case Decimal{a, af} Decimal{b, bf}:
      decimal_nondecreasing(U32.cmp(a, b), af, bf)

def optional_tempo_valid(tempo: Maybe<&2, Decimal>) -> Bool:
  match tempo:
    case None{}:
      True{}
    case Some{d}:
      decimal_valid(d)

def digit_pair.value(x: U32, y: U32, valid: Bool) -> Maybe<&2, U32>:
  match valid:
    case True{}:
      Some{(10 * U32.sub(x, 48) + U32.sub(y, 48) : U32)}
    case False{}:
      None{}

def digit_pair(a: Char, b: Char) -> Maybe<&2, U32>:
  match a b:
    case Chr{+x} Chr{+y}:
      digit_pair.value(x, y, (Common.in_u32(x, 48, 57) && Common.in_u32(y, 48, 57)))

def make_cue.value(m: U32, s: U32, c: U32, name: String, valid: Bool) -> Result<&2, &2, Common.Diagnostic, Cue>:
  match valid:
    case True{}:
      Done{Cue{Decimal{(60 * m + s : U32), (10000000 * c : U32)}, named_reference(name)}}
    case False{}:
      Fail{Common.Invalid{"invalid cue time or empty name"}}

def make_cue(mm: Maybe<&2, U32>, ss: Maybe<&2, U32>, cc: Maybe<&2, U32>, +name: String) -> Result<&2, &2, Common.Diagnostic, Cue>:
  match mm ss cc:
    case Some{m} Some{+s} Some{c}:
      make_cue.value(m, s, c, name, (U32.is_lt(s, 60) && name_present(name)))
    case _ _ _:
      Fail{Common.Invalid{"invalid cue digits"}}

def parse_cue_line(line: String) -> Result<&2, &2, Common.Diagnostic, Cue>:
  match line:
    case SCon{Chr{91}, SCon{m1, SCon{m2, SCon{Chr{58}, SCon{s1, SCon{s2, SCon{Chr{46}, SCon{c1, SCon{c2, SCon{Chr{93}, name}}}}}}}}}}:
      minutes seconds = digit_pair(m1, m2) digit_pair(s1, s2)
      make_cue(minutes, seconds, digit_pair(c1, c2), name)
    case _:
      Fail{Common.Invalid{"expected [mm:ss.cc]<name>"}}

def finish_timeline(audio: Maybe<&2, Source>, tempo: Maybe<&2, Decimal>, reversed: +List<Scene>) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  Done{Timeline{audio, tempo, List.reverse(&2, Scene, reversed)}}

def order_valid(prev: Maybe<&2, Decimal>, +next: Decimal) -> Bool:
  match prev:
    case None{}:
      decimal_valid(next)
    case Some{previous}:
      (decimal_valid(next) && decimal_le(previous, next))

def scene.source(time: Decimal, checked: Result<&2, &2, Common.Diagnostic, Source>) -> Result<&2, &2, Common.Diagnostic, Scene>:
  match checked:
    case Done{source}:
      Done{Scene{time, source}}
    case Fail{err}:
      Fail{err}

def scene.check(time: Decimal, ref: Reference, valid: Bool) -> Result<&2, &2, Common.Diagnostic, Scene>:
  match valid:
    case False{}:
      Fail{Common.Invalid{"invalid or descending scene time"}}
    case True{}:
      scene.source(time, resolve_reference(ref))

def checked_scene(prev: Maybe<&2, Decimal>, parsed: Result<&2, &2, Common.Diagnostic, Cue>) -> Result<&2, &2, Common.Diagnostic, Scene>:
  match parsed:
    case Fail{err}:
      Fail{err}
    case Done{Cue{+time, ref}}:
      scene.check(time, ref, order_valid(prev, time))

def collect_scenes(~A: Data, ~parse: A -> Result<&2, &2, Common.Diagnostic, Cue>, scenes: +List<A>, pending: Result<&2, &2, Common.Diagnostic, Scene>, reversed: +List<Scene>, audio: Maybe<&2, Source>, tempo: Maybe<&2, Decimal>) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match scenes pending:
    case _ Fail{err}:
      Fail{err}
    case Nil{} Done{last}:
      finish_timeline(audio, tempo, last <> reversed)
    case first <> rest Done{Scene{+time, source}}:
      collect_scenes(~A, ~parse, rest, checked_scene(Some{time}, parse(first)), Scene{time, source} <> reversed, audio, tempo)

def start_scenes(~A: Data, ~parse: A -> Result<&2, &2, Common.Diagnostic, Cue>, scenes: +List<A>, audio: Maybe<&2, Source>, tempo: Maybe<&2, Decimal>) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match scenes:
    case Nil{}:
      finish_timeline(audio, tempo, Nil{})
    case first <> rest:
      collect_scenes(~A, ~parse, rest, checked_scene(None{}, parse(first)), Nil{}, audio, tempo)

def as_cue(cue: Cue) -> Result<&2, &2, Common.Diagnostic, Cue>:
  Done{cue}

def validate_json.fields(valid_tempo: Bool, audio: Result<&2, &2, Common.Diagnostic, Source>, tempo: Maybe<&2, Decimal>, scenes: +List<Cue>) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match valid_tempo audio:
    case False{} _:
      Fail{Common.Invalid{"invalid tempo decimals"}}
    case True{} Fail{err}:
      Fail{err}
    case True{} Done{source}:
      start_scenes(~Cue, ~as_cue, scenes, Some{source}, tempo)

def validate_json.v0(manifest: JsonManifest, valid_version: Bool) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match manifest valid_version:
    case JsonManifest{_, audio, +tempo, scenes} True{}:
      validate_json.fields(optional_tempo_valid(tempo), resolve_reference(audio), tempo, scenes)
    case _ False{}:
      Fail{Common.Unsupported{"unsupported BMF version"}}

def validate_json(manifest: JsonManifest) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match manifest:
    case JsonManifest{+bmf, audio, tempo, scenes}:
      validate_json.v0(JsonManifest{bmf, audio, tempo, scenes}, U32.is_eq(bmf, 0))

def validate_cue_audio.checked(audio: Result<&2, &2, Common.Diagnostic, Source>, lines: +List<String>, tempo: Maybe<&2, Decimal>) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match audio:
    case Fail{err}:
      Fail{err}
    case Done{source}:
      start_scenes(~String, ~parse_cue_line, lines, Some{source}, tempo)

def validate_cue_audio(audio: Maybe<&2, String>, lines: +List<String>, tempo: Maybe<&2, Decimal>) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match audio:
    case None{}:
      start_scenes(~String, ~parse_cue_line, lines, None{}, tempo)
    case Some{name}:
      validate_cue_audio.checked(resolve_reference(named_reference(name)), lines, tempo)

def cue_version_valid(version: Maybe<&2, U32>) -> Bool:
  match version:
    case None{}:
      True{}
    case Some{n}:
      U32.is_eq(n, 0)

def validate_cue.fields(valid_version: Bool, valid_tempo: Bool, audio: Maybe<&2, String>, tempo: Maybe<&2, Decimal>, lines: +List<String>) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match valid_version valid_tempo:
    case False{} _:
      Fail{Common.Unsupported{"unsupported BMF version"}}
    case True{} False{}:
      Fail{Common.Invalid{"invalid tempo decimals"}}
    case True{} True{}:
      validate_cue_audio(audio, lines, tempo)

def validate_cue(manifest: CueManifest) -> Result<&2, &2, Common.Diagnostic, Timeline>:
  match manifest:
    case CueManifest{version, audio, +tempo, lines}:
      validate_cue.fields(cue_version_valid(version), optional_tempo_valid(tempo), audio, tempo, lines)

def bundle_member(pair: (Set() & Bool)) -> Bool:
  match pair:
    case (_, present):
      present

def local_in_source(names: Set(), source: Source) -> Bool:
  match source:
    case Local{name}:
      bundle_member(Set.has(names, name))
    case Chain{_, _}:
      True{}

def local_in_audio(names: Set(), audio: Maybe<&2, Source>) -> Bool:
  match audio:
    case None{}:
      True{}
    case Some{source}:
      local_in_source(names, source)

def local_in_scenes(scenes: +List<Scene>, +names: Set(), found: Bool) -> Bool:
  match scenes found:
    case _ False{}:
      False{}
    case Nil{} True{}:
      True{}
    case Scene{_, source} <> rest True{}:
      local_in_scenes(rest, names, local_in_source(names, source))

def check_bundle.all_found(found: Bool) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match found:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{Common.Invalid{"missing local archive member"}}

def check_bundle(timeline: Timeline, manifest_count: Nat, names: +List<String>) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match timeline manifest_count:
    case Timeline{audio, _, scenes} 1n:
      +members = Set.from_list(names)
      audio_found scenes_found = local_in_audio(members, audio) local_in_scenes(scenes, members, True{})
      check_bundle.all_found(audio_found && scenes_found)
    case _ _:
      Fail{Common.Invalid{"container requires exactly one BMF manifest"}}

def same_vout(a: Maybe<&2, U32>, b: Maybe<&2, U32>) -> Bool:
  match a b:
    case None{} None{}:
      True{}
    case Some{x} Some{y}:
      U32.is_eq(x, y)
    case _ _:
      False{}

def same_name(a: Maybe<&2, String>, b: Maybe<&2, String>) -> Bool:
  match a b:
    case None{} None{}:
      True{}
    case Some{x} Some{y}:
      String.eq(x, y)
    case _ _:
      False{}

def same_source(a: Source, b: Source) -> Bool:
  match a b:
    case Local{x} Local{y}:
      String.eq(x, y)
    case Chain{ChainReference{x, i}, an} Chain{ChainReference{y, j}, bn}:
      (String.eq(x, y) && same_vout(i, j) && same_name(an, bn))
    case _ _:
      False{}

def check_range.end(order: Cmp) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match order:
    case GT{}:
      Fail{Common.Invalid{"media range exceeds component length"}}
    case _:
      Done{Unit{}}

def check_range.bounds(ending: Result<&2, &2, U64.AmountError, U64.U64>, size: U64.U64) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match ending:
    case Fail{_}:
      Fail{Common.Invalid{"media range overflows"}}
    case Done{end}:
      check_range.end(U64.cmp_u64(end, size))

def check_range.length(equal: Cmp, offset: U64.U64, length: U64.U64, size: U64.U64) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match equal:
    case EQ{}:
      check_range.bounds(U64.add(offset, length), size)
    case _:
      Fail{Common.Invalid{"media length mismatch"}}

def check_range.same(equal: Bool, offset: U64.U64, +length: U64.U64, observed: U64.U64, size: U64.U64) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match equal:
    case False{}:
      Fail{Common.Invalid{"media reference mismatch"}}
    case True{}:
      check_range.length(U64.cmp_u64(length, observed), offset, length, size)

def check_range.sources(wanted: Result<&2, &2, Common.Diagnostic, Source>, actual: Result<&2, &2, Common.Diagnostic, Source>, offset: U64.U64, +length: U64.U64, observed: U64.U64, size: U64.U64) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match wanted actual:
    case Fail{err} _:
      Fail{err}
    case Done{_} Fail{err}:
      Fail{err}
    case Done{req} Done{got}:
      check_range.same(same_source(req, got), offset, length, observed, size)

def check_range(request: MediaRange, actual: Component, observed: U64.U64) -> Result<&2, &2, Common.Diagnostic, Unit>:
  match request actual:
    case MediaRange{wanted, offset, length} Component{reference, _, size}:
      req got = resolve_reference(wanted) resolve_reference(reference)
      check_range.sources(req, got, offset, length, observed, size)

# The caller chooses an adapter based on Source. This is the explicit result
# when no adapter is wired, rather than verifying asserted component data.
def component_unavailable(source: Source) -> Result<&2, &2, Common.Diagnostic, Component>:
  match source:
    case Chain{_, _}:
      Fail{Common.MissingDependency{"on-chain media extraction"}}
    case Local{_}:
      Fail{Common.MissingDependency{"container or folder media extraction"}}

# Checked untrusted byte-domain boundary for retrieved component chunk slices.
def media_len_u64_go(+xs: +List<U32>, +acc: U32) -> U64.U64:
  match xs:
    case Nil{}:
      U64.U64{acc, 0}
    case _ <> +rest:
      media_len_u64_go(rest, U32.add(acc, 1))

def verify_component_range_res(r: Result<&2, &2, Common.Diagnostic, Unit>, +chunk_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match r:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{chunk_bytes}

def verify_component_range_bytes(ok: Bool, request: MediaRange, actual: Component, +chunk_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  match ok:
    case False{}:
      Fail{Common.Invalid{"media component byte out of 0..255 domain"}}
    case True{}:
      verify_component_range_res(check_range(request, actual, media_len_u64_go(chunk_bytes, 0)), chunk_bytes)

def verify_component_bytes_range(request: MediaRange, actual: Component, +chunk_bytes: +List<U32>) -> Result<&2, &2, Common.Diagnostic, +List<U32>>:
  verify_component_range_bytes(Validated.bytes_ok(chunk_bytes), request, actual, chunk_bytes)

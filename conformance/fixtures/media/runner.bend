import Base
import ../../../pkgs/protocols/media.bend as Media
import ../../../pkgs/protocols/common.bend as Common
import ../../../pkgs/primitives/u64.bend as U64
import ./vectors.bend as Vectors

def name_text(name: Maybe<&2, String>) -> String:
  match name:
    case None{}:
      ""
    case Some{s}:
      s

def vout_text(vout: Maybe<&2, U32>) -> String:
  match vout:
    case None{}:
      ""
    case Some{n}:
      "/" ++ U32.show(n)

def source_text(source: Media.Source) -> String:
  match source:
    case Media.Local{name}:
      "local:" ++ name
    case Media.Chain{Media.ChainReference{txid, vout}, name}:
      "chain:" ++ txid ++ vout_text(vout) ++ ":" ++ name_text(name)

def decimal_text(number: Media.Decimal) -> String:
  match number:
    case Media.Decimal{whole, nanos}:
      U32.show(whole) ++ "." ++ U32.show(nanos)

def audio_text(audio: Maybe<&2, Media.Source>) -> String:
  match audio:
    case None{}:
      ""
    case Some{source}:
      source_text(source)

def tempo_text(tempo: Maybe<&2, Media.Decimal>) -> String:
  match tempo:
    case None{}:
      ""
    case Some{decimal}:
      decimal_text(decimal)

def scenes_text(scenes: +List<Media.Scene>) -> String:
  match scenes:
    case Nil{}:
      ""
    case Media.Scene{time, source} <> rest:
      decimal_text(time) ++ "=" ++ source_text(source) ++ "," ++ scenes_text(rest)

def timeline_text(timeline: Media.Timeline) -> String:
  match timeline:
    case Media.Timeline{audio, tempo, scenes}:
      audio_text(audio) ++ ";" ++ tempo_text(tempo) ++ ";" ++ scenes_text(scenes)

def success(_: Unit) -> String:
  "ok"

def cue_text(_: Media.Cue) -> String:
  "cue"

def component_text(_: Media.Component) -> String:
  "component"

def error_text(d: Common.Diagnostic) -> String:
  match d:
    case Common.Invalid{msg}:
      "invalid: " ++ msg
    case Common.Unsupported{msg}:
      "unsupported: " ++ msg
    case Common.MissingDependency{msg}:
      "missing-dependency: " ++ msg
    case Common.UntrustedAnchor{msg}:
      "untrusted-anchor: " ++ msg
    case Common.ResourceLimit{msg}:
      "resource-limit: " ++ msg

def show_result(~A: Data, ~show: A -> String, r: Result<&2, &2, Common.Diagnostic, A>) -> (String & String):
  match r:
    case Done{out}:
      ("value", show(out))
    case Fail{err}:
      ("error", error_text(err))

def execute(capability: String) -> (String & String):
  match capability:
    case "cue-lesson":
      show_result(~Media.Timeline, ~timeline_text, Media.validate_cue(Vectors.cue_sample()))
    case "cue-malformed-second":
      show_result(~Media.Timeline, ~timeline_text, Media.validate_cue(Vectors.cue_bad_time()))
    case "cue-bad-separator":
      show_result(~Media.Cue, ~cue_text, Media.parse_cue_line("[00:04,36]power-low.webp"))
    case "json-published":
      show_result(~Media.Timeline, ~timeline_text, Media.validate_json(Vectors.json_sample(0, 4, 8)))
    case "json-descending":
      show_result(~Media.Timeline, ~timeline_text, Media.validate_json(Vectors.json_sample(0, 9, 8)))
    case "json-unsupported-version":
      show_result(~Media.Timeline, ~timeline_text, Media.validate_json(Vectors.json_sample(1, 4, 8)))
    case "chain-preferred":
      show_result(~Media.Source, ~source_text, Media.resolve_reference(Vectors.chain_ref(Vectors.power_id(), "power-low")))
    case "chain-malformed-with-name":
      show_result(~Media.Source, ~source_text, Media.resolve_reference(Vectors.chain_ref("aa", "power-low")))
    case "reference-absent":
      show_result(~Media.Source, ~source_text, Media.resolve_reference(Media.Reference{None{}, None{}}))
    case "bundle-complete":
      show_result(~Unit, ~success, Media.check_bundle(Vectors.cue_timeline(), 1n, Vectors.full_members()))
    case "bundle-missing-member":
      show_result(~Unit, ~success, Media.check_bundle(Vectors.cue_timeline(), 1n, Vectors.missing_members()))
    case "bundle-extra-manifest":
      show_result(~Unit, ~success, Media.check_bundle(Vectors.cue_timeline(), 2n, Vectors.full_members()))
    case "range-exact":
      show_result(~Unit, ~success, Media.check_range(Vectors.power_range("power-low"), Vectors.power_component(), U64.U64{8, 0}))
    case "range-member-mismatch":
      show_result(~Unit, ~success, Media.check_range(Vectors.power_range("power-high"), Vectors.power_component(), U64.U64{8, 0}))
    case "range-length-mismatch":
      show_result(~Unit, ~success, Media.check_range(Vectors.power_range("power-low"), Vectors.power_component(), U64.U64{7, 0}))
    case "range-overflow":
      show_result(~Unit, ~success, Media.check_range(Vectors.overflow_range(), Vectors.power_component(), U64.U64{8, 0}))
    case "chain-backend-unwired":
      show_result(~Media.Component, ~component_text, Media.component_unavailable(Media.Chain{Media.ChainReference{Vectors.power_id(), None{}}, Some{"power-low"}}))
    case "local-backend-unwired":
      show_result(~Media.Component, ~component_text, Media.component_unavailable(Media.Local{"power-low.webp"}))
    case _:
      ("unknown", "unknown fixture")

def strip_eol(s: String) -> String:
  match s:
    case SNil{}:
      SNil{}
    case SCon{Chr{13}, SCon{Chr{10}, SNil{}}}:
      SNil{}
    case SCon{Chr{10}, SNil{}}:
      SNil{}
    case SCon{c, rest}:
      SCon{c, strip_eol(rest)}

def split_fields(s: String, reversed: String, fields: +List<String>) -> +List<String>:
  match s:
    case SNil{}:
      List.reverse(&2, String, String.reverse(reversed) <> fields)
    case SCon{Chr{124}, rest}:
      split_fields(rest, SNil{}, String.reverse(reversed) <> fields)
    case SCon{c, rest}:
      split_fields(rest, SCon{c, reversed}, fields)

def verdict(id: String, ok: Bool) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " mismatch", False{})

def compare(id: String, expected_kind: String, expected_value: String, got: (String & String)) -> (String & Bool):
  match got:
    case (kind, value):
      verdict(id, String.eq(kind, expected_kind) && String.eq(value, expected_value))

def input_fields(fields: +List<String>) -> (String & Bool):
  match fields:
    case [id, capability, kind, value]:
      compare(id, kind, value, execute(capability))
    case _:
      ("FAIL malformed fixture line", False{})

def run_line(line: String) -> (String & Bool):
  input_fields(split_fields(strip_eol(line), SNil{}, Nil{}))

def result(ok: Bool) -> IO(Unit):
  match ok:
    case True{}:
      IO.bind(Unit, Unit, IO.print("RESULT ok\n"), _ => IO.exit(0))
    case False{}:
      IO.bind(Unit, Unit, IO.print("RESULT fail\n"), _ => IO.exit(1))

def fixture_loop(budget: Nat, verdict: Maybe<(String & Bool)>, pair: File & Result<&1, &1, U32 & String, String>, +all_ok: Bool) -> IO(Unit):
  match budget:
    case 0n:
      IO.bind(Unit, Unit, IO.print("error: fixture budget exhausted\n"), _ => IO.exit(2))
    case 1n+p:
      match verdict:
        case None{}:
          match pair:
            case (_, Done{SNil{}}):
              result(all_ok)
            case (file, Done{line}):
              fixture_loop(p, Some{run_line(line)}, (file, Done{SNil{}}), all_ok)
            case (_, Fail{_}):
              IO.exit(2)
        case Some{message_and_status}:
          match message_and_status:
            case (message, passed):
              match pair:
                case (file, _):
                  IO.bind(Unit, Unit, IO.print(message ++ "\n"), _ =>
                    IO.bind(File & Result<&1, &1, U32 & String, String>, Unit,
                      File.read_line(file, 65536),
                      next => fixture_loop(p, None{}, next, (all_ok && passed))))

def run_file(opened: Result<&1, &1, U32 & String, File>) -> IO(Unit):
  match opened:
    case Done{file}:
      IO.bind(File & Result<&1, &1, U32 & String, String>, Unit, File.read_line(file, 65536),
        pair => fixture_loop(65536n, None{}, pair, True{}))
    case Fail{_}:
      IO.bind(Unit, Unit, IO.print("error: cannot open batch file\n"), _ => IO.exit(2))

def run_args(args: List<String>) -> IO(Unit):
  match args:
    case Nil{}:
      IO.bind(Unit, Unit, IO.print("usage: media/runner.bend <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: media/runner.bend <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))

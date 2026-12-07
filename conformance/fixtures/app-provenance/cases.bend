import Base
import ../../../pkgs/protocols/app_provenance.bend as App
import ../../../pkgs/protocols/asm.bend as Text
import ../../../pkgs/protocols/common.bend as Common

def cars() -> App.Config:
  App.CARS{"production", Some{App.Mainnet{}}, "http://cloud.example.com", "abc123", ["frontend", "backend"], Some{"HTTPS"}}

def deployment(+schema: String, +version: String, +config: App.Config) -> App.DeploymentInfo:
  App.DeploymentInfo{schema, version,
    Some{[App.TopicManager{"tm_meter", "./backend/src/topic-managers/MeterTopicManager.ts"}]},
    Some{[App.LookupService{"ls_meter", "./backend/src/lookup-services/MeterLookupServiceFactory.ts", App.Mongo{}}]},
    Some{App.Frontend{"react", "./frontend"}}, Some{App.Contracts{"sCrypt", "./backend"}},
    [App.LARS{"Local LARS", Some{App.Testnet{}}, Some{["backend"]}}, config]}

def provenance_file() -> +List<U32>:
  [98, 117, 105, 108, 100, 45, 98, 121, 116, 101, 115, 45, 118, 49]

def release_code() -> String:
  "ik1549f98f358b1ca9aa486a3fcbda7bd75bc19cf398b84028f71b25d8a3c797923"

def release_code_mutated() -> String:
  "ik1549f98f358b1ca9aa486a3fcbda7bd75bc19cf398b84028f71b25d8a3c797922"

def record() -> +List<U32>:
  [
    123, 34, 98, 108, 111, 99, 107, 95, 104, 97, 115, 104, 34, 58, 34, 48, 48, 102,
    102, 48, 48, 102, 102, 48, 48, 102, 102, 48, 48, 102, 102, 48, 48, 102, 102, 48,
    48, 102, 102, 48, 48, 102, 102, 48, 48, 102, 102, 48, 48, 102, 102, 48, 48, 102,
    102, 48, 48, 102, 102, 48, 48, 102, 102, 48, 48, 102, 102, 48, 48, 102, 102, 48,
    48, 102, 102, 48, 48, 102, 102, 34, 44, 34, 98, 108, 111, 99, 107, 95, 104, 101,
    105, 103, 104, 116, 34, 58, 56, 55, 48, 48, 48, 48, 44, 34, 100, 97, 116, 101,
    34, 58, 34, 50, 48, 50, 54, 45, 48, 54, 45, 51, 48, 84, 48, 48, 58, 48,
    48, 58, 48, 48, 90, 34, 44, 34, 100, 111, 109, 97, 105, 110, 34, 58, 34, 97,
    99, 109, 101, 34, 44, 34, 115, 101, 113, 34, 58, 55, 44, 34, 115, 116, 97, 116,
    101, 109, 101, 110, 116, 34, 58, 34, 78, 111, 32, 119, 97, 114, 114, 97, 110, 116,
    44, 32, 103, 97, 103, 44, 32, 107, 101, 121, 32, 99, 111, 109, 112, 114, 111, 109,
    105, 115, 101, 32, 111, 114, 32, 99, 111, 101, 114, 99, 105, 111, 110, 46, 34, 44,
    34, 118, 34, 58, 49, 125
  ]

def signature() -> +List<U32>:
  [
    48, 69, 2, 33, 0, 211, 54, 8, 84, 131, 194, 222, 168, 103, 148, 239, 52, 4,
    215, 220, 123, 238, 245, 99, 104, 253, 56, 0, 0, 228, 208, 216, 243, 172, 63, 229,
    12, 2, 32, 10, 79, 255, 73, 186, 17, 115, 209, 182, 111, 141, 74, 51, 92, 181,
    135, 194, 33, 219, 121, 40, 13, 242, 63, 194, 180, 149, 176, 129, 198, 94, 17
  ]

def public_key() -> +List<U32>:
  [
    3, 27, 132, 197, 86, 123, 18, 100, 64, 153, 93, 62, 213, 170, 186, 5, 101, 215,
    30, 24, 52, 96, 72, 25, 255, 156, 23, 245, 233, 213, 221, 7, 143
  ]

def script(+marker_initial: U32) -> +List<U32>:
  List.append(&2, U32, [106, 7, marker_initial, 78, 75, 65, 78, 67, 49, 76, 222],
    List.append(&2, U32, record(),
      71 <> List.append(&2, U32, signature(), 33 <> public_key())))

def status(-A: Data, result: Result<&2, &2, Common.Diagnostic, A>) -> U32:
  match result:
    case Done{_}:
      0
    case Fail{err}:
      Common.diagnostic_tag(err)

def digest_text(expected: String, result: Result<&2, &2, Common.Diagnostic, +List<U32>>) -> Bool:
  match result:
    case Done{digest}:
      Text.string_eq(expected, App.hex_bytes(digest))
    case Fail{_}:
      False{}

def test_anchor() -> Bool:
  digest_text("ae63a28a7b3fbae640f24ab4003d285a453e5493b89741326a7fbcc36a2a6a44", App.anchor_octets([], [72, 101, 108, 108, 111]))

def test_fingerprint() -> Bool:
  digest_text("d88657e80e283d5a44bd29b83cf8a93ec60729ec635e642b5454b8829bd3e3c6", App.fingerprint_octets([97, 99, 109, 101], 1, provenance_file()))

def test_envelope(result: Result<&2, &2, Common.Diagnostic, App.SignedEnvelope>) -> Bool:
  match result:
    case Fail{_}:
      False{}
    case Done{App.SignedEnvelope{raw, sig, key}}:
      first second = Text.bytes_eq(raw, record()) Text.bytes_eq(sig, signature())
      first && second && Text.bytes_eq(key, public_key())

def test_build_result(result: Result<&2, &2, Common.Diagnostic, Bool>, expected: Bool) -> Bool:
  match result expected:
    case Done{True{}} True{}:
      True{}
    case Done{False{}} False{}:
      True{}
    case _ _:
      False{}

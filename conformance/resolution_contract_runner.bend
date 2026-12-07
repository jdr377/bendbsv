import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/resolution.bend as Res

# Contract-boundary runner for the resolution suite (bsv-plan-cat-resolution).
# Line: <id>|<capability>|<kind>|<expected.value>
# No per-lane args: every pinned constant is held inline as a Bend literal.
# The CHIRP vectors are the pinned BRC-167 golden vectors (ReferenceRepos/BRCs/overlays/0167.md
# §Conformance and Test Vectors), byte-for-byte.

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

# --- BRC-26 UHRP fixtures ---
def sig3() -> +List<U32>:
  [10, 11, 12]

def sig_empty() -> +List<U32>:
  []

def hash_31() -> +List<U32>:
  [4, 3, 100, 13, 99, 95, 210, 123, 108, 113, 157, 43, 129, 219, 133, 52, 131, 255, 141, 15, 180, 111, 123, 144, 206, 159, 157, 126, 154, 39]

# --- BRC-26/BRC-167 shared hash vectors (BRC-167 golden vectors) ---
def empty_hash() -> +List<U32>:
  [4, 3, 100, 13, 99, 95, 210, 123, 108, 113, 157, 43, 129, 219, 133, 52, 131, 255, 141, 15, 180, 111, 123, 144, 206, 159, 157, 126, 154, 39, 41, 238]

def hello_hash() -> +List<U32>:
  [23, 49, 172, 133, 98, 247, 68, 253, 215, 153, 10, 94, 246, 155, 54, 188, 20, 7, 97, 219, 91, 14, 41, 54, 232, 150, 2, 29, 3, 178, 118, 169]

def empty_root() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 227, 176, 196, 66, 152, 252, 28, 20, 154, 251, 244, 200, 153, 111, 185, 36, 39, 174, 65, 228, 100, 155, 147, 76, 164, 149, 153, 27, 120, 82, 184, 85, 0, 0]

def hello_root() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0]

def mediatype_root() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 1, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110]

def magic_bad() -> +List<U32>:
  [88, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0]

def major_2() -> +List<U32>:
  [67, 72, 73, 82, 80, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0]

def nodekind_2() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0]

def childkind_bad() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 7, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0]

def logical_length_6() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 6, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0]

def branch_one() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0]

def branch_bad_len() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0]

def branch_zero() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0]

def empty_nonminimal_cc() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 227, 176, 196, 66, 152, 252, 28, 20, 154, 251, 244, 200, 153, 111, 185, 36, 39, 174, 65, 228, 100, 155, 147, 76, 164, 149, 153, 27, 120, 82, 184, 85, 253, 1, 0, 0]

def hello_trailing() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 0, 0]

def hello_truncated() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36]

def hello_crit_ext() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 2, 1, 170]

def hello_adv_ext() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 3, 1, 170]

def hello_order_ext() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 2, 3, 1, 10, 3, 1, 20]

def mediatype_bad_slash() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 1, 10, 116, 101, 120, 116, 110, 112, 108, 97, 105, 110]

def mediatype_on_branch() -> +List<U32>:
  [67, 72, 73, 82, 80, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 44, 242, 77, 186, 95, 176, 163, 14, 38, 232, 59, 42, 197, 185, 226, 158, 27, 22, 30, 92, 31, 167, 66, 94, 115, 4, 51, 98, 147, 139, 152, 36, 1, 1, 10, 116, 101, 120, 116, 47, 112, 108, 97, 105, 110]

# --- BRC-35 KV fixtures ---
def protocol_id_ok() -> +List<U32>:
  [91, 49, 44, 34, 107, 118, 115, 116, 111, 114, 101, 34, 93]

def protocol_id_bad() -> +List<U32>:
  [107, 118, 115, 116, 111, 114, 101]

def tags_ok() -> +List<U32>:
  [91, 34, 112, 114, 111, 102, 105, 108, 101, 34, 44, 34, 112, 117, 98, 108, 105, 99, 34, 93]

def tags_bad() -> +List<U32>:
  [116, 97, 103, 65, 44, 116, 97, 103, 66]

def key_bytes() -> +List<U32>:
  [112, 114, 111, 102, 105, 108, 101, 46, 100, 105, 115, 112, 108, 97, 121, 78, 97, 109, 101]

def value_bytes() -> +List<U32>:
  [84, 121]

def kv_controller_ok() -> +List<U32>:
  [2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]

def kv_controller_badprefix() -> +List<U32>:
  [4, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41]

def kv_controller_short() -> +List<U32>:
  [2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40]

def uhrp_advert_ok_fixture() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG", "1addressplaceholder", hello_hash(), "https://host.example/content", "1787616000", "93", sig3()}

def uhrp_advert_bad_prefix() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5H", "1addressplaceholder", hello_hash(), "https://host.example/content", "1787616000", "93", sig3()}

def uhrp_advert_bad_url() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG", "1addressplaceholder", hello_hash(), "http://host.example/content", "1787616000", "93", sig3()}

def uhrp_advert_short_hash() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG", "1addressplaceholder", hash_31(), "https://host.example/content", "1787616000", "93", sig3()}

def uhrp_advert_bad_expiry() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG", "1addressplaceholder", hello_hash(), "https://host.example/content", "12x4", "93", sig3()}

def uhrp_advert_overflow_length() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG", "1addressplaceholder", hello_hash(), "https://host.example/content", "1787616000", "18446744073709551616", sig3()}

def kv_global_ok_fixture() -> Res.GlobalKvToken:
  Res.GlobalKvToken{protocol_id_ok(), key_bytes(), value_bytes(), kv_controller_ok(), Some{tags_ok()}, sig3()}

def kv_global_legacy_fixture() -> Res.GlobalKvToken:
  Res.GlobalKvToken{protocol_id_ok(), key_bytes(), value_bytes(), kv_controller_ok(), None{}, sig3()}

def kv_global_bad_protocol() -> Res.GlobalKvToken:
  Res.GlobalKvToken{protocol_id_bad(), key_bytes(), value_bytes(), kv_controller_ok(), Some{tags_ok()}, sig3()}

def kv_global_bad_controller() -> Res.GlobalKvToken:
  Res.GlobalKvToken{protocol_id_ok(), key_bytes(), value_bytes(), kv_controller_badprefix(), Some{tags_ok()}, sig3()}

def kv_global_bad_tags() -> Res.GlobalKvToken:
  Res.GlobalKvToken{protocol_id_ok(), key_bytes(), value_bytes(), kv_controller_ok(), Some{tags_bad()}, sig3()}

def kv_global_empty_signature() -> Res.GlobalKvToken:
  Res.GlobalKvToken{protocol_id_ok(), key_bytes(), value_bytes(), kv_controller_ok(), Some{tags_ok()}, sig_empty()}

def kv_query_ok_fixture() -> Res.KvQuery:
  Res.KvQuery{Some{"profile.displayName"}, None{}, None{}, None{}, None{}, None{}, None{}, None{}}

def kv_query_empty_fixture() -> Res.KvQuery:
  Res.KvQuery{None{}, None{}, None{}, None{}, None{}, None{}, None{}, None{}}

def kv_query_mode_bad_fixture() -> Res.KvQuery:
  Res.KvQuery{None{}, None{}, None{}, Some{Con{"profile", Nil{}}}, Some{"some"}, None{}, None{}, None{}}

def kv_query_sort_bad_fixture() -> Res.KvQuery:
  Res.KvQuery{Some{"profile.displayName"}, None{}, None{}, None{}, None{}, Some{"sideways"}, None{}, None{}}

def kv_binding_advert() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG", "1addressplaceholder", hello_hash(), "https://host.example/content", "1787616000", "93", sig3()}

def kv_binding_bad_length() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG", "1addressplaceholder", hello_hash(), "https://host.example/content", "1787616000", "52", sig3()}

def kv_binding_bad_hash() -> Res.UhrpAdvert:
  Res.UhrpAdvert{"1UHRPYnMHPuQ5Tgb3AF8JXqwKkmZVy5hG", "1addressplaceholder", empty_hash(), "https://host.example/content", "1787616000", "93", sig3()}

def error_str(e: Res.ResolutionError) -> String:
  match e:
    case Res.BadPrefix{}:
      "BadPrefix"
    case Res.BadAddress{}:
      "BadAddress"
    case Res.BadHashLength{}:
      "BadHashLength"
    case Res.BadUrl{}:
      "BadUrl"
    case Res.BadDecimal{}:
      "BadDecimal"
    case Res.DecimalOverflow{}:
      "DecimalOverflow"
    case Res.BadProtocolId{}:
      "BadProtocolId"
    case Res.BadController{}:
      "BadController"
    case Res.BadSignature{}:
      "BadSignature"
    case Res.BadTags{}:
      "BadTags"
    case Res.BadFieldCount{}:
      "BadFieldCount"
    case Res.BadSelector{}:
      "BadSelector"
    case Res.BadTagQueryMode{}:
      "BadTagQueryMode"
    case Res.BadSortOrder{}:
      "BadSortOrder"
    case Res.BadMagic{}:
      "BadMagic"
    case Res.BadMajorVersion{}:
      "BadMajorVersion"
    case Res.BadNodeKind{}:
      "BadNodeKind"
    case Res.BadChildKind{}:
      "BadChildKind"
    case Res.BadChildCount{}:
      "BadChildCount"
    case Res.BadCompactSize{}:
      "BadCompactSize"
    case Res.LengthOverflow{}:
      "LengthOverflow"
    case Res.LengthMismatch{}:
      "LengthMismatch"
    case Res.BadExtension{}:
      "BadExtension"
    case Res.BadNodeSize{}:
      "BadNodeSize"
    case Res.TruncatedNode{}:
      "TruncatedNode"
    case Res.TrailingBytes{}:
      "TrailingBytes"
    case Res.ContentHashEmptyMismatch{}:
      "ContentHashEmptyMismatch"
    case Res.NodeHashMismatch{}:
      "NodeHashMismatch"
    case Res.BadChirpUri{}:
      "BadChirpUri"
    case Res.BadByte{}:
      "BadByte"

def ad_result_str(r: Result<&2, &2, Res.ResolutionError, Res.ResolutionOk>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def dec_result_str(r: Result<&2, &2, Res.ResolutionError, U64.U64>) -> String:
  match r:
    case Done{_}:
      "ok"
    case Fail{e}:
      error_str(e)

def port_str(+p: Res.ResolutionPortAvailability) -> String:
  match p:
    case Res.ResolutionUnavailable{}:
      "unavailable"
    case Res.ResolutionAvailable{}:
      "available"

def lookup_str(m: Maybe<&2, String>) -> String:
  match m:
    case Some{u}:
      u
    case None{}:
      "miss"

def bool_str_ok(b: Bool) -> String:
  match b:
    case True{}:
      "ok"
    case False{}:
      "bad-name"

def verdict_go(+id: String, ok: Bool, +reason: String) -> (String & Bool):
  match ok:
    case True{}:
      ("PASS " ++ id, True{})
    case False{}:
      ("FAIL " ++ id ++ " " ++ reason, False{})

def expect_value(+id: String, +got: String, +want: String) -> (String & Bool):
  verdict_go(id, String.eq(got, want), "mismatch")

def pick_verdict(+cap: String) -> String:
  match cap:
    case "uhrp-ok":
      ad_result_str(Res.uhrp_advert_ok(uhrp_advert_ok_fixture()))
    case "uhrp-rej-prefix":
      ad_result_str(Res.uhrp_advert_ok(uhrp_advert_bad_prefix()))
    case "uhrp-rej-url":
      ad_result_str(Res.uhrp_advert_ok(uhrp_advert_bad_url()))
    case "uhrp-rej-hash-length":
      ad_result_str(Res.uhrp_advert_ok(uhrp_advert_short_hash()))
    case "uhrp-rej-expiry-nonnumeric":
      ad_result_str(Res.uhrp_advert_ok(uhrp_advert_bad_expiry()))
    case "uhrp-rej-content-length-overflow":
      ad_result_str(Res.uhrp_advert_ok(uhrp_advert_overflow_length()))
    case "decimal-ok-max-uint64":
      dec_result_str(Res.decimal_uint64_check("18446744073709551615"))
    case "decimal-rej-empty":
      dec_result_str(Res.decimal_uint64_check(""))
    case "decimal-rej-overflow":
      dec_result_str(Res.decimal_uint64_check("18446744073709551616"))
    case "kv-global-ok":
      ad_result_str(Res.global_kv_token_ok(kv_global_ok_fixture()))
    case "kv-global-ok-legacy":
      ad_result_str(Res.global_kv_token_ok(kv_global_legacy_fixture()))
    case "kv-global-rej-protocol-shape":
      ad_result_str(Res.global_kv_token_ok(kv_global_bad_protocol()))
    case "kv-global-rej-controller-prefix":
      ad_result_str(Res.global_kv_token_ok(kv_global_bad_controller()))
    case "kv-global-rej-tags-not-json-array":
      ad_result_str(Res.global_kv_token_ok(kv_global_bad_tags()))
    case "kv-global-rej-signature-empty":
      ad_result_str(Res.global_kv_token_ok(kv_global_empty_signature()))
    case "kv-local-fields-ok-1":
      ad_result_str(Res.local_field_count_ok(1n))
    case "kv-local-fields-ok-2":
      ad_result_str(Res.local_field_count_ok(2n))
    case "kv-local-fields-rej-0":
      ad_result_str(Res.local_field_count_ok(0n))
    case "kv-local-fields-rej-3":
      ad_result_str(Res.local_field_count_ok(3n))
    case "kv-query-ok":
      ad_result_str(Res.kv_query_ok(kv_query_ok_fixture()))
    case "kv-query-rej-no-selector":
      ad_result_str(Res.kv_query_ok(kv_query_empty_fixture()))
    case "kv-query-rej-mode":
      ad_result_str(Res.kv_query_ok(kv_query_mode_bad_fixture()))
    case "kv-query-rej-sort":
      ad_result_str(Res.kv_query_ok(kv_query_sort_bad_fixture()))
    case "kv-canonical-names-ok":
      bool_str_ok(Res.kv_canonical_name_ok("ls_kvstore"))
    case "kv-canonical-names-rej":
      bool_str_ok(Res.kv_canonical_name_ok("ls_other"))
    case "chirp-ok-empty":
      ad_result_str(Res.chirp_node_ok(empty_root()))
    case "chirp-ok-hello":
      ad_result_str(Res.chirp_node_ok(hello_root()))
    case "chirp-ok-mediatype":
      ad_result_str(Res.chirp_node_ok(mediatype_root()))
    case "chirp-ok-branch":
      ad_result_str(Res.chirp_node_ok(branch_one()))
    case "chirp-rej-magic":
      ad_result_str(Res.chirp_node_ok(magic_bad()))
    case "chirp-rej-major":
      ad_result_str(Res.chirp_node_ok(major_2()))
    case "chirp-rej-nodekind":
      ad_result_str(Res.chirp_node_ok(nodekind_2()))
    case "chirp-rej-childkind":
      ad_result_str(Res.chirp_node_ok(childkind_bad()))
    case "chirp-rej-truncated":
      ad_result_str(Res.chirp_node_ok(hello_truncated()))
    case "chirp-rej-trailing":
      ad_result_str(Res.chirp_node_ok(hello_trailing()))
    case "chirp-rej-length-mismatch":
      ad_result_str(Res.chirp_node_ok(logical_length_6()))
    case "chirp-rej-nonminimal-compactsize":
      ad_result_str(Res.chirp_node_ok(empty_nonminimal_cc()))
    case "chirp-rej-branch-zero-children":
      ad_result_str(Res.chirp_node_ok(branch_zero()))
    case "chirp-rej-branch-length-mismatch":
      ad_result_str(Res.chirp_node_ok(branch_bad_len()))
    case "chirp-rej-mediatype-on-branch":
      ad_result_str(Res.chirp_node_ok(mediatype_on_branch()))
    case "chirp-rej-media-type-charset":
      ad_result_str(Res.chirp_node_ok(mediatype_bad_slash()))
    case "chirp-rej-critical-unknown-ext":
      ad_result_str(Res.chirp_node_ok(hello_crit_ext()))
    case "chirp-ext-advisory-ok":
      ad_result_str(Res.chirp_node_ok(hello_adv_ext()))
    case "chirp-rej-extension-order":
      ad_result_str(Res.chirp_node_ok(hello_order_ext()))
    case "chirp-object-hash-ok":
      ad_result_str(Res.chirp_object_hash_check(hello_root(), hello_hash()))
    case "chirp-object-hash-rej":
      ad_result_str(Res.chirp_object_hash_check(hello_root(), empty_hash()))
    case "binding-ok":
      ad_result_str(Res.chirp_advert_binding_ok(kv_binding_advert(), hello_root()))
    case "binding-rej-hash":
      ad_result_str(Res.chirp_advert_binding_ok(kv_binding_bad_hash(), hello_root()))
    case "binding-rej-length":
      ad_result_str(Res.chirp_advert_binding_ok(kv_binding_bad_length(), hello_root()))
    case "chirp-uri-ok":
      ad_result_str(Res.chirp_uri_ok("chirp://XUT4zhwjYd9NLrcGUudTnMiQ7WpA3SeEa4T7ZwrcNn85qmW1XucC"))
    case "chirp-uri-compact-ok":
      ad_result_str(Res.chirp_uri_ok("chirp:XUT4zhwjYd9NLrcGUudTnMiQ7WpA3SeEa4T7ZwrcNn85qmW1XucC"))
    case "chirp-to-uhrp":
      lookup_str(Res.chirp_to_uhrp_url("chirp://XUT4zhwjYd9NLrcGUudTnMiQ7WpA3SeEa4T7ZwrcNn85qmW1XucC"))
    case "chirp-uri-rej-base58":
      ad_result_str(Res.chirp_uri_ok("chirp://0OIl"))
    case "chirp-uri-rej-query":
      ad_result_str(Res.chirp_uri_ok("chirp://XUT4zhwjYd9NLrcGUudTnMiQ7WpA3SeEa4T7ZwrcNn85qmW1XucC?x=1"))
    case "chirp-uri-rej-path":
      ad_result_str(Res.chirp_uri_ok("chirp://XUT4zhwjYd9/"))
    case "port-uhrp-resolve":
      port_str(Res.uhrp_resolve_availability())
    case "port-chirp-storage":
      port_str(Res.chirp_storage_availability())
    case "port-chirp-fetch":
      port_str(Res.chirp_fetch_availability())
    case "port-kv-lock-link-available":
      port_str(Res.kv_lock_link_availability())
    case "port-kv-signature-available":
      port_str(Res.kv_signature_verify_availability())
    case "port-kv-encrypt-available":
      port_str(Res.kv_encrypt_decrypt_availability())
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
                  expect_value(id, pick_verdict(cap), value)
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
      IO.bind(Unit, Unit, IO.print("usage: resolution_contract_runner <batch-file>\n"), u => IO.exit(2))
    case _ <> rest:
      match rest:
        case +path <> _:
          IO.bind(Result<&1, &1, U32 & String, File>, Unit, File.open(path, "r"),
                  r => run_file(r))
        case _:
          IO.bind(Unit, Unit, IO.print("usage: resolution_contract_runner <batch-file>\n"), u => IO.exit(2))

def main() -> IO(Unit):
  IO.bind(List<String>, Unit, IO.args(), args => run_args(args))

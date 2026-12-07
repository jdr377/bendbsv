import Base
import ../../../pkgs/protocols/media.bend as Media
import ../../../pkgs/primitives/u64.bend as U64

def audio_id() -> String:
  "6059dfef894d83be6df1ca858e7d644dfbc1256b7611f98abb1a1111765ba0e5"

def room_id() -> String:
  "dff809f6ab5052ed96f7a75e2f9751e88cedcf9aca2e8211b9c46b1ec76de128"

def power_id() -> String:
  "2722b170aace00cc992bf671dc458f30588e96ad4a5992308c46dc01f574e5bc"

def chain_ref(id: String, member: String) -> Media.Reference:
  Media.Reference{Some{Media.ChainReference{id, None{}}}, Some{member}}

def local_ref(name: String) -> Media.Reference:
  Media.Reference{None{}, Some{name}}

def cue_sample() -> Media.CueManifest:
  Media.CueManifest{Some{0}, Some{"supersonic.mp3"}, Some{Media.Decimal{110, 0}},
    ["[00:00.00]forgotten-control-room.webp", "[00:04.36]power-low.webp", "[00:08.72]power-high.webp"]}

def cue_bad_time() -> Media.CueManifest:
  Media.CueManifest{None{}, None{}, None{}, ["[00:60.00]power-low.webp"]}

def json_sample(version: U32, low: U32, high: U32) -> Media.JsonManifest:
  Media.JsonManifest{version, chain_ref(audio_id(), "supersonic.mp3"), Some{Media.Decimal{110, 0}},
    [Media.Cue{Media.Decimal{0, 0}, chain_ref(room_id(), "forgotten-control-room")},
     Media.Cue{Media.Decimal{low, 360000000}, chain_ref(power_id(), "power-low")},
     Media.Cue{Media.Decimal{high, 720000000}, chain_ref(power_id(), "power-high")}]}

def cue_timeline() -> Media.Timeline:
  Media.Timeline{Some{Media.Local{"supersonic.mp3"}}, Some{Media.Decimal{110, 0}},
    [Media.Scene{Media.Decimal{0, 0}, Media.Local{"forgotten-control-room.webp"}},
     Media.Scene{Media.Decimal{4, 360000000}, Media.Local{"power-low.webp"}},
     Media.Scene{Media.Decimal{8, 720000000}, Media.Local{"power-high.webp"}}]}

def json_timeline() -> Media.Timeline:
  Media.Timeline{
    Some{Media.Chain{Media.ChainReference{audio_id(), None{}}, Some{"supersonic.mp3"}}},
    Some{Media.Decimal{110, 0}},
    [Media.Scene{Media.Decimal{0, 0}, Media.Chain{Media.ChainReference{room_id(), None{}}, Some{"forgotten-control-room"}}},
     Media.Scene{Media.Decimal{4, 360000000}, Media.Chain{Media.ChainReference{power_id(), None{}}, Some{"power-low"}}},
     Media.Scene{Media.Decimal{8, 720000000}, Media.Chain{Media.ChainReference{power_id(), None{}}, Some{"power-high"}}}]}

def full_members() -> +List<String>:
  ["supersonic.mp3", "forgotten-control-room.webp", "power-low.webp", "power-high.webp"]

def missing_members() -> +List<String>:
  ["supersonic.mp3", "forgotten-control-room.webp", "power-low.webp"]

def power_component() -> Media.Component:
  Media.Component{chain_ref(power_id(), "power-low"), Media.WebP{}, U64.U64{12, 0}}

def power_range(name: String) -> Media.MediaRange:
  Media.MediaRange{chain_ref(power_id(), name), U64.U64{4, 0}, U64.U64{8, 0}}

def overflow_range() -> Media.MediaRange:
  Media.MediaRange{chain_ref(power_id(), "power-low"), U64.U64{4294967295, 4294967295}, U64.U64{8, 0}}

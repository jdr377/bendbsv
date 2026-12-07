import Base
import ../../../pkgs/protocols/timed_reveal.bend as Reveal

# Hand-derived BRC-216 §§3–4 and §9 fixtures. These bytes carry no valid signature.
def zeros(n: Nat) -> +List<U32>:
  match n:
    case 0n:
      Nil{}
    case 1n+p:
      0 <> zeros(p)

def cat(+a: +List<U32>, +b: +List<U32>) -> +List<U32>:
  match a:
    case Nil{}:
      b
    case +h <> t:
      h <> cat(t, b)

def txid() -> +List<U32>:
  17 <> zeros(31n)

def key() -> +List<U32>:
  2 <> zeros(32n)

def pointer() -> Reveal.PointerRecord:
  Reveal.PointerRecord{2, txid(), [258], 300, txid(), 259, key(), 2, 100, 20, [7, 8]}

def pointer_prefix() -> +List<U32>:
  cat(2 <> txid(), cat([1, 2, 1, 44, 1, 0, 0],
    cat(txid(), cat([3, 1, 0, 0], cat(key(), [2, 0, 100, 0, 0, 0, 20, 0, 0, 0, 2, 0, 7, 8])))))

def pointer_wire() -> +List<U32>:
  cat(pointer_prefix(), zeros(389n))

def pointer_bad_padding() -> +List<U32>:
  cat(pointer_prefix(), 1 <> zeros(388n))

def watch() -> Reveal.WatchSpec:
  Reveal.WatchSpec{txid(), 259, key(), 2, 100, 20}

def watch_wire(version: U32) -> +List<U32>:
  cat(version <> txid(), cat([3, 1, 0, 0], cat(key(), [2, 0, 100, 0, 0, 0, 20, 0, 0, 0])))

def header() -> Reveal.ReleaseHeader:
  Reveal.ReleaseHeader{txid(), zeros(32n), [48, 1]}

def header_wire(padding_head: U32) -> +List<U32>:
  cat(txid(), cat(zeros(32n), cat([2, 48, 1, padding_head], zeros(69n))))

def histories() -> +List<Reveal.ArchivalHistory>:
  [Reveal.ArchivalHistory{1, True{}, 106}, Reveal.ArchivalHistory{2, True{}, 106}]

def duplicates() -> +List<Reveal.ArchivalHistory>:
  [Reveal.ArchivalHistory{1, True{}, 106}, Reveal.ArchivalHistory{1, True{}, 106}]


def sealed() -> Reveal.SealedRecord:
  Reveal.SealedRecord{txid(), zeros(32n), zeros(540n)}

# hd_runtime_runner recovery caps — patch text for coordinator (T24/T25)

Worker-f deliverable. NOT applied here: `conformance/hd_runtime_runner.bend`
is outside worker-f ownership. The lane files `n24_lane.jsonl` /
`n25_lane.jsonl` in this directory use the exact driver format of
`conformance/fixtures/hd/runtime_fixtures.jsonl`:

```json
{"id":"<id>","capability":"<cap>","args":["<hex-a>","<hex-b>"],"expected":{"kind":"value","value":"<expected>"},"source":{"oracle":"<pin/provenance>","note":"<disposition>"}}
```

`scripts/conformance.py` converts each row to
`<id>|<capability>|<a>|<b>|value|<expected>` (conformance.py:285-286) for
`conformance/hd_runtime_runner.bend`, whose `run_fields` requires exactly
`[id, cap, a, b, "value", expected]` (hd_runtime_runner.bend:181-184).
**Problem found by reading:** the current runner has only the caps
`xprv/xpub/ckd/retry/binary-master/binary-text/parse/seed/brc75/words`
(:132-155) — no split/reconstruct/recover cap exists, so recovery rows would
FAIL `unknown-capability`. This patch adds the caps below. Rows using the
pre-existing caps (`words/seed/xprv`) run even before this patch is applied.

Apply, then coordinator runs (see NOTES.md for full command list):

```bash
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --fixtures conformance/core-wave-10/recovery/n24_lane.jsonl --runner conformance/hd_runtime_runner.bend --backend native --report .scratch/n24_lane.json
bash scripts/agent_job.sh job -- python3 -B scripts/conformance.py --fixtures conformance/core-wave-10/recovery/n25_lane.jsonl --runner conformance/hd_runtime_runner.bend --backend native --report .scratch/n25_lane.json
```

## Patch to `conformance/hd_runtime_runner.bend` (UNRUN — coordinator compiles)

1. Imports — extend the import block (:1-7):

```bend
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/protocols/recovery.bend as Recovery
```

2. New helpers — insert before `def run_case` (:132). `to_ascii`, `to_hex`,
`split_words`, `Contract.result_tag` already exist in the runner/contract
runner; everything else is new text:

```bend
def share_error_text(error: Recovery.ShareError) -> String:
  match error:
    case Recovery.InvalidThreshold{}:
      "InvalidThreshold"
    case Recovery.ShareResourceLimit{}:
      "ShareResourceLimit"
    case Recovery.InvalidSecret{}:
      "InvalidSecret"
    case Recovery.InvalidRandomness{}:
      "InvalidRandomness"
    case Recovery.RepeatedCoordinate{}:
      "RepeatedCoordinate"
    case Recovery.AttemptsExhausted{}:
      "AttemptsExhausted"
    case Recovery.InvalidShare{}:
      "InvalidShare"
    case Recovery.MixedShares{}:
      "MixedShares"
    case Recovery.TooFewShares{}:
      "TooFewShares"
    case Recovery.WrongIntegrity{}:
      "WrongIntegrity"
    case Recovery.InversionFailed{}:
      "InversionFailed"

def entropy_decision_text(d: Recovery.EntropyDecision) -> String:
  match d:
    case Recovery.EntropyOk{}:
      "EntropyOk"
    case Recovery.EntropyLength{}:
      "EntropyLength"
    case Recovery.EntropyZero{}:
      "EntropyZero"
    case Recovery.EntropyByte{}:
      "EntropyByte"
    case Recovery.EntropyScalarRange{}:
      "EntropyScalarRange"

def recovery_error_text(error: Recovery.RecoveryError) -> String:
  match error:
    case Recovery.InvalidEntropy{decision}:
      entropy_decision_text(decision)
    case Recovery.InvalidMnemonic{reason}:
      Contract.result_tag(reason)
    case Recovery.InvalidIntegrityTag{}:
      "InvalidIntegrityTag"
    case Recovery.IntegrityMismatch{}:
      "IntegrityMismatch"
    case Recovery.InvalidEntropyWidth{}:
      "InvalidEntropyWidth"
    case Recovery.RecoveryCrypto{_}:
      "RecoveryCrypto"

def show_shares(result: Result<&2, &2, Recovery.ShareError, +List<String>>) -> String:
  match result:
    case Fail{error}:
      share_error_text(error)
    case Done{shares}:
      join_semicolon(shares)

def join_semicolon.go(+shares: +List<String>, +acc: String) -> String:
  match shares:
    case Nil{}:
      acc
    case +head <> +tail:
      match tail:
        case Nil{}:
          acc ++ head
        case _:
          join_semicolon.go(tail, acc ++ head ++ ";")

def join_semicolon(+shares: +List<String>) -> String:
  join_semicolon.go(shares, SNil{})

def show_reconstructed(result: Result<&2, &2, Recovery.ShareError, +List<U32>>) -> String:
  match result:
    case Fail{error}:
      share_error_text(error)
    case Done{key}:
      to_hex(key)

def chunk32.go(fuel: Nat, +bs: +List<U32>) -> +List<+List<U32>>:
  match fuel bs:
    case _ Nil{}:
      Nil{}
    case 0n _:
      Nil{}
    case 1n+rest _:
      Con{List.take(&2, U32, bs, 32n), chunk32.go(rest, List.drop(&2, U32, bs, 32n))}

def chunk32(+bs: +List<U32>) -> +List<+List<U32>>:
  chunk32.go(List.length(&2, U32, bs), bs)

def split_shares_go(+a: +List<U32>) -> String:
  match a:
    case klen <> slen <> nlo <> nhi <> mlo <> mhi <> rest:
      +key = List.take(&2, U32, rest, U32.to_nat(klen))
      +rest1 = List.drop(&2, U32, rest, U32.to_nat(klen))
      +seed = List.take(&2, U32, rest1, U32.to_nat(slen))
      +tape = List.drop(&2, U32, rest1, U32.to_nat(slen))
      +n = U32.to_nat(U64.reasm_word(nlo, nhi, 0, 0))
      +m = U32.to_nat(U64.reasm_word(mlo, mhi, 0, 0))
      show_shares(Recovery.split_shares(key, n, m, seed, chunk32(tape)))
    case _:
      "bad-split-args"

def split_on_newline.go(+bs: +List<U32>, +cur: +List<U32>, +acc: +List<String>) -> +List<String>:
  match bs:
    case Nil{}:
      List.append(&2, String, acc, [to_ascii(List.reverse(&2, U32, cur))])
    case +head <> +tail:
      match U32.is_eq(head, 10):
        case True{}:
          split_on_newline.go(tail, [], List.append(&2, String, acc, [to_ascii(List.reverse(&2, U32, cur))]))
        case False{}:
          split_on_newline.go(tail, head <> cur, acc)

def split_on_newline(+bs: +List<U32>) -> +List<String>:
  split_on_newline.go(bs, [], Nil{})

def show_import(result: Result<&2, &2, Recovery.RecoveryError, Recovery.RecoveryEntropy>) -> String:
  match result:
    case Fail{error}:
      recovery_error_text(error)
    case Done{Recovery.RecoveryEntropy{entropy, _}}:
      to_hex(entropy)

def width_metadata(+a: +List<U32>) -> Maybe<&2, Nat>:
  match a:
    case code <> _:
      match U32.is_eq(code, 255):
        case True{}:
          None{}
        case False{}:
          Some{U32.to_nat(code)}
    case _:
      None{}

def key_tail(+a: +List<U32>) -> +List<U32>:
  match a:
    case _ <> tail:
      tail
    case _:
      []

def show_recover_entropy(result: Result<&2, &2, Recovery.RecoveryError, Recovery.RecoveryEntropy>) -> String:
  show_import(result)

def show_recover_mnemonic(result: Result<&2, &2, Recovery.RecoveryError, +List<String>>) -> String:
  match result:
    case Fail{error}:
      recovery_error_text(error)
    case Done{words}:
      Runtime.mnemonic_sentence(words)

def show_bool_rec(b: Bool) -> String:
  match b:
    case True{}:
      "True"
    case False{}:
      "False"
```

3. New caps — extend `run_case` (:132-155) before `case _:`:

```bend
    case "rec-split":
      Some{split_shares_go(a)}
    case "rec-reconstruct":
      Some{show_reconstructed(Recovery.reconstruct_shares(split_on_newline(a)))}
    case "rec-import":
      Some{show_import(Recovery.import_mnemonic(split_words(to_ascii(a), SNil{})))}
    case "rec-recover-entropy":
      Some{show_recover_entropy(Recovery.recover_entropy(to_ascii(b), key_tail(a), width_metadata(a)))}
    case "rec-recover-mnemonic":
      Some{show_recover_mnemonic(Recovery.recover_mnemonic(to_ascii(b), key_tail(a), width_metadata(a)))}
    case "rec-helper-fresh-x-zero":
      Some{match Recovery.decode_field("1"):
        case Some{x}:
          show_bool_rec(Recovery.fresh_x(x, Nil{}))
        case None{}:
          "decode-failed"}
    case "rec-helper-choose-x-fuel0":
      Some{match Recovery.choose_x(0n, Nil{}, 0, 0, Nil{}, Recovery.Retry{Nil{}}):
        case Fail{Recovery.AttemptsExhausted{}}:
          "AttemptsExhausted"
        case _:
          "unexpected"}
```

Encoding contract (lane files were written to exactly this):

- `rec-split` a = `key_len(1B) || seed_len(1B) || n(u16le) || m(u16le) ||
  key || seed || tape`, tape chunked into 32-byte blocks by the runner
  (final partial block stays partial → `InvalidRandomness`). b = `""`.
  Success output = shares joined `;` (issue order). Error output = the
  `ShareError` variant name — **no key/share bytes on failure**.
- `rec-reconstruct` a = share texts joined by `\n` (0x0a). Success output =
  reconstructed key hex. Error output = `ShareError` name only.
- `rec-import` a = mnemonic sentence bytes. Success = entropy hex
  (recovered padded key NOT emitted). Error = n25 bend name
  (`WrongWordCount/UnknownWord/BadChecksum/EntropyZero/...`).
- `rec-recover-entropy|mnemonic` a = `width_code(1B) || key` where
  width_code `0xff` = recorded-width absent (fallback), else the recorded
  width value (0/16/20/24/28/32/33 in lanes). b = tag ASCII bytes.
  Success = entropy hex / mnemonic sentence. Error = n25 bend name.
- `rec-helper-*`: a = b = `""`; constants only, no secret material.

Compile risks for the coordinator (all UNRUN here): `List.length` /
`List.take` / `List.drop` arities mirror `recovery.bend` usage
(`List.length(&2, U32, bs)`, `List.take(&2, U32, bs, 32n)`);
`U32.to_nat` mirrors `recovery.bend:961`; `Runtime.mnemonic_sentence`
mirrors the existing `words` cap (:80). If `match … case Some{x}` inside a
`Some{…}` arm needs a named helper instead (emitter nesting), hoist
`fresh_x_zero_text()` / `choose_x_fuel0_text()` — semantics unchanged.

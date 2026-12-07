> **Design reference.** This document records earlier work. Follow [AGENTS.md](../AGENTS.md) for current rules
> and the [release review](RELEASE-REVIEW.md) for current status.

# BRC-206 public Rabin verification design

Decision for `bsv-plan-rabin-design`. Implement the public application verifier
and its wallet-result transcript boundary in `bsv-plan-rabin-verify`. The
wallet authenticates and authorizes its own signing requests. An external
signer service owns BRC-42/43 derivation, prime generation, key caching,
privileged access, and the choice of signature and padding.

## Pinned requirements

The source is BRC revision `99ee33ea5980313a5c2b01a02a1e42569d981fd6`.
The local [BRC-206](../ReferenceRepos/BRCs/wallet/0206.md) text (SHA-256
`1c276cdc5aa306e7c1ccda30e7303698bae3877eb7d80a0d0aeeaeef499387f6`) and
[BRC-98](../ReferenceRepos/BRCs/wallet/0098.md) text (SHA-256
`bf7cbf08d105e2203318bc80289465e3e40cba16f0b935d432f28a9a7de15c2f`)
are identified by paths `ReferenceRepos/BRCs/wallet/0206.md` and
`ReferenceRepos/BRCs/wallet/0098.md` relative to the main checkout.

| Origin | Exact clause | Design rule |
| --- | --- | --- |
| BRC CLAUSE 206-A | BRC-206 §Specification, “Scheme and method,” grammar and carrier rules | Support `2048`, `3072`, and `4096` as modulus widths. Only `encrypt` carries `key` and `sign`. Reject every other method and operation token in this scheme. Public verification is a separate pure function. |
| BRC CLAUSE 206-B | BRC-206 §Specification, “Key generation,” “Modulus” and candidate construction | The modulus has exactly the selected bit width, is greater than the unsigned digest range, and is a product of two primes congruent to 3 modulo 4. Public checks can establish exact width and `n mod 4 = 1`. |
| BRC CLAUSE 206-C | BRC-206 §Specification, “Signing,” digest definition, and “Verification,” equation and range rules | Set `h = unsignedLE(SHA256(message))`. Require `0 <= padding < 65536` and compare `(sig² + padding) mod n` to the unreduced `h`. Adopt the off-chain SHOULD `0 <= sig < n`. The signer's principal-root and smallest-padding rules require private information. |
| BRC CLAUSE 206-D | BRC-206 §Specification, “Result encoding,” field definitions, key/sign tables and padding examples | Parse two-byte little-endian lengths, exact field count and minimal non-negative LE Script numbers. Key has one modulus field, sign has signature then padding. A positive value with the magnitude high bit set requires one zero sign byte. Zero uses the empty field. |
| BRC CLAUSE 206-E | BRC-206 §Specification, “Message size” | The signer MUST accept messages through 1,048,576 bytes, including empty, and MAY reject larger ones. Select the same upper bound for this standalone library verifier as a resource policy. |
| BRC CLAUSE 206-F | BRC-206 §Specification, “Logical protocol ID,” “Privileged keys,” “Permissions,” “Baskets and labels,” “Counterparty validation” and “Errors” | Retain routing and authorization boundary obligations for the host adapter. Recognizing the scheme conveys no authorization or signing capability. |
| BRC CLAUSE 98-A | BRC-98 §Specification, “Future Scheme Identifiers,” “Protocol Parsing and Rules” and “Reserved Structure” | Recognize lowercase `p ` and a space-free scheme token followed by a space. Reject reserved operations when the scheme is unsupported. Apply only the installed scheme's rules. |

The BRC-derived expectations were recorded before reviewing any TS behavior.
K1/S1 and message `616263` should verify. K1/S1 with `616264` should fail the
equation, and an otherwise well-formed padding value `65536` must fail the range
check before the equation. K1/S3 with the empty message should verify. The
`p rabin verify 2048 example oracle` carrier request must be rejected under
206-A. These expected outcomes come from 206-A/C/D/E and the published inputs
in BRC-206 §“Conformance vectors.”

The result-encoding section describes `sig` as occupying `b/8` or `b/8 + 1`
bytes. The same section requires minimal number encoding, while signing
specifies the unique CRT representative in `[0,n)` and supplies no lower
bound. A canonical integer can require fewer than `b/8` bytes. Treat this
as a transcript-format ambiguity. The initial strict wallet-result adapter
returns `Unsupported(ShortSignatureEncoding)` for a minimally encoded short
field. The standalone numeric verifier accepts all range-valid magnitudes,
including zero, subject to the public equation. Keep the ambiguity explicit
in the implementation ledger until the result clause is clarified. Do not
extend the transcript with invented bytes, or pad a minimal Script number
to force it to match the stated width.

## Public interface and routing

Use checked byte lists at the boundary. Here `Bytes` is the checked-byte type
and the records below are abstract API types. Keep their constructors internal
or validate supplied records before use.

```text
Width          = Bits2048 | Bits3072 | Bits4096
PublicKey      = (Width, ModulusLimbs)
PublicSig      = (Width, SignatureLimbs, Padding16)
VerifyError    = Invalid(InvalidReason)
               | Unsupported(ShortSignatureEncoding)
               | ResourceLimit(MessageBytes)
InvalidReason  = InvalidByte | MalformedFrame | NonMinimalNumber
               | NegativeNumber | WrongModulusWidth | InvalidModulusShape
               | SignatureWidthMismatch | SignatureOutOfRange
               | PaddingOutOfRange | SignatureMismatch

parse_key_result(width: Width, ciphertext: Bytes)
  -> Result<PublicKey, VerifyError>
parse_sign_result(key: PublicKey, ciphertext: Bytes)
  -> Result<PublicSig, VerifyError>
verify(key: PublicKey, message: Bytes, signature: PublicSig)
  -> Result<Unit, VerifyError>
verify_transcript(width: Width, message: Bytes, key_result: Bytes, sign_result: Bytes)
  -> Result<Unit, VerifyError>
```

An application supplies a known public key or binds the returned modulus to its
expected wallet, derivation identity and contract before using the result to
authenticate a message. An accepted transcript establishes the public
equation under the supplied key. The verifier has no input for a claimed
wallet identity or signer authorization and cannot attest prime structure,
principal-root selection or earliest valid padding. The typed verifier needs
a checked constructor for unsigned magnitudes or validated limbs, so callers
with numeric public values can bypass the ambiguous short wallet-result
encoding. A signature packed for a different width returns
`Invalid(SignatureWidthMismatch)` before arithmetic.

Read each two-byte length as `low + 256 * high`. Check against the field bound
and remaining bytes before converting to a structural count or allocating a
value. Require exactly one field for the key result and exactly two for the
sign result. Reject missing bytes, extra bytes, and trailing fields. The
key field must be exactly `b/8 + 1` bytes with final zero sign byte and an
immediately preceding high-bit-set magnitude byte. Strip the sign byte before
packing limbs. Require `n mod 4 = 1` as a public shape check implied by
206-B, with no attempt to establish factorization. For a general field,
reject a nonempty value whose last byte has the sign bit set. A final zero
is permitted only when the preceding byte exists and has its high bit set.
Strip that sign byte. The empty field represents zero. Apply the field limit
`b/8 + 1` to the signature and three bytes to the padding. After the
signature's minimality check, compare the packed unsigned magnitude with
`n`, adopting 206-C's off-chain range recommendation. Apply the short
signature outcome to a minimally encoded field below the stated width.
Padding uses the same Script-number decoder, followed by the numerical
`< 65536` check. For example `000001` is a minimal number but encodes
65536 and is out of range. The largest framed results are 515 bytes for
a key and 520 bytes for a signature with padding.

Apply 98-A and 206-A at the module boundary. Forward only a validated
`key` or `sign` request to an explicitly installed wallet-side signer
adapter, after that adapter's authorization. The request payload and the
non-success outcomes for unsupported modules, unsupported methods, and
missing signer are separate from the public verifier's result. Advertise
signing as unavailable when there is no signer adapter. Reject a reserved
operation for an uninstalled scheme. The adapter preserves the existing
`encrypt` argument and result shapes and ordinary encryption path. It
enforces the linked 206-F rules, including the restriction on Rabin-prefixed
basket and label use. Keep signer capabilities out of the crypto module.

**TS-STACK INTEROP.** At the pinned SDK revision
`52d36a5ab1ae7cb9e3243ff4147558bcccde3c07`,
[Wallet.interfaces.ts](../ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts)
was read from the pinned Git blob. It defines `WalletEncryptionArgs`, `WalletEncryptArgs.plaintext: Byte[]`,
and `WalletEncryptResult.ciphertext: Byte[]` as the carrier. The pinned
tree has no Rabin-named file or package. The BRC's “TypeScript reference
module” section describes a package outside this pinned comparison. The
SDK observation establishes the carrier shape. No SDK Rabin execution or
parity is claimed.

## Bounded arithmetic

Let `B = 65536` and `L = b/16`. Store the modulus, signature and residues
as exactly 128, 192, or 256 little-endian `U32` limbs, each below `B`.
Pair two little-endian magnitude bytes as `lo + 256*hi`, filling absent
high bytes and limbs with zero. Validate lengths before packing so that
discarding a high byte is impossible. Use `Nat` only for small structural
counts such as `L` or the eight bits in one byte. A signature fits its width
once `sig < n` has been checked.

Use addition and subtraction with a single carry or borrow. For each pair
of corresponding limbs, from least significant to most significant:

```text
s      = x[i] + y[i] + carry            # 0 <= s <= 131071
sum[i] = s % B
carry  = s / B                         # 0 or 1

d       = B + x[i] - y[i] - borrow     # 0 <= d <= 131071
diff[i] = d % B
borrow  = 1 - d / B                    # 0 or 1
```

All intermediates fit `U32`, including the left-associated subtraction.
The final borrow from `sig - n` establishes `sig < n`.

For `add_mod(x,y,n)`, with `0 <= x,y < n`, compute the low `L` limbs
and top carry `c` of the sum. Subtract `n` from the low limbs, keeping
the low difference and final borrow `q`. Return the original low sum if
`c < q`, otherwise the low difference. Write `Q = B^L` in the
mathematical argument. The full sum is `c*Q + low` and is below `2*n`.
Its difference with `n` is `(c-q)*Q + diff`. If `c < q`, the
difference is negative and `c = 0`, so the low sum is already reduced.
If `c >= q`, the difference is nonnegative and below `n < Q`, which
forces `c = q`. Its low limbs are the complete reduced result. This
covers addition across the full-width boundary without a wide multiply
or a truncated carry.

Square by scanning the magnitude's bits most significant first.
Initialize `a = 0` and use the same input `x = sig` as the multiplicand.

```text
for bit in bits_msb_first(x):
    a = add_mod(a, a, n)
    if bit == 1:
        a = add_mod(a, x, n)
a = add_mod(a, zero_extended_padding, n)
return a == zero_extend(unsignedLE(SHA256(message)), L)
```

If `prefix` is the consumed bit prefix, the loop invariant is
`0 <= a < n` and `a ≡ prefix*x (mod n)`. A bit appends as
`2*prefix + bit`, giving the two operations above. The completed prefix
is `x`. Leading zero bits may be skipped. Padding is a single
`U32` limb below `B` and is already below each allowed modulus.
Compare against the digest bytes packed directly in their original order,
with digest byte zero the low byte. No signed Script decoding, sign
extension, digest reduction, second SHA-256, or addition of padding bytes
to the message occurs on this path.

Proof staging follows the loop structure. Use a small structural rejection
law at the public boundary, for example a forbidden width or length prefix
cannot reach arithmetic. Establish add and subtract limb invariants by
induction over the consumed prefix when a general arithmetic theorem is
scheduled. Derive reduced addition from the carry/borrow lemma and prove
the bit-prefix invariant by structural induction. The semantic expressions
above are mathematical, with no runtime conversion of wide magnitudes to
unary integers. Keep the large public vectors in compiled fixtures and
keep any closed laws inside their own reduction budget.

## Work bounds and hash path

At most `2b + 1` modular additions cover a square and its padding, each
with two `L`-limb passes. The resulting upper bounds are 1,048,832,
2,359,680 and 4,194,816 limb visits at 2048, 3072 and 4096 bits,
respectively. Range checking adds one `L`-limb pass and residue comparison
adds one. Arithmetic is `O(b²)` time and `O(L+b/8)` live working
storage with bounded limb lists and a fixed number of live intermediates.
The squaring steps depend on the prior accumulator. Run squaring and
message hashing independently, then compare. Parallelize a batch only
after bounding fixture count and aggregate message bytes. These operations
use public operands and the bit loop branches on a public signature bit.

**LOCAL POLICY.** Check byte validity and the 1 MiB message limit in a
bounded scan. Stop after observing the first extra byte and return
`ResourceLimit(MessageBytes)`. Reuse the compression, initial state, and
digest serializer from
[hash.bend](../pkgs/primitives/hash.bend). For the production 1 MiB path,
feed checked 64-byte blocks through `Hash.compress` in message order and
track the byte count in `U32`. The existing short-message probe uses
`Hash.sha256`, whose `pad` helper derives a message length and a length
field with `Nat` operations over the whole input. The streaming path
can keep the working buffer to one block and avoid those large count
operations. With final message length `m <= 1048576`, append `0x80`,
`(119-(m mod 64)) mod 64` zero bytes, and `m*8` encoded as eight
unsigned big-endian bytes. The length fits 24 bits, so five leading zero
bytes suffice. SHA-256 work is
`ceil((m+9)/64)` compression calls, at most 16,385. Test the 1 MiB case
before claiming that path. Reject over-limit input before squaring and
finish hash work on accepted input only. A checked in-memory message is
already `O(m)` input storage. The hash adapter's working storage can
remain bounded independently of `m`.

Use the 2 GiB RSS, 240 s targeted compile envelope, a 120 s native
fixture timeout, and 64 GiB virtual address cap for fixture execution
with the process-group RSS watchdog. The proposed ordinary gate addition
is at most 30 s against baseline for the retained Rabin suite. Measure
the 1 MiB fixture separately first, then include it in the ordinary gate
only if the full suite meets that budget. Record compiler, checker and
native timings separately. The experiment below covers short messages
and does not qualify peak-length hashing.

## Oracle and successor fixtures

Use the published BRC-206 ciphertext bytes as inputs. Extract K1/K2/K3
and S1–S7 from the pinned document and keep provenance with each fixture.
Use Python 3's independent byte decoding, arbitrary-precision multiplication
and `hashlib.sha256` to compute expected results. For each supported width,
add deterministic generated arithmetic values from a versioned seed, checking
the square and padding addition against Python. Include zero, one,
`n-1`, carry/borrow boundaries, dense all-high limbs, near-wrap residues,
and padding `0`, `1`, `32767`, `32768` and `65535`. Obtain a
4096-bit positive verification vector from an independently provisioned
public test key and signer. Retain the full public modulus, message,
signature and padding plus generator version and expected digest. The
representative 4096-bit cases below use a synthetic width-valid modulus,
with known square residue 1 and a public hash mismatch.

For the implementation bead, run the actual Bend transcript and standalone
API against these oracle expectations. Include changed message, changed
signature, wrong modulus, changed padding, signature equal to `n`,
padding 65536, and an alternate in-range root `n-sig` that satisfies
the public equation. Test short minimal, nonminimal, negative and
negative-zero signatures, disallowed extra fields, truncation at each
length byte, impossible field lengths, top-bit and modulus-shape failures.
Exercise the BRC padding table and max-width sign byte, zero-length message,
SHA-256 boundaries at 55, 56, 63 and 64 bytes, 1 MiB and 1 MiB plus one.
Run the reserved-scheme, `verify` carrier token, non-`encrypt` carrier
and uninstalled signer negative controls through the actual route. The
expected result remains independent of any optional SDK comparator.

The resource-runner dependency is closed. This design consumes
[scripts/run_bounded.py](../scripts/run_bounded.py), introduced at
`1ec2bf4` and executed from repository base `3b73481` with its existing
RSS and swap watchdog. The design does not import the compiled
`wallet_math` module. The implementation bead depends on its routing
contract and the validated-byte guard. Before dispatching that bead,
confirm ownership of the route and extend its write set for the retained
fixture runner, corpus, and gate registration. Suggested paths are
`conformance/rabin_runner.bend`,
`conformance/fixtures/rabin/public_vectors.jsonl` and `scripts/verify.ps1`.
If the route is implemented in the existing contract package, also authorize
`pkgs/protocols/wallet_math.bend` and its
`planning/requirements/wallet-math.md` ledger. The design adds no laws or
kernel claims.

The intervening package check ran `bend <module> --check-only` on each of
the 165 files under `pkgs/`, with a fail-fast Python loop. It exited 0
in 97.836 s under the 120 s timeout, 64 GiB virtual cap and 2 GiB RSS
watchdog. Group RSS high-water was 875,292 KiB, with zero observed swap.

## Reproduce the representative probe

The code below is a scratch model for the bounded arithmetic and the
public equation, with signature and padding range guards. The Python
driver parses the published envelopes independently and supplies trusted,
normalized magnitudes to the prototype. Transcript parsing, message limits,
wallet routing, signer behavior and a universal theorem are successor work.
The input message and arithmetic are evaluated by compiled Bend. No
private keys or prime search enter the probe.

Run from the repository root in WSL. Use
`RABIN_BRC=../../../ReferenceRepos/BRCs/wallet/0206.md` if the isolated
worktree is under `.scratch/codex-wave1/`.

```bash
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
RABIN_BRC=${RABIN_BRC:-ReferenceRepos/BRCs/wallet/0206.md}
mkdir -p .scratch/rabin-design
awk '/^<!-- rabin-bend -->/{getline; active=1; next} active && /^\x60\x60\x60$/{exit} active' \
  planning/RABIN-DESIGN.md > .scratch/rabin-design/prototype.bend
awk '/^<!-- rabin-python -->/{getline; active=1; next} active && /^\x60\x60\x60$/{exit} active' \
  planning/RABIN-DESIGN.md > .scratch/rabin-design/oracle.py
python3 scripts/run_bounded.py --label rabin-public-oracle --timeout 60 \
  --mem-mb 65536 --max-rss-mb 2048 -- python3 .scratch/rabin-design/oracle.py \
  "$RABIN_BRC" .scratch/rabin-design/prototype.bend
python3 scripts/run_bounded.py --label rabin-public-check --timeout 60 \
  --mem-mb 65536 --max-rss-mb 2048 -- bend .scratch/rabin-design/rabin_probe.bend --check-only
python3 scripts/run_bounded.py --label rabin-public-compile --timeout 240 \
  --mem-mb 12288 --max-rss-mb 2048 -- bend .scratch/rabin-design/rabin_probe.bend \
  -o .scratch/rabin-design/rabin_probe
python3 scripts/run_bounded.py --label rabin-public-native --timeout 120 \
  --mem-mb 65536 --max-rss-mb 2048 -- .scratch/rabin-design/rabin_probe +RTS --threads 1 \
  > .scratch/rabin-design/native.json
python3 -c 'import json; from pathlib import Path; r = json.loads(Path(".scratch/rabin-design/native.json").read_text()); lines = r["stdout"]["head"].splitlines(); assert r["exit_code"] == 0 and len(lines) == 15 and all(line.startswith("PASS ") for line in lines); print("\n".join(lines))'
```

WSL2 x86-64, Python 3.12.3 and Bend 2.0.40 at repository base `3b73481`.
All final phases exited 0. The capped run reported these costs, with zero
observed group swap and no watchdog kill or timeout. Replaying the commands
from the embedded sources also exited 0 with all 15 PASS lines.

| Phase | Wall seconds | Group RSS high-water, KiB | Result |
| --- | ---: | ---: | --- |
| Independent oracle | 0.105 | 16,256 | 15 public equation or arithmetic expectations |
| Bend checker | 0.325 | 145,324 | `ALL PROOFS CHECK` for the probe file, with no laws in that file |
| Native compile | 4.434 | 355,848 | produced the runner |
| Native execution, one thread | 0.500 | 10,352 | 15 PASS, including all seven published signatures |

Earlier scratch checker attempts exited 1 for multi-match syntax, tuple
destructuring of a computed value, recursion argument order and affine
reuse. The retained probe uses constructor patterns, tuple elimination
on parameters, a decreasing list argument first, and reusable public
values. These were checker diagnostics under the same cap.

<!-- rabin-bend -->
```bend
import Base
import ../../pkgs/primitives/hash.bend as Hash

def pack(width: Nat, bytes: +List<U32>) -> +List<U32>:
  match width:
    case 0n:
      []
    case 1n+rest:
      match bytes:
        case []:
          0 <> pack(rest, [])
        case [low]:
          low <> pack(rest, [])
        case low <> high <> tail:
          (low + 256 * high : U32) <> pack(rest, tail)

def prepend(word: U32, tail: (U32 & +List<U32>)) -> (U32 & +List<U32>):
  match tail:
    case (top, rest):
      (top, word <> rest)

def add(xs: +List<U32>, ys: +List<U32>, carry: U32) -> (U32 & +List<U32>):
  match xs ys:
    case Nil{} _:
      (carry, [])
    case _ Nil{}:
      (carry, [])
    case Con{x, xt} Con{y, yt}:
      +sum = (x + y + carry : U32)
      prepend((sum % 65536 : U32), add(xt, yt, (sum / 65536 : U32)))

def sub(xs: +List<U32>, ys: +List<U32>, borrow: U32) -> (U32 & +List<U32>):
  match xs ys:
    case Nil{} _:
      (borrow, [])
    case _ Nil{}:
      (borrow, [])
    case Con{x, xt} Con{y, yt}:
      +raw = (65536 + x - y - borrow : U32)
      prepend((raw % 65536 : U32), sub(xt, yt, (1 - raw / 65536 : U32)))

def choose(keep: Bool, sum: +List<U32>, diff: +List<U32>) -> +List<U32>:
  match keep:
    case True{}:
      sum
    case False{}:
      diff

def reduce_difference(carry: U32, sum: +List<U32>, difference: (U32 & +List<U32>)) -> +List<U32>:
  match difference:
    case (borrow, diff):
      choose((carry < borrow : U32), sum, diff)

def reduce_sum(pair: (U32 & +List<U32>), n: +List<U32>) -> +List<U32>:
  match pair:
    case (carry, +sum):
      reduce_difference(carry, sum, sub(sum, n, 0))

def add_mod(xs: +List<U32>, ys: +List<U32>, n: +List<U32>) -> +List<U32>:
  reduce_sum(add(xs, ys, 0), n)

def add_bit(bit: Bool, acc: +List<U32>, x: +List<U32>, n: +List<U32>) -> +List<U32>:
  match bit:
    case True{}:
      add_mod(acc, x, n)
    case False{}:
      acc

def step_bits(bits: Nat, +byte: U32, +acc: +List<U32>, +x: +List<U32>, +n: +List<U32>) -> +List<U32>:
  match bits:
    case 0n:
      acc
    case 1n+rest:
      +doubled = add_mod(acc, acc, n)
      next = add_bit((byte >= 128 : U32), doubled, x, n)
      step_bits(rest, (byte * 2 % 256 : U32), next, x, n)

def fold(bytes: +List<U32>, acc: +List<U32>, +x: +List<U32>, +n: +List<U32>) -> +List<U32>:
  match bytes:
    case []:
      acc
    case byte <> tail:
      fold(tail, step_bits(8n, byte, acc, x, n), x, n)

def same(xs: +List<U32>, ys: +List<U32>) -> Bool:
  match xs ys:
    case Nil{} Nil{}:
      True{}
    case Con{x, xt} Con{y, yt}:
      U32.is_eq(x, y) && same(xt, yt)
    case _ _:
      False{}

def residue(+width: Nat, modulus: +List<U32>, +signature: +List<U32>, +padding: U32) -> +List<U32>:
  +n = pack(width, modulus)
  +x = pack(width, signature)
  squared = fold(List.reverse(&2, U32, signature), pack(width, []), x, n)
  add_mod(squared, pack(width, [(padding % 256 : U32), (padding / 256 : U32)]), n)

def verify_checked(signature_range: (U32 & +List<U32>), +in_pad_range: Bool, +width: Nat, modulus: +List<U32>, signature: +List<U32>, padding: U32, message: +List<U32>) -> Bool:
  match signature_range in_pad_range:
    case (1, _) True{}:
      actual expected = residue(width, modulus, signature, padding) pack(width, Hash.sha256(message))
      same(actual, expected)
    case _ _:
      False{}

def verify(+width: Nat, +modulus: +List<U32>, +signature: +List<U32>, +padding: U32, message: +List<U32>) -> Bool:
  verify_checked(sub(pack(width, signature), pack(width, modulus), 0),
    (padding < 65536 : U32), width, modulus, signature, padding, message)
```

<!-- rabin-python -->
```python
from pathlib import Path
from hashlib import sha256
import re
import sys

source = Path(sys.argv[1])
prototype = Path(sys.argv[2])
brc = source.read_text(encoding="utf-8")
assert sha256(source.read_bytes()).hexdigest() == (
    "1c276cdc5aa306e7c1ccda30e7303698bae3877eb7d80a0d0aeeaeef499387f6"
)

def result(vector):
    section = re.split(r"\*\*Vector [A-Z]\d? —", brc.split(f"**Vector {vector} —", 1)[1])[0]
    return bytes.fromhex(re.findall(r"(?m)^([0-9a-f]{100,})$", section)[-1])

def number(raw):
    assert not raw or raw[-1] < 128
    assert not raw or raw[-1] != 0 or (len(raw) > 1 and raw[-2] >= 128)
    return int.from_bytes(raw, "little")

def fields(raw, count):
    values = []
    for _ in range(count):
        assert len(raw) >= 2
        size = int.from_bytes(raw[:2], "little")
        assert len(raw) >= 2 + size
        values.append(number(raw[2:2 + size]))
        raw = raw[2 + size:]
    assert not raw
    return values

def oracle(n, sig, pad, msg):
    return (0 <= sig < n and 0 <= pad < 65536
            and (sig * sig + pad) % n == int.from_bytes(sha256(msg).digest(), "little"))

def limbs_le(value):
    return value.to_bytes((value.bit_length() + 7) // 8, "little")

def bend_list(raw):
    return "[" + ", ".join(map(str, raw)) + "]"

def call(n, sig, pad, msg):
    return (f"verify({n.bit_length() // 16}n, {bend_list(limbs_le(n))}, "
            f"{bend_list(limbs_le(sig))}, {pad}, {bend_list(msg)})")

vectors = [
    ("K1", "S1", b"abc", 2),
    ("K1", "S2", bytes(range(32)), 4),
    ("K1", "S3", b"", 5),
    ("K2", "S4", b"abc", 2),
    ("K3", "S5", b"abc", 0),
    ("K1", "S6", b"msg 0", 3),
    ("K1", "S7", b"msg 2", 1),
]
checks = []
for key, sign, message, expected_padding in vectors:
    n, = fields(result(key), 1)
    sig, pad = fields(result(sign), 2)
    assert n.bit_length() in (2048, 3072) and n % 4 == 1
    assert pad == expected_padding and oracle(n, sig, pad, message), (key, sign)
    checks.append((sign + " accepted", call(n, sig, pad, message)))

n, = fields(result("K1"), 1)
sig, pad = fields(result("S1"), 2)
for label, test_n, test_sig, test_pad, message in [
    ("changed message rejected", n, sig, pad, b"abd"),
    ("changed padding rejected", n, sig, pad + 1, b"abc"),
    ("changed signature rejected", n, sig + 1, pad, b"abc"),
    ("wrong key rejected", fields(result("K3"), 1)[0], sig, pad, b"abc"),
]:
    assert 0 <= test_sig < test_n and not oracle(test_n, test_sig, test_pad, message)
    checks.append((label, f"Bool.not({call(test_n, test_sig, test_pad, message)})"))

for label, test_sig, test_pad in [
    ("oversize padding rejected", sig, 65536),
    ("signature at modulus rejected", n, pad),
]:
    assert not oracle(n, test_sig, test_pad, b"abc")
    checks.append((label, f"Bool.not({call(n, test_sig, test_pad, b'abc')})"))

n = (1 << 4096) - 159
sig = n - 1
assert (sig * sig + 65535) % n == 65536
assert not oracle(n, sig, 65535, b"abc")
checks.append(("4096-bit carry and padding", "same("
               f"residue(256n, {bend_list(limbs_le(n))}, {bend_list(limbs_le(sig))}, 65535), "
               "pack(256n, [0, 0, 1]))"))
checks.append(("4096-bit hash mismatch rejected", f"Bool.not({call(n, sig, 65535, b'abc')})"))

# Each check returns a distinct visible status. A shell wrapper checks them.
main = "\ndef report(passed: Bool, +label: String) -> IO(Unit):\n"
main += '  match passed:\n    case True{}:\n      IO.print("PASS " ++ label)\n'
main += '    case False{}:\n      IO.print("FAIL " ++ label)\n'
main += "\ndef main() -> IO(Unit):\n  do IO<Unit>:\n"
for label, check in checks:
    main += f'    report({check}, "{label}")\n'
prototype.with_name("rabin_probe.bend").write_text(
    prototype.read_text(encoding="utf-8") + main, encoding="utf-8"
)
print(f"Oracle validated {len(checks)} public equation and arithmetic expectations")
```

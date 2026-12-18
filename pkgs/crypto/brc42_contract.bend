import Base
import ./brc42_limb.bend as Raw
import ./scalar256.bend as Scalar
import ./hd.bend as Hd
import ./ecdsa_limb.bend as Ecl
import ../protocols/common.bend as Common

# Pinned BRC-42 lines 21-54. The invoice is the exact UTF-8 encoding of
# the string. No normalization, case folding, terminators or length prefix.
# Byte-domain protocols can use brc42_limb directly. This is the text boundary.
type Role is Data:
  Sender{}
  Recipient{}

def derive.valid(ok: Bool, role: Role, secret: +List<U32>, peer: +List<U32>, invoice: +List<U32>) -> Result<&2, &2, Raw.Brc42Error, +List<U32>>:
  match ok:
    case False{}: Fail{Raw.BadInvoice{}}
    case True{}:
      match role:
        case Sender{}: Raw.brc42_child_public(secret, peer, invoice)
        case Recipient{}: Raw.brc42_child_private(secret, peer, invoice)

# Recipient returns secret bytes. Trusted signer internals only.
def derive(role: Role, secret: +List<U32>, peer: +List<U32>, +invoice: +List<U32>) -> Result<&2, &2, Raw.Brc42Error, +List<U32>>:
  derive.valid(Common.utf8_validate(invoice), role, secret, peer, invoice)

def project.result(r: Result<&2, &2, Hd.HdError, +List<U32>>) -> Result<&2, &2, Raw.Brc42Error, +List<U32>>:
  match r:
    case Done{point}: Done{point}
    case Fail{_}: Fail{Raw.Internal{}}

def project(r: Result<&2, &2, Raw.Brc42Error, +List<U32>>) -> Result<&2, &2, Raw.Brc42Error, +List<U32>>:
  match r:
    case Fail{e}: Fail{e}
    case Done{scalar}: project.result(Hd.public_data.secret(Scalar.secret_from_bytes(scalar)))

# The two public projections are deliberately independent computations.
def public_child(role: Role, secret: +List<U32>, peer: +List<U32>, invoice: +List<U32>) -> Result<&2, &2, Raw.Brc42Error, +List<U32>>:
  match role:
    case Sender{}: derive(Sender{}, secret, peer, invoice)
    case Recipient{}: project(derive(Recipient{}, secret, peer, invoice))

# BRC-42 line 65. Authorization, custody, protocol namespace and disclosure
# precede this primitive. A zero tweak is not permission to sign as the master.
def sign.guard(equal: Bool, child: +List<U32>, digest: +List<U32>) -> Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>:
  match equal:
    case True{}: Fail{Ecl.PrivateKeyInvalid{}}
    case False{}: Ecl.ecdsa_sign(digest, child, True{})

def sign.child(master: +List<U32>, digest: +List<U32>, +child: +List<U32>) -> Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>:
  sign.guard(Common.bytes_eq(master, child), child, digest)

type SignError is Data:
  DerivationFailed{why: Raw.Brc42Error}
  SigningFailed{why: Ecl.EcdsaSignError}

def sign.result(r: Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>) -> Result<&2, &2, SignError, Ecl.EcdsaSignature>:
  match r:
    case Done{signature}: Done{signature}
    case Fail{e}: Fail{SigningFailed{e}}

def sign.derived(r: Result<&2, &2, Raw.Brc42Error, +List<U32>>, master: +List<U32>, digest: +List<U32>) -> Result<&2, &2, SignError, Ecl.EcdsaSignature>:
  match r:
    case Fail{e}: Fail{DerivationFailed{e}}
    case Done{child}: sign.result(sign.child(master, digest, child))

def sign(+master: +List<U32>, sender: +List<U32>, invoice: +List<U32>, digest: +List<U32>) -> Result<&2, &2, SignError, Ecl.EcdsaSignature>:
  sign.derived(derive(Recipient{}, master, sender, invoice), master, digest)

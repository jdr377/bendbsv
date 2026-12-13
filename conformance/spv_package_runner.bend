import Base
import ../pkgs/primitives/u64.bend as U64
import ../pkgs/merkle/spv.bend as Spv
import ../pkgs/merkle/spv_package.bend as Package

def parse_header(bytes: +List<U32>) -> Result<&2, &2, Spv.SpvError, Spv.BlockHeader>:
  Spv.parse_header(bytes)

def canonical_view(entries: +List<Spv.CanonicalHeader>) -> Maybe<Spv.ChainView>:
  Spv.canonical_view(entries)

def required_header_heights(bytes: +List<U32>) -> Result<&2, &2, Package.PackageError, +List<U64.U64>>:
  Package.required_header_heights(bytes)

def verify(atomic: Bool, bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy) -> Result<&2, &2, Package.PackageError, Package.PackageResult>:
  match atomic:
    case False{}:
      Package.verify_beef_spv(bytes, view, policy)
    case True{}:
      Package.verify_atomic_spv(bytes, view, policy)

def verify_receipt(atomic: Bool, bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy, terms: Package.PaymentTerms) -> Result<&2, &2, Package.PackageError, Package.ReceiptResult>:
  match atomic:
    case False{}:
      Package.verify_beef_receipt(bytes, view, policy, terms)
    case True{}:
      Package.verify_atomic_receipt(bytes, view, policy, terms)

def verify_payment(atomic: Bool, bytes: +List<U32>, view: Spv.ChainView, policy: Package.PackagePolicy, terms: Package.PaymentTerms, expected: +List<Package.ExpectedOutput>) -> Result<&2, &2, Package.PackageError, Package.PaymentResult>:
  match atomic:
    case False{}:
      Package.verify_beef_payment(bytes, view, policy, terms, expected)
    case True{}:
      Package.verify_atomic_payment(bytes, view, policy, terms, expected)

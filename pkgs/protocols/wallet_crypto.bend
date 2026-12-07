import Base
import ../wallet/permissions.bend as WP
import ../wallet/interface100.bend as I100

# ==============================================================================
# Wallet crypto request/result contracts (bsv-plan-cat-wallet-crypto)
# References (local BRC text wins over TS behavior):
#   ReferenceRepos/BRCs/wallet/0002.md   BRC-2 (Data Encryption and Decryption)
#   ReferenceRepos/BRCs/wallet/0003.md   BRC-3 (Digital Signature Creation and Verification)
#   ReferenceRepos/BRCs/wallet/0100.md   BRC-100 (Wallet Interface; current framing)
#   ReferenceRepos/BRCs/key-derivation/0043.md  BRC-43 (security levels/protocol IDs/key IDs)
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/Wallet.interfaces.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/validationHelpers.ts
#   ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletResultValidation.ts
#
# WHAT THIS MODULE IS
#   The named, typed boundary for the four BRC-2/BRC-3 request/result pairs,
#   built on the checked BRC-100 records (pkgs/wallet/interface100.bend) and
#   the shared byte/UTF-8 rules (pkgs/protocols/common.bend via Interface100):
#     1. encrypt           I100.WalletEncryptArgs        -> I100.WalletEncryptResult
#     2. decrypt           I100.WalletDecryptArgs        -> I100.WalletDecryptResult
#     3. createSignature    I100.CreateSignatureArgs      -> I100.CreateSignatureResult
#     4. verifySignature    I100.VerifySignatureArgs      -> I100.VerifySignatureResult
#   Shared fields (protocolID tuple, keyID, counterparty, privileged,
#   privilegedReason, seekPermission) are checked ONCE, by the existing
#   BRC-100 rules (level 0|1|2; name 5..400 UTF-8 bytes; keyID 1..800 UTF-8
#   bytes; counterparty 'self' | 'anyone' | 33-byte on-curve SEC key via the
#   checked SecKey codec; reason 5..50 UTF-8 bytes, and required when
#   privileged). No normalization is invented: the protocol name is stored as
#   given; BRC-43 normalization is the BRC-43 layer's duty (DEPENDENCY:
#   pkgs/crypto/brc43_contract.bend), not re-implemented here.
#   The specified data-versus-hash rules are checked here for the two
#   signature pairs: exactly one of `data` / `hashToDirectlySign` (create) and
#   `data` / `hashToDirectlyVerify` (verify) must be present; a present hash
#   must be exactly 32 bytes (BRC-100 createSignature/verifySignature
#   cross-field rule; BRC-3 does not define direct-hash signing at all).
#   BRC-2 framing rules are checked here: a decrypt request's ciphertext and
#   an encrypt result's ciphertext carry the `IV(32) || ciphertext || tag(16)`
#   framing and values shorter than 48 bytes are invalid (BRC-2
#   Specification, "Decryption" paragraph).
#   verifySignature result `valid` accepts both JSON booleans (BRC-3 text:
#   "The value is `true` if the signature is valid, otherwise it is
#   `false`"). The installed TypeScript SDK types the result as `valid: true`
#   and its result validation requires literal `true`; see the requirements
#   ledger (AMBIGUITY A2) for the recorded conflict. This module follows the
#   BRC text.
#
# Crypto execution uses the BRC-100 engine with a request-scoped host decision.
# ==============================================================================

type WalletCryptoError is Data:
  BadProtocolId{}        # level not 0|1|2, or name outside 5..400 UTF-8 bytes
  BadKeyId{}             # keyID outside 1..800 UTF-8 bytes
  BadCounterparty{}      # not 'self' | 'anyone' | a 33-byte on-curve SEC key
  BadPrivilege{}         # privileged without reason, or reason outside 5..50 bytes
  BadSignature{}         # not canonical DER, or longer than 72 bytes
  DataHashMode{}         # data and hash both present, or neither present
  HashNot32{}            # hashToDirectlySign/Verify present but not exactly 32 bytes
  CiphertextTooShort{}   # IV || tag framing: shorter than 48 bytes (BRC-2)

type WalletCryptoPort is Data:
  Available{}
  Unavailable{}

# ==============================================================================
# Small helpers (callees first)
# ==============================================================================

def notb(+b: Bool) -> Bool:
  match b:
    case True{}:
      False{}
    case False{}:
      True{}

def at_least_48(+n: Nat) -> Bool:
  Nat.is_ge(n, 48n)

def exact_32.go(+n: Nat) -> Bool:
  Nat.is_eq(n, 32n)

def exact_32_set.go(+bs: +List<U32>) -> Bool:
  exact_32.go(List.length(&2, U32, bs))

def exact_32_set(+v: Maybe<&2, +List<U32>>) -> Bool:
  match v:
    case None{}:
      True{}
    case Some{bs}:
      exact_32_set.go(bs)

def hash32_gate.go(+ok: Bool) -> Result<&2, &2, WalletCryptoError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{HashNot32{}}

def hash32_of(+v: Maybe<&2, +List<U32>>) -> Result<&2, &2, WalletCryptoError, Unit>:
  hash32_gate.go(exact_32_set(v))

def xor2(+a: Bool, +b: Bool) -> Bool:
  # exclusive-or on booleans
  match a:
    case True{}:
      match b:
        case True{}:
          False{}
        case False{}:
          True{}
    case False{}:
      match b:
        case True{}:
          True{}
        case False{}:
          False{}

def data_hash_exactly_one(+data: Maybe<&2, +List<U32>>, +hash: Maybe<&2, +List<U32>>) -> Bool:
  xor2(I100.has_some_bytes(data), I100.has_some_bytes(hash))

def mode_gate.go(+xor_ok: Bool) -> Result<&2, &2, WalletCryptoError, Unit>:
  match xor_ok:
    case False{}:
      Fail{DataHashMode{}}
    case True{}:
      Done{Unit{}}

def mode_ok(+data: Maybe<&2, +List<U32>>, +hash: Maybe<&2, +List<U32>>) -> Result<&2, &2, WalletCryptoError, Unit>:
  mode_gate.go(data_hash_exactly_one(data, hash))

# ==============================================================================
# Shared head gate (protocolID, keyID, counterparty, privilege, seekPermission)
# ==============================================================================

def gate_counterparty.go(+ok: Bool) -> Result<&2, &2, WalletCryptoError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadCounterparty{}}

def gate_counterparty.one(+cp: I100.Counterparty) -> Result<&2, &2, WalletCryptoError, Unit>:
  gate_counterparty.go(I100.counterparty_ok(cp))

def gate_counterparty(+cp: Maybe<&2, I100.Counterparty>) -> Result<&2, &2, WalletCryptoError, Unit>:
  match cp:
    case None{}:
      Done{Unit{}}
    case Some{c}:
      gate_counterparty.one(c)

def gate_privilege.go(+ok: Bool) -> Result<&2, &2, WalletCryptoError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadPrivilege{}}

def gate_privilege(+privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>) -> Result<&2, &2, WalletCryptoError, Unit>:
  gate_privilege.go(I100.priv_parts(privileged, privilegedReason))

def crypto_head.go(+p: Result<&2, &2, WalletCryptoError, Unit>, +k: Result<&2, &2, WalletCryptoError, Unit>, +cp: Result<&2, &2, WalletCryptoError, Unit>, +priv: Result<&2, &2, WalletCryptoError, Unit>) -> Result<&2, &2, WalletCryptoError, Unit>:
  match p:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match k:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match cp:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match priv:
                case Fail{e}:
                  Fail{e}
                case Done{_}:
                  Done{Unit{}}

def gate_protocol.go(+ok: Bool) -> Result<&2, &2, WalletCryptoError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadProtocolId{}}

def gate_key_id.go(+ok: Bool) -> Result<&2, &2, WalletCryptoError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadKeyId{}}

def crypto_head(+protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>) -> Result<&2, &2, WalletCryptoError, Unit>:
  crypto_head.go(gate_protocol.go(I100.wp_ok(protocolID)), gate_key_id.go(I100.str_len_in(keyID, 1n, 800n)), gate_counterparty(counterparty), gate_privilege(privileged, privilegedReason))

# ==============================================================================
# 1. encrypt
# ==============================================================================

def encrypt_request.go(+h: Result<&2, &2, WalletCryptoError, Unit>, +protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +plaintext: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.WalletEncryptArgs>:
  match h:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      Done{I100.WalletEncryptArgs{protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, plaintext}}

def encrypt_request(+protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +plaintext: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.WalletEncryptArgs>:
  encrypt_request.go(crypto_head(protocolID, keyID, counterparty, privileged, privilegedReason), protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, plaintext)

def encrypt_result.go(+ok: Bool, +ciphertext: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.WalletEncryptResult>:
  match ok:
    case True{}:
      Done{I100.WalletEncryptResult{ciphertext}}
    case False{}:
      Fail{CiphertextTooShort{}}

def encrypt_result(+ciphertext: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.WalletEncryptResult>:
  encrypt_result.go(at_least_48(List.length(&2, U32, ciphertext)), ciphertext)

# ==============================================================================
# 2. decrypt
# ==============================================================================

def decrypt_request.go(+h: Result<&2, &2, WalletCryptoError, Unit>, +ok48: Bool, +protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +ciphertext: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.WalletDecryptArgs>:
  match h:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match ok48:
        case False{}:
          Fail{CiphertextTooShort{}}
        case True{}:
          Done{I100.WalletDecryptArgs{protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, ciphertext}}

def decrypt_request(+protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +ciphertext: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.WalletDecryptArgs>:
  decrypt_request.go(crypto_head(protocolID, keyID, counterparty, privileged, privilegedReason), at_least_48(List.length(&2, U32, ciphertext)), protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, ciphertext)

def decrypt_result(+plaintext: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.WalletDecryptResult>:
  # Any byte string is a well-formed decrypt result (a zero-byte plaintext is
  # legal under AES-256-GCM). Authentication failure MUST surface as an error,
  # which is a backend outcome, not this boundary's concern.
  Done{I100.WalletDecryptResult{plaintext}}

# ==============================================================================
# 3. createSignature
# ==============================================================================

def create_signature_request.go(+h: Result<&2, &2, WalletCryptoError, Unit>, +m: Result<&2, &2, WalletCryptoError, Unit>, +g: Result<&2, &2, WalletCryptoError, Unit>, +protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +data: Maybe<&2, +List<U32>>, +hashToDirectlySign: Maybe<&2, +List<U32>>) -> Result<&2, &2, WalletCryptoError, I100.CreateSignatureArgs>:
  match h:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match m:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match g:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              Done{I100.CreateSignatureArgs{protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, data, hashToDirectlySign}}

def create_signature_request(+protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +data: Maybe<&2, +List<U32>>, +hashToDirectlySign: Maybe<&2, +List<U32>>) -> Result<&2, &2, WalletCryptoError, I100.CreateSignatureArgs>:
  create_signature_request.go(crypto_head(protocolID, keyID, counterparty, privileged, privilegedReason), mode_ok(data, hashToDirectlySign), hash32_of(hashToDirectlySign), protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, data, hashToDirectlySign)

def create_signature_result.go(+ok: Bool, +signature: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.CreateSignatureResult>:
  match ok:
    case True{}:
      Done{I100.CreateSignatureResult{signature}}
    case False{}:
      Fail{BadSignature{}}

def create_signature_result(+signature: +List<U32>) -> Result<&2, &2, WalletCryptoError, I100.CreateSignatureResult>:
  create_signature_result.go(I100.der_sig_bytes_in(signature), signature)

# ==============================================================================
# 4. verifySignature
# ==============================================================================

def der_gate.go(+ok: Bool) -> Result<&2, &2, WalletCryptoError, Unit>:
  match ok:
    case True{}:
      Done{Unit{}}
    case False{}:
      Fail{BadSignature{}}

def der_gate(+signature: +List<U32>) -> Result<&2, &2, WalletCryptoError, Unit>:
  der_gate.go(I100.der_sig_bytes_in(signature))

def verify_signature_request.go(+h: Result<&2, &2, WalletCryptoError, Unit>, +m: Result<&2, &2, WalletCryptoError, Unit>, +g: Result<&2, &2, WalletCryptoError, Unit>, +d: Result<&2, &2, WalletCryptoError, Unit>, +protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +data: Maybe<&2, +List<U32>>, +hashToDirectlyVerify: Maybe<&2, +List<U32>>, +signature: +List<U32>, +forSelf: Maybe<&2, Bool>) -> Result<&2, &2, WalletCryptoError, I100.VerifySignatureArgs>:
  match h:
    case Fail{e}:
      Fail{e}
    case Done{_}:
      match m:
        case Fail{e}:
          Fail{e}
        case Done{_}:
          match g:
            case Fail{e}:
              Fail{e}
            case Done{_}:
              match d:
                case Fail{e}:
                  Fail{e}
                case Done{_}:
                  Done{I100.VerifySignatureArgs{protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, data, hashToDirectlyVerify, signature, forSelf}}

def verify_signature_request(+protocolID: I100.WalletProtocol, +keyID: String, +counterparty: Maybe<&2, I100.Counterparty>, +privileged: Maybe<&2, Bool>, +privilegedReason: Maybe<&2, String>, +seekPermission: Maybe<&2, Bool>, +data: Maybe<&2, +List<U32>>, +hashToDirectlyVerify: Maybe<&2, +List<U32>>, +signature: +List<U32>, +forSelf: Maybe<&2, Bool>) -> Result<&2, &2, WalletCryptoError, I100.VerifySignatureArgs>:
  verify_signature_request.go(crypto_head(protocolID, keyID, counterparty, privileged, privilegedReason), mode_ok(data, hashToDirectlyVerify), hash32_of(hashToDirectlyVerify), der_gate(signature), protocolID, keyID, counterparty, privileged, privilegedReason, seekPermission, data, hashToDirectlyVerify, signature, forSelf)

def verify_signature_result(+valid: Bool) -> Result<&2, &2, WalletCryptoError, I100.VerifySignatureResult>:
  # BRC-3 text: valid is a JSON boolean; true iff the signature verifies,
  # false otherwise. (Installed TS SDK requires literal true; see the
  # requirements ledger, AMBIGUITY A2.)
  Done{I100.VerifySignatureResult{valid}}

# The host supplies the decision for this request, the identity key, and a
# fresh IV for encryption. Dispatch through the BRC-100 request validator.
def execute_crypto.invalid(ctx: I100.WalletEngineContext) -> I100.EngineOutcome:
  match ctx:
    case I100.WalletEngineContext{_, _, state, _, _, _, _, _, _}:
      I100.engine_err(state, "ERR_INVALID_ARGS", "expected a wallet crypto request")

def execute_crypto.authorized(+ctx: I100.WalletEngineContext, +request: I100.Request) -> I100.EngineOutcome:
  match request:
    case I100.ReqEncrypt{_}:
      I100.execute_engine(ctx, request)
    case I100.ReqDecrypt{_}:
      I100.execute_engine(ctx, request)
    case I100.ReqCreateHmac{_}:
      I100.execute_engine(ctx, request)
    case I100.ReqVerifyHmac{_}:
      I100.execute_engine(ctx, request)
    case I100.ReqCreateSignature{_}:
      I100.execute_engine(ctx, request)
    case I100.ReqVerifySignature{_}:
      I100.execute_engine(ctx, request)
    case _:
      execute_crypto.invalid(ctx)

def execute_crypto(+ctx: I100.WalletEngineContext, +request: I100.Request) -> I100.EngineOutcome:
  match ctx:
    case I100.WalletEngineContext{_, _, +state, _, _, _, _, _, decision}:
      match decision:
        case WP.PermitAuthorized{_}:
          execute_crypto.authorized(ctx, request)
        case _:
          I100.engine_err(state, "ERR_PERMISSION_DENIED", "wallet crypto requires authorization")

# ==============================================================================
# Crypto capability discovery
# ==============================================================================

def encryption_backend_availability() -> WalletCryptoPort:
  Available{}

def signature_backend_availability() -> WalletCryptoPort:
  Available{}

def elliptic_curve_backend_availability() -> WalletCryptoPort:
  Available{}

import Base
import ./LAWS.bend as Laws
import ./pkgs/primitives/bytes.bend as Bytes
import ./pkgs/primitives/bytes_proofs.bend as BytesProofs
import ./pkgs/merkle/path_proofs.bend as PathProofs
import ./pkgs/crypto/brc42_limb.bend as Brc42Limb
import ./pkgs/script/stack.bend as Stack
import ./pkgs/primitives/hash.bend as Hash
import ./pkgs/merkle/tree.bend as Tree
import ./pkgs/merkle/bump_ops_proofs.bend as BumpOpsProofs
import ./pkgs/crypto/der.bend as Der
import ./pkgs/transactions/outpoint.bend as Prevout
import ./pkgs/merkle/spv_package.bend as SpvPackage
import ./pkgs/merkle/header_chain.bend as HeaderChain
import ./pkgs/merkle/header_chain_proofs.bend as HeaderChainProofs
import ./pkgs/wallet/interface100.bend as Interface100
import ./pkgs/wallet/queries100_proofs.bend as WQProofs
import ./pkgs/wallet/queries100.bend as WQ
import ./pkgs/wallet/actions100.bend as Actions100
import ./pkgs/wallet/coin_proofs.bend as CoinProofs
import ./pkgs/crypto/ecdsa_limb.bend as Ecl
import ./pkgs/crypto/ecdsa_proofs.bend as EcdsaProofs
import ./pkgs/crypto/scalar256.bend as Scalar
import ./pkgs/crypto/scalar256_proofs.bend as ScalarProofs
import ./pkgs/transactions/tx_bytes.bend as TBytes
import ./pkgs/transactions/tx_frame_proofs.bend as TxFProofs
import ./pkgs/primitives/validated.bend as Validated
import ./pkgs/primitives/validated_proofs.bend as ByteProofs
import ./pkgs/primitives/u64.bend as U64
import ./pkgs/primitives/cursor.bend as Cursor
import ./pkgs/primitives/compactsize.bend as CompactSize
import ./pkgs/protocols/common.bend as Common
import ./pkgs/protocols/airgap.bend as Ag
import ./pkgs/protocols/graph_sync.bend as Gs
import ./pkgs/protocols/messages_real.bend as MessagesReal
import ./pkgs/primitives/cursor_proofs.bend as CursorProofs
import ./pkgs/primitives/raw_cursor_proofs.bend as RawCursorProofs
import ./pkgs/transactions/raw_length_proofs.bend as RawLengthProofs
import ./pkgs/transactions/raw_output_proofs.bend as RawOutputProofs
import ./pkgs/transactions/raw_input_proofs.bend as RawInputProofs
import ./pkgs/transactions/raw_list_proofs.bend as RawListProofs
import ./pkgs/transactions/raw_decoder_proofs.bend as RawDecoderProofs
import ./pkgs/transactions/raw_payload_spec.bend as RawPayloadSpec
import ./pkgs/transactions/codec_proofs.bend as CodecProofs
import ./pkgs/crypto/brc43_contract.bend as Brc43Contract
import ./pkgs/primitives/word_proofs.bend as WordProofs
import ./pkgs/primitives/u64_proofs.bend as U64Proofs
import ./pkgs/crypto/der_proofs.bend as DerProofs
import ./pkgs/merkle/bump_proofs.bend as BumpProofs
import ./pkgs/script/scriptnum_proofs.bend as ScriptNumProofs
import ./pkgs/script/interpreter_proofs.bend as InterpreterProofs
import ./pkgs/transactions/beef_proofs.bend as BeefProofs
import ./pkgs/transactions/beef_duplicate_proofs.bend as BeefDuplicateProofs
import ./pkgs/protocols/keyed_message_proofs.bend as KeyedMessageProofs
import ./pkgs/protocols/message_codec_proofs.bend as MessageCodecProofs
import ./pkgs/protocols/certificates.bend as Certificates
import ./pkgs/protocols/certificate_prefix_proofs.bend as CertificatePrefixProofs
import ./pkgs/protocols/tx_envelopes.bend as Txe
import ./pkgs/protocols/modules.bend as Modulos
import ./pkgs/protocols/permissions.bend as Perms
import ./pkgs/protocols/labels.bend as Lbls
import ./pkgs/protocols/spend_policy.bend as Spd
import ./pkgs/protocols/asset_permissions.bend as AP
import ./pkgs/wallet/permissions.bend as WP
import ./pkgs/wallet/permissions_proofs.bend as WalletPermProofs
import ./pkgs/protocols/wallet_assets.bend as WA
import ./pkgs/protocols/actions.bend as Act
import ./pkgs/protocols/receive_discovery.bend as Rcv
import ./pkgs/protocols/overlay_core.bend as Ovc
import ./pkgs/protocols/overlay_sync.bend as Osy
import ./pkgs/protocols/bsv21_validate.bend as Bsv21Validate
import ./pkgs/protocols/onecolor.bend as OneColor
import ./pkgs/protocols/overlay_sessions.bend as Sessions
import ./pkgs/transactions/atomic_beef.bend as AtomicBeef
import ./pkgs/merkle/tsc_wire.bend as TscWire
import ./pkgs/transactions/validate.bend as TValidate
import ./pkgs/protocols/certificates_real.bend as CertificatesReal
import ./pkgs/protocols/onboarding.bend as Onboarding
import ./pkgs/protocols/outpoint_metadata.bend as OutpointMetadata
import ./pkgs/protocols/live_services.bend as Live
import ./pkgs/protocols/key_protocols.bend as Kp
import ./pkgs/protocols/resolution.bend as Resolution
import ./pkgs/protocols/auth_real.bend as AuthReal
import ./pkgs/crypto/key_linkage.bend as KeyLink
import ./pkgs/protocols/native_assets.bend as NativeAssets
import ./pkgs/protocols/native_assets_validate.bend as NativeAssetsValidate
import ./pkgs/merkle/spv.bend as Spv
import ./pkgs/merkle/bump_wire.bend as BumpWire
import ./pkgs/transactions/beef_wire.bend as BeefWireS
import ./pkgs/transactions/beef_validate.bend as GraphValidate
import ./pkgs/verification/batch.bend as BatchVerify
import ./pkgs/wallet/method_types.bend as MethodTypes
import ./pkgs/wallet/wire100_base.bend as Wire100Base
import ./pkgs/wallet/wire100_actions.bend as Wire100Actions
import ./pkgs/wallet/wire100_certs.bend as Wire100Certs
import ./pkgs/wallet/wire100.bend as Wire100
import ./pkgs/wallet/certificate_lifecycle.bend as CertLife
import ./pkgs/crypto/brc42_contract.bend as Bkds
import ./pkgs/protocols/brc29_encoding.bend as Brc29Enc
import ./pkgs/wallet/permissions116.bend as WP116
import ./pkgs/protocols/brc38_document.bend as Brc38Doc
# This file provides the constructive mathematical proofs satisfying every law
# declared in LAWS.bend.
# Run `bend PROOF.bend` or `bend PROOF.bend --verdict` to verify all proofs.
# ==============================================================================
# PROOF: Addition identity on Nat
def Laws.satoshi_add_zero(x):
  match x:
    case 0n:
      {==}
    case 1n+p:
      %Laws.satoshi_add_zero(p) : {1n+Nat.add(p, 0n) == 1n+_ : Nat}
      {==}

# PROOF: append right identity (bsv-bytes)
def Laws.bsv_bytes_append_nil(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      %Laws.bsv_bytes_append_nil(t) : {h <> List.append(&2, U32, t, Nil{}) == h <> _ : +List<U32>}
      {==}

# PROOF: append associativity (bsv-bytes)
def Laws.bsv_bytes_append_assoc(xs, ys, zs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      %Laws.bsv_bytes_append_assoc(t, ys, zs) : {h <> List.append(&2, U32, List.append(&2, U32, t, ys), zs) == h <> _ : +List<U32>}
      {==}

# PROOF: reversal distributes over concatenation (bsv-bytes)
def Laws.bsv_bytes_reverse_append(xs, ys):
  +rev_x = Bytes.reverse(xs)
  +left = List.append(&2, U32, Bytes.reverse(ys), rev_x)
  +mid = List.reverse.go(&2, U32, ys, rev_x)
  +right = Bytes.reverse(List.append(&2, U32, xs, ys))
  Equal.trans(+List<U32>, left, mid, right,
    Equal.sym(+List<U32>, mid, left, BytesProofs.reverse_acc_suffix(ys, Nil{}, rev_x)),
    Equal.sym(+List<U32>, right, mid, BytesProofs.reverse_app_acc(xs, ys, Nil{})))

# PROOF: reversal of a singleton (bsv-bytes), by reflexivity
def Laws.bsv_bytes_reverse_singleton(h):
  {==}

# PROOF: reversal involution (bsv-bytes), by induction
def Laws.bsv_bytes_reverse_involution(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      +rev = Bytes.reverse(t)
      +app = List.append(&2, U32, rev, [h])
      +left = Bytes.reverse(Bytes.reverse(h <> t))
      +mid = Bytes.reverse(app)
      +tail = Bytes.reverse(rev)
      Equal.trans(+List<U32>, left, mid, h <> t,
        Equal.cong(+List<U32>, +List<U32>, x => Bytes.reverse(x), Bytes.reverse(h <> t), app,
          BytesProofs.reverse_cons(h, t)),
        Equal.trans(+List<U32>, mid, h <> tail, h <> t,
          Equal.sym(+List<U32>, h <> tail, mid, Laws.bsv_bytes_reverse_append(rev, [h])),
          Equal.cong(+List<U32>, +List<U32>, x => h <> x, tail, t, Laws.bsv_bytes_reverse_involution(t))))

# PROOF: test vectors (bsv-bytes), by reflexivity
def Laws.bsv_bytes_reverse_vector():
  {==}

def Laws.bsv_bytes_slice_vector():
  {==}

def Laws.bsv_bytes_hex_empty():
  {==}

def Laws.bsv_bytes_hex_zero():
  {==}

def Laws.bsv_bytes_hex_ff():
  {==}

def Laws.bsv_bytes_hex_seq():
  {==}

def Laws.bsv_bytes_hex_genesis():
  {==}

def Laws.bsv_bytes_unhex_ff():
  {==}

def Laws.bsv_bytes_unhex_seq():
  {==}

# PROOF: push/pop roundtrip (bsv-script-stack), by reflexivity after matching
def Laws.bsv_script_stack_push_pop_roundtrip(stack, item):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

# PROOF: push depth growth (bsv-script-stack), by reflexivity after matching
def Laws.bsv_script_stack_push_depth(stack, item):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

# PROOF: pop on the empty stack yields None (bsv-script-stack), by reflexivity
def Laws.bsv_script_stack_pop_empty():
  {==}

# PROOF: OP_DUP step equation (bsv-script-opcodes), by reflexivity after matching
def Laws.bsv_script_opcodes_dup_step(stack, item):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

# PROOF: OP_DROP step equation (bsv-script-opcodes), by reflexivity after matching
def Laws.bsv_script_opcodes_drop_step(stack, item):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

# PROOF: OP_SWAP step equation (bsv-script-opcodes), by reflexivity after matching
def Laws.bsv_script_opcodes_swap_step(stack, item1, item2):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

# PROOF: OP_OVER step equation (bsv-script-opcodes), by reflexivity after matching
def Laws.bsv_script_opcodes_over_step(stack, item1, item2):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

# PROOF: OP_ROT step equation (bsv-script-opcodes), by reflexivity after matching
def Laws.bsv_script_opcodes_rot_step(stack, item1, item2, item3):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

# PROOF: underflow vectors (bsv-script-opcodes), by reflexivity
def Laws.bsv_script_opcodes_dup_empty():
  {==}

def Laws.bsv_script_opcodes_drop_empty():
  {==}

def Laws.bsv_script_opcodes_swap_single():
  {==}

def Laws.bsv_script_opcodes_add_single():
  {==}

# PROOF: FIPS 180-4 SHA-256 vectors (bsv-hash).
def Laws.bsv_hash_sha256_empty():
  {==}

def Laws.bsv_hash_sha256_abc():
  {==}

def Laws.bsv_hash_sha256_56byte():
  {==}

# PROOF: double-SHA256 vectors (bsv-hash).
def Laws.bsv_hash_hash256_empty():
  {==}

def Laws.bsv_hash_hash256_abc():
  {==}

# PROOF: digest lengths (bsv-hash).
def Laws.bsv_hash_sha256_digest_len():
  {==}

def Laws.bsv_hash_hash160_digest_len():
  {==}

# PROOF: RIPEMD-160 vectors (bsv-hash).
def Laws.bsv_hash_ripemd160_empty():
  {==}

def Laws.bsv_hash_ripemd160_abc():
  {==}

def Laws.bsv_hash_ripemd160_x55():
  {==}

def Laws.bsv_hash_ripemd160_x56():
  {==}

def Laws.bsv_hash_ripemd160_x64():
  {==}

def Laws.bsv_hash_hash160_empty():
  {==}

def Laws.bsv_hash_hash160_abc():
  {==}

# PROOF: leaf soundness (bsv-merkle-tree), by reflexivity after matching
def Laws.bsv_merkle_tree_leaf_soundness(hash):
  {==}

# PROOF: node reduction (bsv-merkle-tree), by reflexivity
def Laws.bsv_merkle_tree_node_reduction():
  {==}

# (11 legacy unary-Nat toy Field proofs retired in
# bsv-plan-law-apply-core-raw-amount; see planning/LEGACY-LAW-SCOPE.md.)

# (11 legacy Nat VarInt proofs and 12 legacy Nat Tx proofs retired in
# bsv-plan-law-apply-core-raw-amount; see planning/LEGACY-LAW-SCOPE.md.)

# PROOF: BUMP vectors (bsv-merkle-bump), by reflexivity.
# PROOF: TSC vectors (bsv-merkle-tsc), by reflexivity.
# PROOF: STUMP vectors (bsv-merkle-stump), by reflexivity.
# (5 legacy Nat Extended Format proofs retired in
# bsv-plan-law-apply-core-raw-amount; see planning/LEGACY-LAW-SCOPE.md.)

# PROOF: Coin selection (bsv-coin-select), by reflexivity.
# PROOF: BEEF vectors (bsv-tx-beef), by reflexivity.
# PROOF: Baskets (bsv-baskets), by reflexivity.
# PROOF: BRC-100 (bsv-brc100), by reflexivity.
# (13 legacy Fe64 teaching-modulus Limb proofs retired in
# bsv-plan-law-apply-core-raw-amount; see planning/LEGACY-LAW-SCOPE.md.)

# PROOF: Transaction byte satoshis (bsv-tx.1), by reflexivity.
def Laws.bsv_tx_bytes_serialize_vector():
  {==}

def Laws.bsv_tx_bytes_roundtrip():
  {==}

def Laws.bsv_tx_bytes_satoshi_preserved():
  {==}

def Laws.bsv_tx_bytes_deserialize_trailing():
  {==}

def Laws.bsv_tx_bytes_deserialize_truncated():
  {==}

def Laws.bsv_w6c_brc12_frame_header_44(txid, n, htxid):
  TxFProofs.frame_header_44(txid, n, htxid)

def Laws.bsv_w6c_brc12_frame_encode_length(tx, htxid):
  TxFProofs.encode_frame_len(tx, htxid)

# PROOF: Secp256k1 limb field (bsv-crypto.2).
def Laws.bsv_secp256k1_limb_identity_left(x, y, z):
  {==}

def Laws.bsv_secp256k1_limb_identity_right(x, y, z):
  {==}

def Laws.bsv_secp256k1_limb_infinity_self():
  {==}

def Laws.bsv_secp256k1_limb_double_infinity():
  {==}

def Laws.bsv_secp256k1_limb_scalar_zero():
  {==}

def Laws.bsv_plan_validated_bytes_byte_accepts_255():
  {==}

def Laws.bsv_plan_validated_bytes_byte_rejects_256():
  {==}

def Laws.bsv_plan_validated_bytes_hash_rejects_invalid_byte():
  {==}

def Laws.bsv_plan_validated_bytes_hash_rejects_31():
  {==}

def Laws.bsv_plan_validated_bytes_hash_rejects_33():
  {==}

def Laws.bsv_plan_validated_bytes_hash_accepts_32():
  {==}

def Laws.bsv_plan_validated_bytes_u256_rejects_invalid_byte():
  {==}

def Laws.bsv_plan_validated_bytes_u256_rejects_31():
  {==}

def Laws.bsv_plan_validated_bytes_u256_rejects_33():
  {==}

def Laws.bsv_plan_validated_bytes_u256_be_of_le_full_width():
  {==}

def Laws.bsv_plan_validated_bytes_u256_le_of_be_full_width():
  {==}

def Laws.bsv_plan_validated_bytes_u256_high_bits_roundtrip():
  {==}

def Laws.bsv_plan_u64_add_lo_carry():
  {==}

def Laws.bsv_plan_u64_add_hi_carry():
  {==}

def Laws.bsv_plan_u64_add_overflow():
  {==}

def Laws.bsv_plan_u64_add_zero():
  {==}

def Laws.bsv_plan_u64_sub_underflow():
  {==}

def Laws.bsv_plan_u64_sub_borrow_hi():
  {==}

def Laws.bsv_plan_u64_sub_cascade_underflow():
  {==}

def Laws.bsv_plan_u64_sub_self():
  {==}

def Laws.bsv_plan_u64_sub_no_borrow():
  {==}

def Laws.bsv_plan_u64_cmp_hi_dominant():
  {==}

def Laws.bsv_plan_u64_cmp_hi_greater():
  {==}

def Laws.bsv_plan_u64_cmp_lo_tiebreak():
  {==}

def Laws.bsv_plan_u64_cmp_eq():
  {==}

def Laws.bsv_plan_u64_is_zero_true():
  {==}

def Laws.bsv_plan_u64_is_zero_false_lo():
  {==}

def Laws.bsv_plan_u64_is_zero_false_hi():
  {==}

def Laws.bsv_plan_u64_le_zero():
  {==}

def Laws.bsv_plan_u64_be_zero():
  {==}

def Laws.bsv_plan_u64_le_max32():
  {==}

def Laws.bsv_plan_u64_be_max32():
  {==}

def Laws.bsv_plan_u64_le_p2_32():
  {==}

def Laws.bsv_plan_u64_be_p2_32():
  {==}

def Laws.bsv_plan_u64_max_le_roundtrip():
  {==}

def Laws.bsv_plan_u64_max_be_roundtrip():
  {==}

def Laws.bsv_plan_u64_seed_le_roundtrip():
  {==}

def Laws.bsv_plan_u64_seed_be_roundtrip():
  {==}

def Laws.bsv_plan_u64_reject_7():
  {==}

def Laws.bsv_plan_u64_reject_9():
  {==}

def Laws.bsv_plan_cursor_read_byte_suffix():
  {==}

def Laws.bsv_plan_cursor_read_byte_empty():
  {==}

def Laws.bsv_plan_cursor_read_exact_3():
  {==}

def Laws.bsv_plan_cursor_read_exact_truncated():
  {==}

def Laws.bsv_plan_cursor_read_exact_resource_limit():
  {==}

def Laws.bsv_plan_cursor_read_exact_limit_first():
  {==}

def Laws.bsv_plan_cursor_read_exact_at_limit():
  {==}

def Laws.bsv_plan_cursor_read_u32_le_vector():
  {==}

def Laws.bsv_plan_cursor_read_u32_le_truncated():
  {==}

def Laws.bsv_plan_cursor_read_u64_le_vector():
  {==}

def Laws.bsv_plan_cursor_read_u64_le_truncated():
  {==}

def Laws.bsv_plan_cursor_new_cursor_accepts():
  {==}

def Laws.bsv_plan_cursor_new_cursor_rejects_256():
  {==}

def Laws.bsv_plan_compactsize_encode_0():
  {==}

def Laws.bsv_plan_compactsize_encode_252():
  {==}

def Laws.bsv_plan_compactsize_encode_253():
  {==}

def Laws.bsv_plan_compactsize_encode_65535():
  {==}

def Laws.bsv_plan_compactsize_encode_65536():
  {==}

def Laws.bsv_plan_compactsize_encode_4294967295():
  {==}

def Laws.bsv_plan_compactsize_encode_4294967296():
  {==}

def Laws.bsv_plan_compactsize_encode_max():
  {==}

def Laws.bsv_plan_compactsize_decode_0():
  {==}

def Laws.bsv_plan_compactsize_decode_252():
  {==}

def Laws.bsv_plan_compactsize_decode_253():
  {==}

def Laws.bsv_plan_compactsize_decode_65535():
  {==}

def Laws.bsv_plan_compactsize_decode_65536():
  {==}

def Laws.bsv_plan_compactsize_decode_4294967295():
  {==}

def Laws.bsv_plan_compactsize_decode_4294967296():
  {==}

def Laws.bsv_plan_compactsize_decode_max():
  {==}

def Laws.bsv_plan_compactsize_decode_remainder():
  {==}

def Laws.bsv_plan_compactsize_nonminimal_16bit():
  {==}

def Laws.bsv_plan_compactsize_nonminimal_32bit():
  {==}

def Laws.bsv_plan_compactsize_nonminimal_64bit_max32():
  {==}

def Laws.bsv_plan_compactsize_nonminimal_64bit_zero():
  {==}

def Laws.bsv_plan_compactsize_truncated_16bit_0():
  {==}

def Laws.bsv_plan_compactsize_truncated_16bit_1():
  {==}

def Laws.bsv_plan_compactsize_truncated_32bit():
  {==}

def Laws.bsv_plan_compactsize_truncated_64bit():
  {==}

def Laws.bsv_plan_compactsize_to_count_at_limit():
  {==}

def Laws.bsv_plan_compactsize_to_count_over_limit():
  {==}

def Laws.bsv_plan_compactsize_roundtrip_253():
  {==}

def Laws.bsv_plan_compactsize_roundtrip_65536():
  {==}

def Laws.bsv_plan_compactsize_roundtrip_4294967296():
  {==}

def Laws.bsv_plan_compactsize_roundtrip_max():
  {==}
def Laws.bsv_plan_contract_base_diagnostic_tag_invalid():
  {==}

def Laws.bsv_plan_contract_base_diagnostic_tag_unsupported():
  {==}

def Laws.bsv_plan_contract_base_diagnostic_tag_missing_dependency():
  {==}

def Laws.bsv_plan_contract_base_diagnostic_tag_untrusted_anchor():
  {==}

def Laws.bsv_plan_contract_base_diagnostic_tag_resource_limit():
  {==}

def Laws.bsv_plan_contract_base_utf8_decode_hello():
  {==}

def Laws.bsv_plan_contract_base_utf8_decode_euro():
  {==}

def Laws.bsv_plan_contract_base_utf8_decode_music():
  {==}

def Laws.bsv_plan_contract_base_utf8_reject_overlong_2byte():
  {==}

def Laws.bsv_plan_contract_base_utf8_reject_overlong_3byte():
  {==}

def Laws.bsv_plan_contract_base_utf8_reject_surrogate():
  {==}

def Laws.bsv_plan_contract_base_utf8_reject_truncated():
  {==}

def Laws.bsv_plan_contract_base_utf8_reject_stray_continuation():
  {==}

def Laws.bsv_plan_contract_base_utf8_reject_above_max():
  {==}

def Laws.bsv_plan_contract_base_utf8_reject_bad_continuation():
  {==}

def Laws.bsv_plan_contract_base_utf8_encode_hello():
  {==}

def Laws.bsv_plan_contract_base_utf8_encode_max():
  {==}

def Laws.bsv_plan_contract_base_utf8_encode_surrogate_rejected():
  {==}

def Laws.bsv_plan_contract_base_utf8_encode_above_max_rejected():
  {==}

def Laws.bsv_plan_contract_base_hex_encode_fixture():
  {==}

def Laws.bsv_plan_contract_base_hex_encode_fixture_wide():
  {==}

def Laws.bsv_plan_contract_base_hex_decode_fixture():
  {==}

def Laws.bsv_plan_contract_base_hex_decode_odd_length_rejected():
  {==}

def Laws.bsv_plan_contract_base_hex_decode_invalid_digit_rejected():
  {==}

def Laws.bsv_plan_contract_base_b64_encode_man():
  {==}

def Laws.bsv_plan_contract_base_b64_encode_pad2():
  {==}

def Laws.bsv_plan_contract_base_b64_encode_pad1():
  {==}

def Laws.bsv_plan_contract_base_b64_encode_roundtrip_fixture():
  {==}

def Laws.bsv_plan_contract_base_b64_encode_hello():
  {==}

def Laws.bsv_plan_contract_base_b64_encode_empty():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_man():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_pad2():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_pad1():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_roundtrip_fixture():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_noncanonical_pad2bits():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_noncanonical_pad1bits():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_bad_length():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_bad_alphabet():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_padding_not_final():
  {==}

def Laws.bsv_plan_contract_base_b64_decode_empty():
  {==}

def Laws.bsv_plan_contract_base_protocol_id_ok():
  {==}

def Laws.bsv_plan_contract_base_protocol_id_security_rejected():
  {==}

def Laws.bsv_plan_contract_base_protocol_id_short_name_rejected():
  {==}

def Laws.bsv_plan_contract_base_protocol_id_long_name_rejected():
  {==}

def Laws.bsv_plan_contract_base_protocol_id_name_400_ok():
  {==}

def Laws.bsv_plan_contract_base_protocol_id_invalid_utf8_name_rejected():
  {==}

def Laws.bsv_plan_contract_base_key_id_ok():
  {==}

def Laws.bsv_plan_contract_base_key_id_empty_rejected():
  {==}

def Laws.bsv_plan_contract_base_key_id_801_rejected():
  {==}

def Laws.bsv_plan_contract_base_version_pinned_ok():
  {==}

def Laws.bsv_plan_contract_base_version_unsupported_major():
  {==}

def Laws.bsv_plan_contract_base_version_unsupported_minor():
  {==}

def Laws.bsv_plan_contract_base_expect_true_pass():
  {==}

def Laws.bsv_plan_contract_base_expect_true_fail():
  {==}

def Laws.bsv_plan_contract_base_all_true_pass():
  {==}

def Laws.bsv_plan_contract_base_all_true_fail():
  {==}
def Laws.bsv_plan_fastfield_mul_5_7():
  {==}
def Laws.bsv_plan_proof_cursor_rest_of_first(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      match t:
        case Nil{}:
          {==}
        case +h2 <> +t2:
          {==}

def Laws.bsv_plan_proof_cursor_take_zero_suffix(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      {==}

def Laws.bsv_plan_proof_cursor_take_prefix_append(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      match t:
        case Nil{}:
          {==}
        case +h2 <> +t2:
          {==}

def Laws.bsv_plan_proof_cursor_read_seq1(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      match t:
        case Nil{}:
          {==}
        case +h2 <> +t2:
          match t2:
            case Nil{}:
              {==}
            case +h3 <> +t3:
              {==}
def Laws.bsv_plan_proof_u64_to_le_bytes_len(x):
  match x:
    case U64.U64{lo, hi}:
      {==}

def Laws.bsv_plan_proof_u64_full_add_majority(a, b, c):
  match a b c:
    case False{} False{} False{}:
      {==}
    case False{} False{} True{}:
      {==}
    case False{} True{} False{}:
      {==}
    case False{} True{} True{}:
      {==}
    case True{} False{} False{}:
      {==}
    case True{} False{} True{}:
      {==}
    case True{} True{} False{}:
      {==}
    case True{} True{} True{}:
      {==}

def Laws.bsv_plan_proof_u64_le8_roundtrip_zero():
  {==}

def Laws.bsv_plan_proof_u64_le8_roundtrip_low_byte():
  {==}

def Laws.bsv_plan_proof_u64_le8_roundtrip_mid_word():
  {==}

def Laws.bsv_plan_proof_u64_le8_roundtrip_high_word():
  {==}

def Laws.bsv_plan_proof_u64_le8_roundtrip_max():
  {==}

def Laws.bsv_plan_proof_u64_add_mid():
  {==}

def Laws.bsv_plan_proof_u64_sub_high_to_low_exact():
  {==}

def Laws.bsv_limb_fe256_add_p_one():
  {==}

def Laws.bsv_limb_fe256_add_p_p():
  {==}

def Laws.bsv_limb_fe256_add_pm1_pm1():
  {==}

def Laws.bsv_limb_fe256_sub_zero_one():
  {==}

def Laws.bsv_limb_fe256_mul_gx_gx():
  {==}

def Laws.bsv_limb_fe256_mul_gx_gy():
  {==}

def Laws.bsv_limb_fe256_mul_pm1_squared():
  {==}

def Laws.bsv_limb_fe256_mul_distributive():
  {==}

def Laws.bsv_limb_fe256_inverse_two():
  {==}

def Laws.bsv_limb_fe256_inverse_three():
  {==}


def Laws.bsv_secp256k1_limb_checked_zero_z_is_infinity():
  {==}

def Laws.bsv_secp256k1_limb_checked_preserves_z_one():
  {==}

def Laws.bsv_secp256k1_limb_checked_add_both_zero_z():
  {==}

def Laws.bsv_secp256k1_limb_checked_add_left_zero_z():
  {==}

def Laws.bsv_plan_hmac_rfc4231_case2():
  {==}

def Laws.bsv_secp256k1_limb_scalar_one():
  {==}


def Laws.bsv_plan_scalar_sub_borrow():
  {==}

def Laws.bsv_plan_scalar_add_wrap():
  {==}

def Laws.bsv_plan_scalar_r2_constant():
  {==}

def Laws.bsv_plan_scalar_n_neg_inv_16():
  {==}

def Laws.bsv_plan_scalar_to_mont_one():
  {==}

def Laws.bsv_plan_scalar_mul_nm1_nm1():
  {==}

def Laws.bsv_plan_scalar_mul_nm1_two():
  {==}

def Laws.bsv_plan_scalar_encode_nm1():
  {==}

def Laws.bsv_plan_scalar_secret_rejects_n():
  {==}


def Laws.bsv_proof_field_bounds_add_adc(n, a, b):
  {==}


def Laws.bsv_bump_wire_flag_none():
  {==}

def Laws.bsv_bump_wire_flag_duplicate():
  {==}

def Laws.bsv_bump_wire_flag_txid():
  {==}

def Laws.bsv_bump_wire_tree_height_max():
  {==}

def Laws.bsv_bump_wire_empty_level0():
  {==}

def Laws.bsv_bump_wire_bad_height():
  {==}

def Laws.bsv_bump_wire_nonminimal_bh():
  {==}

def Laws.bsv_bump_validate_shl1_carry():
  {==}

def Laws.bsv_bump_validate_shl1_no_carry():
  {==}

def Laws.bsv_bump_wire_one_leaf_parse():
  {==}


def Laws.bsv_plan_tree_single_leaf_root():
  {==}

def Laws.bsv_plan_tree_two_leaf_root():
  {==}

def Laws.bsv_plan_tree_three_leaf_odd_tail():
  {==}

def Laws.bsv_plan_tree_five_leaf_double_dup():
  PathProofs.five_exact()

def Laws.bsv_plan_tree_path_out_of_range():
  {==}


def Laws.bsv_plan_script_binary_push_header_direct():
  {==}

def Laws.bsv_plan_script_binary_push_header_pd1():
  {==}

def Laws.bsv_plan_script_binary_push_header_pd2():
  {==}

def Laws.bsv_plan_script_binary_push_header_pd4():
  {==}

def Laws.bsv_plan_script_binary_equal_live():
  {==}

def Laws.bsv_plan_script_binary_equalverify_live():
  {==}

def Laws.bsv_plan_script_binary_cat_live():
  {==}

def Laws.bsv_plan_script_binary_reserved0_disabled():
  {==}

def Laws.bsv_plan_script_binary_reserved1_disabled():
  {==}

def Laws.bsv_plan_script_binary_reserved2_disabled():
  {==}

def Laws.bsv_plan_script_binary_invalidopcode_disabled():
  {==}

def Laws.bsv_plan_script_binary_dup_live():
  {==}

def Laws.bsv_plan_script_binary_small_int_96():
  {==}

def Laws.bsv_plan_script_binary_small_int_97():
  {==}

def Laws.bsv_plan_script_binary_encode_small_int():
  {==}

def Laws.bsv_plan_script_binary_encode_direct_push():
  {==}

def Laws.bsv_plan_script_binary_encode_pd1_nonminimal():
  {==}

def Laws.bsv_plan_script_binary_encode_code_separator():
  {==}

def Laws.bsv_plan_script_binary_encode_disabled():
  {==}

def Laws.bsv_plan_script_binary_code_separator_positions():
  {==}


def Laws.bsv_plan_hash_extra_op_sha256_abc():
  {==}

def Laws.bsv_plan_hash_extra_op_sha1_abc():
  {==}

def Laws.bsv_plan_hash_extra_op_ripemd160_abc():
  {==}

def Laws.bsv_plan_hash_extra_op_hash256_empty():
  {==}

def Laws.bsv_plan_hash_extra_op_hash160_empty():
  {==}

def Laws.bsv_plan_hash_extra_op_hash256_abc():
  {==}

def Laws.bsv_plan_hash_extra_op_hash160_abc():
  {==}

def Laws.bsv_plan_hash_extra_padding_55_sha256():
  {==}

def Laws.bsv_plan_hash_extra_padding_55_sha1():
  {==}

def Laws.bsv_plan_hash_extra_padding_55_ripemd160():
  {==}

def Laws.bsv_plan_hash_extra_twin_sha256_abc():
  {==}

def Laws.bsv_plan_hash_extra_twin_ripemd160_abc():
  {==}

def Laws.bsv_plan_der_parse_one():
  {==}

def Laws.bsv_plan_der_encode_one():
  {==}

def Laws.bsv_plan_der_parse_high_bit_33():
  {==}

def Laws.bsv_plan_der_encode_high_bit_33():
  {==}

def Laws.bsv_plan_der_rejects_out_of_range():
  {==}

def Laws.bsv_plan_der_rejects_redundant_zero():
  {==}

def Laws.bsv_plan_der_rejects_zero():
  {==}

def Laws.bsv_plan_der_rejects_negative():
  {==}

def Laws.bsv_plan_der_rejects_trailing():
  {==}

def Laws.bsv_plan_der_rejects_long_form():
  {==}

def Laws.bsv_plan_der_rejects_int_too_long():
  {==}

def Laws.bsv_plan_der_parse_sighash_appended():
  {==}

def Laws.bsv_plan_rfc6979_zero_limit_resource_limit():
  {==}

def Laws.bsv_plan_rfc6979_rejects_zero_key():
  {==}

def Laws.bsv_plan_rfc6979_rejects_key_ge_n():
  {==}

def Laws.bsv_plan_rfc6979_bits2octets_fold_ff():
  {==}

def Laws.bsv_plan_rfc6979_bits2octets_sample_identity():
  {==}


def Laws.bsv_plan_rfc6979_zero_step_resource_limit():
  {==}

def Laws.bsv_plan_rfc6979_bits2octets_fold_n_zero():
  {==}


def Laws.bsv_plan_inverse_p256_two():
  {==}

def Laws.bsv_plan_inverse_p256_four():
  {==}

def Laws.bsv_plan_inverse_n256_two():
  {==}

def Laws.bsv_plan_inverse_p256_rejects_zero():
  {==}

def Laws.bsv_plan_inverse_n256_rejects_zero():
  {==}

def Laws.bsv_plan_inverse_p256_rejects_p():
  {==}


def Laws.bsv_plan_raw_wire_parse_small():
  {==}

def Laws.bsv_plan_raw_wire_rejects_trailing():
  {==}

def Laws.bsv_plan_raw_wire_rejects_truncated():
  {==}

def Laws.bsv_plan_raw_wire_rejects_nonminimal():
  {==}

def Laws.bsv_plan_raw_wire_sat64_small():
  {==}

def Laws.bsv_plan_raw_wire_sat64_big():
  {==}


def Laws.bsv_plan_bump_root_single_tx():
  {==}


def Laws.bsv_plan_scriptnum_encode_zero_canonical():
  {==}

def Laws.bsv_plan_scriptnum_encode_neg_one():
  {==}

def Laws.bsv_plan_scriptnum_encode_sign_pad_positive():
  {==}

def Laws.bsv_plan_scriptnum_encode_sign_pad_negative():
  {==}

def Laws.bsv_plan_scriptnum_minimal_rejects_redundant_zero():
  {==}

def Laws.bsv_plan_scriptnum_minimal_accepts_sign_pad():
  {==}

def Laws.bsv_plan_scriptnum_bool_cast_negative_zero_falsy():
  {==}

def Laws.bsv_plan_scriptnum_bool_cast_terminal_80_falsy():
  {==}

def Laws.bsv_plan_scriptnum_bool_cast_first_nonzero_truthy():
  {==}

def Laws.bsv_plan_scriptnum_add_carry_out():
  {==}

def Laws.bsv_plan_scriptnum_sub_cross_borrow():
  {==}

def Laws.bsv_plan_scriptnum_add_cancel_to_zero():
  {==}

def Laws.bsv_plan_scriptnum_decode_too_big():
  {==}

def Laws.bsv_plan_scriptnum_decode_nonminimal():
  {==}

def Laws.bsv_plan_scriptnum_compare_negative_zero_eq_zero():
  {==}

def Laws.bsv_plan_scriptnum_compare_negative_neg_order():
  {==}
def Laws.bsv_plan_ef_wire_serialize_marker():
  {==}

def Laws.bsv_plan_ef_wire_project_minimal():
  {==}

def Laws.bsv_plan_ef_wire_fixture_shape():
  {==}

def Laws.bsv_plan_ef_wire_bad_marker():
  {==}

def Laws.bsv_plan_ef_wire_trailing_rejected():
  {==}

def Laws.bsv_plan_ef_wire_truncated_rejected():
  {==}
def Laws.bsv_plan_tx_values_good_spend():
  {==}

def Laws.bsv_plan_tx_values_overspend_rejected():
  {==}

def Laws.bsv_plan_tx_values_missing_parent_rejected():
  {==}

def Laws.bsv_plan_tx_values_out_of_range_vout():
  {==}

def Laws.bsv_plan_tx_values_duplicate_outpoint():
  {==}

def Laws.bsv_plan_tx_values_sum_overflow():
  {==}

def Laws.bsv_plan_tx_values_policy_limit():
  {==}

def Laws.bsv_plan_tx_values_coinbase_mode_accepted():
  {==}

def Laws.bsv_plan_tx_values_coinbase_in_standard_rejected():
  {==}

def Laws.bsv_plan_tx_values_bad_coinbase_shape():
  {==}
def Laws.bsv_plan_beef_v1_minimal_roundtrip():
  {==}

def Laws.bsv_plan_beef_v1_minimal_presence1():
  {==}

def Laws.bsv_plan_beef_v1_unknown_version_rejected():
  {==}

def Laws.bsv_plan_beef_v1_invalid_presence_flag():
  {==}

def Laws.bsv_plan_tsc_wire_duplicate_marker_root():
  {==}

def Laws.bsv_plan_tsc_wire_flags_tree_rejected():
  {==}

def Laws.bsv_plan_tsc_wire_flags_composite_rejected():
  {==}

def Laws.bsv_plan_tsc_wire_node_type2_rejected():
  {==}

def Laws.bsv_plan_tsc_wire_truncated_sibling_rejected():
  {==}

def Laws.bsv_plan_tsc_wire_truncated_target_rejected():
  {==}

def Laws.bsv_plan_tsc_wire_trailing_rejected():
  {==}

def Laws.bsv_plan_tsc_wire_empty_path_unsupported():
  {==}

def Laws.bsv_plan_tsc_wire_node_count_cap():
  {==}
def Laws.bsv_plan_stump_wire_wrong_length_trailer_16():
  {==}

def Laws.bsv_plan_stump_wire_wrong_length_trailer_31():
  {==}

def Laws.bsv_plan_stump_wire_wrong_length_trailer_33():
  {==}

def Laws.bsv_plan_stump_wire_height_zero():
  {==}

def Laws.bsv_plan_stump_wire_height_65():
  {==}

def Laws.bsv_plan_stump_wire_composed_root():
  {==}

def Laws.bsv_plan_stump_wire_subtree_offset_boundary():
  {==}

def Laws.bsv_plan_stump_wire_block_index_out_of_range():
  {==}

# ==========================================================================
# BRC-74 BUMP combine/trim/extract operations proof stubs

# (bsv-plan-bump-merge)

def Laws.bsv_plan_bump_merge_self_after_validation(height, depth, levels, root, same_height, checked, same_root, same_merged_root, merged, cloned):
  BumpOpsProofs.combine_self_after_validation(height, depth, levels, root, same_height, checked, same_root, same_merged_root, merged, cloned)



def Laws.bsv_plan_bump_merge_combine_height_mismatch():
  {==}

def Laws.bsv_plan_bump_merge_combine_tree_height_mismatch():
  {==}

def Laws.bsv_plan_bump_merge_combine_root_mismatch():
  {==}

def Laws.bsv_plan_bump_merge_combine_conflicting_hash():
  {==}

def Laws.bsv_plan_bump_merge_combine_conflicting_flag():
  {==}

def Laws.bsv_plan_bump_merge_combine_marked_leaf_preserved():
  {==}


def Laws.bsv_plan_bump_merge_trim_singleton_idempotent():
  {==}


def Laws.bsv_plan_bump_merge_extract_missing_after_validation(height, depth, level0, rest, targets, root, cloned, checked, missing):
  BumpOpsProofs.extract_rejects_missing_after_validation(height, depth, level0, rest, targets, root, cloned, checked, missing)
def Laws.bsv_plan_beef_v2_minimal_roundtrip():
  {==}

def Laws.bsv_plan_beef_v2_minimal_bump_index():
  {==}

def Laws.bsv_plan_beef_v2_txid_only_roundtrip():
  {==}

def Laws.bsv_plan_beef_v2_unknown_version_rejected():
  {==}

def Laws.bsv_plan_beef_v2_invalid_format_flag():
  {==}

def Laws.bsv_plan_beef_v2_txid_only_truncated():
  {==}

def Laws.bsv_plan_beef_v2_trailing_rejected():
  {==}

def Laws.bsv_plan_beef_v2_known_txid_accepted():
  {==}

def Laws.bsv_plan_beef_v2_unknown_txid_rejected():
  {==}

def Laws.bsv_plan_beef_v2_wrong_known_txid_rejected():
  {==}

def Laws.bsv_plan_beef_v2_known_txid_preserved():
  {==}

def Laws.bsv_plan_beef_v2_check_indices_preserves_txid_only():
  {==}

def Laws.bsv_plan_spv_accepted():
  {==}

def Laws.bsv_plan_spv_untrusted_anchor():
  {==}

def Laws.bsv_plan_spv_wrong_root():
  {==}

def Laws.bsv_plan_spv_broken_link():
  {==}

def Laws.bsv_plan_spv_anchor_mismatch():
  {==}

def Laws.bsv_plan_spv_anchor_wrong_height():
  {==}

def Laws.bsv_plan_spv_unknown_height():
  {==}

def Laws.bsv_plan_spv_bump_unmarked():
  {==}

def Laws.bsv_plan_spv_header_roundtrip():
  {==}

def Laws.bsv_plan_spv_header_truncated():
  {==}

def Laws.bsv_plan_spv_header_trailing():
  {==}

def Laws.bsv_plan_beef_graph_agreement_missing():
  {==}

def Laws.bsv_plan_beef_graph_duplicate_rejected():
  BeefDuplicateProofs.duplicate_genesis()

def Laws.bsv_plan_beef_graph_out_of_range_vout():
  {==}

def Laws.bsv_plan_beef_graph_missing_dependency():
  {==}

def Laws.bsv_plan_beef_graph_forward_reference():
  {==}

def Laws.bsv_plan_beef_atomic_missing_subject():
  {==}

# PROOF (wave 6, bsv-av1e.34): checked V2/Atomic serializer rejections are
# closed reductions over the fixture inputs.
def Laws.w6f_beef_ser_txidonly_31_truncated():
  {==}

def Laws.w6f_beef_ser_txidonly_33_trailing():
  {==}

def Laws.w6f_beef_ser_bad_bump_index():
  {==}

def Laws.w6f_beef_ser_v1_minimal_ok():
  {==}

def Laws.w6f_beef_ser_v1_bad_bump_index():
  {==}

def Laws.bsv_w6e_bump_encode_rejects_bad_flag3(off, h):
  {==}

def Laws.bsv_w6e_bump_encode_rejects_flag1_with_hash(off, x, rest):
  {==}

def Laws.bsv_w6e_bump_encode_rejects_bad_height_zero(bh):
  {==}

def Laws.bsv_w6e_bump_encode_rejects_bad_height_65(bh):
  {==}

def Laws.bsv_w6e_bump_encode_rejects_empty_level0(bh):
  {==}

def Laws.bsv_w6e_bump_merge_levels_nil():
  {==}

def Laws.bsv_w6e_bump_encode_fails_with_shape_error(b, e, shape):
  Equal.cong(Maybe<BumpWire.BumpError>, Result<&2, &2, BumpWire.BumpError, +List<U32>>, m => BumpWire.encode_bump.go(m, b), BumpWire.encode_shape(b), Some{e}, shape)

def Laws.bsv_w6e_bump_tojson_fails_with_shape_error(b, e, shape):
  Equal.cong(Maybe<BumpWire.BumpError>, Result<&2, &2, BumpWire.BumpError, String>, m => BumpWire.bump_to_json.go2(m, b), BumpWire.encode_shape(b), Some{e}, shape)

def Laws.bsv_w6e_tree_pair_hashes_singleton_dup(x):
  {==}

def Laws.bsv_w6e_tree_pair_hashes_three(a, b, c):
  {==}

def Laws.bsv_w6e_tree_root_seq_three(a, b, c):
  {==}

def Laws.bsv_w6e_tree_pair_trees_singleton_dup(x):
  {==}

def Laws.w6f_beef_atomic_ser_subject_short():
  {==}

def Laws.w6f_beef_atomic_ser_subject_long():
  {==}

def Laws.w6f_beef_atomic_parse_trailing():
  {==}

def Laws.w6f_beef_ser_records_terminal_done(bs):
  {==}

def Laws.w6f_beef_ser_records_terminal_fail(e):
  {==}

# ==============================================================================
# BRC-43: exact protocol/counterparty validation (bsv-plan-brc43-real)
# ==============================================================================

def Laws.bsv_plan_brc43_level_zero():
  {==}

def Laws.bsv_plan_brc43_level_one():
  {==}

def Laws.bsv_plan_brc43_level_two():
  {==}

def Laws.bsv_plan_brc43_level_three_rejected():
  {==}

def Laws.bsv_plan_brc43_level_slash_rejected():
  {==}

def Laws.bsv_plan_brc43_level_nul_rejected():
  {==}

def Laws.bsv_plan_brc43_level_multichar_rejected():
  {==}

def Laws.bsv_plan_brc43_level_non_ascii_rejected():
  {==}

def Laws.bsv_plan_brc43_level_empty_rejected():
  {==}

def Laws.bsv_plan_brc43_name_normalized():
  {==}

def Laws.bsv_plan_brc43_name_trimmed():
  {==}

def Laws.bsv_plan_brc43_name_too_short():
  {==}

def Laws.bsv_plan_brc43_name_bad_char():
  {==}

def Laws.bsv_plan_brc43_name_double_space():
  {==}

def Laws.bsv_plan_brc43_name_trailing_protocol():
  {==}

def Laws.bsv_plan_brc43_name_reserved_p():
  {==}

def Laws.bsv_plan_brc43_name_reserved_admin():
  {==}

def Laws.bsv_plan_brc43_name_specific_linkage_revelation():
  {==}

def Laws.bsv_plan_brc43_key_id_one():
  {==}

def Laws.bsv_plan_brc43_key_id_non_ascii():
  {==}

def Laws.bsv_plan_brc43_key_id_hyphenated():
  {==}

def Laws.bsv_plan_brc43_key_id_empty():
  {==}

def Laws.bsv_plan_brc43_key_id_surrogate():
  {==}

def Laws.bsv_plan_brc43_counterparty_too_short():
  {==}

def Laws.bsv_plan_brc43_invoice_bytes():
  {==}

def Laws.bsv_plan_brc43_brc29_namespace():
  {==}

def Laws.bsv_plan_brc43_brc29_namespace_other():
  {==}


# ==============================================================================
# BRC-16 P2PKH / BRC-29 payment (bsv-plan-p2pkh)
# ==============================================================================

def Laws.bsv_plan_p2pkh_lock_bytes():
  {==}

def Laws.bsv_plan_p2pkh_lock_recognize():
  {==}

def Laws.bsv_plan_p2pkh_lock_recognize_bad_op():
  {==}

def Laws.bsv_plan_p2pkh_lock_recognize_short_push():
  {==}

def Laws.bsv_plan_p2pkh_lock_recognize_pushdata1():
  {==}

def Laws.bsv_plan_p2pkh_lock_recognize_empty():
  {==}

def Laws.bsv_plan_p2pkh_lock_recognize_trailing():
  {==}

def Laws.bsv_plan_p2pkh_push_data_one():
  {==}

def Laws.bsv_plan_p2pkh_push_data_five():
  {==}

def Laws.bsv_plan_p2pkh_brc29_invoice():
  {==}

def Laws.bsv_plan_p2pkh_hash160_zero():
  {==}


# ==============================================================================
# BRC-17/18/19/47/48 reference templates (bsv-plan-script-templates)
# ==============================================================================

def Laws.bsv_plan_script_templates_false_return_bytes():
  {==}

def Laws.bsv_plan_script_templates_true_return_bytes():
  {==}

def Laws.bsv_plan_script_templates_min_push_zero():
  {==}

def Laws.bsv_plan_script_templates_min_push_one():
  {==}

def Laws.bsv_plan_script_templates_min_push_sixteen():
  {==}

def Laws.bsv_plan_script_templates_min_push_seventeen():
  {==}

def Laws.bsv_plan_script_templates_min_push_one_negate():
  {==}

def Laws.bsv_plan_script_templates_min_push_three():
  {==}

def Laws.bsv_plan_script_templates_multisig_lock_bytes():
  {==}

def Laws.bsv_plan_script_templates_pushdrop_3field_bytes():
  {==}

def Laws.bsv_plan_script_templates_rpuzzle_raw_lock():
  {==}

def Laws.bsv_plan_script_templates_rpuzzle_hash160_lock():
  {==}

def Laws.bsv_plan_script_templates_false_recognize():
  {==}

def Laws.bsv_plan_script_templates_false_not_true():
  {==}

def Laws.bsv_plan_script_templates_true_recognize():
  {==}

def Laws.bsv_plan_script_templates_true_not_false():
  {==}


# ==============================================================================
# SEC 1 SEC decoding/validation (bsv-plan-publickey-codec)
# ==============================================================================

def Laws.bsv_plan_publickey_uncompressed_g_decode():
  {==}

def Laws.bsv_plan_publickey_uncompressed_2g_decode():
  {==}




def Laws.bsv_plan_publickey_curve_g_on_curve():
  {==}

def Laws.bsv_plan_publickey_prefix_5_rejected():
  {==}

def Laws.bsv_plan_publickey_prefix_0_rejected():
  {==}

def Laws.bsv_plan_publickey_prefix_6_hybrid_rejected():
  {==}

def Laws.bsv_plan_publickey_prefix_7_hybrid_rejected():
  {==}

def Laws.bsv_plan_publickey_coord_p_x_rejected():
  {==}

def Laws.bsv_plan_publickey_uncomp_coord_p_x_rejected():
  {==}

def Laws.bsv_plan_publickey_uncomp_coord_p_y_rejected():
  {==}

def Laws.bsv_plan_publickey_off_curve_rejected():
  {==}

def Laws.bsv_plan_publickey_short_coordinate_rejected():
  {==}

def Laws.bsv_plan_publickey_encode_compressed_g():
  {==}

def Laws.bsv_plan_publickey_encode_uncompressed_g():
  {==}


# ==============================================================================
# bsv-plan-script-stack
# ==============================================================================

def Laws.bsv_plan_stack_ops_rot_canonical(stack, item1, item2, item3):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_rot_underflow():
  {==}

def Laws.bsv_plan_stack_ops_dup_step(stack, item1):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_drop_step(stack, item1):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_over_step(stack, item1, item2):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_swap_step(stack, item1, item2):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_nip_step(stack, item1, item2):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_tuck_step(stack, item1, item2):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_two_dup_step(stack, item1, item2):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_three_dup_step(stack, item1, item2, item3):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_two_drop_step(stack, item1, item2):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_two_over_step(stack, item1, item2, item3, item4):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_two_rot_step(stack, item1, item2, item3, item4, item5, item6):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_two_swap_step(stack, item1, item2, item3, item4):
  match stack:
    case Stack.ScriptStack{items}:
      {==}

def Laws.bsv_plan_stack_ops_two_rot_underflow():
  {==}

def Laws.bsv_plan_stack_ops_pick_zero_step():
  {==}

def Laws.bsv_plan_stack_ops_pick_index_one_step():
  {==}

def Laws.bsv_plan_stack_ops_pick_bad_index():
  {==}

def Laws.bsv_plan_stack_ops_pick_negative_index():
  {==}

def Laws.bsv_plan_stack_ops_pick_underflow():
  {==}

def Laws.bsv_plan_stack_ops_roll_zero_step():
  {==}

def Laws.bsv_plan_stack_ops_roll_index_one_step():
  {==}

def Laws.bsv_plan_stack_ops_roll_bad_index():
  {==}

def Laws.bsv_plan_stack_ops_altstack_roundtrip(stack, alt, item):
  match stack:
    case Stack.ScriptStack{items}:
      match alt:
        case Stack.ScriptStack{a}:
          {==}

def Laws.bsv_plan_stack_ops_altstack_from_roundtrip(stack, alt, item):
  match stack:
    case Stack.ScriptStack{items}:
      match alt:
        case Stack.ScriptStack{a}:
          {==}

def Laws.bsv_plan_stack_ops_altstack_empty_toalt():
  {==}

def Laws.bsv_plan_stack_ops_altstack_empty_fromalt():
  {==}

def Laws.bsv_plan_script_flow_final_truth_empty():
  {==}

def Laws.bsv_plan_script_flow_final_truth_zero():
  {==}

def Laws.bsv_plan_script_flow_final_truth_one():
  {==}

def Laws.bsv_plan_script_flow_final_truth_negative_zero():
  {==}

def Laws.bsv_plan_script_flow_final_truth_negative_one():
  {==}

def Laws.bsv_plan_script_flow_if_true_executes():
  {==}

def Laws.bsv_plan_script_flow_if_false_skips():
  {==}

def Laws.bsv_plan_script_flow_else_arm_skipped_when_true():
  {==}

def Laws.bsv_plan_script_flow_nested_both_true():
  {==}

def Laws.bsv_plan_script_flow_nested_outer_false_inner_flip_still_skips():
  {==}

def Laws.bsv_plan_script_flow_notif_executes_on_false():
  {==}

def Laws.bsv_plan_script_flow_notif_skips_on_true():
  {==}

def Laws.bsv_plan_script_flow_duplicate_else_rejected():
  {==}

def Laws.bsv_plan_script_flow_else_without_if():
  {==}

def Laws.bsv_plan_script_flow_endif_without_if():
  {==}

def Laws.bsv_plan_script_flow_unterminated_if():
  {==}

def Laws.bsv_plan_script_flow_unterminated_else():
  {==}

def Laws.bsv_plan_script_flow_verify_underflow():
  {==}

def Laws.bsv_plan_script_flow_verify_zero_is_falsy():
  {==}

def Laws.bsv_plan_script_flow_verify_negative_zero_is_falsy():
  {==}

def Laws.bsv_plan_script_flow_verify_one_ok_pops():
  {==}

def Laws.bsv_plan_script_flow_return_halts_script():
  {==}

def Laws.bsv_plan_script_flow_return_stops_at_scope_end():
  {==}

def Laws.bsv_plan_script_flow_return_in_skipped_branch_ignored():
  {==}

def Laws.bsv_plan_script_flow_code_separator_executes():
  {==}

def Laws.bsv_plan_script_flow_code_separator_skipped():
  {==}

def Laws.bsv_plan_script_flow_two_contexts_track_separators():
  {==}

def Laws.bsv_plan_script_flow_context_clears_alt_stack():
  {==}

def Laws.bsv_plan_script_flow_context_carries_main_stack():
  {==}

def Laws.bsv_plan_script_flow_lock_unterminated():
  {==}

def Laws.bsv_plan_script_flow_lock_false_top_invalid():
  {==}

def Laws.bsv_plan_script_flow_unsupported_opcode_executing():
  {==}

def Laws.bsv_plan_script_flow_unsupported_opcode_skipped():
  {==}

def Laws.bsv_plan_script_flow_reserved_opcode_executing():
  {==}

def Laws.bsv_plan_script_flow_work_limit():
  {==}

def Laws.bsv_plan_script_flow_work_limit_exact_fit():
  {==}
def Laws.bsv_plan_script_bytes_cat_concat():
  {==}

def Laws.bsv_plan_script_bytes_cat_cap_boundary_ok():
  {==}

def Laws.bsv_plan_script_bytes_cat_cap_exceeded():
  {==}

def Laws.bsv_plan_script_bytes_cat_empty_lhs():
  {==}

def Laws.bsv_plan_script_bytes_cat_both_empty():
  {==}

def Laws.bsv_plan_script_bytes_split_at_zero():
  {==}

def Laws.bsv_plan_script_bytes_split_at_len():
  {==}

def Laws.bsv_plan_script_bytes_split_mid():
  {==}

def Laws.bsv_plan_script_bytes_split_out_of_range():
  {==}

def Laws.bsv_plan_script_bytes_split_negative():
  {==}

def Laws.bsv_plan_script_bytes_split_int32max_exceeded():
  {==}

def Laws.bsv_plan_script_bytes_size_empty():
  {==}

def Laws.bsv_plan_script_bytes_size_five():
  {==}

def Laws.bsv_plan_script_bytes_size_seventyfive():
  {==}

def Laws.bsv_plan_script_bytes_equal_same():
  {==}

def Laws.bsv_plan_script_bytes_equal_diff_last():
  {==}

def Laws.bsv_plan_script_bytes_equal_len_mismatch():
  {==}

def Laws.bsv_plan_script_bytes_equal_empty():
  {==}

def Laws.bsv_plan_script_bytes_and_widths():
  {==}

def Laws.bsv_plan_script_bytes_or_widths():
  {==}

def Laws.bsv_plan_script_bytes_xor_widths():
  {==}

def Laws.bsv_plan_script_bytes_and_unequal_sizes():
  {==}

def Laws.bsv_plan_script_bytes_or_unequal_sizes():
  {==}

def Laws.bsv_plan_script_bytes_xor_unequal_sizes():
  {==}

def Laws.bsv_plan_script_bytes_invert():
  {==}

def Laws.bsv_plan_script_bytes_lshift_one():
  {==}

def Laws.bsv_plan_script_bytes_lshift_byte_carry():
  {==}

def Laws.bsv_plan_script_bytes_lshift_beyond_width():
  {==}

def Laws.bsv_plan_script_bytes_lshift_zero_amount():
  {==}

def Laws.bsv_plan_script_bytes_lshift_negative_amount():
  {==}

def Laws.bsv_plan_script_bytes_rshift_one():
  {==}

def Laws.bsv_plan_script_bytes_rshift_from_high_byte():
  {==}

def Laws.bsv_plan_script_bytes_rshift_beyond_width():
  {==}

def Laws.bsv_plan_script_bytes_rshift_negative_amount():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_pad_zero():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_pad_one():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_negative_msb():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_exact_fit():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_value_too_big():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_size_negative():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_size_too_big():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_negative_zero():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_zero_value_zero_size():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_neg_255():
  {==}

def Laws.bsv_plan_script_bytes_num2bin_exact_fit_negative():
  {==}

def Laws.bsv_plan_script_bytes_bin2num_identity():
  {==}

def Laws.bsv_plan_script_bytes_bin2num_trailing_zero_strip():
  {==}

def Laws.bsv_plan_script_bytes_bin2num_negative_zero_collapses():
  {==}

def Laws.bsv_plan_script_bytes_bin2num_sign_fold():
  {==}
def Laws.bsv_plan_sighash_forkid_anyonecanpay_flag_set():
  {==}


def Laws.bsv_plan_sighash_forkid_anyonecanpay_flag_clear():
  {==}


def Laws.bsv_plan_sighash_forkid_single_detection():
  {==}


def Laws.bsv_plan_sighash_forkid_none_detection():
  {==}


def Laws.bsv_plan_sighash_forkid_base_scope_masks_forkid():
  {==}


def Laws.bsv_plan_sighash_forkid_u32_le_bytes():
  {==}


def Laws.bsv_plan_sighash_forkid_u64_le_bytes():
  {==}


def Laws.bsv_plan_sighash_forkid_anyonecanpay_zero_hash_shortcut():
  {==}


def Laws.bsv_plan_sighash_forkid_sequence_single_zero_shortcut():
  {==}


def Laws.bsv_plan_sighash_forkid_outputs_single_out_of_range_zero():
  {==}


def Laws.bsv_plan_sighash_forkid_nth_input_out_of_range_empty():
  {==}


def Laws.bsv_plan_sighash_forkid_nth_input_out_of_range():
  {==}


def Laws.bsv_plan_sighash_forkid_nth_output_out_of_range_none():
  {==}


def Laws.bsv_plan_sighash_forkid_flag_all_constant():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_p2wsh_full_subscript():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_p2wsh_after_separator():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_single_acp_input0():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_single_acp_input1():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_v1_plain_all():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_v1_forkid():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_p2w_all_acp():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_p2w_none_acp():
  {==}


def Laws.bsv_plan_sighash_forkid_digest_out_of_range_input_fault():
  {==}


def Laws.bsv_plan_sighash_forkid_flag_forkid_constant():
  {==}


def Laws.bsv_plan_sighash_forkid_flag_anyonecanpay_constant():
  {==}

def Laws.bsv_plan_script_arithmetic_1add_empty():
  {==}

def Laws.bsv_plan_script_arithmetic_1add_negative_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_1add_32767():
  {==}

def Laws.bsv_plan_script_arithmetic_1add_i32max():
  {==}

def Laws.bsv_plan_script_arithmetic_1add_neg_32768():
  {==}

def Laws.bsv_plan_script_arithmetic_1sub_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_1sub_one():
  {==}

def Laws.bsv_plan_script_arithmetic_1sub_32768():
  {==}

def Laws.bsv_plan_script_arithmetic_2mul_one():
  {==}

def Laws.bsv_plan_script_arithmetic_2mul_32767():
  {==}

def Laws.bsv_plan_script_arithmetic_2mul_neg_one():
  {==}

def Laws.bsv_plan_script_arithmetic_2div_five():
  {==}

def Laws.bsv_plan_script_arithmetic_2div_neg_five_truncates_toward_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_2div_one_truncates_to_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_2div_neg_one_truncates_to_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_2div_wide_truncates_toward_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_negate_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_negate_one():
  {==}

def Laws.bsv_plan_script_arithmetic_negate_negative_one():
  {==}

def Laws.bsv_plan_script_arithmetic_negate_negative_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_negate_i32min_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_abs_negative_four():
  {==}

def Laws.bsv_plan_script_arithmetic_abs_negative_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_abs_positive_unchanged():
  {==}

def Laws.bsv_plan_script_arithmetic_not_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_not_negative_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_not_nonzero():
  {==}

def Laws.bsv_plan_script_arithmetic_0notequal_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_0notequal_negative_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_0notequal_nonzero():
  {==}

def Laws.bsv_plan_script_arithmetic_add_3_4():
  {==}

def Laws.bsv_plan_script_arithmetic_add_5_neg3():
  {==}

def Laws.bsv_plan_script_arithmetic_add_neg5_3():
  {==}

def Laws.bsv_plan_script_arithmetic_add_i32max_1():
  {==}

def Laws.bsv_plan_script_arithmetic_add_i32max_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_add_negative_ones():
  {==}

def Laws.bsv_plan_script_arithmetic_add_signed_zero_identity():
  {==}

def Laws.bsv_plan_script_arithmetic_add_5_neg5_cancels():
  {==}

def Laws.bsv_plan_script_arithmetic_sub_3_8_operand_order():
  {==}

def Laws.bsv_plan_script_arithmetic_sub_32768_1_cross_limb():
  {==}

def Laws.bsv_plan_script_arithmetic_sub_5_5_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_sub_neg5_neg5_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_sub_3_neg4():
  {==}

def Laws.bsv_plan_script_arithmetic_sub_matches_add_flipped_sign():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_3_4():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_neg3_4():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_neg3_neg4():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_pos_255():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_8388607_2_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_i32max_3_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_u64max_2_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_u64max_squared_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_by_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_neg_by_negative_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_mul_matches_2mul():
  {==}

def Laws.bsv_plan_script_arithmetic_div_7_3():
  {==}

def Laws.bsv_plan_script_arithmetic_div_neg7_3_truncates_toward_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_div_7_neg3():
  {==}

def Laws.bsv_plan_script_arithmetic_div_neg7_neg3():
  {==}

def Laws.bsv_plan_script_arithmetic_div_wide_fffffe_3():
  {==}

def Laws.bsv_plan_script_arithmetic_div_i32max_10_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_div_u64max_by_2pow32_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_div_zero_dividend():
  {==}

def Laws.bsv_plan_script_arithmetic_div_negative_zero_dividend():
  {==}

def Laws.bsv_plan_script_arithmetic_div_by_zero_fails():
  {==}

def Laws.bsv_plan_script_arithmetic_div_by_negative_zero_fails():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_7_3():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_neg7_3_dividend_sign():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_7_neg3():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_neg7_neg3():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_6_3_exact():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_wide_fffffe_10():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_i32max_10():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_neg_i32min_97():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_u64max_2pow32_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_by_zero_fails():
  {==}

def Laws.bsv_plan_script_arithmetic_mod_by_negative_zero_fails():
  {==}

def Laws.bsv_plan_script_arithmetic_numequal_zero_negative_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_numequal_same_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_numequal_diff():
  {==}

def Laws.bsv_plan_script_arithmetic_numequalverify_same():
  {==}

def Laws.bsv_plan_script_arithmetic_numnotequal_diff():
  {==}

def Laws.bsv_plan_script_arithmetic_numnotequal_zeros():
  {==}

def Laws.bsv_plan_script_arithmetic_lessthan_neg2_neg1():
  {==}

def Laws.bsv_plan_script_arithmetic_lessthan_neg1_pos5():
  {==}

def Laws.bsv_plan_script_arithmetic_greaterthan_pos_neg():
  {==}

def Laws.bsv_plan_script_arithmetic_greaterthan_wide_32768_32767():
  {==}

def Laws.bsv_plan_script_arithmetic_lessthanorequal_eq():
  {==}

def Laws.bsv_plan_script_arithmetic_lessthanorequal_neg():
  {==}

def Laws.bsv_plan_script_arithmetic_greaterorequal_eq_neg():
  {==}

def Laws.bsv_plan_script_arithmetic_greaterorequal_false():
  {==}

def Laws.bsv_plan_script_arithmetic_min_3_5():
  {==}

def Laws.bsv_plan_script_arithmetic_min_negs():
  {==}

def Laws.bsv_plan_script_arithmetic_min_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_min_equal_values_canonical_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_max_3_5():
  {==}

def Laws.bsv_plan_script_arithmetic_max_negs():
  {==}

def Laws.bsv_plan_script_arithmetic_max_wide():
  {==}

def Laws.bsv_plan_script_arithmetic_within_true():
  {==}

def Laws.bsv_plan_script_arithmetic_within_at_min():
  {==}

def Laws.bsv_plan_script_arithmetic_within_at_max_false():
  {==}

def Laws.bsv_plan_script_arithmetic_within_below_false():
  {==}

def Laws.bsv_plan_script_arithmetic_within_neg():
  {==}

def Laws.bsv_plan_script_arithmetic_within_neg_range():
  {==}

def Laws.bsv_plan_script_arithmetic_within_at_min_neg():
  {==}

def Laws.bsv_plan_script_arithmetic_within_below_neg_false():
  {==}

def Laws.bsv_plan_script_arithmetic_booland_both_nonzero():
  {==}

def Laws.bsv_plan_script_arithmetic_booland_one_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_booland_negative_zero_operand():
  {==}

def Laws.bsv_plan_script_arithmetic_boolor_both_zero():
  {==}

def Laws.bsv_plan_script_arithmetic_boolor_one_nonzero():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_forkid_enabled():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_forkid_disabled():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_forkid_enabled_no_forkid_bit():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_chronicle_restores_otda():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_chronicle_ignored_forkid():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_chronicle_bit_ignored_no_forkid():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_base_4_unsupported():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_base_0_unsupported():
  {==}

def Laws.bsv_plan_sighash_legacy_select_profile_base_9_chronicle_unsupported():
  {==}

def Laws.bsv_plan_sighash_legacy_subscript_codesep_removed():
  {==}

def Laws.bsv_plan_sighash_legacy_subscript_codesep_simple():
  {==}

def Laws.bsv_plan_sighash_legacy_subscript_separator_inside_push_kept():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_v1_all_input1():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_v1_none_input1():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_v1_single_input1():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_v1_single_input0():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_v1_anyonecanpay_all_input1():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_v1_anyonecanpay_single_input1():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_v1_anyonecanpay_none_input1():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_v1_chronicle_all_input1():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p2w_all_input0():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p2w_none_input0():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p2w_single_input0():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p2w_anyonecanpay_all_input0():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p2w_anyonecanpay_single_input0():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p3_codeseparator_removed():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p3_single_input0():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p3_single_out_of_range_is_one():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_p3_single_anyonecanpay_out_of_range_is_one():
  {==}

def Laws.bsv_plan_sighash_legacy_preimage_p3_single_out_of_range_fails_closed():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_empty_inputs_fails():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_malformed_subscript_fails():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_base_4_unsupported():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_base_0_unsupported():
  {==}

def Laws.bsv_plan_sighash_legacy_digest_base_31_unsupported():
  {==}

def Laws.bsv_limb_fe256_add_p_one_canonical():
  {==}

def Laws.bsv_limb_fe256_add_pm1_pm1_canonical():
  {==}

def Laws.bsv_limb_fe256_add_p_p_canonical():
  {==}

def Laws.bsv_limb_fe256_sub_zero_one_canonical():
  {==}

def Laws.bsv_limb_fe256_mul_gx_gx_canonical():
  {==}

def Laws.bsv_limb_fe256_mul_gx_gyr_canonical():
  {==}

def Laws.bsv_limb_fe256_mul_gx_x2g_vector():
  {==}

def Laws.bsv_limb_fe256_mul_x2g_x2g_vector():
  {==}

def Laws.bsv_limb_fe256_mul_gy_gy_vector():
  {==}

def Laws.bsv_limb_fe256_mul_gx_squared_gx_vector():
  {==}

def Laws.bsv_crypto_cios_xor_assoc(a, b, c):
  match a b c:
    case False{} False{} False{}:
      {==}
    case False{} False{} True{}:
      {==}
    case False{} True{} False{}:
      {==}
    case False{} True{} True{}:
      {==}
    case True{} False{} False{}:
      {==}
    case True{} False{} True{}:
      {==}
    case True{} True{} False{}:
      {==}
    case True{} True{} True{}:
      {==}

def Laws.bsv_crypto_cios_full_add_comm_three(a, b, c):
  match a b c:
    case False{} False{} False{}:
      {==}
    case False{} False{} True{}:
      {==}
    case False{} True{} False{}:
      {==}
    case False{} True{} True{}:
      {==}
    case True{} False{} False{}:
      {==}
    case True{} False{} True{}:
      {==}
    case True{} True{} False{}:
      {==}
    case True{} True{} True{}:
      {==}

def Laws.bsv_crypto_cios_adc_add(n, a, b):
  {==}

def Laws.bsv_plan_ecdsa_verify_digest_31_bytes():
  {==}

def Laws.bsv_plan_ecdsa_verify_pub_bad_prefix():
  {==}

def Laws.bsv_plan_ecdsa_verify_pub_off_curve():
  {==}

def Laws.bsv_plan_ecdsa_sign_zero_private_key():
  {==}

def Laws.bsv_plan_ecdsa_sign_private_key_ge_n():
  {==}

def Laws.bsv_plan_ecdsa_sign_digest_31_bytes():
  {==}

def Laws.bsv_plan_ecdsa_sign_digest_byte_ge_256():
  {==}

def Laws.bsv_plan_ecdsa_sign_go_zero_limit_resource_limit():
  {==}

def Laws.bsv_plan_ecdsa_sign_low_s_norm_flips_n_minus_1():
  {==}

def Laws.bsv_plan_ecdsa_sign_low_s_norm_unforced_keeps():
  {==}

def Laws.bsv_plan_ecdsa_sign_low_s_norm_half_n_kept():
  {==}

def Laws.bsv_plan_ecdsa_sign_low_s_norm_half_n_plus_1():
  {==}



def Laws.bsv_plan_script_checksig_empty_stack():
  {==}

def Laws.bsv_plan_script_checksig_pubkey_only():
  {==}

def Laws.bsv_plan_script_checksig_der_too_short():
  {==}

def Laws.bsv_plan_script_checksig_bad_pubkey_prefix():
  {==}

def Laws.bsv_plan_script_checksig_defined_base_rejected():
  {==}

def Laws.bsv_plan_script_checksig_chronicle_bit_rejected():
  {==}

def Laws.bsv_plan_script_checksig_low_s_required():
  {==}

def Laws.bsv_plan_script_checksigverify_verify_failure():
  {==}

def Laws.bsv_plan_script_checkmultisig_short_stack():
  {==}

def Laws.bsv_plan_script_checkmultisig_nonempty_dummy():
  {==}

def Laws.bsv_plan_script_checkmultisig_negative_nkeys():
  {==}

def Laws.bsv_plan_script_checkmultisig_m_exceeds_n():
  {==}

def Laws.bsv_plan_brc42_real_zero_private_key():
  {==}

def Laws.bsv_plan_brc42_real_private_key_ge_n():
  {==}

def Laws.bsv_plan_brc42_real_private_key_short():
  {==}

def Laws.bsv_plan_brc42_real_pub_bad_prefix():
  {==}

def Laws.bsv_plan_brc42_real_pub_off_curve():
  {==}

def Laws.bsv_plan_brc42_real_invoice_byte_ge_256():
  {==}


def Laws.bsv_plan_proof_beef_duplicate_outpoint_fixture():
  {==}

def Laws.bsv_plan_proof_beef_missing_source_empty_fixture():
  {==}

def Laws.bsv_plan_proof_beef_self_reference_rejected():
  {==}

def Laws.bsv_plan_proof_beef_agreement_accepts_any_vout():
  {==}

def Laws.bsv_plan_proof_beef_agreement_wrong_known_rejected():
  {==}


def Laws.bsv_plan_proof_merkle_single_leaf_fold():
  {==}

def Laws.bsv_plan_proof_merkle_fold_two_leaf_index0():
  {==}

def Laws.bsv_plan_proof_merkle_fold_two_leaf_index1():
  {==}

def Laws.bsv_plan_proof_merkle_fold_three_leaf_odd_tail():
  PathProofs.three_exact()

def Laws.bsv_plan_proof_merkle_tree_roots_match_sequential(txids):
  PathProofs.root_reduces(txids)

def Laws.bsv_plan_proof_merkle_original_path_folds(txids, index, in_range):
  PathProofs.fold_original_path(txids, index, in_range)

def Laws.bsv_plan_proof_merkle_original_path_out_of_range(txids, index, out_of_range):
  PathProofs.original_path_out_of_range(txids, index, out_of_range)

def Laws.bsv_plan_proof_merkle_fold_out_of_range_index():
  {==}

def Laws.bsv_plan_script_engine_terminal_kind_verified():
  {==}

def Laws.bsv_plan_script_engine_terminal_kind_invalid():
  {==}

def Laws.bsv_plan_script_engine_terminal_kind_unsupported():
  {==}

def Laws.bsv_plan_script_engine_terminal_kind_resource_limit():
  {==}

def Laws.bsv_plan_wallet_brc100_sendwith_txid_display_reversed(h):
  {==}

def Laws.bsv_plan_wallet_methods_group_actions():
  {==}

def Laws.bsv_plan_wallet_methods_group_outputs():
  {==}

def Laws.bsv_plan_wallet_methods_group_crypto():
  {==}

def Laws.bsv_plan_wallet_methods_group_certificates():
  {==}

def Laws.bsv_plan_wallet_methods_group_status():
  {==}

def Laws.bsv_plan_wallet_methods_call_code_create_action():
  {==}

def Laws.bsv_plan_wallet_methods_call_code_get_version():
  {==}

def Laws.bsv_plan_wallet_methods_method_count():
  {==}

def Laws.bsv_plan_wallet_methods_capability_validation_ready():
  {==}

def Laws.bsv_plan_wallet_methods_capability_unsupported():
  {==}

def Laws.bsv_plan_wallet_methods_response_error():
  {==}

def Laws.bsv_plan_wallet_methods_response_unsupported():
  {==}

def Laws.bsv_plan_brc43_derive_availability_available():
  {==}

def Laws.bsv_plan_brc43_derive_availability_unsupported():
  {==}

def Laws.bsv_plan_brc43_derive_operation_public():
  {==}

def Laws.bsv_plan_brc43_derive_operation_private():
  {==}

def Laws.bsv_plan_brc43_derive_result_kind_child_public():
  {==}

def Laws.bsv_plan_brc43_derive_result_kind_child_private():
  {==}

def Laws.bsv_plan_brc43_derive_result_kind_not_permitted():
  {==}

def Laws.bsv_plan_brc43_derive_counterparty_self():
  {==}

def Laws.bsv_plan_brc43_derive_counterparty_anyone():
  {==}

def Laws.bsv_plan_brc43_derive_counterparty_explicit():
  {==}

def Laws.bsv_plan_wallet_amounts_hi_limb_counts():
  {==}

def Laws.bsv_plan_wallet_amounts_overflow_rejected():
  {==}

def Laws.bsv_plan_wallet_amounts_duplicate_counts_once():
  {==}

def Laws.bsv_plan_wallet_amounts_conflicting_outpoint_rejected():
  {==}

def Laws.bsv_plan_wallet_amounts_empty_balance():
  {==}

def Laws.bsv_plan_wallet_amounts_normalize_edges():
  {==}

def Laws.bsv_plan_wallet_amounts_normalize_internal_runs_kept():
  {==}

def Laws.bsv_plan_wallet_amounts_normalize_mixed_case():
  {==}

def Laws.bsv_plan_wallet_amounts_valid_reserved_prefix():
  {==}

def Laws.bsv_plan_wallet_amounts_valid_simple():
  {==}

def Laws.bsv_plan_wallet_amounts_valid_all_whitespace():
  {==}

def Laws.bsv_plan_wallet_amounts_insert_absent_on_nonempty_wallet():
  {==}

def Laws.bsv_plan_wallet_amounts_insert_conservation():
  {==}

def Laws.bsv_plan_wallet_amounts_insert_invalid_name_noop():
  {==}

def Laws.bsv_plan_wallet_amounts_move_conserves_balance():
  {==}

def Laws.bsv_plan_wallet_amounts_move_missing_source():
  {==}

def Laws.bsv_plan_wallet_amounts_move_exact():
  {==}

def Laws.bsv_plan_wallet_amounts_remove_exact():
  {==}

def Laws.bsv_plan_wallet_amounts_from_legacy_reject_arm():
  {==}

def Laws.bsv_plan_wallet_amounts_from_legacy_accept_arm_max():
  {==}

def Laws.bsv_plan_wallet_amounts_tag_overflow():
  {==}

def Laws.bsv_plan_wallet_amounts_tag_conflict():
  {==}

def Laws.bsv_plan_wallet_amounts_tag_name_invalid():
  {==}

def Laws.bsv_plan_wallet_amounts_tag_basket_not_found():
  {==}

def Laws.bsv_plan_wallet_amounts_tag_move_source_missing():
  {==}

def Laws.bsv_plan_wallet_amounts_insert_a1_b2_total_3():
  {==}

def Laws.bsv_plan_wallet_amounts_normalize_a_three_spaces():
  {==}

def Laws.bsv_plan_proof_word_cmp_refl(n, w):
  match n:
    case 0n:
      match w:
        case WNil{}:
          {==}
    case 1n+p:
      match w:
        case WCon{False{}, t}:
          Equal.cong(Cmp, Cmp, c => Word.cmp.fin(False{}, False{}, c),
            Word.cmp(p, t, t), EQ{}, Laws.bsv_plan_proof_word_cmp_refl(p, t))
        case WCon{True{}, t}:
          Equal.cong(Cmp, Cmp, c => Word.cmp.fin(True{}, True{}, c),
            Word.cmp(p, t, t), EQ{}, Laws.bsv_plan_proof_word_cmp_refl(p, t))

def Laws.bsv_plan_proof_u32_cmp_refl(a):
  match a:
    case U32{w}:
      %Laws.bsv_plan_proof_word_cmp_refl(32n, w)
        : {U32.cmp(U32{w}, U32{w}) == _ : Cmp}
      {==}

def Laws.bsv_plan_proof_u32_is_eq_refl(a):
  match a:
    case U32{w}:
      Equal.cong(Cmp, Bool, c => Cmp.is_eq(c), U32.cmp(a, a), EQ{}, Laws.bsv_plan_proof_u32_cmp_refl(a))

def Laws.bsv_plan_proof_byte_list_eq_refl(bs):
  match bs:
    case Nil{}:
      {==}
    case +h <> +t:
      Equal.trans(Bool,
        Bool.and(U32.is_eq(h, h), WordProofs.bytes_eq(t, t)),
        Bool.and(True{}, WordProofs.bytes_eq(t, t)),
        Bool.and(True{}, True{}),
        Equal.cong(Bool, Bool, c1 => Bool.and(c1, WordProofs.bytes_eq(t, t)),
          U32.is_eq(h, h), True{}, Laws.bsv_plan_proof_u32_is_eq_refl(h)),
        Equal.cong(Bool, Bool, c2 => Bool.and(True{}, c2),
          WordProofs.bytes_eq(t, t), True{}, Laws.bsv_plan_proof_byte_list_eq_refl(t)))

# ==============================================================================
# Binary bit lemmas: Bool units and Word-mask identities (bsv-plan-u64-codec-proof)
# ==============================================================================

def Laws.bsv_plan_proof_bool_and_false(a):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_bool_and_true(a):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_bool_and_idemp(a):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_bool_or_false(a):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_bool_or_true(a):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_bool_or_idemp(a):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_bool_xor_false(a):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_bool_xor_true(a):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_word_and_zero(n, w):
  match n:
    case 0n:
      match w:
        case WNil{}:
          {==}
    case 1n+p:
      match w:
        case WCon{b, t}:
          +sym_e = Equal.sym(Bool, Bool.and(b, False{}), False{}, Laws.bsv_plan_proof_bool_and_false(b))
          %sym_e
            : {WCon{_, Word.and(p, t, Word.zero(p))} == WCon{False{}, Word.zero(p)} : Word(1n+p)}
          Equal.cong(Word(p), Word(1n+p), c => WCon{False{}, c},
            Word.and(p, t, Word.zero(p)), Word.zero(p), Laws.bsv_plan_proof_word_and_zero(p, t))

def Laws.bsv_plan_proof_word_or_zero(n, w):
  match n:
    case 0n:
      match w:
        case WNil{}:
          {==}
    case 1n+p:
      match w:
        case WCon{b, t}:
          +sym_e = Equal.sym(Bool, Bool.or(b, False{}), b, Laws.bsv_plan_proof_bool_or_false(b))
          %sym_e
            : {WCon{_, Word.or(p, t, Word.zero(p))} == WCon{b, t} : Word(1n+p)}
          Equal.cong(Word(p), Word(1n+p), c => WCon{b, c},
            Word.or(p, t, Word.zero(p)), t, Laws.bsv_plan_proof_word_or_zero(p, t))

def Laws.bsv_plan_proof_word_and_idemp(n, w):
  match n:
    case 0n:
      match w:
        case WNil{}:
          {==}
    case 1n+p:
      match w:
        case WCon{b, t}:
          +sym_e = Equal.sym(Bool, Bool.and(b, b), b, Laws.bsv_plan_proof_bool_and_idemp(b))
          %sym_e
            : {WCon{_, Word.and(p, t, t)} == WCon{b, t} : Word(1n+p)}
          Equal.cong(Word(p), Word(1n+p), c => WCon{b, c},
            Word.and(p, t, t), t, Laws.bsv_plan_proof_word_and_idemp(p, t))

def Laws.bsv_plan_proof_word_or_idemp(n, w):
  match n:
    case 0n:
      match w:
        case WNil{}:
          {==}
    case 1n+p:
      match w:
        case WCon{b, t}:
          +sym_e = Equal.sym(Bool, Bool.or(b, b), b, Laws.bsv_plan_proof_bool_or_idemp(b))
          %sym_e
            : {WCon{_, Word.or(p, t, t)} == WCon{b, t} : Word(1n+p)}
          Equal.cong(Word(p), Word(1n+p), c => WCon{b, c},
            Word.or(p, t, t), t, Laws.bsv_plan_proof_word_or_idemp(p, t))

def Laws.bsv_plan_proof_bool_or_absorb(a, b):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_bool_and_absorb(a, b):
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def Laws.bsv_plan_proof_word_or_absorb(n, w, x):
  match n:
    case 0n:
      match w:
        case WNil{}:
          match x:
            case WNil{}:
              {==}
    case 1n+p:
      match w:
        case WCon{b, t}:
          match x:
            case WCon{c, u}:
              +sym_e = Equal.sym(Bool, Bool.or(b, Bool.and(b, c)), b, Laws.bsv_plan_proof_bool_or_absorb(b, c))
              %sym_e
                : {WCon{_, Word.or(p, t, Word.and(p, t, u))} == WCon{b, t} : Word(1n+p)}
              Equal.cong(Word(p), Word(1n+p), d => WCon{b, d},
                Word.or(p, t, Word.and(p, t, u)), t, Laws.bsv_plan_proof_word_or_absorb(p, t, u))

def Laws.bsv_plan_proof_word_and_absorb(n, w, x):
  match n:
    case 0n:
      match w:
        case WNil{}:
          match x:
            case WNil{}:
              {==}
    case 1n+p:
      match w:
        case WCon{b, t}:
          match x:
            case WCon{c, u}:
              +sym_e = Equal.sym(Bool, Bool.and(b, Bool.or(b, c)), b, Laws.bsv_plan_proof_bool_and_absorb(b, c))
              %sym_e
                : {WCon{_, Word.and(p, t, Word.or(p, t, u))} == WCon{b, t} : Word(1n+p)}
              Equal.cong(Word(p), Word(1n+p), d => WCon{b, d},
                Word.and(p, t, Word.or(p, t, u)), t, Laws.bsv_plan_proof_word_and_absorb(p, t, u))

# Quantified arbitrary-count consumption laws (bsv-plan-proof-cursor)

def Laws.bsv_plan_proof_cursor_append_nil_left(xs):
  {==}

def Laws.bsv_plan_proof_cursor_reverse_single_append(xs, h):
  BytesProofs.reverse_cons(h, xs)

def Laws.bsv_plan_proof_cursor_take_witness(xs, rev, is_done, n):
  match xs:
    case Nil{}:
      %Laws.bsv_plan_proof_byte_list_eq_refl(List.append(&2, U32, Bytes.reverse(rev), Nil{}))
        : {WordProofs.bytes_eq(List.append(&2, U32, Bytes.reverse(rev), Nil{}), List.append(&2, U32, Bytes.reverse(rev), Nil{})) == _ : Bool}
      {==}
    case h <> t:
      match is_done:
        case True{}:
          +ht : +List<U32> = h <> t
          %Laws.bsv_plan_proof_byte_list_eq_refl(List.append(&2, U32, Bytes.reverse(rev), ht))
            : {WordProofs.bytes_eq(List.append(&2, U32, Bytes.reverse(rev), ht), List.append(&2, U32, Bytes.reverse(rev), ht)) == _ : Bool}
          {==}
        case False{}:
          +n1 = (n - 1 : U32)
          +eq1 = U32.is_eq(n1, 0)
          %Laws.bsv_plan_proof_cursor_take_witness(t, List.append(&2, U32, [h], rev), eq1, n1)
            : {CursorProofs.take_witness(t, h <> rev, eq1, n1) == _ : Bool}
          {==}

def Laws.bsv_plan_proof_cursor_seq_go(xs, is_done1, is_done2, n1, n2):
  match xs:
    case Nil{}:
      {==}
    case h <> t:
      match is_done1:
        case False{}:
          +n1a = (n1 - 1 : U32)
          +eq1a = U32.is_eq(n1a, 0)
          %Laws.bsv_plan_proof_cursor_seq_go(t, eq1a, is_done2, n1a, n2)
            : {CursorProofs.seq_reads_go(t, eq1a, is_done2, n1a, n2) == _ : Bool}
          {==}
        case True{}:
          match is_done2:
            case False{}:
              +n2a = (n2 - 1 : U32)
              +eq2a = U32.is_eq(n2a, 0)
              %Laws.bsv_plan_proof_cursor_seq_go(t, is_done1, eq2a, n1, n2a)
                : {CursorProofs.seq_reads_go(t, is_done1, eq2a, n1, n2a) == _ : Bool}
              {==}
            case True{}:
              {==}

# ==============================================================================
# BEEF resolver: duplicate-member rejection (bsv-plan-beef-resolution-proof)
# ==============================================================================

def Laws.bsv_plan_proof_beef_resolution_rejects_member(seen, known, spent, ptxid, vout):
  {==}

# ==============================================================================
# Arbitrary-tree Merkle reduction and path-fold laws (bsv-plan-merkle-induction)
# ==============================================================================

def Laws.bsv_plan_proof_merkle_induction_root_eq_root_seq(tree):
  match tree:
    case Tree.Leaf{hash}:
      {==}
    case Tree.Node{left, right}:
      +l = Laws.bsv_plan_proof_merkle_induction_root_eq_root_seq(left)
      +r = Laws.bsv_plan_proof_merkle_induction_root_eq_root_seq(right)
      +e1 = Equal.cong(+List<U32>, +List<U32>, f => Hash.hash256(List.append(&2, U32, f, Tree.root(right))),
        Tree.root(left), Tree.root_seq(left), l)
      +e2 = Equal.cong(+List<U32>, +List<U32>, f => Hash.hash256(List.append(&2, U32, Tree.root_seq(left), f)),
        Tree.root(right), Tree.root_seq(right), r)
      Equal.trans(+List<U32>, Hash.hash256(List.append(&2, U32, Tree.root(left), Tree.root(right))),
        Hash.hash256(List.append(&2, U32, Tree.root_seq(left), Tree.root(right))),
        Hash.hash256(List.append(&2, U32, Tree.root_seq(left), Tree.root_seq(right))),
        e1, e2)

def Laws.bsv_plan_proof_merkle_induction_witness_eq_size_of(tree):
  match tree:
    case Tree.Leaf{hash}:
      {==}
    case Tree.Node{left, right}:
      +l = Laws.bsv_plan_proof_merkle_induction_witness_eq_size_of(left)
      +r = Laws.bsv_plan_proof_merkle_induction_witness_eq_size_of(right)
      +e1 = Equal.cong(Nat, Nat, f => Nat.add(f, PathProofs.witness_of(right)),
        PathProofs.witness_of(left), Tree.size_of(left), l)
      +e2 = Equal.cong(Nat, Nat, f => Nat.add(Tree.size_of(left), f),
        PathProofs.witness_of(right), Tree.size_of(right), r)
      Equal.trans(Nat, Nat.add(PathProofs.witness_of(left), PathProofs.witness_of(right)),
        Nat.add(Tree.size_of(left), PathProofs.witness_of(right)),
        Nat.add(Tree.size_of(left), Tree.size_of(right)), e1, e2)

def Laws.bsv_plan_proof_merkle_induction_extract_folds(tree, i, leaf, witness):
  PathProofs.extracted_path_folds(tree, i, leaf, witness)

def Laws.bsv_plan_proof_merkle_induction_fold_path_nil(acc):
  {==}

def Laws.bsv_plan_proof_merkle_induction_fold_path_step_true(sibling, acc, steps):
  {==}

def Laws.bsv_plan_proof_merkle_induction_fold_path_step_false(sibling, acc, steps):
  {==}

# Extraction scaffold laws (bsv-plan-merkle-induction)

def Laws.bsv_plan_proof_merkle_extract_left_step(steps, rr):
  {==}

def Laws.bsv_plan_proof_merkle_extract_right_step(steps, lr):
  {==}

def Laws.bsv_plan_proof_merkle_extract_left_none(rr):
  {==}

def Laws.bsv_plan_proof_merkle_extract_right_none(lr):
  {==}

def Laws.bsv_plan_proof_merkle_fold_two_steps_true(sibling, s2, steps, acc):
  {==}

def Laws.bsv_plan_proof_merkle_fold_two_steps_false(sibling, s2, steps, acc):
  {==}

def Laws.bsv_plan_proof_merkle_extract_node_unfold(left, right, i):
  {==}

def Laws.bsv_plan_proof_merkle_extract_leaf_zero(hash):
  {==}

def Laws.bsv_plan_proof_merkle_extract_leaf_succ(hash, p):
  {==}

# split_go invariant and sequential-read composition (bsv-plan-proof-cursor)

def Laws.bsv_plan_proof_list_cons_append(xs, h):
  {==}

def Laws.bsv_plan_proof_list_append_assoc(xs, ys, zs):
  match xs:
    case Nil{}:
      {==}
    case h <> t:
      Equal.cong(+List<U32>, +List<U32>, c => h <> c,
        List.append(&2, U32, List.append(&2, U32, t, ys), zs),
        List.append(&2, U32, t, List.append(&2, U32, ys, zs)),
        Laws.bsv_plan_proof_list_append_assoc(t, ys, zs))

def Laws.bsv_plan_proof_cursor_split_go_prefix_rest(rest, is_done, acc, n):
  match rest:
    case Nil{}:
      {==}
    case h <> t:
      match is_done:
        case True{}:
          {==}
        case False{}:
          +n1 = (n - 1 : U32)
          +eq1 = U32.is_eq(n1, 0)
          +rev1 : +List<U32> = h <> acc
          +rrev : +List<U32> = Bytes.reverse(acc)
          Equal.trans(+List<U32>,
            List.append(&2, U32, CursorProofs.split_prefix(Cursor.split_go(t, eq1, rev1, n1)), CursorProofs.split_rest(Cursor.split_go(t, eq1, rev1, n1))),
            List.append(&2, U32, Bytes.reverse(rev1), t),
            List.append(&2, U32, rrev, h <> t),
            Laws.bsv_plan_proof_cursor_split_go_prefix_rest(t, eq1, rev1, n1),
            BytesProofs.reverse_extend(h, acc, t))

def Laws.bsv_plan_proof_cursor_split_take_prefix_rest(n, bytes):
  %Laws.bsv_plan_proof_cursor_split_go_prefix_rest(bytes, U32.is_eq(n, 0), Nil{}, n)
    : {List.append(&2, U32, CursorProofs.split_prefix(Cursor.split_go(bytes, U32.is_eq(n, 0), Nil{}, n)), CursorProofs.split_rest(Cursor.split_go(bytes, U32.is_eq(n, 0), Nil{}, n))) == _ : +List<U32>}
  {==}

def Laws.bsv_plan_proof_cursor_reads_seq_compose(n1, n2, bytes):
  +p1 = CursorProofs.split_prefix(Cursor.split_take(n1, bytes))
  +r1 = CursorProofs.split_rest(Cursor.split_take(n1, bytes))
  +p2 = CursorProofs.split_prefix(Cursor.split_take(n2, r1))
  +r2 = CursorProofs.split_rest(Cursor.split_take(n2, r1))
  +pf1 = Laws.bsv_plan_proof_cursor_split_take_prefix_rest(n1, bytes)
  +pf2 = Laws.bsv_plan_proof_cursor_split_take_prefix_rest(n2, r1)
  +cong2 = Equal.cong(+List<U32>, +List<U32>, c => List.append(&2, U32, p1, c),
      List.append(&2, U32, p2, r2),
      r1,
      pf2)
  Equal.trans(+List<U32>,
    List.append(&2, U32, List.append(&2, U32, p1, p2), r2),
    List.append(&2, U32, p1, r1),
    bytes,
    Equal.trans(+List<U32>,
      List.append(&2, U32, List.append(&2, U32, p1, p2), r2),
      List.append(&2, U32, p1, List.append(&2, U32, p2, r2)),
      List.append(&2, U32, p1, r1),
      Laws.bsv_plan_proof_list_append_assoc(p1, p2, r2),
      cong2),
    pf1)

# ==============================================================================
# Paired-U32 SHA-512 / HMAC / PBKDF2 vectors (bsv-plan-sha512-kdf)
# ==============================================================================

def Laws.bsv_plan_sha512_kdf_sha512_abc():
  {==}

def Laws.bsv_plan_sha512_kdf_hmac_rfc4231_1():
  {==}

def Laws.bsv_plan_sha512_kdf_pbkdf2_1iter():
  {==}

# Resolver preservation laws (bsv-plan-beef-resolution-proof)

def Laws.bsv_plan_proof_beef_resolution_spend_increment(seen, known, spent, key):
  {==}

def Laws.bsv_plan_proof_beef_resolution_inputs_go_nil(seen, known, step):
  {==}

def Laws.bsv_plan_proof_beef_resolution_inputs_go_fail(h, t, seen, known, error):
  match h:
    case TBytes.TxInBytes{prevout, script_sig, sequence}:
      {==}

# Codec algebra family (bsv-plan-u64-codec-proof)

def Laws.bsv_plan_proof_bool_and_comm(a, b):
  match a:
    case False{}:
      match b:
        case False{}:
          {==}
        case True{}:
          {==}
    case True{}:
      match b:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.bsv_plan_proof_bool_or_comm(a, b):
  match a:
    case False{}:
      match b:
        case False{}:
          {==}
        case True{}:
          {==}
    case True{}:
      match b:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.bsv_plan_proof_bool_xor_comm(a, b):
  match a:
    case False{}:
      match b:
        case False{}:
          {==}
        case True{}:
          {==}
    case True{}:
      match b:
        case False{}:
          {==}
        case True{}:
          {==}

def Laws.bsv_plan_proof_bool_and_assoc(a, b, c):
  match a:
    case False{}:
      match b:
        case False{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
        case True{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
    case True{}:
      match b:
        case False{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
        case True{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}

def Laws.bsv_plan_proof_bool_or_assoc(a, b, c):
  match a:
    case False{}:
      match b:
        case False{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
        case True{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
    case True{}:
      match b:
        case False{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
        case True{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}

def Laws.bsv_plan_proof_bool_xor_assoc(a, b, c):
  match a:
    case False{}:
      match b:
        case False{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
        case True{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
    case True{}:
      match b:
        case False{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}
        case True{}:
          match c:
            case False{}:
              {==}
            case True{}:
              {==}

def Laws.bsv_plan_proof_word_and_comm(n, a, b):
  match n:
    case 0n:
      match a:
        case WNil{}:
          match b:
            case WNil{}:
              {==}
    case 1n+p:
      match a:
        case WCon{a1, ta}:
          match b:
            case WCon{b1, tb}:
              +inner = Equal.cong(Word(p), Word(1n+p), c => WCon{Bool.and(a1, b1), c},
                Word.and(p, ta, tb), Word.and(p, tb, ta), Laws.bsv_plan_proof_word_and_comm(p, ta, tb))
              Equal.trans(Word(1n+p),
                WCon{Bool.and(a1, b1), Word.and(p, ta, tb)},
                WCon{Bool.and(a1, b1), Word.and(p, tb, ta)},
                WCon{Bool.and(b1, a1), Word.and(p, tb, ta)},
                inner,
                Equal.cong(Bool, Word(1n+p), c => WCon{c, Word.and(p, tb, ta)},
                  Bool.and(a1, b1), Bool.and(b1, a1), Laws.bsv_plan_proof_bool_and_comm(a1, b1)))

def Laws.bsv_plan_proof_word_or_comm(n, a, b):
  match n:
    case 0n:
      match a:
        case WNil{}:
          match b:
            case WNil{}:
              {==}
    case 1n+p:
      match a:
        case WCon{a1, ta}:
          match b:
            case WCon{b1, tb}:
              +inner = Equal.cong(Word(p), Word(1n+p), c => WCon{Bool.or(a1, b1), c},
                Word.or(p, ta, tb), Word.or(p, tb, ta), Laws.bsv_plan_proof_word_or_comm(p, ta, tb))
              Equal.trans(Word(1n+p),
                WCon{Bool.or(a1, b1), Word.or(p, ta, tb)},
                WCon{Bool.or(a1, b1), Word.or(p, tb, ta)},
                WCon{Bool.or(b1, a1), Word.or(p, tb, ta)},
                inner,
                Equal.cong(Bool, Word(1n+p), c => WCon{c, Word.or(p, tb, ta)},
                  Bool.or(a1, b1), Bool.or(b1, a1), Laws.bsv_plan_proof_bool_or_comm(a1, b1)))

def Laws.bsv_plan_proof_word_xor_comm(n, a, b):
  match n:
    case 0n:
      match a:
        case WNil{}:
          match b:
            case WNil{}:
              {==}
    case 1n+p:
      match a:
        case WCon{a1, ta}:
          match b:
            case WCon{b1, tb}:
              +inner = Equal.cong(Word(p), Word(1n+p), c => WCon{Bool.xor(a1, b1), c},
                Word.xor(p, ta, tb), Word.xor(p, tb, ta), Laws.bsv_plan_proof_word_xor_comm(p, ta, tb))
              Equal.trans(Word(1n+p),
                WCon{Bool.xor(a1, b1), Word.xor(p, ta, tb)},
                WCon{Bool.xor(a1, b1), Word.xor(p, tb, ta)},
                WCon{Bool.xor(b1, a1), Word.xor(p, tb, ta)},
                inner,
                Equal.cong(Bool, Word(1n+p), c => WCon{c, Word.xor(p, tb, ta)},
                  Bool.xor(a1, b1), Bool.xor(b1, a1), Laws.bsv_plan_proof_bool_xor_comm(a1, b1)))

def Laws.bsv_plan_proof_word_and_assoc(n, a, b, c):
  match n:
    case 0n:
      match a:
        case WNil{}:
          match b:
            case WNil{}:
              match c:
                case WNil{}:
                  {==}
    case 1n+p:
      match a:
        case WCon{a1, ta}:
          match b:
            case WCon{b1, tb}:
              match c:
                case WCon{c1, tc}:
                  +inner = Equal.cong(Word(p), Word(1n+p), c2 => WCon{Bool.and(Bool.and(a1, b1), c1), c2},
                    Word.and(p, Word.and(p, ta, tb), tc), Word.and(p, ta, Word.and(p, tb, tc)), Laws.bsv_plan_proof_word_and_assoc(p, ta, tb, tc))
                  Equal.trans(Word(1n+p),
                    WCon{Bool.and(Bool.and(a1, b1), c1), Word.and(p, Word.and(p, ta, tb), tc)},
                    WCon{Bool.and(Bool.and(a1, b1), c1), Word.and(p, ta, Word.and(p, tb, tc))},
                    WCon{Bool.and(a1, Bool.and(b1, c1)), Word.and(p, ta, Word.and(p, tb, tc))},
                    inner,
                    Equal.cong(Bool, Word(1n+p), c2 => WCon{c2, Word.and(p, ta, Word.and(p, tb, tc))},
                      Bool.and(Bool.and(a1, b1), c1), Bool.and(a1, Bool.and(b1, c1)), Laws.bsv_plan_proof_bool_and_assoc(a1, b1, c1)))

def Laws.bsv_plan_proof_word_or_assoc(n, a, b, c):
  match n:
    case 0n:
      match a:
        case WNil{}:
          match b:
            case WNil{}:
              match c:
                case WNil{}:
                  {==}
    case 1n+p:
      match a:
        case WCon{a1, ta}:
          match b:
            case WCon{b1, tb}:
              match c:
                case WCon{c1, tc}:
                  +inner = Equal.cong(Word(p), Word(1n+p), c2 => WCon{Bool.or(Bool.or(a1, b1), c1), c2},
                    Word.or(p, Word.or(p, ta, tb), tc), Word.or(p, ta, Word.or(p, tb, tc)), Laws.bsv_plan_proof_word_or_assoc(p, ta, tb, tc))
                  Equal.trans(Word(1n+p),
                    WCon{Bool.or(Bool.or(a1, b1), c1), Word.or(p, Word.or(p, ta, tb), tc)},
                    WCon{Bool.or(Bool.or(a1, b1), c1), Word.or(p, ta, Word.or(p, tb, tc))},
                    WCon{Bool.or(a1, Bool.or(b1, c1)), Word.or(p, ta, Word.or(p, tb, tc))},
                    inner,
                    Equal.cong(Bool, Word(1n+p), c2 => WCon{c2, Word.or(p, ta, Word.or(p, tb, tc))},
                      Bool.or(Bool.or(a1, b1), c1), Bool.or(a1, Bool.or(b1, c1)), Laws.bsv_plan_proof_bool_or_assoc(a1, b1, c1)))

def Laws.bsv_plan_proof_word_xor_assoc(n, a, b, c):
  match n:
    case 0n:
      match a:
        case WNil{}:
          match b:
            case WNil{}:
              match c:
                case WNil{}:
                  {==}
    case 1n+p:
      match a:
        case WCon{a1, ta}:
          match b:
            case WCon{b1, tb}:
              match c:
                case WCon{c1, tc}:
                  +inner = Equal.cong(Word(p), Word(1n+p), c2 => WCon{Bool.xor(Bool.xor(a1, b1), c1), c2},
                    Word.xor(p, Word.xor(p, ta, tb), tc), Word.xor(p, ta, Word.xor(p, tb, tc)), Laws.bsv_plan_proof_word_xor_assoc(p, ta, tb, tc))
                  Equal.trans(Word(1n+p),
                    WCon{Bool.xor(Bool.xor(a1, b1), c1), Word.xor(p, Word.xor(p, ta, tb), tc)},
                    WCon{Bool.xor(Bool.xor(a1, b1), c1), Word.xor(p, ta, Word.xor(p, tb, tc))},
                    WCon{Bool.xor(a1, Bool.xor(b1, c1)), Word.xor(p, ta, Word.xor(p, tb, tc))},
                    inner,
                    Equal.cong(Bool, Word(1n+p), c2 => WCon{c2, Word.xor(p, ta, Word.xor(p, tb, tc))},
                      Bool.xor(Bool.xor(a1, b1), c1), Bool.xor(a1, Bool.xor(b1, c1)), Laws.bsv_plan_proof_bool_xor_assoc(a1, b1, c1)))

def Laws.bsv_plan_proof_u32_and_comm(a, b):
  match a:
    case U32{wa}:
      match b:
        case U32{wb}:
          Equal.cong(Word(32n), U32, c => U32{c}, Word.and(32n, wa, wb), Word.and(32n, wb, wa), Laws.bsv_plan_proof_word_and_comm(32n, wa, wb))

def Laws.bsv_plan_proof_u32_or_comm(a, b):
  match a:
    case U32{wa}:
      match b:
        case U32{wb}:
          Equal.cong(Word(32n), U32, c => U32{c}, Word.or(32n, wa, wb), Word.or(32n, wb, wa), Laws.bsv_plan_proof_word_or_comm(32n, wa, wb))

def Laws.bsv_plan_proof_u32_xor_comm(a, b):
  match a:
    case U32{wa}:
      match b:
        case U32{wb}:
          Equal.cong(Word(32n), U32, c => U32{c}, Word.xor(32n, wa, wb), Word.xor(32n, wb, wa), Laws.bsv_plan_proof_word_xor_comm(32n, wa, wb))

# ==============================================================================
# AES block and AES-GCM vectors (bsv-plan-aesgcm)
# ==============================================================================

def Laws.bsv_plan_aesgcm_aes256_block():
  {==}

def Laws.bsv_plan_aesgcm_gcm_encrypt():
  {==}

def Laws.bsv_plan_aesgcm_gcm_reject_bad_tag():
  {==}


# ==============================================================================
# read_exact reconstruction and composition on the public path
# (bsv-plan-proof-cursor)
# ==============================================================================
# The public read path is reached through read_exact_checked_worker with the
# gates as named Bool parameters; the two public-instantiated laws tie the
# worker's semantics to the actual gate applications in the source. Success
# reconstruction rides the split_take prelude built in Batch IV.

def Laws.bsv_plan_proof_cursor_read_exact_reconstructs(too_big, ok, bytes, n):
  match too_big:
    case True{}:
      {==}
    case False{}:
      match ok:
        case False{}:
          {==}
        case True{}:
          %Laws.bsv_plan_proof_cursor_split_take_prefix_rest(n, bytes)
            : {List.append(&2, U32, CursorProofs.split_prefix(Cursor.split_go(bytes, U32.is_eq(n, 0), Nil{}, n)), CursorProofs.split_rest(Cursor.split_go(bytes, U32.is_eq(n, 0), Nil{}, n))) == _ : +List<U32>}
          {==}

def Laws.bsv_plan_proof_cursor_read_exact_public_reconstructs(limit, n, bytes):
  %Laws.bsv_plan_proof_cursor_read_exact_reconstructs(U32.is_lt(limit, n), Cursor.fits(bytes, n), bytes, n)
    : {CursorProofs.read_exact_reconstruct(U32.is_lt(limit, n), Cursor.fits(bytes, n), bytes, n) == _ : +List<U32>}
  {==}

def Laws.bsv_plan_proof_cursor_read_exact_seq_compose(too_big1, ok1, too_big2, ok2, n1, n2, bytes):
  match too_big1:
    case True{}:
      {==}
    case False{}:
      match ok1:
        case False{}:
          {==}
        case True{}:
          match too_big2:
            case True{}:
              %Laws.bsv_plan_proof_cursor_split_take_prefix_rest(n1, bytes)
                : {List.append(&2, U32, CursorProofs.split_prefix(Cursor.split_go(bytes, U32.is_eq(n1, 0), Nil{}, n1)), CursorProofs.split_rest(Cursor.split_go(bytes, U32.is_eq(n1, 0), Nil{}, n1))) == _ : +List<U32>}
              {==}
            case False{}:
              match ok2:
                case False{}:
                  %Laws.bsv_plan_proof_cursor_split_take_prefix_rest(n1, bytes)
                    : {List.append(&2, U32, CursorProofs.split_prefix(Cursor.split_go(bytes, U32.is_eq(n1, 0), Nil{}, n1)), CursorProofs.split_rest(Cursor.split_go(bytes, U32.is_eq(n1, 0), Nil{}, n1))) == _ : +List<U32>}
                  {==}
                case True{}:
                  %Laws.bsv_plan_proof_cursor_reads_seq_compose(n1, n2, bytes)
                    : {List.append(&2, U32, List.append(&2, U32, CursorProofs.split_prefix(Cursor.split_go(bytes, U32.is_eq(n1, 0), Nil{}, n1)), CursorProofs.split_prefix(Cursor.split_go(CursorProofs.split_rest(Cursor.split_go(bytes, U32.is_eq(n1, 0), Nil{}, n1)), U32.is_eq(n2, 0), Nil{}, n2))), CursorProofs.split_rest(Cursor.split_go(CursorProofs.split_rest(Cursor.split_go(bytes, U32.is_eq(n1, 0), Nil{}, n1)), U32.is_eq(n2, 0), Nil{}, n2))) == _ : +List<U32>}
                  {==}

def Laws.bsv_plan_proof_cursor_read_exact_public_seq_compose(limit1, limit2, n1, n2, bytes):
  %Laws.bsv_plan_proof_cursor_read_exact_seq_compose(U32.is_lt(limit1, n1), Cursor.fits(bytes, n1), U32.is_lt(limit2, n2), Cursor.fits(CursorProofs.split_rest(Cursor.split_take(n1, bytes)), n2), n1, n2, bytes)
    : {CursorProofs.read_exact_seq_go(U32.is_lt(limit1, n1), Cursor.fits(bytes, n1), U32.is_lt(limit2, n2), Cursor.fits(CursorProofs.split_rest(Cursor.split_take(n1, bytes)), n2), bytes, n1, n2) == _ : +List<U32>}
  {==}

def Laws.bsv_plan_proof_cursor_read_exact_limit_refuses(ok, bytes, n):
  {==}

def Laws.bsv_plan_proof_cursor_read_exact_eof_refuses(bytes, n):
  {==}

def Laws.bsv_plan_proof_cursor_read_exact_take_witness(bytes, n):
  +gate = U32.is_eq(n, 0)
  Laws.bsv_plan_proof_cursor_take_witness(bytes, Nil{}, gate, n)
# ==============================================================================
# ==============================================================================
# Portable message and conditional-release transcript contracts (bsv-plan-cat-messages)
# ==============================================================================

def Laws.bsv_plan_cat_messages_empty_split_shares_rejected(pts, agg):
  match pts:
    case Nil{}:
      {==}
    case _ <> _:
      {==}

def Laws.bsv_plan_cat_messages_content_id_checked_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_messages_signature_port_available():
  {==}

def Laws.bsv_plan_cat_messages_pike_hash_fixture():
  {==}

# ==============================================================================
# Identity certificate contracts (bsv-plan-cat-certificates)
# ==============================================================================

def Laws.bsv_plan_cat_certificates_field_entry_ac_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_field_entry_combining_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_certificate_type_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_certificate_type_length_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_certificate_serial_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_identity_key_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_identity_key_marker_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_outpoint_disabled_sentinel_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_outpoint_text_leading_zero_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_certificate_signature_shape_72_boundary():
  {==}

def Laws.bsv_plan_cat_certificates_certificate_signature_empty_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_master_keyring_covers_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_master_keyring_empty_false_acc(fields):
  match fields:
    case Nil{}:
      {==}
    case Certificates.CertField{name, encrypted} <> rest:
      Laws.bsv_plan_cat_certificates_master_keyring_empty_false_acc(rest)

def Laws.bsv_plan_cat_certificates_master_keyring_empty_rejects_nonempty_fields(field, rest):
  match field:
    case Certificates.CertField{name, encrypted}:
      Laws.bsv_plan_cat_certificates_master_keyring_empty_false_acc(rest)

def Laws.bsv_plan_cat_certificates_verifier_keyring_subset_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_trust_policy_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_is_revoked_fixture():
  {==}

def Laws.bsv_plan_cat_certificates_signature_port_available():
  {==}

def Laws.bsv_plan_cat_certificates_field_decryption_port_available():
  {==}

def Laws.bsv_plan_cat_certificates_verify_identity_key_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_certificates_proof_request_missing_fixture():
  {==}


# ==============================================================================
# Auth transcript contracts (bsv-plan-cat-auth)
# ==============================================================================

def Laws.bsv_plan_cat_auth_initial_request_fixture():
  {==}

def Laws.bsv_plan_cat_auth_initial_response_echo_fixture():
  {==}

def Laws.bsv_plan_cat_auth_proof_fresh_ok_fixture():
  {==}

def Laws.bsv_plan_cat_auth_proof_fresh_far_future_fixture():
  {==}

def Laws.bsv_plan_cat_auth_proof_replay_fixture():
  {==}

def Laws.bsv_plan_cat_auth_proof_single_use_ok_fixture():
  {==}

def Laws.bsv_plan_cat_auth_proof_action_rejects_lf_fixture():
  {==}

def Laws.bsv_plan_cat_auth_http_included_client_fixture():
  {==}

def Laws.bsv_plan_cat_auth_http_included_server_fixture():
  {==}

def Laws.bsv_plan_cat_auth_pairwise_invoice_fixture():
  {==}

def Laws.bsv_plan_cat_auth_pairwise_flags_reject_fixture():
  {==}

def Laws.bsv_plan_cat_auth_pairwise_flags_reject_privileged_fixture():
  {==}

def Laws.bsv_plan_cat_auth_signature_port_available():
  {==}

def Laws.bsv_plan_cat_auth_pairwise_port_available():
  {==}

def Laws.bsv_plan_cat_auth_verify_identity_key_rejects_nonbyte(x):
  {==}

# PROOF: raw-source output bounds (bsv-plan-beef-vout-bound), by reflexivity.
def Laws.bsv_plan_beef_vout_zero_count_rejects_zero():
  {==}

def Laws.bsv_plan_beef_vout_zero_count_rejects_max_index():
  {==}

def Laws.bsv_plan_beef_vout_zero_index_in_range():
  {==}

def Laws.bsv_plan_beef_vout_last_valid_index():
  {==}

def Laws.bsv_plan_beef_vout_index_equal_count_out_of_range():
  {==}

def Laws.bsv_plan_beef_vout_max_u32_index_small_parent():
  {==}

# PROOF: transaction object boundaries (bsv-plan-cat-tx-envelopes), by reflexivity.
def Laws.bsv_plan_cat_tx_envelopes_proof_or_inputs_none():
  {==}

def Laws.bsv_plan_cat_tx_envelopes_proof_or_inputs_proof():
  {==}

def Laws.bsv_plan_cat_tx_envelopes_hash_wrong_len():
  {==}

def Laws.bsv_plan_cat_tx_envelopes_hash_right_len():
  {==}

def Laws.bsv_plan_cat_tx_envelopes_pushes_increasing():
  {==}

def Laws.bsv_plan_cat_tx_envelopes_pushes_decrease():
  {==}

def Laws.bsv_plan_cat_tx_envelopes_edge_out_ok():
  {==}

def Laws.bsv_plan_cat_tx_envelopes_edge_out_bad():
  {==}

def Laws.bsv_plan_cat_tx_envelopes_spv_port_unavailable():
  {==}

# PROOF: graph sync boundaries (bsv-plan-cat-graph-sync), by reflexivity.
def Laws.bsv_plan_cat_graph_sync_decide_unknown():
  {==}

def Laws.bsv_plan_cat_graph_sync_decide_known():
  {==}

def Laws.bsv_plan_cat_graph_sync_decide_different():
  {==}

def Laws.bsv_plan_cat_graph_sync_scan_missing_tx(p, proof, view, policy):
  {==}

def Laws.bsv_plan_cat_graph_sync_scan_missing_proof(p, bytes, view, policy):
  {==}

def Laws.bsv_plan_cat_graph_sync_port_network_unavailable():
  {==}

def Laws.bsv_plan_cat_graph_sync_nonbyte_attachment_rejected(tail):
  Equal.cong(Bool, Result<&2, &2, Gs.InvError, Gs.InvOk>,
    ok => Gs.inv_proof_bytes_check(ok),
    Validated.bytes_ok(256 <> tail), False{}, ByteProofs.bytes_ok_step(256, tail))

# PROOF: overlay core boundaries (bsv-plan-cat-overlay-core), by reflexivity.
def Laws.bsv_plan_cat_overlay_core_topics_ok():
  {==}

def Laws.bsv_plan_cat_overlay_core_topics_reject():
  {==}

def Laws.bsv_plan_cat_overlay_core_admit_dup():
  {==}

def Laws.bsv_plan_cat_overlay_core_admit_distinct():
  {==}

def Laws.bsv_plan_cat_overlay_core_beef_magic():
  {==}

def Laws.bsv_plan_cat_overlay_core_not_beef():
  {==}

def Laws.bsv_plan_cat_overlay_core_submit_nonbyte_rejected(tail):
  Equal.cong(Bool, Result<&2, &2, Ovc.OverlayError, Ovc.SubmitBody>,
    ok => Ovc.submit_plain(2 <> 0 <> 190 <> 239 <> 256 <> tail, ok),
    Validated.bytes_ok(256 <> tail), False{}, ByteProofs.bytes_ok_step(256, tail))

def Laws.bsv_plan_cat_overlay_core_port_topic():
  {==}

def Laws.bsv_plan_cat_overlay_core_port_lookup():
  {==}

def Laws.bsv_plan_cat_overlay_core_compact_missing_entries_rejected(bytes, view, policy):
  {==}

# PROOF: overlay sync boundaries (bsv-plan-cat-overlay-sync), by reflexivity.
def Laws.bsv_plan_cat_overlay_sync_topic_tm():
  {==}

def Laws.bsv_plan_cat_overlay_sync_topic_not_tm():
  {==}

def Laws.bsv_plan_cat_overlay_sync_service_ls():
  {==}

def Laws.bsv_plan_cat_overlay_sync_service_rejected():
  {==}

def Laws.bsv_plan_cat_overlay_sync_host_https():
  {==}

def Laws.bsv_plan_cat_overlay_sync_host_local_http():
  {==}

def Laws.bsv_plan_cat_overlay_sync_host_nonlocal_http():
  {==}

def Laws.bsv_plan_cat_overlay_sync_host_ftp():
  {==}

def Laws.bsv_plan_cat_overlay_sync_internal_to_display():
  {==}

def Laws.bsv_plan_cat_overlay_sync_display_roundtrip():
  {==}

def Laws.bsv_plan_cat_overlay_sync_port_token_available():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_public_self_unsupported(identity, invoice):
  {==}

def Laws.bsv_plan_cat_overlay_sync_basm_empty():
  {==}

def Laws.bsv_plan_cat_overlay_sync_basm_missing_proof(first, rest, height, block, view):
  {==}

def Laws.bsv_plan_cat_overlay_sync_json_tba_wire_limit(wire):
  {==}

def Laws.bsv_plan_cat_overlay_sync_port_reconcile():
  {==}

# ==============================================================================
# Wallet crypto request/result contracts (bsv-plan-cat-wallet-crypto)
# ==============================================================================

def Laws.bsv_plan_cat_wallet_crypto_encrypt_request_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_decrypt_short_ciphertext_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_create_signature_missing_data_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_create_signature_conflicting_modes_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_hash_not32_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_verify_signature_bad_der_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_create_signature_result_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_protocol_level_reject_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_privilege_reason_required_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_encrypt_result_ok_fixture():
  {==}

def Laws.bsv_plan_cat_wallet_crypto_encryption_port_available():
  {==}


# ==============================================================================
# Basket contracts (bsv-plan-cat-baskets)
# ==============================================================================

def Laws.bsv_plan_cat_baskets_removal_request_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_removal_balance_prefixed_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_removal_p_prefixed_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_deletion_request_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_deletion_bad_serial_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_query_balance_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_query_forbidden_p_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_query_module_balance_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_query_ordinary_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_sum_empty_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_total_varint_253_fixture():
  {==}

def Laws.bsv_plan_cat_baskets_module_profile_unsupported_fixture():
  {==}


# ==============================================================================
# Wallet prompt liveness and failure presentation contracts
# (bsv-plan-cat-prompt-errors)
# ==============================================================================

def Laws.bsv_plan_cat_prompt_errors_prompt_elapsed_pending_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_prompt_denied_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_prompt_disconnected_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_prompt_cannot_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_prompt_policy_blocked_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_terminal_denied_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_terminal_disconnected_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_terminal_cannot_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_elapsed_unprompted_pending_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_out_of_order_grant_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_failure_ok_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_failure_uncertain_retry_reject_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_fallback_unavailable_checkfirst_fixture():
  {==}

def Laws.bsv_plan_cat_prompt_errors_denial_outcome_fixture():
  {==}


# ==============================================================================
# Identity discovery, selection, certificate request and personal trust
# contracts (bsv-plan-cat-identity-app)
# ==============================================================================

def Laws.bsv_plan_cat_identity_app_discover_identity_key_ok_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_discover_attributes_ok_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_certificate_request_ok_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_certificate_request_empty_field_reject_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_trust_policy_ok_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_trust_policy_duplicate_anchor_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_trust_untrusted_party_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_trust_a_plus_b_qualifies_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_trust_threshold_6_rejects_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_trust_revoked_excluded_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_trust_status_unavailable_fixture():
  {==}

def Laws.bsv_plan_cat_identity_app_key_selection_ok_fixture():
  {==}


# ==============================================================================
# HD key-profile contracts (bsv-plan-cat-hd)
# ==============================================================================

def Laws.bsv_plan_cat_hd_extended_key_public_master_fixture():
  {==}

def Laws.bsv_plan_cat_hd_extended_key_root_metadata_reject_fixture():
  {==}

def Laws.bsv_plan_cat_hd_extended_key_bad_version_fixture():
  {==}

def Laws.bsv_plan_cat_hd_parse_path_master_only_fixture():
  {==}

def Laws.bsv_plan_cat_hd_parse_path_hardened_boundary_fixture():
  {==}

def Laws.bsv_plan_cat_hd_parse_path_index_too_big_fixture():
  {==}

def Laws.bsv_plan_cat_hd_derivation_request_hardened_from_public_fixture():
  {==}

def Laws.bsv_plan_cat_hd_mnemonic_zero_vector_fixture():
  {==}

def Laws.bsv_plan_cat_hd_mnemonic_wrong_word_count_fixture():
  {==}

def Laws.bsv_plan_cat_hd_entropy_bad_size_fixture():
  {==}

# PROOF: registry boundaries (bsv-plan-cat-modules), by reflexivity.
def Laws.bsv_plan_cat_modules_registry_color_registered():
  {==}

def Laws.bsv_plan_cat_modules_registry_app_reserved():
  {==}

def Laws.bsv_plan_cat_modules_registry_unknown():
  {==}

def Laws.bsv_plan_cat_modules_registry_namespaces_distinct():
  {==}

def Laws.bsv_plan_cat_modules_registry_protocol_unknown():
  {==}

def Laws.bsv_plan_cat_modules_parse_empty_scheme():
  {==}

def Laws.bsv_plan_cat_modules_parse_too_long():
  {==}

def Laws.bsv_plan_cat_modules_parse_label_ok():
  {==}

def Laws.bsv_plan_cat_modules_port_remote():
  {==}

def Laws.bsv_plan_cat_modules_byte_eq_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_cat_modules_byte_eq_go_strict_prefix_false(t, x, suffix, Modulos.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_cat_modules_bytes_eq_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_cat_modules_byte_eq_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_cat_modules_byte_eq_go_longer_left_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_cat_modules_byte_eq_go_longer_left_false(t, x, suffix, Modulos.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_cat_modules_bytes_eq_longer_left_false(a, x, suffix):
  Laws.bsv_plan_cat_modules_byte_eq_go_longer_left_false(a, x, suffix, True{})

# PROOF: permission decision boundary (bsv-plan-cat-permissions), by reflexivity.
def Laws.bsv_plan_cat_permissions_granted_admin():
  {==}

def Laws.bsv_plan_cat_permissions_granted_token():
  {==}

def Laws.bsv_plan_cat_permissions_granted_whitelisted():
  {==}

def Laws.bsv_plan_cat_permissions_denied_reserved():
  {==}

def Laws.bsv_plan_cat_permissions_denied_pact_deny():
  {==}

def Laws.bsv_plan_cat_permissions_prompt_pact():
  {==}

def Laws.bsv_plan_cat_permissions_prompt_level1():
  {==}

def Laws.bsv_plan_cat_permissions_port_pact_unavailable():
  {==}

def Laws.bsv_plan_cat_permissions_port_manifest_unavailable():
  {==}

def Laws.bsv_plan_cat_permissions_byte_eq_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_cat_permissions_byte_eq_go_strict_prefix_false(t, x, suffix, Perms.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_cat_permissions_bytes_eq_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_cat_permissions_byte_eq_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_cat_permissions_byte_eq_go_longer_left_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_cat_permissions_byte_eq_go_longer_left_false(t, x, suffix, Perms.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_cat_permissions_bytes_eq_longer_left_false(a, x, suffix):
  Laws.bsv_plan_cat_permissions_byte_eq_go_longer_left_false(a, x, suffix, True{})

# PROOF: label boundaries (bsv-plan-cat-labels), by reflexivity.
def Laws.bsv_plan_cat_labels_filter_from_ok():
  {==}

def Laws.bsv_plan_cat_labels_filter_ge_reject():
  {==}

def Laws.bsv_plan_cat_labels_filter_eq_reject():
  {==}

def Laws.bsv_plan_cat_labels_filter_duplicate_from():
  {==}

def Laws.bsv_plan_cat_labels_filter_duplicate_to():
  {==}

def Laws.bsv_plan_cat_labels_filter_bad_millis():
  {==}

def Laws.bsv_plan_cat_labels_filter_reference_odd():
  {==}

def Laws.bsv_plan_cat_labels_reference_ok():
  {==}

def Laws.bsv_plan_cat_labels_id_tag_ok():
  {==}

def Laws.bsv_plan_cat_labels_id_tag_invalid():
  {==}

def Laws.bsv_plan_cat_labels_port_list_actions():
  {==}

# PROOF: spend policy boundaries (bsv-plan-cat-spend-policy), by reflexivity.
def Laws.bsv_plan_cat_spend_policy_seconds_boundary():
  {==}

def Laws.bsv_plan_cat_spend_policy_seconds_before():
  {==}

def Laws.bsv_plan_cat_spend_policy_blockheight_boundary():
  {==}

def Laws.bsv_plan_cat_spend_policy_never_active():
  {==}

def Laws.bsv_plan_cat_spend_policy_budget_exact_limit():
  {==}

def Laws.bsv_plan_cat_spend_policy_budget_over_by_one():
  {==}

def Laws.bsv_plan_cat_spend_policy_period_exact():
  {==}

def Laws.bsv_plan_cat_spend_policy_frozen_reject():
  {==}

def Laws.bsv_plan_cat_spend_policy_allowance_exact_limit():
  {==}

def Laws.bsv_plan_cat_spend_policy_allowance_insufficient():
  {==}

def Laws.bsv_plan_cat_spend_policy_label_ok():
  {==}

def Laws.bsv_plan_cat_spend_policy_label_bad_mode():
  {==}

def Laws.bsv_plan_cat_spend_policy_port_payment_broadcast():
  {==}

# PROOF: receive discovery cursor boundary (bsv-plan-cat-receive-discovery), by reflexivity.
def Laws.bsv_plan_cat_receive_discovery_event_accept():
  {==}

def Laws.bsv_plan_cat_receive_discovery_frontier_duplicate():
  {==}

def Laws.bsv_plan_cat_receive_discovery_behind_cursor():
  {==}

def Laws.bsv_plan_cat_receive_discovery_old_generation():
  {==}

def Laws.bsv_plan_cat_receive_discovery_unknown_generation():
  {==}

def Laws.bsv_plan_cat_receive_discovery_source_mismatch():
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_allowed():
  {==}

def Laws.bsv_plan_cat_receive_discovery_port_internalize():
  {==}

# ==============================================================================
# Outpoint / origin / provenance-remittance contracts
# (bsv-plan-cat-ordinal-provenance)
# ==============================================================================

def Laws.bsv_plan_cat_ordinal_provenance_outpoint_ok_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_outpoint_short_txid_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_outpoint_text_underscore_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_outpoint_text_dot_normalize_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_outpoint_text_vout_overflow_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_outpoint_text_leading_zero_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_one_sat_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_one_sat_reject_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_basket_1sat_ok_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_basket_1sat_reject_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_provenance_v2_ok_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_provenance_version_reject_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_provenance_tip_mismatch_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_provenance_origin_mismatch_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_provenance_beef_base64_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_remittance_ok_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_remittance_bad_origin_fixture():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_graph_validator_port_fixture():
  {==}

def Laws.bsv_plan_cat_inscriptions_envelope_case_a_fixture():
  {==}

def Laws.bsv_plan_cat_inscriptions_envelope_missing_content_type_fixture():
  {==}

def Laws.bsv_plan_cat_inscriptions_transcript_case_a_fixture():
  {==}

def Laws.bsv_plan_cat_inscriptions_transcript_stranded_fixture():
  {==}

def Laws.bsv_plan_cat_inscriptions_reveal_public_case_a_fixture():
  {==}

def Laws.bsv_plan_cat_inscriptions_grant_canonical_bytes_fixture():
  {==}

def Laws.bsv_plan_cat_inscriptions_wrap_case_c_fixture():
  {==}

def Laws.bsv_plan_cat_inscriptions_key_release_port_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_op_deploy_mint_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_op_amt_max_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_op_amt_over_max_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_op_amt_leading_zero_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_op_auth_forbids_amt_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_op_id_bad_hex_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_op_dec_19_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_basket_bsv21_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_basket_reject_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_basket_eligibility_value_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_basket_eligibility_authority_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_envelope_atomic_fixture():
  {==}

def Laws.bsv_plan_cat_bsv21_sigma_port_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_value_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_value_36_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_deploy_fixed_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_deploy_authority_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_authority_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_bad_id_len_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_id_36_vout0_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_amount_zero_push_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_max_amount_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_nonminimal_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_balance_ok_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_balance_over_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_balance_mint_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_id_text_fixture():
  {==}

def Laws.bsv_plan_cat_onecolor_coin_id_text_v7_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_asset_id_derive_aa_0_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_asset_id_derive_aa_5_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_asset_id_derive_one_0_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_output_deploy_fixed_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_output_held_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_output_capped_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_output_over_max_amount_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_output_bad_marker_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_bnt_ipt_marker_disjoint_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_ipt_one_key_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_claim_ok_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_claim_descending_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_claim_unknown_flag_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_envelope_ok_fixture():
  {==}

def Laws.bsv_plan_cat_native_assets_proof_package_ok_fixture():
  {==}

# PROOF: certificate field-scope repair (bsv-plan-cert-grant-field-scope), by reflexivity.
def Laws.bsv_plan_cat_permissions_cert_fields_subset_grant():
  {==}

def Laws.bsv_plan_cat_permissions_cert_fields_reordered_grant():
  {==}

def Laws.bsv_plan_cat_permissions_cert_fields_extra_field_reject():
  {==}

def Laws.bsv_plan_cat_permissions_cert_fields_wrong_verifier():
  {==}

def Laws.bsv_plan_cat_permissions_cert_legacy_missing_scope():
  {==}

# PROOF: BRC-181 window bounds (bsv-plan-spend-policy-window-bounds), by reflexivity.
def Laws.bsv_plan_cat_spend_policy_period_window_zero():
  {==}

def Laws.bsv_plan_cat_spend_policy_rate_window_zero():
  {==}

def Laws.bsv_plan_cat_spend_policy_window_lower_boundary():
  {==}

# PROOF: asset permission scheme boundaries (bsv-plan-cat-asset-permissions), by reflexivity.
def Laws.bsv_plan_cat_asset_permissions_view_collection_approved():
  {==}

def Laws.bsv_plan_cat_asset_permissions_unknown_scope_reject():
  {==}

def Laws.bsv_plan_cat_asset_permissions_mismatched_selector_reject():
  {==}

def Laws.bsv_plan_cat_asset_permissions_approval_missing_reject():
  {==}

# PROOF: wallet asset profile boundaries (bsv-plan-cat-wallet-assets), by reflexivity.
def Laws.bsv_plan_cat_wallet_assets_profile_1sat_ok():
  {==}

def Laws.bsv_plan_cat_wallet_assets_unknown_profile_reject():
  {==}

def Laws.bsv_plan_cat_wallet_assets_209_declaration_ok():
  {==}

def Laws.bsv_plan_cat_wallet_assets_209_over_limit_reject():
  {==}

# PROOF: action boundaries (bsv-plan-cat-actions), by reflexivity.
def Laws.bsv_plan_cat_actions_create_ok():
  {==}

def Laws.bsv_plan_cat_actions_create_zero_satoshis_reject():
  {==}

def Laws.bsv_plan_cat_actions_redeem_duplicate_reject():
  {==}

def Laws.bsv_plan_cat_actions_internalize_key_reject():
  {==}

# ==============================================================================
# PROOF: Outpoint metadata (bsv-plan-cat-outpoint-metadata), by reflexivity.
# ==============================================================================

def Laws.bsv_plan_cat_outpoint_metadata_association_ok_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_association_update_matching_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_association_update_mismatch_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_row_update_matching_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_row_update_mismatch_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_envelope_vector1_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_envelope_bad_magic_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_envelope_iterations_out_of_bounds_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_offsets_ok_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_offsets_reversed_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_cursor_bad_since_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_id_map_conflict_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_export_header_bad_version_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_merge_delta_mismatch_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_cycle_complete_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_timestamp_ok_fixture():
  {==}

def Laws.bsv_plan_cat_outpoint_metadata_advance_complete_with_max_fixture():
  {==}

# ==============================================================================
# PROOF: Legacy Merkle paths (bsv-plan-cat-legacy-merkle), by reflexivity.
# ==============================================================================

def Laws.bsv_plan_cat_legacy_merkle_binary_path_roundtrip_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_compound_path_roundtrip_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_compound_extract_json_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_legacy_to_json_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_legacy_to_bump_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_binary_truncated_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_compound_truncated_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_compound_height_too_big_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_compound_missing_sibling_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_compound_txid_mismatch_fixture():
  {==}

def Laws.bsv_plan_cat_legacy_merkle_legacy_to_bump_empty_fixture():
  {==}

# ==============================================================================
# PROOF: Subject evidence contracts (bsv-plan-cat-subject-evidence), by reflexivity.
# ==============================================================================

def Laws.bsv_plan_cat_subject_evidence_subject_parse_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_subject_roundtrip_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_outpoint_parse_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_outpoint_roundtrip_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_subject_truncated_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_outpoint_truncated_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_subject_bad_prefix_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_v1_body_rejected_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_subject_binding_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_subject_binding_mismatch_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_outpoint_binding_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_outpoint_binding_mismatch_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_s1_validate_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_s6_validate_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_s1_canonical_emit_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_s6_canonical_emit_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_fully_anchored_lie_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_validated_all_lie_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_port_available():
  {==}


def Laws.bsv_plan_cat_subject_evidence_payment_validated_not_fully_anchored_fixture():
  {==}

def Laws.bsv_plan_cat_subject_evidence_payment_validated_without_ancestors_fixture():
  {==}

# ==============================================================================
# PROOF: Output knowledge and source adapters (bsv-plan-cat-output-knowledge),
# by reflexivity.
# ==============================================================================

def Laws.bsv_plan_cat_output_knowledge_validate_batch_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_bad_scope_provenance_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_bad_scope_coverage_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_bad_scope_observation_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_finite_nonzero_sequence_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_groups_not_ascending_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_apply_output_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_apply_withdraw_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_apply_reentry_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_stale_replay_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_pending_fence_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_stage_snapshot_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_apply_pending_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_snapshot_publish_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_equivocation_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_dedup_identical_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_distinct_key_not_equivocation_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_pairs_sorted_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_pairs_not_sorted_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_expired_boundary_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_not_expired_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_spent_without_evidence_rejected_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_needed_backend_fixture():
  {==}

def Laws.bsv_plan_cat_output_knowledge_empty_inputs_never_consume(txid, vout):
  {==}

def Laws.bsv_plan_cat_output_knowledge_verification_port_available():
  {==}

def Laws.bsv_plan_cat_output_knowledge_port_unavailable_fixture():
  {==}

# ==============================================================================
# PROOF: Bitcoin Script ASM grammars (bsv-plan-cat-asm), by reflexivity.
# ==============================================================================

def Laws.bsv_plan_cat_asm_encode_p2pkh_fixture():
  {==}

def Laws.bsv_plan_cat_asm_roundtrip_fixture():
  {==}

def Laws.bsv_plan_cat_asm_encode_false_fixture():
  {==}

def Laws.bsv_plan_cat_asm_encode_true_fixture():
  {==}

def Laws.bsv_plan_cat_asm_alias_false_fixture():
  {==}

def Laws.bsv_plan_cat_asm_alias_true_fixture():
  {==}

def Laws.bsv_plan_cat_asm_unknown_encode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_unknown_decode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_bad_hex_decode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_odd_hex_decode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_push_75_boundary_fixture():
  {==}

def Laws.bsv_plan_cat_asm_push_76_boundary_fixture():
  {==}

def Laws.bsv_plan_cat_asm_era_2mul_chronicles_fixture():
  {==}

def Laws.bsv_plan_cat_asm_era_2mul_legacy_fixture():
  {==}

def Laws.bsv_plan_cat_asm_reserved_opcode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_pseudo_opcode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_invalid_opcode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_reserved_encode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_truncation_encode_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_assemble_vector_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_string_push_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_hex_push_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_digit_numbers_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_template_unbound_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_unknown_name_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_comment_stripped_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_boundaries_stripped_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_string_utf8_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_odd_hex_fixture():
  {==}

def Laws.bsv_plan_cat_asm_basm_string_unterminated_fixture():
  {==}

def Laws.bsv_plan_cat_asm_needed_backend_fixture():
  {==}

def Laws.bsv_plan_cat_asm_port_unavailable_fixture():
  {==}

# PROOF: wallet permission decision (bsv-plan-wallet-permissions), by reflexivity.
def Laws.bsv_plan_wallet_permissions_level0_open():
  {==}

def Laws.bsv_plan_wallet_permissions_unknown_basket_scheme_reject():
  {==}

def Laws.bsv_plan_wallet_permissions_origin_mismatch_reject():
  {==}

def Laws.bsv_plan_wallet_permissions_revoked_grant_reject():
  {==}

def Laws.bsv_plan_wallet_permissions_approval_event_grant():
  {==}

# PROOF (wave 6, A02): method/nonce-unbound events cannot authorize; closed
# reductions through find_event to the no-grant prompt.
def Laws.bsv_plan_wallet_permissions_wrong_method_event_ignored():
  {==}

def Laws.bsv_plan_wallet_permissions_empty_nonce_event_ignored():
  {==}

def Laws.bsv_plan_wallet_permissions_spend_over_grant_reject():
  {==}

def Laws.bsv_plan_wallet_permissions_method_op_mismatch_reject():
  {==}

# PROOF: BRC-100/73/98/99/116 originator binding, extension registry, and DSAP allowance (bsv-plan-wallet-brc100-permissions).
def Laws.bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp(e, orig_match, method, op):
  match orig_match:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_permissions_wrong_originator_event_ignored(ev_orig, approved, ev_op, ev_method, nonce, req_orig, req_method, req_op):
  Laws.bsv_plan_wallet_brc100_permissions_fresh_event_origin_imp(
    WP.ApprovalEvent{ev_orig, approved, ev_op, ev_method, nonce},
    WP.bytes_eq(ev_orig, req_orig),
    req_method,
    req_op)

def Laws.bsv_plan_wallet_brc100_permissions_find_event_step_ignores_other(e, t, orig, method, op, hit, m, eq_m, ih):
  match m:
    case False{}:
      Equal.trans(Maybe<&2, Bool>,
        WP.find_event.go(t, orig, method, op, WP.fresh_event_hit2(e, orig, method, op, hit)),
        WP.find_event.go(WP.filter_events_for_originator(t, orig), orig, method, op, WP.fresh_event_hit2(e, orig, method, op, hit)),
        WP.find_event.go(WP.filter_events_for_originator(t, orig), orig, method, op, hit),
        ih,
        Equal.cong(Maybe<&2, Bool>, Maybe<&2, Bool>,
          h => WP.find_event.go(WP.filter_events_for_originator(t, orig), orig, method, op, h),
          WP.fresh_event_hit2(e, orig, method, op, hit),
          hit,
          WalletPermProofs.hit2_of_mismatch_perm(e, orig, method, op, hit, eq_m)))
    case True{}:
      ih

def Laws.bsv_plan_wallet_brc100_permissions_find_event_go_ignores_other_originators(events, orig, method, op, hit):
  match events:
    case Nil{}:
      {==}
    case +e <> +t:
      Laws.bsv_plan_wallet_brc100_permissions_find_event_step_ignores_other(
        e, t, orig, method, op, hit, WP.bytes_eq(WP.e_originator(e), orig), {==},
        Laws.bsv_plan_wallet_brc100_permissions_find_event_go_ignores_other_originators(
          t, orig, method, op, WP.fresh_event(e, orig, method, op, hit)))

def Laws.bsv_plan_wallet_brc100_permissions_find_event_ignores_other_originators(events, orig, method, op):
  Laws.bsv_plan_wallet_brc100_permissions_find_event_go_ignores_other_originators(events, orig, method, op, None{})

def Laws.bsv_plan_wallet_brc100_permissions_step2_ignores_other_originator_events(orig, method, op, grants, events, now, ledger, unknown_ext, level0):
  match unknown_ext:
    case True{}:
      {==}
    case False{}:
      match level0:
        case True{}:
          {==}
        case False{}:
          Equal.cong(Maybe<&2, Bool>, WP.WalletDecision,
            ef => WP.decide_wallet_step3(orig, method, op, grants, now, ledger, WP.decide_wallet_with_events(ef)),
            WP.find_event(events, orig, method, op),
            WP.find_event(WP.filter_events_for_originator(events, orig), orig, method, op),
            Laws.bsv_plan_wallet_brc100_permissions_find_event_ignores_other_originators(events, orig, method, op))

def Laws.bsv_plan_wallet_brc100_permissions_step1_ignores_other_originator_events(orig, method, op, grants, events, now, ledger, kind_ok, level_ok, status_ok, level0, unknown_ext):
  match kind_ok:
    case False{}:
      {==}
    case True{}:
      match level_ok:
        case False{}:
          {==}
        case True{}:
          match status_ok:
            case True{}:
              {==}
            case False{}:
              Laws.bsv_plan_wallet_brc100_permissions_step2_ignores_other_originator_events(
                orig, method, op, grants, events, now, ledger, unknown_ext, level0)

def Laws.bsv_plan_wallet_brc100_permissions_decide_ignores_other_originator_events(orig, method, op, grants, events, now, reg, ledger):
  Laws.bsv_plan_wallet_brc100_permissions_step1_ignores_other_originator_events(
    orig, method, op, grants, events, now, ledger,
    WP.final_kind_check(method, op),
    WP.op_supported(op),
    WP.status_method(method),
    WP.level0_open(op),
    WP.unknown_extension(op, reg))

def Laws.bsv_plan_wallet_brc100_permissions_ledger_step_ignores_other(h, t, orig, m, eq_m, ih):
  match m:
    case False{}:
      ih
    case True{}:
      Equal.trans(Result<&2, &2, U64.AmountError, U64.U64>,
        WP.u64_add_res(WP.ledger_spent_sum(t, orig), WP.spend_entry_satoshis(h)),
        WP.u64_add_res(WP.ledger_spent_sum(WP.filter_ledger_for_originator(t, orig), orig), WP.spend_entry_satoshis(h)),
        WP.ledger_spent_step(WP.spend_entry_satoshis(h), WP.bytes_eq(WP.spend_entry_originator(h), orig), WP.ledger_spent_sum(WP.filter_ledger_for_originator(t, orig), orig)),
        Equal.cong(Result<&2, &2, U64.AmountError, U64.U64>, Result<&2, &2, U64.AmountError, U64.U64>,
          r => WP.u64_add_res(r, WP.spend_entry_satoshis(h)),
          WP.ledger_spent_sum(t, orig),
          WP.ledger_spent_sum(WP.filter_ledger_for_originator(t, orig), orig),
          ih),
        Equal.cong(Bool, Result<&2, &2, U64.AmountError, U64.U64>,
          b => WP.ledger_spent_step(WP.spend_entry_satoshis(h), b, WP.ledger_spent_sum(WP.filter_ledger_for_originator(t, orig), orig)),
          True{},
          WP.bytes_eq(WP.spend_entry_originator(h), orig),
          Equal.sym(Bool, WP.bytes_eq(WP.spend_entry_originator(h), orig), True{}, eq_m)))

def Laws.bsv_plan_wallet_brc100_permissions_ledger_ignores_other_originators(ledger, orig):
  match ledger:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_wallet_brc100_permissions_ledger_step_ignores_other(
        h, t, orig, WP.bytes_eq(WP.spend_entry_originator(h), orig), {==},
        Laws.bsv_plan_wallet_brc100_permissions_ledger_ignores_other_originators(t, orig))

def Laws.bsv_plan_wallet_brc100_permissions_step3_ignores_other_originator_spend(orig, method, op, grants, now, ledger, with_events):
  match with_events:
    case WP.PermitAuthorized{reason}:
      {==}
    case WP.PermitDenied{reason}:
      {==}
    case WP.PermitPromptRequired{reason}:
      Equal.cong(Result<&2, &2, U64.AmountError, U64.U64>, WP.WalletDecision,
        ps => WP.decide_wallet_grants2(grants, op, now, WP.PermitPromptRequired{reason}, WP.any_grant_matches(grants, op, now, orig, ps)),
        WP.ledger_spent_sum(ledger, orig),
        WP.ledger_spent_sum(WP.filter_ledger_for_originator(ledger, orig), orig),
        Laws.bsv_plan_wallet_brc100_permissions_ledger_ignores_other_originators(ledger, orig))
    case WP.PermitUnknownExtension{reason}:
      Equal.cong(Result<&2, &2, U64.AmountError, U64.U64>, WP.WalletDecision,
        ps => WP.decide_wallet_grants2(grants, op, now, WP.PermitUnknownExtension{reason}, WP.any_grant_matches(grants, op, now, orig, ps)),
        WP.ledger_spent_sum(ledger, orig),
        WP.ledger_spent_sum(WP.filter_ledger_for_originator(ledger, orig), orig),
        Laws.bsv_plan_wallet_brc100_permissions_ledger_ignores_other_originators(ledger, orig))

def Laws.bsv_plan_wallet_brc100_permissions_step2_ignores_other_originator_spend(orig, method, op, grants, events, now, ledger, unknown_ext, level0):
  match unknown_ext:
    case True{}:
      {==}
    case False{}:
      match level0:
        case True{}:
          {==}
        case False{}:
          Laws.bsv_plan_wallet_brc100_permissions_step3_ignores_other_originator_spend(
            orig, method, op, grants, now, ledger, WP.decide_wallet_with_events(WP.find_event(events, orig, method, op)))

def Laws.bsv_plan_wallet_brc100_permissions_step1_ignores_other_originator_spend(orig, method, op, grants, events, now, ledger, kind_ok, level_ok, status_ok, level0, unknown_ext):
  match kind_ok:
    case False{}:
      {==}
    case True{}:
      match level_ok:
        case False{}:
          {==}
        case True{}:
          match status_ok:
            case True{}:
              {==}
            case False{}:
              Laws.bsv_plan_wallet_brc100_permissions_step2_ignores_other_originator_spend(
                orig, method, op, grants, events, now, ledger, unknown_ext, level0)

def Laws.bsv_plan_wallet_brc100_permissions_decide_ignores_other_originator_spend(orig, method, op, grants, events, now, reg, ledger):
  Laws.bsv_plan_wallet_brc100_permissions_step1_ignores_other_originator_spend(
    orig, method, op, grants, events, now, ledger,
    WP.final_kind_check(method, op),
    WP.op_supported(op),
    WP.status_method(method),
    WP.level0_open(op),
    WP.unknown_extension(op, reg))

def Laws.bsv_plan_wallet_brc100_permissions_spending_prior_overflow_rejected(authorized, err, req):
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_spending_add_overflow_rejected(authorized, err):
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_imp_not_self(b):
  match b:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_permissions_spending_over_limit_rejected(authorized, total):
  Laws.bsv_plan_wallet_brc100_permissions_imp_not_self(WP.u64_ge(authorized, total))

def Laws.bsv_plan_wallet_brc100_permissions_unknown_extension_always_rejected(orig, method, op, grants, events, now, ledger, level0):
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_apply_denied_preserves_ledger(orig, op, ledger, reason):
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_apply_prompt_preserves_ledger(orig, op, ledger, reason):
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_apply_unknown_ext_preserves_ledger(orig, op, ledger, reason):
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_apply_authorized_spend_records_entry(orig, sats, ledger, reason):
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_bytes_eq_rejects_prefix():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_first_word_multi_token():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_basket_multi_token_registered():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_basket_missing_payload_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_basket_reserved_app_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_basket_prefix_collision_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_protocol_unregistered_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_protocol_registered_multi_token_ok():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_cross_namespace_rejected():
  {==}


# PROOF: wallet query boundaries (bsv-plan-wallet-queries), by reflexivity.
def Laws.bsv_plan_wallet_queries_authorized_list_savings():
  {==}

def Laws.bsv_plan_wallet_queries_empty_tag_filter_ok():
  {==}

def Laws.bsv_plan_wallet_queries_balance_gt_32bit_exact():
  {==}

def Laws.bsv_plan_wallet_queries_duplicate_identity_deduped():
  {==}

def Laws.bsv_plan_wallet_queries_module_balance_reject():
  {==}

def Laws.bsv_plan_wallet_queries_unauthorized_denial():
  {==}

# PROOF: BRC-100 / BRC-112 spendability exclusion (bsv-plan-wallet-brc100-queries).
def Laws.bsv_plan_wallet_brc100_queries_andb_true_right(a):
  match a:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_queries_andb_assoc(a, b, c):
  match a:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_queries_imp_refl(a):
  match a:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_queries_imp_true_right(a):
  match a:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_queries_all_spendable_append(xs, ys):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      Equal.trans(Bool,
        WQ.andb(WQ.row_spendable_of(h), WQ.all_spendable(List.append(&2, WQ.OutputRow, t, ys))),
        WQ.andb(WQ.row_spendable_of(h), WQ.andb(WQ.all_spendable(t), WQ.all_spendable(ys))),
        WQ.andb(WQ.andb(WQ.row_spendable_of(h), WQ.all_spendable(t)), WQ.all_spendable(ys)),
        Equal.cong(Bool, Bool, c => WQ.andb(WQ.row_spendable_of(h), c),
          WQ.all_spendable(List.append(&2, WQ.OutputRow, t, ys)),
          WQ.andb(WQ.all_spendable(t), WQ.all_spendable(ys)),
          Laws.bsv_plan_wallet_brc100_queries_all_spendable_append(t, ys)),
        Equal.sym(Bool,
          WQ.andb(WQ.andb(WQ.row_spendable_of(h), WQ.all_spendable(t)), WQ.all_spendable(ys)),
          WQ.andb(WQ.row_spendable_of(h), WQ.andb(WQ.all_spendable(t), WQ.all_spendable(ys))),
          Laws.bsv_plan_wallet_brc100_queries_andb_assoc(WQ.row_spendable_of(h), WQ.all_spendable(t), WQ.all_spendable(ys))))

def Laws.bsv_plan_wallet_brc100_queries_all_spendable_append_spendable(xs, txid, idx, basket, tags, sats, created):
  Equal.trans(Bool,
    WQ.all_spendable(List.append(&2, WQ.OutputRow, xs, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}])),
    WQ.andb(WQ.all_spendable(xs), True{}),
    WQ.all_spendable(xs),
    Laws.bsv_plan_wallet_brc100_queries_all_spendable_append(xs, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}]),
    Laws.bsv_plan_wallet_brc100_queries_andb_true_right(WQ.all_spendable(xs)))

def Laws.bsv_plan_wallet_brc100_queries_fold_sum_preserves_all_spendable(txid, idx, basket, tags, sats, created, acc, pairs, acc_sum, ovf, sum_result):
  match sum_result:
    case Done{v}:
      Laws.bsv_plan_wallet_brc100_queries_all_spendable_append_spendable(acc, txid, idx, basket, tags, sats, created)
    case Fail{e}:
      Laws.bsv_plan_wallet_brc100_queries_all_spendable_append_spendable(acc, txid, idx, basket, tags, sats, created)

def Laws.bsv_plan_wallet_brc100_queries_fold_dup_preserves_all_spendable(txid, idx, basket, tags, sats, created, acc, pairs, acc_sum, ovf, dup):
  match dup:
    case True{}:
      {==}
    case False{}:
      Laws.bsv_plan_wallet_brc100_queries_fold_sum_preserves_all_spendable(
        txid, idx, basket, tags, sats, created, acc, pairs, acc_sum, ovf,
        U64.add(acc_sum, sats))

def Laws.bsv_plan_wallet_brc100_queries_fold_filter_preserves_all_spendable(txid, idx, basket, tags, sats, created, filter, acc, pairs, acc_sum, ovf, matched):
  match matched:
    case True{}:
      Laws.bsv_plan_wallet_brc100_queries_fold_dup_preserves_all_spendable(
        txid, idx, basket, tags, sats, created, acc, pairs, acc_sum, ovf,
        WQ.outpoint_dup(pairs, WQ.PairKey{txid, idx}, False{}))
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_queries_fold_preserves_all_spendable(h, filter, acc, pairs, acc_sum, ovf):
  match h:
    case WQ.OutputRow{+txid, +idx, +basket, +tags, +sats, spendable, +created}:
      match spendable:
        case True{}:
          Laws.bsv_plan_wallet_brc100_queries_fold_filter_preserves_all_spendable(
            txid, idx, basket, tags, sats, created, filter, acc, pairs, acc_sum, ovf,
            WQ.output_filter_match_fields(WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}, filter))
        case False{}:
          {==}

def Laws.bsv_plan_wallet_brc100_queries_select_outputs_go_all_spendable(rows, filter, acc, pairs, acc_sum, ovf):
  match rows:
    case Nil{}:
      {==}
    case +h <> +t:
      Equal.trans(Bool,
        WQ.all_spendable(WQ.select_rows(WQ.select_outputs_go(t, filter,
          WQ.RowFlow.rows(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)),
          WQ.RowFlow.pairs(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)),
          WQ.RowFlow.sum(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)),
          WQ.RowFlow.ovf(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf))))),
        WQ.all_spendable(WQ.RowFlow.rows(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf))),
        WQ.all_spendable(acc),
        Laws.bsv_plan_wallet_brc100_queries_select_outputs_go_all_spendable(t, filter,
          WQ.RowFlow.rows(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)),
          WQ.RowFlow.pairs(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)),
          WQ.RowFlow.sum(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf)),
          WQ.RowFlow.ovf(WQ.fold_row_outputs(h, filter, acc, pairs, acc_sum, ovf))),
        Laws.bsv_plan_wallet_brc100_queries_fold_preserves_all_spendable(h, filter, acc, pairs, acc_sum, ovf))

def Laws.bsv_plan_wallet_brc100_queries_select_outputs_all_spendable(rows, filter):
  Laws.bsv_plan_wallet_brc100_queries_select_outputs_go_all_spendable(rows, filter, Nil{}, Nil{}, WQ.u64_zero(), False{})

def Laws.bsv_plan_wallet_brc100_queries_paginate_go_preserves_all_spendable(rows, room, skip, offset, limit, index, emitted, acc):
  match rows:
    case Nil{}:
      Laws.bsv_plan_wallet_brc100_queries_imp_refl(WQ.all_spendable(acc))
    case +h <> +t:
      match h:
        case WQ.OutputRow{+txid, +idx, +basket, +tags, +sats, spendable, +created}:
          match spendable:
            case False{}:
              {==}
            case True{}:
              match room:
                case False{}:
                  Laws.bsv_plan_wallet_brc100_queries_paginate_go_preserves_all_spendable(
                    t, False{}, U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), emitted, acc)
                case True{}:
                  match skip:
                    case True{}:
                      Laws.bsv_plan_wallet_brc100_queries_paginate_go_preserves_all_spendable(
                        t, U32.is_lt(emitted, limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), emitted, acc)
                    case False{}:
                      Equal.trans(Bool,
                        WQ.imp_bool(
                          WQ.andb(WQ.all_spendable(t), WQ.all_spendable(acc)),
                          WQ.all_spendable(WQ.paginate_outputs_go(
                            t, U32.is_lt(U32.add(emitted, 1), limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), U32.add(emitted, 1),
                            List.append(&2, WQ.OutputRow, acc, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}])))),
                        WQ.imp_bool(
                          WQ.andb(WQ.all_spendable(t), WQ.all_spendable(List.append(&2, WQ.OutputRow, acc, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}]))),
                          WQ.all_spendable(WQ.paginate_outputs_go(
                            t, U32.is_lt(U32.add(emitted, 1), limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), U32.add(emitted, 1),
                            List.append(&2, WQ.OutputRow, acc, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}])))),
                        True{},
                        Equal.cong(Bool, Bool,
                          c => WQ.imp_bool(
                            WQ.andb(WQ.all_spendable(t), c),
                            WQ.all_spendable(WQ.paginate_outputs_go(
                              t, U32.is_lt(U32.add(emitted, 1), limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), U32.add(emitted, 1),
                              List.append(&2, WQ.OutputRow, acc, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}])))),
                          WQ.all_spendable(acc),
                          WQ.all_spendable(List.append(&2, WQ.OutputRow, acc, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}])),
                          Equal.sym(Bool,
                            WQ.all_spendable(List.append(&2, WQ.OutputRow, acc, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}])),
                            WQ.all_spendable(acc),
                            Laws.bsv_plan_wallet_brc100_queries_all_spendable_append_spendable(acc, txid, idx, basket, tags, sats, created))),
                        Laws.bsv_plan_wallet_brc100_queries_paginate_go_preserves_all_spendable(
                          t, U32.is_lt(U32.add(emitted, 1), limit), U32.is_lt(U32.add(index, 1), offset), offset, limit, U32.add(index, 1), U32.add(emitted, 1),
                          List.append(&2, WQ.OutputRow, acc, [WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}])))

def Laws.bsv_plan_wallet_brc100_queries_answer_rows_match_imp_spendable(newest, limit, offset, picked):
  match picked:
    case WQ.OutputSelect{+selected, sum_v, ovf}:
      match ovf:
        case True{}:
          Laws.bsv_plan_wallet_brc100_queries_imp_true_right(WQ.all_spendable(selected))
        case False{}:
          %Equal.trans(Bool,
            WQ.all_spendable(WQ.output_order(newest, selected)),
            WQ.andb(WQ.all_spendable(selected), True{}),
            WQ.all_spendable(selected),
            WQProofs.order_spendable(newest, selected),
            Laws.bsv_plan_wallet_brc100_queries_andb_true_right(WQ.all_spendable(selected))) :
            {WQ.imp_bool(_, WQ.all_spendable(WQ.paginate_outputs(WQ.output_order(newest, selected), offset, limit))) == True{} : Bool}
          Equal.trans(Bool,
            WQ.imp_bool(WQ.all_spendable(WQ.output_order(newest, selected)), WQ.all_spendable(WQ.paginate_outputs(WQ.output_order(newest, selected), offset, limit))),
            WQ.imp_bool(WQ.andb(WQ.all_spendable(WQ.output_order(newest, selected)), True{}), WQ.all_spendable(WQ.paginate_outputs(WQ.output_order(newest, selected), offset, limit))),
            True{},
            Equal.cong(Bool, Bool,
              c => WQ.imp_bool(c, WQ.all_spendable(WQ.paginate_outputs(WQ.output_order(newest, selected), offset, limit))),
              WQ.all_spendable(WQ.output_order(newest, selected)),
              WQ.andb(WQ.all_spendable(WQ.output_order(newest, selected)), True{}),
              Equal.sym(Bool,
                WQ.andb(WQ.all_spendable(WQ.output_order(newest, selected)), True{}),
                WQ.all_spendable(WQ.output_order(newest, selected)),
                Laws.bsv_plan_wallet_brc100_queries_andb_true_right(WQ.all_spendable(WQ.output_order(newest, selected))))),
            Laws.bsv_plan_wallet_brc100_queries_paginate_go_preserves_all_spendable(
              WQ.output_order(newest, selected), U32.is_lt(0, limit), U32.is_lt(0, offset), offset, limit, 0, 0, Nil{}))

def Laws.bsv_plan_wallet_brc100_queries_query_rows_spendable(newest, filter, limit, offset, rows):
  Equal.trans(Bool,
    WQ.outcome_rows_spendable(WQ.query_rows(newest, filter, limit, offset, rows)),
    WQ.imp_bool(WQ.all_spendable(WQ.select_rows(WQ.select_outputs(rows, filter))), WQ.outcome_rows_spendable(WQ.answer_rows_match(newest, limit, offset, WQ.select_outputs(rows, filter)))),
    True{},
    Equal.cong(Bool, Bool,
      c => WQ.imp_bool(c, WQ.outcome_rows_spendable(WQ.answer_rows_match(newest, limit, offset, WQ.select_outputs(rows, filter)))),
      True{},
      WQ.all_spendable(WQ.select_rows(WQ.select_outputs(rows, filter))),
      Equal.sym(Bool,
        WQ.all_spendable(WQ.select_rows(WQ.select_outputs(rows, filter))),
        True{},
        Laws.bsv_plan_wallet_brc100_queries_select_outputs_all_spendable(rows, filter))),
    Laws.bsv_plan_wallet_brc100_queries_answer_rows_match_imp_spendable(newest, limit, offset, WQ.select_outputs(rows, filter)))

def Laws.bsv_plan_wallet_brc100_queries_answer_balance_match_spendable(picked):
  match picked:
    case WQ.OutputSelect{selected, sum_v, ovf}:
      match ovf:
        case True{}:
          {==}
        case False{}:
          {==}

def Laws.bsv_plan_wallet_brc100_queries_query_balance_spendable(filter, b, rows, is_module):
  match is_module:
    case True{}:
      {==}
    case False{}:
      WQProofs.balance_target_spendable(filter, WQ.strip_balance(b), rows,
        WQ.or_bool(WQ.is_empty_bytes(WQ.strip_balance(b)), WQ.is_32(WQ.strip_balance(b))))

def Laws.bsv_plan_wallet_brc100_queries_query_with_basket_spendable(newest, filter, limit, offset, rows, b, is_balance):
  match is_balance:
    case True{}:
      Laws.bsv_plan_wallet_brc100_queries_query_balance_spendable(filter, b, rows, WQ.p_space_starts(WQ.strip_balance(b)))
    case False{}:
      Laws.bsv_plan_wallet_brc100_queries_query_rows_spendable(newest, filter, limit, offset, rows)

def Laws.bsv_plan_wallet_brc100_queries_list_outputs_only_spendable(q, rows):
  match q:
    case WQ.Query100{filter, +limit, +offset, perm}:
      match filter:
        case WQ.OutFilter{basket, +tags, +mode, +min_time, +max_time}:
          match basket:
            case None{}:
              match perm:
                case WP.PermitAuthorized{reason}:
                  Laws.bsv_plan_wallet_brc100_queries_query_rows_spendable(False{},
                    WQ.OutFilter{None{}, tags, mode, min_time, max_time}, limit, offset, rows)
                case WP.PermitDenied{reason}:
                  {==}
                case WP.PermitPromptRequired{reason}:
                  {==}
                case WP.PermitUnknownExtension{reason}:
                  {==}
            case Some{+b}:
              match perm:
                case WP.PermitAuthorized{reason}:
                  Laws.bsv_plan_wallet_brc100_queries_query_with_basket_spendable(False{},
                    WQ.OutFilter{Some{b}, tags, mode, min_time, max_time}, limit, offset, rows, b, WQ.has_balance_prefix(b))
                case WP.PermitDenied{reason}:
                  {==}
                case WP.PermitPromptRequired{reason}:
                  {==}
                case WP.PermitUnknownExtension{reason}:
                  {==}
    case WQ.QueryNewest{filter, +limit, +offset, perm}:
      match filter:
        case WQ.OutFilter{basket, +tags, +mode, +min_time, +max_time}:
          match basket:
            case None{}:
              match perm:
                case WP.PermitAuthorized{reason}:
                  Laws.bsv_plan_wallet_brc100_queries_query_rows_spendable(True{},
                    WQ.OutFilter{None{}, tags, mode, min_time, max_time}, limit, offset, rows)
                case WP.PermitDenied{reason}:
                  {==}
                case WP.PermitPromptRequired{reason}:
                  {==}
                case WP.PermitUnknownExtension{reason}:
                  {==}
            case Some{+b}:
              match perm:
                case WP.PermitAuthorized{reason}:
                  Laws.bsv_plan_wallet_brc100_queries_query_with_basket_spendable(True{},
                    WQ.OutFilter{Some{b}, tags, mode, min_time, max_time}, limit, offset, rows, b, WQ.has_balance_prefix(b))
                case WP.PermitDenied{reason}:
                  {==}
                case WP.PermitPromptRequired{reason}:
                  {==}
                case WP.PermitUnknownExtension{reason}:
                  {==}

def Laws.bsv_plan_wallet_brc100_queries_output_filter_rejects_nonspendable(txid, idx, basket, tags, sats, created, filter):
  {==}

def Laws.bsv_plan_wallet_brc100_queries_select_outputs_go_ignores_nonspendable(rows, filter, acc, pairs, acc_sum, ovf):
  match rows:
    case Nil{}:
      {==}
    case +h <> +t:
      match h:
        case WQ.OutputRow{+txid, +idx, +basket, +tags, +sats, spendable, +created}:
          match spendable:
            case True{}:
              Laws.bsv_plan_wallet_brc100_queries_select_outputs_go_ignores_nonspendable(
                t, filter,
                WQ.RowFlow.rows(WQ.fold_row_outputs(WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}, filter, acc, pairs, acc_sum, ovf)),
                WQ.RowFlow.pairs(WQ.fold_row_outputs(WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}, filter, acc, pairs, acc_sum, ovf)),
                WQ.RowFlow.sum(WQ.fold_row_outputs(WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}, filter, acc, pairs, acc_sum, ovf)),
                WQ.RowFlow.ovf(WQ.fold_row_outputs(WQ.OutputRow{txid, idx, basket, tags, sats, True{}, created}, filter, acc, pairs, acc_sum, ovf)))
            case False{}:
              Laws.bsv_plan_wallet_brc100_queries_select_outputs_go_ignores_nonspendable(
                t, filter, acc, pairs, acc_sum, ovf)

def Laws.bsv_plan_wallet_brc100_queries_select_outputs_ignores_nonspendable(rows, filter):
  Laws.bsv_plan_wallet_brc100_queries_select_outputs_go_ignores_nonspendable(rows, filter, Nil{}, Nil{}, WQ.u64_zero(), False{})

def Laws.bsv_plan_wallet_brc100_queries_query_balance_ignores_nonspendable(filter, b, rows, is_module):
  match is_module:
    case True{}:
      {==}
    case False{}:
      WQProofs.balance_target_ignores_nonspendable(
        filter, WQ.strip_balance(b),
        rows,
        WQ.or_bool(WQ.is_empty_bytes(WQ.strip_balance(b)), WQ.is_32(WQ.strip_balance(b))),
        Laws.bsv_plan_wallet_brc100_queries_select_outputs_ignores_nonspendable(rows, WQ.filter_balance_target(filter, WQ.strip_balance(b))))

def Laws.bsv_plan_wallet_brc100_queries_query_with_basket_ignores_nonspendable(newest, filter, limit, offset, rows, b, is_balance):
  match is_balance:
    case True{}:
      Laws.bsv_plan_wallet_brc100_queries_query_balance_ignores_nonspendable(filter, b, rows, WQ.p_space_starts(WQ.strip_balance(b)))
    case False{}:
      Equal.cong(WQ.OutputSelect, WQ.QueryOutcome,
        s => WQ.answer_rows_match(newest, limit, offset, s),
        WQ.select_outputs(rows, filter),
        WQ.select_outputs(WQ.filter_spendable(rows), filter),
        Laws.bsv_plan_wallet_brc100_queries_select_outputs_ignores_nonspendable(rows, filter))

def Laws.bsv_plan_wallet_brc100_queries_query_100_outputs_ignores_nonspendable(q, rows):
  match q:
    case WQ.Query100{filter, +limit, +offset, perm}:
      match filter:
        case WQ.OutFilter{basket, +tags, +mode, +min_time, +max_time}:
          match basket:
            case None{}:
              match perm:
                case WP.PermitAuthorized{reason}:
                  Equal.cong(WQ.OutputSelect, WQ.QueryOutcome,
                    s => WQ.answer_rows_match(False{}, limit, offset, s),
                    WQ.select_outputs(rows, WQ.OutFilter{None{}, tags, mode, min_time, max_time}),
                    WQ.select_outputs(WQ.filter_spendable(rows), WQ.OutFilter{None{}, tags, mode, min_time, max_time}),
                    Laws.bsv_plan_wallet_brc100_queries_select_outputs_ignores_nonspendable(rows, WQ.OutFilter{None{}, tags, mode, min_time, max_time}))
                case WP.PermitDenied{reason}:
                  {==}
                case WP.PermitPromptRequired{reason}:
                  {==}
                case WP.PermitUnknownExtension{reason}:
                  {==}
            case Some{+b}:
              match perm:
                case WP.PermitAuthorized{reason}:
                  Laws.bsv_plan_wallet_brc100_queries_query_with_basket_ignores_nonspendable(False{},
                    WQ.OutFilter{Some{b}, tags, mode, min_time, max_time}, limit, offset, rows, b, WQ.has_balance_prefix(b))
                case WP.PermitDenied{reason}:
                  {==}
                case WP.PermitPromptRequired{reason}:
                  {==}
                case WP.PermitUnknownExtension{reason}:
                  {==}
    case WQ.QueryNewest{filter, +limit, +offset, perm}:
      match filter:
        case WQ.OutFilter{basket, +tags, +mode, +min_time, +max_time}:
          match basket:
            case None{}:
              match perm:
                case WP.PermitAuthorized{reason}:
                  Equal.cong(WQ.OutputSelect, WQ.QueryOutcome,
                    s => WQ.answer_rows_match(True{}, limit, offset, s),
                    WQ.select_outputs(rows, WQ.OutFilter{None{}, tags, mode, min_time, max_time}),
                    WQ.select_outputs(WQ.filter_spendable(rows), WQ.OutFilter{None{}, tags, mode, min_time, max_time}),
                    Laws.bsv_plan_wallet_brc100_queries_select_outputs_ignores_nonspendable(rows, WQ.OutFilter{None{}, tags, mode, min_time, max_time}))
                case WP.PermitDenied{reason}:
                  {==}
                case WP.PermitPromptRequired{reason}:
                  {==}
                case WP.PermitUnknownExtension{reason}:
                  {==}
            case Some{+b}:
              match perm:
                case WP.PermitAuthorized{reason}:
                  Laws.bsv_plan_wallet_brc100_queries_query_with_basket_ignores_nonspendable(True{},
                    WQ.OutFilter{Some{b}, tags, mode, min_time, max_time}, limit, offset, rows, b, WQ.has_balance_prefix(b))
                case WP.PermitDenied{reason}:
                  {==}
                case WP.PermitPromptRequired{reason}:
                  {==}
                case WP.PermitUnknownExtension{reason}:
                  {==}

def Laws.bsv_plan_wallet_brc100_queries_balance_overflow_checked():
  {==}

def Laws.bsv_plan_wallet_brc100_queries_nonspendable_max_no_overflow():
  {==}


# PROOF: wallet discovery boundaries (bsv-plan-cat-wallet-discovery), by reflexivity.
def Laws.bsv_plan_cat_wallet_discovery_matched():
  {==}

def Laws.bsv_plan_cat_wallet_discovery_version_reject():
  {==}

def Laws.bsv_plan_cat_wallet_discovery_instance_not_v4_reject():
  {==}

def Laws.bsv_plan_cat_wallet_discovery_browser_prompt_needs_primer():
  {==}

def Laws.bsv_plan_cat_wallet_discovery_browser_denied_reported_blocked():
  {==}

def Laws.bsv_plan_cat_wallet_discovery_explicit_missing_provider_reject():
  {==}


# PROOF: wallet feature surfaces (bsv-plan-cat-features), by reflexivity.
def Laws.bsv_plan_cat_features_capability_valid():
  {==}

def Laws.bsv_plan_cat_features_capability_interior_dot_reject():
  {==}

def Laws.bsv_plan_cat_features_tier_read_default_enabled():
  {==}

def Laws.bsv_plan_cat_features_tier_spend_default_withheld():
  {==}

def Laws.bsv_plan_cat_features_version_ok():
  {==}

def Laws.bsv_plan_cat_features_version_leading_zero_reject():
  {==}

def Laws.bsv_plan_cat_features_registry_empty_publisher_reject():
  {==}


# PROOF: PCW-1 operation boundaries (bsv-plan-cat-pcw), by reflexivity.
def Laws.bsv_plan_cat_pcw_policy_dispatch():
  {==}

def Laws.bsv_plan_cat_pcw_unknown_op_reject():
  {==}

def Laws.bsv_plan_cat_pcw_policy_bad_anchor_reject():
  {==}

def Laws.bsv_plan_cat_pcw_invoice_zero_total_reject():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_brc87_name_ok():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_brc87_name_reject_double():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_brc87_name_reject_upper():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_brc87_name_reject_edge():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_tm_name_ok():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_ls_name_ok():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_namespace_reject():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_chip_ok():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_chip_reject_discriminant():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_clap_ok():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_clap_reject_namespace():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_base_url_https_ok():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_base_url_composite_reject():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_manifest_lookup_hit():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_port_reachability():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_port_trust():
  {==}

def Laws.bsv_plan_cat_overlay_adverts_chip_query_ok():
  {==}

def Laws.bsv_plan_cat_resolution_uhrp_ok():
  {==}

def Laws.bsv_plan_cat_resolution_uhrp_reject_prefix():
  {==}

def Laws.bsv_plan_cat_resolution_decimal_max_uint64():
  {==}

def Laws.bsv_plan_cat_resolution_decimal_overflow():
  {==}

def Laws.bsv_plan_cat_resolution_kv_global_ok():
  {==}

def Laws.bsv_plan_cat_resolution_kv_global_reject_controller():
  {==}

def Laws.bsv_plan_cat_resolution_kv_query_reject_empty():
  {==}

def Laws.bsv_plan_cat_resolution_kv_local_fields_ok():
  {==}

def Laws.bsv_plan_cat_resolution_kv_local_fields_reject():
  {==}

def Laws.bsv_plan_cat_resolution_chirp_empty_ok():
  {==}

def Laws.bsv_plan_cat_resolution_chirp_hello_ok():
  {==}

def Laws.bsv_plan_cat_resolution_chirp_reject_magic():
  {==}

def Laws.bsv_plan_cat_resolution_chirp_object_hash_ok():
  {==}

def Laws.bsv_plan_cat_resolution_chirp_uri_ok():
  {==}

def Laws.bsv_plan_cat_resolution_chirp_uhrp_derivation():
  {==}

def Laws.bsv_plan_cat_resolution_port_storage():
  {==}

def Laws.bsv_plan_cat_resolution_kv_lock_link_available():
  {==}

def Laws.bsv_plan_cat_resolution_kv_signature_available():
  {==}

def Laws.bsv_plan_cat_resolution_kv_local_crypto_available():
  {==}

def Laws.bsv_plan_cat_resolution_kv_reject_different_lock(key, invoice, token, signature):
  {==}

def Laws.bsv_plan_cat_resolution_kv_lookup_missing_output(invoice, controller):
  {==}

def Laws.bsv_plan_cat_resolution_canonical_name():
  {==}

def Laws.bsv_plan_cat_private_overlays_claim_ok():
  {==}

def Laws.bsv_plan_cat_private_overlays_claim_reject_hash():
  {==}

def Laws.bsv_plan_cat_private_overlays_declaration_strict():
  {==}

def Laws.bsv_plan_cat_private_overlays_declaration_reject_model():
  {==}

def Laws.bsv_plan_cat_private_overlays_acquire_ok():
  {==}

def Laws.bsv_plan_cat_private_overlays_acquire_reject_version():
  {==}

def Laws.bsv_plan_cat_private_overlays_challenge_ok():
  {==}

def Laws.bsv_plan_cat_private_overlays_challenge_reject_zero():
  {==}

def Laws.bsv_plan_cat_private_overlays_challenge_reject_recovery():
  {==}

def Laws.bsv_plan_cat_private_overlays_acquired_delivered_ok():
  {==}

def Laws.bsv_plan_cat_private_overlays_acquired_reject_quoted_funding():
  {==}

def Laws.bsv_plan_cat_private_overlays_transition_absent_pending():
  {==}

def Laws.bsv_plan_cat_private_overlays_transition_illegal():
  {==}

def Laws.bsv_plan_cat_private_overlays_port_funding_available():
  {==}

def Laws.bsv_plan_cat_private_overlays_funding_duplicate_rejected(output, index, match0):
  {==}

def Laws.bsv_plan_cat_private_overlays_funding_wrong_operation_id(seller, key, operation, view, policy):
  {==}

def Laws.bsv_plan_cat_private_overlays_funding_transition_legal():
  {==}

def Laws.bsv_plan_cat_private_overlays_funding_transition_illegal():
  {==}

def Laws.bsv_plan_cat_private_overlays_publish_request_ok():
  {==}

def Laws.bsv_plan_cat_private_overlays_publication_result_ok():
  {==}
def Laws.bsv_plan_cat_overlay_sessions_market_query_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_market_query_rej_floor():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_attestation_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_attestation_preimage():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_delivery_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_delivery_hash_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_capabilities_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_capabilities_rej_dup_service():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_canonical_base_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_canonical_base_rej_default_port():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_proposal_body_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_proposal_transition_absent_active():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_proposal_transition_illegal():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_purchase_terms_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_purchase_terms_recovery_floor():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_purchase_result_delivered_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_purchase_result_reject_missing_potatoes():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_purchase_transition_absent_prepared():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_purchase_transition_illegal():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_release_evidence_mined_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_release_evidence_mined_short_span():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_release_evidence_tip_lt_height():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_potatoes_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_envelope_delivered_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_signature_port_available():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_collection_beef_available():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_market_lookup_split_mismatch(ordered):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_market_collect_duplicate(output, index, previous):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_expired_binding_rejected(peer, selected, fits):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_anchor_order_ok():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_anchor_order_reject():
  {==}
def Laws.bsv_plan_cat_live_services_lookup_open_ok():
  {==}

def Laws.bsv_plan_cat_live_services_request_id_ok():
  {==}

def Laws.bsv_plan_cat_live_services_request_id_reject_short():
  {==}

def Laws.bsv_plan_cat_live_services_effective_limits():
  {==}

def Laws.bsv_plan_cat_live_services_clamp_profile():
  {==}

def Laws.bsv_plan_cat_live_services_batch_ok():
  {==}

def Laws.bsv_plan_cat_live_services_batch_rej_through_gt():
  {==}

def Laws.bsv_plan_cat_live_services_deadlines():
  {==}

def Laws.bsv_plan_cat_live_services_deadlines_overflow():
  {==}

def Laws.bsv_plan_cat_live_services_group_ok():
  {==}

def Laws.bsv_plan_cat_live_services_sequence_increases():
  {==}

def Laws.bsv_plan_cat_live_services_sequence_increases_reject():
  {==}

def Laws.bsv_plan_cat_live_services_eviction_request_ok():
  {==}

def Laws.bsv_plan_cat_live_services_eviction_request_rej_restore():
  {==}

def Laws.bsv_plan_cat_live_services_outcome_decision_binding():
  {==}

def Laws.bsv_plan_cat_live_services_eviction_result_ok():
  {==}

def Laws.bsv_plan_cat_live_services_blockers_sorted_reject():
  {==}

def Laws.bsv_plan_cat_live_services_marker_script_hash():
  {==}

def Laws.bsv_plan_cat_live_services_rank_known_kind():
  {==}

def Laws.bsv_plan_cat_live_services_rank_unknown_kind():
  {==}

def Laws.bsv_plan_cat_live_services_floor_ge():
  {==}

def Laws.bsv_plan_cat_live_services_floor_reject():
  {==}

def Laws.bsv_plan_cat_live_services_resolve_pin_match():
  {==}

def Laws.bsv_plan_cat_live_services_resolve_pin_conflict():
  {==}

def Laws.bsv_plan_cat_live_services_endpoints_ordered():
  {==}

def Laws.bsv_plan_cat_live_services_proof_answer_proven():
  {==}

def Laws.bsv_plan_cat_live_services_claim_ok():
  {==}

def Laws.bsv_plan_cat_live_services_claim_rej_links_unsorted():
  {==}

def Laws.bsv_plan_cat_live_services_audit_answer_fail():
  {==}

def Laws.bsv_plan_cat_live_services_manifest_last_dot():
  {==}

def Laws.bsv_plan_cat_live_services_signature_port_available():
  {==}

def Laws.bsv_plan_cat_live_services_proof_port_unsupported():
  {==}

def Laws.bsv_plan_cat_live_services_beef_port_available():
  {==}

def Laws.bsv_plan_cat_live_services_eviction_no_inputs(txid, index):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_ipv6_published_base():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_ipv6_single_word_rejected():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_ipv6_missing_bracket(path, https):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_proposal_missing_previous():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_proposal_zero_wire_budget(installed, caller, wire):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_release_processor_requires_trust(chain, id, identity, policy, accepted, wire, block):
  match wire block:
    case None{} None{}: {==}
    case None{} Some{_}: {==}
    case Some{_} None{}: {==}
    case Some{_} Some{_}: {==}

def Laws.bsv_plan_cat_overlay_sessions_release_mined_requires_anchor(base, headers, policy, limits, chain, txid, block):
  {==}

def Laws.bsv_plan_cat_live_services_result_missing_outcomes(target, tail, action, root, digest):
  {==}

def Laws.bsv_plan_cat_live_services_result_noop_suppress(ids, matches):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_purchase_delivery_zero_wire(wire, terms, recipient, txid, commitment, schema, release):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_purchase_processor_needs_mode(chain, txid, identity, ir, at, pe, be):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_packet_number_integral_exponent():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_packet_number_fraction_rejected(negative):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_capability_designated_rejected(bytes, envelope):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_capability_missing_profile():
  {==}

def Laws.bsv_plan_cat_overlay_sessions_document_no_commitment_output(id):
  {==}

def Laws.bsv_plan_cat_overlay_sessions_document_no_anchor_input(anchor):
  match anchor:
    case Sessions.Outpoint{_, _, _, _}: {==}

def Laws.bsv_plan_cat_overlay_sessions_document_wrong_head(active, fresh):
  {==}

def Laws.bsv_plan_cat_live_services_eviction_designated_rejected(preimage, envelope):
  {==}

def Laws.bsv_plan_cat_live_services_eviction_expired(future_ok, lifetime_ok):
  {==}

def Laws.bsv_plan_cat_live_services_eviction_ingress_oversize(wire, context):
  {==}

def Laws.bsv_plan_cat_live_services_eviction_wire_null_digest():
  {==}

def Laws.bsv_plan_cat_live_services_eviction_advertisement_index(beef):
  {==}

def Laws.bsv_plan_cat_live_services_step_reject_duplicate(context, service):
  {==}

def Laws.bsv_plan_cat_live_services_payload_signer_reject_unknown_kind():
  {==}

# PROOF: BRC-194 ordering repair (bsv-plan-overlay-session-order), by reflexivity.
def Laws.bsv_plan_overlay_session_order_first_unequal_byte_gtisters():
  {==}

def Laws.bsv_plan_overlay_session_order_first_unequal_byte_lt_gt():
  {==}

def Laws.bsv_plan_overlay_session_order_equal_prefix_length_lt():
  {==}

def Laws.bsv_plan_overlay_session_order_equal_prefix_length_gt():
  {==}

def Laws.bsv_plan_overlay_session_order_equal_suffix_gt():
  {==}

def Laws.bsv_plan_overlay_session_order_equal_suffix_lt():
  {==}

def Laws.bsv_plan_overlay_session_order_two_diffs_first_gt():
  {==}

def Laws.bsv_plan_overlay_session_order_two_diffs_first_lt():
  {==}

def Laws.bsv_plan_overlay_session_order_keys_sorted_ok():
  {==}

def Laws.bsv_plan_overlay_session_order_keys_duplicate_reject():
  {==}


# PROOF: coin-canonical laws (bsv-plan-coin-canonical), by reflexivity.
def Laws.bsv_plan_coin_canonical_vout_le_encode():
  {==}

def Laws.bsv_plan_coin_canonical_ser_layout():
  {==}

def Laws.bsv_plan_coin_canonical_ser_compare_first_gt():
  {==}

def Laws.bsv_plan_coin_canonical_ser_compare_first_lt():
  {==}

def Laws.bsv_plan_coin_canonical_duplicate_reject():
  {==}

def Laws.bsv_plan_coin_canonical_conflicting_reject():
  {==}


# PROOF: wallet-math laws (bsv-plan-cat-wallet-math), by reflexivity.
def Laws.bsv_plan_cat_wallet_math_rabin_bits_active():
  {==}

def Laws.bsv_plan_cat_wallet_math_rabin_bits_reject():
  {==}

def Laws.bsv_plan_cat_wallet_math_field_len_le_300():
  {==}

def Laws.bsv_plan_cat_wallet_math_rabin_logical_id_ok():
  {==}

def Laws.bsv_plan_cat_wallet_math_rabin_logical_id_double_space():
  {==}

def Laws.bsv_plan_cat_wallet_math_privileged_reason_min():
  {==}


# PROOF: linkage laws (bsv-plan-cat-linkage), by reflexivity.
def Laws.bsv_plan_cat_linkage_proof_type_supported_zero():
  {==}

def Laws.bsv_plan_cat_linkage_proof_type_reject():
  {==}

def Laws.bsv_plan_cat_linkage_record_type_counterparty():
  {==}

def Laws.bsv_plan_cat_linkage_record_type_specific():
  {==}

def Laws.bsv_plan_cat_linkage_record_type_unknown():
  {==}

def Laws.bsv_plan_cat_linkage_sec_nonbyte_rejected():
  {==}

def Laws.bsv_plan_cat_linkage_schnorr_bad_width():
  {==}


# PROOF: key-protocols laws (bsv-plan-cat-key-protocols), by reflexivity.
def Laws.bsv_plan_cat_key_protocols_sec_nonbyte_rejected():
  {==}

def Laws.bsv_plan_cat_key_protocols_admin_prefix():
  {==}

def Laws.bsv_plan_cat_key_protocols_brc29_namespace():
  {==}

def Laws.bsv_plan_cat_key_protocols_admin_sign_rejected():
  {==}

def Laws.bsv_plan_cat_key_protocols_brc29_sign_rejected():
  {==}

def Laws.bsv_plan_cat_key_protocols_brc29_public_derivation_ok():
  {==}

def Laws.bsv_plan_cat_key_protocols_bad_privacy_nonce_mismatch(sender, child):
  {==}

def Laws.bsv_plan_cat_key_protocols_bad_signature_invoice():
  {==}

def Laws.bsv_plan_cat_key_protocols_regular_protocol_ok():
  {==}

def Laws.bsv_w6b_brc167_chirp_uri_bad_checksum():
  {==}

def Laws.bsv_w6b_brc167_chirp_uri_wrong_prefix():
  {==}

def Laws.bsv_w6b_brc167_chirp_uri_leading_one():
  {==}

def Laws.bsv_w6b_brc117_dest_19_rejected():
  {==}

def Laws.bsv_w6b_brc117_dest_21_rejected():
  {==}

def Laws.bsv_w6b_brc56_minimal_strips():
  {==}

def Laws.bsv_w6b_brc56_minimal_zero():
  {==}

def Laws.bsv_plan_cat_pay_identifiers_peerpay_uppercase_key_rejected():
  {==}

def Laws.bsv_plan_cat_pay_identifiers_handle_ok():
  {==}

def Laws.bsv_plan_cat_pay_identifiers_profile_cert_ok():
  {==}

def Laws.bsv_plan_cat_pay_identifiers_profile_cert_wrong_domain():
  {==}

def Laws.bsv_plan_cat_pay_identifiers_destination_resolution_unavailable():
  {==}

def Laws.bsv_plan_cat_dpp_payment_terms_ok():
  {==}

def Laws.bsv_plan_cat_dpp_payment_terms_bad_payment_url():
  {==}

def Laws.bsv_plan_cat_dpp_destination_result_ok():
  {==}

def Laws.bsv_plan_cat_dpp_beef_request_ok():
  {==}

def Laws.bsv_plan_cat_dpp_hybrid_ack_ok():
  {==}

def Laws.bsv_plan_cat_dpp_hybrid_native_output_ok():
  {==}

def Laws.bsv_plan_cat_dpp_dns_lookup_unavailable():
  {==}

def Laws.bsv_plan_cat_dpp_https_post_unavailable():
  {==}

def Laws.bsv_plan_cat_dpp_wallet_execute_unavailable():
  {==}

def Laws.bsv_plan_cat_http_payments_challenge_ok():
  {==}

def Laws.bsv_plan_cat_http_payments_binding_ok():
  {==}

def Laws.bsv_plan_cat_http_payments_binding_mismatch_rejected():
  {==}

def Laws.bsv_plan_cat_http_payments_settlement_funded():
  {==}

def Laws.bsv_plan_cat_http_payments_transports_ok():
  {==}

def Laws.bsv_plan_cat_http_payments_multipart_ok():
  {==}

def Laws.bsv_plan_cat_http_payments_known_txids_ok():
  {==}

def Laws.bsv_plan_cat_http402_x402_challenge_ok():
  {==}

def Laws.bsv_plan_cat_http402_x402_settlement_grant():
  {==}

def Laws.bsv_plan_cat_http402_simple402_challenge_ok():
  {==}

def Laws.bsv_plan_cat_http402_simple402_settlement_grant():
  {==}

def Laws.bsv_plan_cat_http402_p2pkh_challenge_ok():
  {==}

def Laws.bsv_plan_cat_http402_p2pkh_payment_ok():
  {==}

def Laws.bsv_plan_cat_http402_p2pkh_settlement_wrong_profile():
  {==}

def Laws.bsv_plan_cat_http402_payment_execute_unavailable():
  {==}

def Laws.bsv_plan_cat_private_remittance_remittance_ok():
  {==}

def Laws.bsv_plan_cat_private_remittance_remittance_wrong_signer_rejected():
  {==}

def Laws.bsv_plan_cat_private_remittance_remittance_output_ok():
  {==}

def Laws.bsv_plan_cat_private_remittance_derivation_context_ok():
  {==}

def Laws.bsv_plan_cat_private_remittance_key_id_ok():
  {==}

def Laws.bsv_plan_cat_private_remittance_key_id_double_space_rejected():
  {==}

# PROOF: coin-group-membership laws (bsv-plan-coin-group-membership), by reflexivity.
def Laws.bsv_plan_coin_group_membership_groups_strict():
  {==}

def Laws.bsv_plan_coin_group_membership_groups_nonmonotone_reject():
  {==}

# PROOF: coin-stream laws (bsv-plan-coin-stream), by reflexivity.

def Laws.bsv_plan_coin_stream_span_one_width_law():
  {==}

def Laws.bsv_plan_coin_stream_span_256_width_law():
  {==}

def Laws.bsv_plan_coin_stream_span_257_width_law():
  {==}

def Laws.bsv_plan_coin_stream_span_65536_width_law():
  {==}

def Laws.bsv_plan_coin_stream_span_65537_width_law():
  {==}

def Laws.bsv_plan_coin_stream_span_16777217_width_law():
  {==}

def Laws.bsv_plan_coin_stream_span_max_width_law():
  {==}

def Laws.bsv_plan_coin_stream_seed_dst_bytes():
  {==}

def Laws.bsv_plan_coin_stream_stream_dst_bytes():
  {==}
# PROOF: wallet substrate laws (bsv-plan-cat-substrates), by reflexivity.

def Laws.bsv_plan_cat_substrates_binding_id_mismatch():
  {==}

def Laws.bsv_plan_cat_substrates_binding_ok():
  {==}

def Laws.bsv_plan_cat_substrates_cwi_type_ok():
  {==}

def Laws.bsv_plan_cat_substrates_error_record_description_required():
  {==}

def Laws.bsv_plan_cat_substrates_legacy_alias_rejected():
  {==}

def Laws.bsv_plan_cat_substrates_method_name_create_action():
  {==}
# PROOF: vault records boundary laws (bsv-plan-cat-vaults), by reflexivity.

def Laws.bsv_plan_cat_vaults_core_field_width_salt():
  {==}

def Laws.bsv_plan_cat_vaults_descriptor_legacy_count():
  {==}

def Laws.bsv_plan_cat_vaults_descriptor_v3_profiles_count():
  {==}

def Laws.bsv_plan_cat_vaults_holder_seq_rejects_zero():
  {==}

def Laws.bsv_plan_cat_vaults_lifecycle_enroll_rejects_sunset():
  {==}

def Laws.bsv_plan_cat_vaults_lifecycle_retrieve_allows_sunset():
  {==}
# PROOF: recovery records boundary laws (bsv-plan-cat-recovery), by reflexivity.

def Laws.bsv_plan_cat_recovery_entropy_zero_rejected():
  {==}

def Laws.bsv_plan_cat_recovery_share_duplicate_index_rejected():
  {==}

def Laws.bsv_plan_cat_recovery_share_text_dot_count():
  {==}

def Laws.bsv_plan_cat_recovery_threshold_pair_accepts_2_of_3():
  {==}

def Laws.bsv_plan_cat_recovery_threshold_rejects_one():
  {==}

def Laws.bsv_plan_cat_recovery_word_count_ok():
  {==}

def Laws.bsv_plan_cat_multicast_data_deliver_count_zero():
  {==}
def Laws.bsv_plan_cat_multicast_data_deliver_count_keep():
  {==}
def Laws.bsv_plan_cat_multicast_data_ef_marker_ok():
  {==}
def Laws.bsv_plan_cat_multicast_data_ef_marker_reject():
  {==}
def Laws.bsv_plan_cat_multicast_data_take_eq_ok():
  {==}
def Laws.bsv_plan_cat_multicast_data_take_eq_reject():
  {==}
def Laws.bsv_plan_cat_multicast_data_u32_le_eq():
  {==}
def Laws.bsv_plan_cat_multicast_data_u32_le_lt():
  {==}
def Laws.bsv_plan_cat_multicast_data_version_word_beef():
  {==}
def Laws.bsv_plan_cat_multicast_data_version_word_beefv2():
  {==}
def Laws.bsv_plan_cat_multicast_data_version_word_atomic():
  {==}
def Laws.bsv_plan_cat_multicast_data_version_word_reject():
  {==}
def Laws.bsv_plan_cat_multicast_data_error_tag_deliver():
  {==}
def Laws.bsv_plan_cat_multicast_data_error_tag_magic():
  {==}

def Laws.bsv_plan_cat_multicast_control_group_index_8bit():
  {==}
def Laws.bsv_plan_cat_multicast_control_group_index_12bit():
  {==}
def Laws.bsv_plan_cat_multicast_control_group_index_zero_bits():
  {==}
def Laws.bsv_plan_cat_multicast_control_shard_index_ok():
  {==}
def Laws.bsv_plan_cat_multicast_control_shard_index_reject():
  {==}
def Laws.bsv_plan_cat_multicast_control_control_reserved():
  {==}
def Laws.bsv_plan_cat_multicast_control_control_free():
  {==}
def Laws.bsv_plan_cat_multicast_control_seq_range_ok():
  {==}
def Laws.bsv_plan_cat_multicast_control_seq_range_reject():
  {==}
def Laws.bsv_plan_cat_multicast_control_throttled_flags_ok():
  {==}
def Laws.bsv_plan_cat_multicast_control_throttled_flags_reject():
  {==}
def Laws.bsv_plan_cat_multicast_control_ack_flags_ok():
  {==}
def Laws.bsv_plan_cat_multicast_control_ack_flags_reject():
  {==}
def Laws.bsv_plan_cat_multicast_control_crc32c_vector():
  {==}
def Laws.bsv_plan_cat_multicast_control_error_tag_magic():
  {==}
def Laws.bsv_plan_cat_multicast_control_error_tag_crc():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_orig_frame_ver_ok_default():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_orig_frame_ver_ok_brc124():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_orig_frame_ver_ok_brc131():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_orig_frame_ver_ok_brc132():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_orig_frame_ver_ok_beef():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_orig_frame_ver_reject():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_frag_msgtype_ok():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_frag_msgtype_reject():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_block_msgtype_ok():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_block_msgtype_legacy():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_block_msgtype_reject():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_subtree_msgtype_ok():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_subtree_msgtype_fullnodes():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_subtree_msgtype_reject():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_bytes_all_zero():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_bytes_all_zero_reject():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_u64_cap_lo_ok():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_u64_cap_lo_hi_reject():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_u64_cap_lo_boundary_reject():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_error_tag_magic():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_error_tag_conflict():
  {==}

def Laws.bsv_plan_cat_multicast_fragments_error_tag_bumplen():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_reserved_byte_ok():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_reserved_byte_reject():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_coinbase_msgtype_ok():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_coinbase_msgtype_block_announce_reject():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_block_header_payload_len_ok():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_block_header_payload_len_reject_79():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_block_header_payload_len_reject_81():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_bytes_all_zero():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_bytes_all_zero_reject():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_error_tag_magic():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_error_tag_frame_ver():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_error_tag_msgtype():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_error_tag_payload_len():
  {==}

def Laws.bsv_plan_cat_multicast_anchors_error_tag_transaction():
  {==}

def Laws.bsv_plan_cat_block_frames_plane_base_domain1():
  {==}

def Laws.bsv_plan_cat_block_frames_plane_base_domain14():
  {==}

def Laws.bsv_plan_cat_block_frames_domain_selector_ok():
  {==}

def Laws.bsv_plan_cat_block_frames_domain_selector_forbidden():
  {==}

def Laws.bsv_plan_cat_block_frames_plane_group_index_tx_plane():
  {==}

def Laws.bsv_plan_cat_block_frames_plane_group_index_beef_plane():
  {==}

def Laws.bsv_plan_cat_block_frames_plane_group_index_single_group():
  {==}

def Laws.bsv_plan_cat_block_frames_plane_range_ok_wide():
  {==}

def Laws.bsv_plan_cat_block_frames_plane_range_ok_edge():
  {==}

def Laws.bsv_plan_cat_block_frames_plane_range_reject():
  {==}

def Laws.bsv_plan_cat_block_frames_slot_span_ok():
  {==}

def Laws.bsv_plan_cat_block_frames_slot_span_reject():
  {==}

def Laws.bsv_plan_cat_block_frames_successor_shardbits_ok():
  {==}

def Laws.bsv_plan_cat_block_frames_successor_shardbits_boundary():
  {==}

def Laws.bsv_plan_cat_block_frames_successor_shardbits_reject():
  {==}

def Laws.bsv_plan_cat_block_frames_coinbase_placeholder():
  {==}

def Laws.bsv_plan_cat_block_frames_beef_version_tag_beef():
  {==}

def Laws.bsv_plan_cat_block_frames_beef_version_tag_beefv2():
  {==}

def Laws.bsv_plan_cat_block_frames_beef_version_tag_atomic():
  {==}

def Laws.bsv_plan_cat_block_frames_beef_version_tag_unknown():
  {==}

def Laws.bsv_plan_cat_block_frames_error_tag_domain_count():
  {==}

def Laws.bsv_plan_cat_block_frames_error_tag_trailing():
  {==}
# ==============================================================================
# Checked input/output count bounds (bsv-plan-checked-tx-count-bounds)
# ==============================================================================
def Laws.bsv_plan_checked_tx_count_bounds_raw_zero():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_raw_lomax_rejected():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_raw_hi_rejected():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_raw_fits_exact():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_raw_fits_minus1():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_ef_zero():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_ef_lomax_rejected():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_ef_hi_rejected():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_ef_fits_exact():
  {==}
def Laws.bsv_plan_checked_tx_count_bounds_ef_fits_minus1():
  {==}
# ==============================================================================
# BRC-221 section 4.3 stream read bounds (bsv-plan-coin-stream-read-bounds)
# ==============================================================================
def Laws.bsv_plan_coin_stream_read_bounds_zero_not_too_large():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_32_not_too_large():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_33_too_large():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_max_too_large():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_error_tag():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_zero_read_exact():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_33_rejected():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_max_rejected():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_counter_wrapped():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_draw_equal_interval():
  {==}
def Laws.bsv_plan_coin_stream_read_bounds_draw_reversed_interval():
  {==}

# PROOF: coin-search laws (bsv-plan-coin-search), by reflexivity.
def Laws.bsv_plan_coin_search_tiebreak_dst_bytes():
  {==}
def Laws.bsv_plan_coin_search_sel_error_search_limit():
  {==}
def Laws.bsv_plan_coin_search_sel_error_insufficient_funds():
  {==}
def Laws.bsv_plan_coin_search_sel_error_internal_error():
  {==}
def Laws.bsv_plan_coin_search_attempts_policy_zero():
  {==}
def Laws.bsv_plan_coin_search_attempts_policy_two():
  {==}
def Laws.bsv_plan_coin_search_attempts_policy_cap_100():
  {==}
def Laws.bsv_plan_coin_search_min_nat_small():
  {==}
def Laws.bsv_plan_coin_search_min_nat_large():
  {==}
def Laws.bsv_plan_coin_search_group_value_literal():
  {==}
def Laws.bsv_plan_coin_search_le_by_value_ascending():
  {==}
def Laws.bsv_plan_coin_search_le_by_value_equal_value_key_order():
  {==}
def Laws.bsv_plan_coin_search_u64_ge_bool_equal():
  {==}

# PROOF: airgap boundary laws (bsv-plan-cat-airgap), by reflexivity.
def Laws.bsv_plan_cat_airgap_crc32_vector_a():
  {==}
def Laws.bsv_plan_cat_airgap_crc32_vector_b():
  {==}
def Laws.bsv_plan_cat_airgap_frame_tag_len():
  {==}
def Laws.bsv_plan_cat_airgap_encode_frames_hello():
  {==}
def Laws.bsv_plan_cat_airgap_parse_frame_done():
  {==}
def Laws.bsv_plan_cat_airgap_parse_frame_bad_tag():
  {==}
def Laws.bsv_plan_cat_airgap_parse_frame_bad_seq():
  {==}
def Laws.bsv_plan_cat_airgap_parse_frame_field_count():
  {==}
def Laws.bsv_plan_cat_airgap_encode_frames_bad_chunk_size():
  {==}
def Laws.bsv_plan_cat_airgap_part_at_vector_b():
  {==}
def Laws.bsv_plan_cat_airgap_part_at_rejects_empty_payload():
  {==}
def Laws.bsv_plan_cat_airgap_part_crc_ok_hello():
  {==}

def Laws.bsv_plan_cat_airgap_encode_part_vector_b():
  {==}

def Laws.bsv_plan_cat_airgap_parse_part_bad_version():
  {==}

# PROOF: BRC-31 Authrite legacy authentication messages (bsv-plan-cat-legacy-auth), by reflexivity.

def Laws.bsv_plan_cat_legacy_auth_version_ok():
  {==}

def Laws.bsv_plan_cat_legacy_auth_version_reject():
  {==}

def Laws.bsv_plan_cat_legacy_auth_message_type_known():
  {==}

def Laws.bsv_plan_cat_legacy_auth_message_type_brc103_reject():
  {==}

def Laws.bsv_plan_cat_legacy_auth_identity_ok():
  {==}

def Laws.bsv_plan_cat_legacy_auth_identity_reject_parity():
  {==}

def Laws.bsv_plan_cat_legacy_auth_identity_reject_nonhex():
  {==}

def Laws.bsv_plan_cat_legacy_auth_nonce_ok():
  {==}

def Laws.bsv_plan_cat_legacy_auth_nonce_reject_short():
  {==}

def Laws.bsv_plan_cat_legacy_auth_transcript_concat():
  {==}

def Laws.bsv_plan_cat_legacy_auth_general_transcript():
  {==}

def Laws.bsv_plan_cat_legacy_auth_signature_present_ok():
  {==}

def Laws.bsv_plan_cat_legacy_auth_signature_present_reject_empty():
  {==}

def Laws.bsv_plan_cat_legacy_auth_error_tag_version():
  {==}

def Laws.bsv_plan_cat_legacy_auth_signature_port_available():
  {==}

def Laws.bsv_plan_cat_legacy_auth_certificate_port_available():
  {==}

def Laws.bsv_plan_cat_legacy_auth_signature_present_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_legacy_auth_empty_certs_ok(pk, trust):
  {==}

def Laws.bsv_plan_cat_legacy_auth_session_port_unavailable():
  {==}
# PROOF: Message relay, mailbox delivery and session upgrades (bsv-plan-cat-relay), by reflexivity.

def Laws.bsv_plan_cat_relay_status_ok():
  {==}

def Laws.bsv_plan_cat_relay_status_reject():
  {==}

def Laws.bsv_plan_cat_relay_hex_key_ok():
  {==}

def Laws.bsv_plan_cat_relay_hex_key_reject_parity():
  {==}

def Laws.bsv_plan_cat_relay_decimal_int_ok():
  {==}

def Laws.bsv_plan_cat_relay_decimal_int_ok_zero():
  {==}

def Laws.bsv_plan_cat_relay_decimal_int_reject_leading_zero():
  {==}

def Laws.bsv_plan_cat_relay_decimal_int_reject_alpha():
  {==}

def Laws.bsv_plan_cat_relay_message_box_ok():
  {==}

def Laws.bsv_plan_cat_relay_message_box_reject_overlong():
  {==}

def Laws.bsv_plan_cat_relay_domain_ok():
  {==}

def Laws.bsv_plan_cat_relay_domain_reject_uppercase():
  {==}

def Laws.bsv_plan_cat_relay_domain_reject_nodot():
  {==}

def Laws.bsv_plan_cat_relay_device_ok():
  {==}

def Laws.bsv_plan_cat_relay_device_reject_space():
  {==}

def Laws.bsv_plan_cat_relay_dial_before():
  {==}

def Laws.bsv_plan_cat_relay_dial_before_reject():
  {==}

def Laws.bsv_plan_cat_relay_phip_message_default():
  {==}

def Laws.bsv_plan_cat_relay_phip_message_regex():
  {==}

def Laws.bsv_plan_cat_relay_error_tag_mime():
  {==}

def Laws.bsv_plan_cat_relay_delivery_port_unavailable():
  {==}

def Laws.bsv_plan_cat_relay_session_port_unavailable():
  {==}
# PROOF: Identity discovery, issuer packages and handle binding (bsv-plan-cat-identity-discovery), by reflexivity.

def Laws.bsv_plan_cat_identity_discovery_trust_anchor_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_trust_anchor_reject_name():
  {==}

def Laws.bsv_plan_cat_identity_discovery_handle_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_handle_bare_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_handle_reject_case():
  {==}

def Laws.bsv_plan_cat_identity_discovery_skeleton_brand0n():
  {==}

def Laws.bsv_plan_cat_identity_discovery_skeleton_digraph_rn():
  {==}

def Laws.bsv_plan_cat_identity_discovery_resolution_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_resolution_reject_revoked():
  {==}

def Laws.bsv_plan_cat_identity_discovery_resolution_reject_version():
  {==}

def Laws.bsv_plan_cat_identity_discovery_error_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_error_unknown_code_unavailable():
  {==}

def Laws.bsv_plan_cat_identity_discovery_error_reject_pair():
  {==}

def Laws.bsv_plan_cat_identity_discovery_certificate_binding_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_certificate_binding_reject_certifier():
  {==}

def Laws.bsv_plan_cat_identity_discovery_did_key_reject_prefix():
  {==}

def Laws.bsv_plan_cat_identity_discovery_did_key_reject_alphabet():
  {==}

def Laws.bsv_plan_cat_identity_discovery_stamp_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_stamp_reject_vin():
  {==}

def Laws.bsv_plan_cat_identity_discovery_stamp_reject_algorithm():
  {==}

def Laws.bsv_plan_cat_identity_discovery_deploy_stamp_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_deploy_stamp_reject_hash():
  {==}

def Laws.bsv_plan_cat_identity_discovery_map_keys_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_map_keys_reject_duplicate():
  {==}

def Laws.bsv_plan_cat_identity_discovery_package_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_package_reject_images():
  {==}

def Laws.bsv_plan_cat_identity_discovery_image_reject_type():
  {==}

def Laws.bsv_plan_cat_identity_discovery_image_reject_hash():
  {==}

def Laws.bsv_plan_cat_identity_discovery_label_ok():
  {==}

def Laws.bsv_plan_cat_identity_discovery_label_reject_leading_space():
  {==}

def Laws.bsv_plan_cat_identity_discovery_revocation_port_unavailable():
  {==}

# PROOF: Consensus-unique name tokens - identity binding and verified resolution (bsv-plan-cat-names), by reflexivity.

def Laws.bsv_plan_cat_names_name_ok():
  {==}

def Laws.bsv_plan_cat_names_name_reject_case():
  {==}

def Laws.bsv_plan_cat_names_name_reject_empty():
  {==}

def Laws.bsv_plan_cat_names_outpoint_ok():
  {==}

def Laws.bsv_plan_cat_names_outpoint_reject_txid():
  {==}

def Laws.bsv_plan_cat_names_key_id_ok():
  {==}

def Laws.bsv_plan_cat_names_key_id_reject_prefix():
  {==}

def Laws.bsv_plan_cat_names_key_id_reject_trailing_garbage():
  {==}

def Laws.bsv_plan_cat_names_binding_ok():
  {==}

def Laws.bsv_plan_cat_names_binding_reject_for_self():
  {==}

def Laws.bsv_plan_cat_names_binding_reject_protocol():
  {==}

def Laws.bsv_plan_cat_names_binding_reject_id_key():
  {==}

def Laws.bsv_plan_cat_names_binding_reject_signature():
  {==}

def Laws.bsv_plan_cat_names_slots_ok():
  {==}

def Laws.bsv_plan_cat_names_slots_avatar_only_ok():
  {==}

def Laws.bsv_plan_cat_names_slots_reject_trailing_empty():
  {==}

def Laws.bsv_plan_cat_names_slots_reject_avatar():
  {==}

def Laws.bsv_plan_cat_names_resolution_request_ok():
  {==}

def Laws.bsv_plan_cat_names_resolution_request_reject_namespace():
  {==}

def Laws.bsv_plan_cat_names_candidate_ok():
  {==}

def Laws.bsv_plan_cat_names_resolution_result_ok():
  {==}

def Laws.bsv_plan_cat_names_resolution_result_reject_id_key():
  {==}

def Laws.bsv_plan_cat_names_confusable_skeleton():
  {==}

def Laws.bsv_plan_cat_names_chain_history_port_unavailable():
  {==}

def Laws.bsv_plan_cat_offline_swaps_outputs_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_outputs_reject_unsorted():
  {==}

def Laws.bsv_plan_cat_offline_swaps_outputs_reject_empty():
  {==}

def Laws.bsv_plan_cat_offline_swaps_outputs_reject_double_zero():
  {==}

def Laws.bsv_plan_cat_offline_swaps_attestation_message_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_attestation_message_reject_txid():
  {==}

def Laws.bsv_plan_cat_offline_swaps_attestation_message_reject_topic():
  {==}

def Laws.bsv_plan_cat_offline_swaps_attestation_message_reject_outputs():
  {==}

def Laws.bsv_plan_cat_offline_swaps_attestation_record_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_attestation_record_reject_signature():
  {==}

def Laws.bsv_plan_cat_offline_swaps_attestation_record_reject_key():
  {==}

def Laws.bsv_plan_cat_offline_swaps_attestation_record_reject_outputs():
  {==}

def Laws.bsv_plan_cat_offline_swaps_bundle_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_bundle_reject_version():
  {==}

def Laws.bsv_plan_cat_offline_swaps_bundle_reject_cross_listed():
  {==}

def Laws.bsv_plan_cat_offline_swaps_bundle_reject_dup_submission():
  {==}

def Laws.bsv_plan_cat_offline_swaps_bundle_reject_empty_transaction():
  {==}

def Laws.bsv_plan_cat_offline_swaps_bundle_reject_asset_id():
  {==}

def Laws.bsv_plan_cat_offline_swaps_session_context_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_session_context_reject_mismatch():
  {==}

def Laws.bsv_plan_cat_offline_swaps_offer_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_offer_reject_same_asset():
  {==}

def Laws.bsv_plan_cat_offline_swaps_offer_reject_bounds_inverted():
  {==}

def Laws.bsv_plan_cat_offline_swaps_offer_reject_window():
  {==}

def Laws.bsv_plan_cat_offline_swaps_offer_reject_created_future():
  {==}

def Laws.bsv_plan_cat_offline_swaps_take_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_take_fee_taker_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_take_reject_wrong_receive():
  {==}

def Laws.bsv_plan_cat_offline_swaps_take_reject_uneconomic_fee():
  {==}

def Laws.bsv_plan_cat_offline_swaps_take_reject_wrong_times():
  {==}

def Laws.bsv_plan_cat_offline_swaps_funded_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_funded_reject_leg():
  {==}

def Laws.bsv_plan_cat_offline_swaps_decline_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_decline_reject_unknown_reason():
  {==}

def Laws.bsv_plan_cat_offline_swaps_outcome_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_outcome_reject_unknown():
  {==}

def Laws.bsv_plan_cat_offline_swaps_secret_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_cancel_message_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_fill_report_message_ok():
  {==}

def Laws.bsv_plan_cat_offline_swaps_receive_exact_floor():
  {==}

def Laws.bsv_plan_cat_offline_swaps_fee_exact_half_percent():
  {==}

def Laws.bsv_plan_cat_offline_swaps_take_reject_nothing_left():
  {==}

def Laws.bsv_plan_cat_airgap_parse_frame_interior_space():
  {==}


# BRC-12 raw decoder cursor lemmas. See planning/requirements/raw-decoder.md.

def Laws.bsv_plan_raw_decoder_cursor_keeps_bytes_when_created_go(xs, ok):
  match ok:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_raw_decoder_cursor_success_valid_go(xs, ok):
  match ok:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_raw_decoder_cursor_preserves_actual_input(xs):
  Laws.bsv_plan_raw_decoder_cursor_keeps_bytes_when_created_go(xs, Validated.bytes_ok(xs))

def Laws.bsv_plan_raw_decoder_cursor_validates_actual_input(xs):
  Laws.bsv_plan_raw_decoder_cursor_success_valid_go(xs, Validated.bytes_ok(xs))

def Laws.bsv_plan_raw_decoder_cursor_prepend_assoc(rev, h, p):
  match p:
    case (xs, tail):
      Equal.cong(+List<U32>, (+List<U32> & +List<U32>), x => (x, tail),
        RawCursorProofs.append(RawCursorProofs.append(Bytes.reverse(rev), [h]), xs), RawCursorProofs.append(Bytes.reverse(rev), h <> xs),
        Laws.bsv_bytes_append_assoc(Bytes.reverse(rev), [h], xs))

def Laws.bsv_plan_raw_decoder_cursor_split_forward(xs, count, zero, rev):
  match xs zero:
    case Nil{} True{}:
      Equal.cong(+List<U32>, (+List<U32> & +List<U32>), x => (x, Nil{}),
        Bytes.reverse(rev), RawCursorProofs.append(Bytes.reverse(rev), Nil{}),
        Equal.sym(+List<U32>, RawCursorProofs.append(Bytes.reverse(rev), Nil{}), Bytes.reverse(rev), Laws.bsv_bytes_append_nil(Bytes.reverse(rev))))
    case Nil{} False{}:
      Equal.cong(+List<U32>, (+List<U32> & +List<U32>), x => (x, Nil{}),
        Bytes.reverse(rev), RawCursorProofs.append(Bytes.reverse(rev), Nil{}),
        Equal.sym(+List<U32>, RawCursorProofs.append(Bytes.reverse(rev), Nil{}), Bytes.reverse(rev), Laws.bsv_bytes_append_nil(Bytes.reverse(rev))))
    case h <> t True{}:
      Equal.cong(+List<U32>, (+List<U32> & +List<U32>), x => (x, h <> t),
        Bytes.reverse(rev), RawCursorProofs.append(Bytes.reverse(rev), Nil{}),
        Equal.sym(+List<U32>, RawCursorProofs.append(Bytes.reverse(rev), Nil{}), Bytes.reverse(rev), Laws.bsv_bytes_append_nil(Bytes.reverse(rev))))
    case h <> t False{}:
      +next = (count - 1 : U32)
      +z = U32.is_eq(next, 0)
      +reversed = Bytes.reverse(h <> rev)
      +appended = RawCursorProofs.append(Bytes.reverse(rev), [h])
      Equal.trans((+List<U32> & +List<U32>),
        Cursor.split_go(t, z, h <> rev, next),
        RawCursorProofs.prepend(reversed, RawCursorProofs.split_spec(t, next, z)),
        RawCursorProofs.prepend(Bytes.reverse(rev), RawCursorProofs.prepend([h], RawCursorProofs.split_spec(t, next, z))),
        Laws.bsv_plan_raw_decoder_cursor_split_forward(t, next, z, h <> rev),
        Equal.trans((+List<U32> & +List<U32>),
          RawCursorProofs.prepend(reversed, RawCursorProofs.split_spec(t, next, z)),
          RawCursorProofs.prepend(appended, RawCursorProofs.split_spec(t, next, z)),
          RawCursorProofs.prepend(Bytes.reverse(rev), RawCursorProofs.prepend([h], RawCursorProofs.split_spec(t, next, z))),
          Equal.cong(+List<U32>, (+List<U32> & +List<U32>), prefix => RawCursorProofs.prepend(prefix, RawCursorProofs.split_spec(t, next, z)),
            reversed, appended, BytesProofs.reverse_cons(h, rev)),
          Laws.bsv_plan_raw_decoder_cursor_prepend_assoc(rev, h, RawCursorProofs.split_spec(t, next, z))))

def Laws.bsv_plan_raw_decoder_cursor_prepend_empty(p):
  match p:
    case (prefix, rest):
      {==}

def Laws.bsv_plan_raw_decoder_cursor_split_take_forward(xs, count):
  Equal.trans((+List<U32> & +List<U32>),
    Cursor.split_take(count, xs), RawCursorProofs.prepend(Nil{}, RawCursorProofs.split_spec(xs, count, U32.is_eq(count, 0))), RawCursorProofs.split_spec(xs, count, U32.is_eq(count, 0)),
    Laws.bsv_plan_raw_decoder_cursor_split_forward(xs, count, U32.is_eq(count, 0), Nil{}), Laws.bsv_plan_raw_decoder_cursor_prepend_empty(RawCursorProofs.split_spec(xs, count, U32.is_eq(count, 0))))

def Laws.bsv_plan_raw_decoder_cursor_exact_dispatch(too_big, fits, xs, count):
  match too_big fits:
    case True{} _:
      {==}
    case False{} True{}:
      {==}
    case False{} False{}:
      {==}

def Laws.bsv_plan_raw_decoder_cursor_actual_exact(xs, count, limit):
  +big = U32.is_lt(limit, count)
  +fits = Cursor.fits(xs, count)
  Equal.trans(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    Cursor.read_exact(limit, count, Cursor.Cursor{xs}),
    Cursor.read_exact_checked_worker(big, fits, xs, count),
    RawCursorProofs.exact_spec(xs, count, limit),
    CursorProofs.exact_limit_dispatch(big, count, xs),
    Equal.trans(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
      Cursor.read_exact_checked_worker(big, fits, xs, count),
      RawCursorProofs.exact_spec_go(big, fits, Cursor.split_take(count, xs)),
      RawCursorProofs.exact_spec(xs, count, limit),
      Laws.bsv_plan_raw_decoder_cursor_exact_dispatch(big, fits, xs, count),
      Equal.cong((+List<U32> & +List<U32>), Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
        p => RawCursorProofs.exact_spec_go(big, fits, p), Cursor.split_take(count, xs),
        RawCursorProofs.split_spec(xs, count, U32.is_eq(count, 0)), Laws.bsv_plan_raw_decoder_cursor_split_take_forward(xs, count))))

def Laws.bsv_plan_raw_decoder_cursor_read_le32_spec(xs):
  match xs:
    case Nil{}:
      {==}
    case a <> Nil{}:
      {==}
    case a <> b <> Nil{}:
      {==}
    case a <> b <> c <> Nil{}:
      {==}
    case a <> b <> c <> d <> Nil{}:
      RawCursorProofs.le32_compose_matches(Validated.bytes_ok([a, b, c, d]), a, b, c, d, Nil{})
    case a <> b <> c <> d <> h <> t:
      RawCursorProofs.le32_compose_matches(Validated.bytes_ok([a, b, c, d]), a, b, c, d, h <> t)

def Laws.bsv_plan_raw_decoder_cursor_width_step(h, p, count, fits):
  match p fits:
    case (prefix, rest) True{}:
      {==}
    case _ False{}:
      {==}

def Laws.bsv_plan_raw_decoder_cursor_split_width(xs, count, zero):
  match xs zero:
    case Nil{} _:
      match zero:
        case True{}:
          {==}
        case False{}:
          {==}
    case _ <> _ True{}:
      {==}
    case h <> t False{}:
      +next = (count - 1 : U32)
      +z = U32.is_eq(next, 0)
      +fits = Cursor.fits_go(t, next, z)
      Equal.trans(Bool,
        RawCursorProofs.guarded_width(RawCursorProofs.prepend([h],
          RawCursorProofs.split_spec(t, next, z)), count, False{}, fits),
        RawCursorProofs.guarded_width(RawCursorProofs.split_spec(t, next, z), next, z, fits),
        True{},
        Laws.bsv_plan_raw_decoder_cursor_width_step(h, RawCursorProofs.split_spec(t, next, z), count, fits),
        Laws.bsv_plan_raw_decoder_cursor_split_width(t, next, z))

def Laws.bsv_plan_raw_decoder_cursor_read_le32_bytes(xs, valid):
  Laws.bsv_plan_raw_decoder_cursor_read_le32_spec(xs)

# BRC-12 RD-02 prefix spans and RP-02 bounded-read lemmas.

def Laws.bsv_plan_raw_decoder_compactsize_wide_count(lo, hi, rest, wide):
  match rest:
    case Cursor.Cursor{bs}:
      Equal.cong(Bool, Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
        flag => TBytes.read_count.narrow.go(flag, Cursor.fits(bs, lo), U64.U64{lo, hi}, Cursor.Cursor{bs}),
        U32.is_eq(hi, 0), False{}, wide)

def Laws.bsv_plan_raw_decoder_compactsize_wide_script(lo, hi, rest, wide):
  Equal.cong(Bool, Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
    flag => TBytes.read_script.narrow.go(flag, lo, rest), U32.is_eq(hi, 0), False{}, wide)

def Laws.bsv_plan_raw_decoder_compactsize_count_refuses_short_remainder(lo, bs, short):
  Equal.cong(Bool, Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
    fits => TBytes.read_count.narrow.go(True{}, fits, U64.U64{lo, 0}, Cursor.Cursor{bs}),
    Cursor.fits(bs, lo), False{}, short)

def Laws.bsv_plan_raw_decoder_compactsize_count_accepts_fit(lo, bs, fit):
  Equal.cong(Bool, Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
    fits => TBytes.read_count.narrow.go(True{}, fits, U64.U64{lo, 0}, Cursor.Cursor{bs}),
    Cursor.fits(bs, lo), True{}, fit)

def Laws.bsv_plan_raw_decoder_compactsize_forward_truncation(cursor, decode):
  Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
    x => TBytes.read_count.go(x), CompactSize.decode(cursor), Fail{CompactSize.Truncated{}}, decode)

def Laws.bsv_plan_raw_decoder_compactsize_tag_253_consumes_declared_prefix(b0, b1, rest):
  match rest:
    case Nil{}:
      RawLengthProofs.compact_rechecked_payload(Validated.bytes_ok([b0, b1]), [b0, b1], Nil{},
        r => CompactSize.read16_go(CompactSize.read_rest_exact_go(r)),
        ok => CompactSize.decode_u16_checked(ok, [b0, b1], Cursor.Cursor{Nil{}}),
        {==}, {==}, {==})
    case h <> t:
      RawLengthProofs.compact_rechecked_payload(Validated.bytes_ok([b0, b1]), [b0, b1], h <> t,
        r => CompactSize.read16_go(CompactSize.read_rest_exact_go(r)),
        ok => CompactSize.decode_u16_checked(ok, [b0, b1], Cursor.Cursor{h <> t}),
        {==}, {==}, {==})

def Laws.bsv_plan_raw_decoder_compactsize_tag_254_consumes_declared_prefix(b0, b1, b2, b3, rest):
  match rest:
    case Nil{}:
      RawLengthProofs.compact_rechecked_payload(Validated.bytes_ok([b0, b1, b2, b3]), [b0, b1, b2, b3], Nil{},
        r => CompactSize.read32_go(CompactSize.read_rest_exact_go(r)),
        ok => CompactSize.read32_compose_checked(ok, [b0, b1, b2, b3], Cursor.Cursor{Nil{}}),
        {==}, {==}, {==})
    case h <> t:
      RawLengthProofs.compact_rechecked_payload(Validated.bytes_ok([b0, b1, b2, b3]), [b0, b1, b2, b3], h <> t,
        r => CompactSize.read32_go(CompactSize.read_rest_exact_go(r)),
        ok => CompactSize.read32_compose_checked(ok, [b0, b1, b2, b3], Cursor.Cursor{h <> t}),
        {==}, {==}, {==})

def Laws.bsv_plan_raw_decoder_compactsize_tag_255_consumes_declared_prefix(b0, b1, b2, b3, b4, b5, b6, b7, rest):
  match rest:
    case Nil{}:
      RawLengthProofs.compact_rechecked_payload(Validated.bytes_ok([b0, b1, b2, b3, b4, b5, b6, b7]), [b0, b1, b2, b3, b4, b5, b6, b7], Nil{},
        r => CompactSize.read64_go(CompactSize.read_rest_exact_go(r)),
        ok => CompactSize.read64_maybe(U64.from_le_maybe(ok, [b0, b1, b2, b3, b4, b5, b6, b7]), Cursor.Cursor{Nil{}}),
        {==}, {==}, {==})
    case h <> t:
      RawLengthProofs.compact_rechecked_payload(Validated.bytes_ok([b0, b1, b2, b3, b4, b5, b6, b7]), [b0, b1, b2, b3, b4, b5, b6, b7], h <> t,
        r => CompactSize.read64_go(CompactSize.read_rest_exact_go(r)),
        ok => CompactSize.read64_maybe(U64.from_le_maybe(ok, [b0, b1, b2, b3, b4, b5, b6, b7]), Cursor.Cursor{h <> t}),
        {==}, {==}, {==})

def Laws.bsv_plan_raw_decoder_compactsize_fin_bound(bit, c, bound):
  match bit c:
    case _ LT{}:
      {==}
    case True{} EQ{}:
      {==}
    case False{} EQ{}:
      {==}
    case _ GT{}:
      bound

def Laws.bsv_plan_raw_decoder_compactsize_max_word_bound(n, w):
  match n:
    case 0n:
      {==}
    case 1n++p:
      match w:
        case WCon{bit, +tail}:
          Laws.bsv_plan_raw_decoder_compactsize_fin_bound(bit, Word.cmp(p, tail, RawLengthProofs.ones(p)), Laws.bsv_plan_raw_decoder_compactsize_max_word_bound(p, tail))

def Laws.bsv_plan_raw_decoder_compactsize_wide_when_canonical_helper(hi_cmp, lo, canonical):
  match hi_cmp:
    case LT{}:
      {==}
    case GT{}:
      {==}
    case EQ{}:
      match lo:
        case U32{word}:
          Equal.trans(Bool, True{}, Cmp.is_gt(Word.cmp(32n, word, RawLengthProofs.ones(32n))), False{},
            Equal.sym(Bool, Cmp.is_gt(Word.cmp(32n, word, RawLengthProofs.ones(32n))), True{}, canonical),
            Laws.bsv_plan_raw_decoder_compactsize_max_word_bound(32n, word))

def Laws.bsv_plan_raw_decoder_compactsize_canonical_nine_byte_is_wide(lo, hi, canonical):
  Laws.bsv_plan_raw_decoder_compactsize_wide_when_canonical_helper(U32.cmp(hi, 0), lo, canonical)

def Laws.bsv_plan_raw_decoder_compactsize_forward_count_nonminimal(cursor, decode):
  Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
    x => TBytes.read_count.go(x), CompactSize.decode(cursor), Fail{CompactSize.NonMinimal{}}, decode)

def Laws.bsv_plan_raw_decoder_compactsize_count_canonical_ff_is_too_long(cursor, lo, hi, rest, decode, canonical):
  +decoded : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut> = Done{CompactSize.CompactOut{U64.U64{lo, hi}, rest}}
  Equal.trans(Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
    TBytes.read_count(cursor), TBytes.read_count.go(decoded), Fail{TBytes.TooLong{}},
    Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
      x => TBytes.read_count.go(x), CompactSize.decode(cursor), decoded, decode),
    Laws.bsv_plan_raw_decoder_compactsize_wide_count(lo, hi, rest, Laws.bsv_plan_raw_decoder_compactsize_canonical_nine_byte_is_wide(lo, hi, canonical)))

def Laws.bsv_plan_raw_decoder_compactsize_forward_script_nonminimal(cursor, decode):
  Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
    x => TBytes.read_script.go(x), CompactSize.decode(cursor), Fail{CompactSize.NonMinimal{}}, decode)

def Laws.bsv_plan_raw_decoder_compactsize_forward_script_truncated(cursor, decode):
  Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
    x => TBytes.read_script.go(x), CompactSize.decode(cursor), Fail{CompactSize.Truncated{}}, decode)

def Laws.bsv_plan_raw_decoder_compactsize_script_canonical_ff_is_too_long(cursor, lo, hi, rest, decode, canonical):
  +decoded : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut> = Done{CompactSize.CompactOut{U64.U64{lo, hi}, rest}}
  Equal.trans(Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
    TBytes.read_script(cursor), TBytes.read_script.go(decoded), Fail{TBytes.TooLong{}},
    Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
      x => TBytes.read_script.go(x), CompactSize.decode(cursor), decoded, decode),
    Laws.bsv_plan_raw_decoder_compactsize_wide_script(lo, hi, rest, Laws.bsv_plan_raw_decoder_compactsize_canonical_nine_byte_is_wide(lo, hi, canonical)))

def Laws.bsv_plan_raw_decoder_compactsize_small_prefix(tag, rest, small):
  Equal.cong(Cmp, Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
    c => CompactSize.decode_small(c, tag, Cursor.Cursor{rest}), U32.cmp(tag, 253), LT{}, small)

def Laws.bsv_plan_raw_decoder_compactsize_script_fit_spec(lo, bs):
  Equal.cong(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
    r => TBytes.read_script.exact.go(r), Cursor.read_exact(4294967295, lo, Cursor.Cursor{bs}),
    RawCursorProofs.exact_spec(bs, lo, 4294967295), Laws.bsv_plan_raw_decoder_cursor_actual_exact(bs, lo, 4294967295))

def Laws.bsv_plan_raw_decoder_compactsize_count_one_too_many():
  {==}

def Laws.bsv_plan_raw_decoder_compactsize_script_one_fits():
  {==}

def Laws.bsv_plan_raw_decoder_compactsize_script_one_too_many():
  {==}

def Laws.bsv_plan_raw_decoder_compactsize_decode_u16_model(b0, b1, rest):
  +cursor : Cursor.Cursor = Cursor.Cursor{253 <> b0 <> b1 <> rest}
  +branch : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut> = CompactSize.decode_u16_bytes([b0, b1], Cursor.Cursor{rest})
  Equal.trans(Maybe<RawLengthProofs.CompactReadWitness>,
    RawLengthProofs.compact_decode_witness(CompactSize.decode(cursor)),
    RawLengthProofs.compact_decode_witness(branch),
    RawLengthProofs.compact_model_witness([253, b0, b1], rest),
    Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Maybe<RawLengthProofs.CompactReadWitness>,
      r => RawLengthProofs.compact_decode_witness(r), CompactSize.decode(cursor), branch,
      Laws.bsv_plan_raw_decoder_compactsize_tag_253_consumes_declared_prefix(b0, b1, rest)),
    RawLengthProofs.compact_decode_u16_model(b0, b1, Cursor.Cursor{rest}))

def Laws.bsv_plan_raw_decoder_compactsize_decode_u32_model(b0, b1, b2, b3, rest):
  +cursor : Cursor.Cursor = Cursor.Cursor{254 <> b0 <> b1 <> b2 <> b3 <> rest}
  +branch : Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut> = CompactSize.read32_compose([b0, b1, b2, b3], Cursor.Cursor{rest})
  Equal.trans(Maybe<RawLengthProofs.CompactReadWitness>,
    RawLengthProofs.compact_decode_witness(CompactSize.decode(cursor)),
    RawLengthProofs.compact_decode_witness(branch),
    RawLengthProofs.compact_model_witness([254, b0, b1, b2, b3], rest),
    Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>, Maybe<RawLengthProofs.CompactReadWitness>,
      r => RawLengthProofs.compact_decode_witness(r), CompactSize.decode(cursor), branch,
      Laws.bsv_plan_raw_decoder_compactsize_tag_254_consumes_declared_prefix(b0, b1, b2, b3, rest)),
    RawLengthProofs.compact_decode_u32_model(b0, b1, b2, b3, Cursor.Cursor{rest}))

def Laws.bsv_plan_raw_decoder_compactsize_count_fit_structural_width(lo, bs):
  Laws.bsv_plan_raw_decoder_cursor_split_width(bs, lo, U32.is_eq(lo, 0))

def Laws.bsv_plan_raw_decoder_compactsize_script_low_word_not_wide(lo):
  match lo:
    case U32{word}:
      +low_cmp = U32.cmp(lo, 4294967295)
      +cmp_reverse = RawLengthProofs.cmp_reverse_u32(4294967295, lo)
      +reverse_lt = Equal.cong(Cmp, Bool,
        cmp => Cmp.is_lt(cmp), U32.cmp(4294967295, lo), RawLengthProofs.reverse_cmp(low_cmp), cmp_reverse)
      +lt_to_gt = RawLengthProofs.lt_reverse_gt(low_cmp)
      +mirrored = Equal.trans(Bool, U32.is_lt(4294967295, lo), Cmp.is_lt(RawLengthProofs.reverse_cmp(low_cmp)),
        Cmp.is_gt(low_cmp), reverse_lt, lt_to_gt)
      Equal.trans(Bool, U32.is_lt(4294967295, lo), Cmp.is_gt(low_cmp), False{},
        mirrored,
        Laws.bsv_plan_raw_decoder_compactsize_max_word_bound(32n, word))

def Laws.bsv_plan_raw_decoder_compactsize_read_count_success(cursor, lo, bs, decoded, fit):
  +width = Laws.bsv_plan_raw_decoder_compactsize_count_fit_structural_width(lo, bs)
  +done : Result<&2, &2, TBytes.TxWireError, TBytes.CountOut> =
    Done{TBytes.CountOut{U32.to_nat(lo), Cursor.Cursor{bs}}}
  +read = Equal.trans(Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
    TBytes.read_count(cursor),
    TBytes.read_count.narrow(U64.U64{lo, 0}, Cursor.Cursor{bs}),
    done,
    Equal.trans(Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
      TBytes.read_count(cursor),
      TBytes.read_count.go(Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{bs}}}),
      TBytes.read_count.narrow(U64.U64{lo, 0}, Cursor.Cursor{bs}),
      Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
        Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
        x => TBytes.read_count.go(x), CompactSize.decode(cursor),
        Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{bs}}}, decoded),
      {==}),
    Laws.bsv_plan_raw_decoder_compactsize_count_accepts_fit(lo, bs, fit))
  Equal.trans((Bool & Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>),
    (RawCursorProofs.guarded_width(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0)),
      lo, U32.is_eq(lo, 0), Cursor.fits(bs, lo)), TBytes.read_count(cursor)),
    (RawCursorProofs.guarded_width(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0)),
      lo, U32.is_eq(lo, 0), Cursor.fits(bs, lo)), done),
    (True{}, done),
    Equal.cong(Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>,
      (Bool & Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>),
      r => (RawCursorProofs.guarded_width(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0)),
        lo, U32.is_eq(lo, 0), Cursor.fits(bs, lo)), r),
      TBytes.read_count(cursor), done, read),
    Equal.cong(Bool, (Bool & Result<&2, &2, TBytes.TxWireError, TBytes.CountOut>),
      width => (width, done),
      RawCursorProofs.guarded_width(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0)),
        lo, U32.is_eq(lo, 0), Cursor.fits(bs, lo)),
      True{}, width))

def Laws.bsv_plan_raw_decoder_compactsize_read_script_success(cursor, lo, bs, decoded, fit):
  +width = Laws.bsv_plan_raw_decoder_compactsize_count_fit_structural_width(lo, bs)
  +low_word = Laws.bsv_plan_raw_decoder_compactsize_script_low_word_not_wide(lo)
  +result = TBytes.read_script.exact.go(Cursor.read_exact_emit(
    RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0))))
  +read = Equal.trans(Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
    TBytes.read_script(cursor),
    TBytes.read_script.narrow(U64.U64{lo, 0}, Cursor.Cursor{bs}),
    result,
    Equal.trans(Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
      TBytes.read_script(cursor),
      TBytes.read_script.go(Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{bs}}}),
      TBytes.read_script.narrow(U64.U64{lo, 0}, Cursor.Cursor{bs}),
      Equal.cong(Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>,
        Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
        x => TBytes.read_script.go(x), CompactSize.decode(cursor),
        Done{CompactSize.CompactOut{U64.U64{lo, 0}, Cursor.Cursor{bs}}}, decoded),
      {==}),
    Equal.trans(Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
      TBytes.read_script.narrow(U64.U64{lo, 0}, Cursor.Cursor{bs}),
      TBytes.read_script.exact.go(RawCursorProofs.exact_spec(bs, lo, 4294967295)),
      result,
      Laws.bsv_plan_raw_decoder_compactsize_script_fit_spec(lo, bs),
      Equal.cong(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
        Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
        r => TBytes.read_script.exact.go(r),
        RawCursorProofs.exact_spec(bs, lo, 4294967295),
        Cursor.read_exact_emit(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0))),
        RawLengthProofs.exact_spec_success(bs, lo, low_word, fit))))
  Equal.trans((Bool & Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>),
    (RawCursorProofs.guarded_width(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0)),
      lo, U32.is_eq(lo, 0), Cursor.fits(bs, lo)), TBytes.read_script(cursor)),
    (RawCursorProofs.guarded_width(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0)),
      lo, U32.is_eq(lo, 0), Cursor.fits(bs, lo)), result),
    (True{}, result),
    Equal.cong(Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>,
      (Bool & Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>),
      r => (RawCursorProofs.guarded_width(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0)),
        lo, U32.is_eq(lo, 0), Cursor.fits(bs, lo)), r),
      TBytes.read_script(cursor), result, read),
    Equal.cong(Bool, (Bool & Result<&2, &2, TBytes.TxWireError, Cursor.CursorExact>),
      width => (width, result),
      RawCursorProofs.guarded_width(RawCursorProofs.split_spec(bs, lo, U32.is_eq(lo, 0)),
        lo, U32.is_eq(lo, 0), Cursor.fits(bs, lo)),
      True{}, width))

def Laws.bsv_plan_raw_decoder_compactsize_decode_singleton_model(tag, rest, small):
  %Equal.sym(Cmp, U32.cmp(tag, 253), LT{}, small) : {RawLengthProofs.compact_decode_witness(CompactSize.decode_small(_, tag, Cursor.Cursor{rest})) ==
    RawLengthProofs.compact_model_witness.go(RawPayloadSpec.word_if(Cmp.is_lt(_), tag), rest) : Maybe<RawLengthProofs.CompactReadWitness>}
  {==}

def Laws.bsv_plan_raw_decoder_split_consumes(wire, n, zero):
  match wire zero:
    case _ True{}:
      {==}
    case Nil{} False{}:
      {==}
    case h <> t False{}:
      +next = (n - 1 : U32)
      +zero_next = U32.is_eq(next, 0)
      RawOutputProofs.consume_split_step(h, t, RawCursorProofs.split_spec(t, next, zero_next),
        Laws.bsv_plan_proof_u32_is_eq_refl(h), Laws.bsv_plan_raw_decoder_split_consumes(t, next, zero_next))

def Laws.bsv_plan_raw_decoder_exact_read_evidence(wire, n, limit, valid):
  +zero = U32.is_eq(n, 0)
  +narrow = U32.is_lt(limit, n)
  +fit = Cursor.fits(wire, n)
  RawOutputProofs.transport(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    r => RawOutputProofs.exact_sound_go(n, wire, r),
    RawCursorProofs.exact_spec(wire, n, limit), Cursor.read_exact(limit, n, Cursor.Cursor{wire}),
    Equal.sym(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
      Cursor.read_exact(limit, n, Cursor.Cursor{wire}), RawCursorProofs.exact_spec(wire, n, limit),
      Laws.bsv_plan_raw_decoder_cursor_actual_exact(wire, n, limit)),
    RawOutputProofs.exact_model(n, wire, narrow, fit, RawCursorProofs.split_spec(wire, n, zero),
      Laws.bsv_plan_raw_decoder_split_consumes(wire, n, zero),
      Laws.bsv_plan_raw_decoder_cursor_split_width(wire, n, zero),
      RawOutputProofs.split_valid(wire, n, zero, valid)))
def Laws.bsv_plan_raw_decoder_compact_prefix_evidence(wire, valid):
  match wire:
    case Nil{}:
      Unit{}
    case tag <> tail:
      RawOutputProofs.compact_from_tag(tag, tail, U32.cmp(tag, 253), {==},
        RawOutputProofs.and_right(U32.is_lt(tag, 256), Validated.bytes_ok(tail), ByteProofs.bytes_ok_as_and(tag, tail, valid)),
        Laws.bsv_plan_proof_u32_is_eq_refl(tag),
        bs => n => limit => ok => Laws.bsv_plan_raw_decoder_exact_read_evidence(bs, n, limit, ok),
        lo => hi => canonical => Laws.bsv_plan_raw_decoder_compactsize_canonical_nine_byte_is_wide(lo, hi, canonical))

def Laws.bsv_plan_raw_decoder_read_script_evidence(wire, valid):
  RawOutputProofs.script_finish(wire, CompactSize.decode(Cursor.Cursor{wire}),
    Laws.bsv_plan_raw_decoder_compact_prefix_evidence(wire, valid),
    bs => n => limit => ok => Laws.bsv_plan_raw_decoder_exact_read_evidence(bs, n, limit, ok))

def Laws.bsv_plan_raw_decoder_output_sound(wire, valid):
  RawOutputProofs.output_finish(wire, Cursor.read_exact(8, 8, Cursor.Cursor{wire}),
    Laws.bsv_plan_raw_decoder_exact_read_evidence(wire, 8, 8, valid),
    bs => ok => Laws.bsv_plan_raw_decoder_read_script_evidence(bs, ok))
def Laws.bsv_plan_raw_decoder_word_model(wire, valid):
  match wire:
    case a <> b <> c <> d <> rest:
      +value = RawPayloadSpec.le32(a, b, c, d)
      consumed = RawOutputProofs.consume_self_step(a, [b, c, d], rest, b <> c <> d <> rest,
          Laws.bsv_plan_proof_u32_is_eq_refl(a),
          RawOutputProofs.consume_self_step(b, [c, d], rest, c <> d <> rest,
          Laws.bsv_plan_proof_u32_is_eq_refl(b),
          RawOutputProofs.consume_self_step(c, [d], rest, d <> rest,
          Laws.bsv_plan_proof_u32_is_eq_refl(c),
          RawOutputProofs.consume_self_step(d, [], rest, rest,
          Laws.bsv_plan_proof_u32_is_eq_refl(d), {==}))))
      valid_b = RawOutputProofs.and_right(U32.is_lt(a, 256), Validated.bytes_ok(b <> c <> d <> rest),
        ByteProofs.bytes_ok_as_and(a, b <> c <> d <> rest, valid))
      valid_c = RawOutputProofs.and_right(U32.is_lt(b, 256), Validated.bytes_ok(c <> d <> rest),
        ByteProofs.bytes_ok_as_and(b, c <> d <> rest, valid_b))
      valid_d = RawOutputProofs.and_right(U32.is_lt(c, 256), Validated.bytes_ok(d <> rest),
        ByteProofs.bytes_ok_as_and(c, d <> rest, valid_c))
      suffix_valid = RawOutputProofs.and_right(U32.is_lt(d, 256), Validated.bytes_ok(rest),
        ByteProofs.bytes_ok_as_and(d, rest, valid_d))
      RawCursorProofs.le32_spec_cases(
        r => RawInputProofs.word_read_evidence(a <> b <> c <> d <> rest, TBytes.read_fixed_u32.go(r)),
        Validated.bytes_ok([a, b, c, d]), value, rest,
        ([a, b, c, d], (Laws.bsv_plan_proof_u32_is_eq_refl(value), (consumed, suffix_valid))), Unit{})
    case []:
      Unit{}
    case [_]:
      Unit{}
    case [_, _]:
      Unit{}
    case [_, _, _]:
      Unit{}

def Laws.bsv_plan_raw_decoder_word_evidence(wire, valid):
  RawOutputProofs.transport(Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>,
    r => RawInputProofs.word_read_evidence(wire, TBytes.read_fixed_u32.go(r)),
    RawCursorProofs.le32_spec(wire), Cursor.read_u32_le(Cursor.Cursor{wire}),
    Equal.sym(Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>,
      Cursor.read_u32_le(Cursor.Cursor{wire}), RawCursorProofs.le32_spec(wire),
      Laws.bsv_plan_raw_decoder_cursor_read_le32_spec(wire)),
    Laws.bsv_plan_raw_decoder_word_model(wire, valid))

def Laws.bsv_plan_raw_decoder_input_sound(wire, valid):
  RawInputProofs.input_finish_hash(wire, Cursor.read_exact(32, 32, Cursor.Cursor{wire}),
    Laws.bsv_plan_raw_decoder_exact_read_evidence(wire, 32, 32, valid),
    bs => ok => Laws.bsv_plan_raw_decoder_word_evidence(bs, ok),
    bs => ok => Laws.bsv_plan_raw_decoder_read_script_evidence(bs, ok),
    bs => ok => Laws.bsv_plan_raw_decoder_word_evidence(bs, ok))
def Laws.bsv_plan_raw_decoder_input_fold(fuel, wire, acc, step, linked, valid):
  match fuel:
    case 0n:
      (Nil{}, (Nil{}, ({==}, ({==}, ({==}, valid)))))
    case 1n+q:
      match step:
        case TBytes.InputStepFail{_}:
          Unit{}
        case TBytes.InputStep{TBytes.TxInOut{first, Cursor.Cursor{after}}}:
          RawListProofs.input_more(q, wire, acc, first, after,
            RawOutputProofs.transport(TBytes.InputStep, s => RawListProofs.input_step_sound(wire, s),
              TBytes.parse_inputs.step_of(TBytes.parse_input(Cursor.Cursor{wire})), step, linked,
              RawListProofs.input_actual_step(wire, TBytes.parse_input(Cursor.Cursor{wire}),
                Laws.bsv_plan_raw_decoder_input_sound(wire, valid))),
            +suffix => seen => ok => Laws.bsv_plan_raw_decoder_input_fold(q, suffix, seen,
              TBytes.parse_inputs.step_of(TBytes.parse_input(Cursor.Cursor{suffix})), {==}, ok))

def Laws.bsv_plan_raw_decoder_inputs_sound(fuel, wire, valid):
  RawListProofs.input_from_empty(fuel, wire, TBytes.parse_inputs(Cursor.Cursor{wire}, fuel),
    Laws.bsv_plan_raw_decoder_input_fold(fuel, wire, Nil{}, TBytes.parse_inputs.step_of(TBytes.parse_input(Cursor.Cursor{wire})), {==}, valid))

def Laws.bsv_plan_raw_decoder_inputs_zero(wire):
  {==}

def Laws.bsv_plan_raw_decoder_inputs_active_failure(wire, q, error, failed):
  Equal.cong(Result<&2, &2, TBytes.TxWireError, TBytes.TxInOut>, Result<&2, &2, TBytes.TxWireError, TBytes.InputsOut>,
    step => TBytes.parse_inputs.go(1n+q, Cursor.Cursor{wire}, Nil{}, TBytes.parse_inputs.step_of(step)),
    TBytes.parse_input(Cursor.Cursor{wire}), Fail{error}, failed)

def Laws.bsv_plan_raw_decoder_output_fold(fuel, wire, acc, step, linked, valid):
  match fuel:
    case 0n:
      (Nil{}, (Nil{}, ({==}, ({==}, ({==}, valid)))))
    case 1n+q:
      match step:
        case TBytes.OutputStepFail{_}:
          Unit{}
        case TBytes.OutputStep{TBytes.TxOutOut{first, Cursor.Cursor{after}}}:
          RawListProofs.output_more(q, wire, acc, first, after,
            RawOutputProofs.transport(TBytes.OutputStep, s => RawListProofs.output_step_sound(wire, s),
              TBytes.parse_outputs.step_of(TBytes.parse_output(Cursor.Cursor{wire})), step, linked,
              RawListProofs.output_actual_step(wire, TBytes.parse_output(Cursor.Cursor{wire}),
                Laws.bsv_plan_raw_decoder_output_sound(wire, valid))),
            +suffix => seen => ok => Laws.bsv_plan_raw_decoder_output_fold(q, suffix, seen,
              TBytes.parse_outputs.step_of(TBytes.parse_output(Cursor.Cursor{suffix})), {==}, ok))

def Laws.bsv_plan_raw_decoder_outputs_sound(fuel, wire, valid):
  RawListProofs.output_from_empty(fuel, wire, TBytes.parse_outputs(Cursor.Cursor{wire}, fuel),
    Laws.bsv_plan_raw_decoder_output_fold(fuel, wire, Nil{}, TBytes.parse_outputs.step_of(TBytes.parse_output(Cursor.Cursor{wire})), {==}, valid))

def Laws.bsv_plan_raw_decoder_outputs_zero(wire):
  {==}

def Laws.bsv_plan_raw_decoder_outputs_active_failure(wire, q, error, failed):
  Equal.cong(Result<&2, &2, TBytes.TxWireError, TBytes.TxOutOut>, Result<&2, &2, TBytes.TxWireError, TBytes.OutputsOut>,
    step => TBytes.parse_outputs.go(1n+q, Cursor.Cursor{wire}, Nil{}, TBytes.parse_outputs.step_of(step)),
    TBytes.parse_output(Cursor.Cursor{wire}), Fail{error}, failed)
def Laws.bsv_plan_raw_decoder_count_evidence(wire, valid):
  RawDecoderProofs.count_read_compact(wire, CompactSize.decode(Cursor.Cursor{wire}),
    Laws.bsv_plan_raw_decoder_compact_prefix_evidence(wire, valid))

def Laws.bsv_plan_raw_decoder_build_payload_witness(wire):
  RawDecoderProofs.decoder_checked_cursor(wire, Validated.bytes_ok(wire), {==},
    bs => ok => Laws.bsv_plan_raw_decoder_word_evidence(bs, ok),
    bs => ok => Laws.bsv_plan_raw_decoder_count_evidence(bs, ok),
    n => bs => ok => Laws.bsv_plan_raw_decoder_inputs_sound(n, bs, ok),
    bs => ok => Laws.bsv_plan_raw_decoder_count_evidence(bs, ok),
    n => bs => ok => Laws.bsv_plan_raw_decoder_outputs_sound(n, bs, ok),
    bs => ok => Laws.bsv_plan_raw_decoder_word_evidence(bs, ok))

def Laws.bsv_plan_raw_decoder_deserialize_checked_sound(wire, tx, success):
  RawOutputProofs.transport(Result<&2, &2, TBytes.TxWireError, TBytes.TransactionBytes>,
    r => RawDecoderProofs.exact_decode(wire, r), TBytes.deserialize_checked(wire), Done{tx}, success,
    Laws.bsv_plan_raw_decoder_build_payload_witness(wire))

def Laws.bsv_plan_raw_decoder_trailing(version, inputs, outputs, locktime, head, tail):
  {==}

# BRC-216 closed timed-reveal vectors.
def Laws.bsv_plan_timed_reveal_sealed_valid():
  {==}

def Laws.bsv_plan_timed_reveal_sealed_short():
  {==}

def Laws.bsv_plan_timed_reveal_pointer_encode():
  {==}

def Laws.bsv_plan_timed_reveal_pointer_decode():
  {==}

def Laws.bsv_plan_timed_reveal_pointer_padding():
  {==}

def Laws.bsv_plan_timed_reveal_watch_encode():
  {==}

def Laws.bsv_plan_timed_reveal_watch_decode():
  {==}

def Laws.bsv_plan_timed_reveal_watch_version():
  {==}

def Laws.bsv_plan_timed_reveal_arming_valid():
  {==}

def Laws.bsv_plan_timed_reveal_arming_window():
  {==}

def Laws.bsv_plan_timed_reveal_heartbeat_confirmed():
  {==}

def Laws.bsv_plan_timed_reveal_heartbeat_at_cutoff():
  {==}

def Laws.bsv_plan_timed_reveal_heartbeat_shallow():
  {==}

def Laws.bsv_plan_timed_reveal_fuse_first_cutoff():
  {==}

def Laws.bsv_plan_timed_reveal_fuse_duplicate_sources():
  {==}

def Laws.bsv_plan_timed_reveal_fuse_pending():
  {==}

def Laws.bsv_plan_timed_reveal_fuse_spent():
  {==}

def Laws.bsv_plan_timed_reveal_header_encode():
  {==}

def Laws.bsv_plan_timed_reveal_header_decode():
  {==}

def Laws.bsv_plan_timed_reveal_header_padding():
  {==}

def Laws.bsv_plan_timed_reveal_release_spent(sealed, header, claims):
  {==}

def Laws.bsv_plan_timed_reveal_release_without_signature():
  {==}

def Laws.bsv_plan_timed_reveal_release_unknown():
  {==}

def Laws.bsv_plan_timed_reveal_release_mismatched_header():
  {==}

def Laws.bsv_plan_timed_reveal_publication_unavailable():
  {==}

def Laws.bsv_plan_timed_reveal_fuse_recent_history():
  {==}

def Laws.bsv_plan_timed_reveal_fuse_report_ahead_of_tip():
  {==}

def Laws.bsv_plan_timed_reveal_heartbeat_invalid_horizon():
  {==}

def Laws.bsv_plan_timed_reveal_heartbeat_renewal_bounds():
  {==}

# Local framing policy for BRC-216 section 4.1.
def Laws.bsv_plan_timed_reveal_unknown_pointer_framing(record, key):
  {==}

# BRC-102/145 deployment and typed content provenance.

def Laws.bsv_brc102_deployment_example():
  {==}

def Laws.bsv_brc102_cloud_uri_exact():
  {==}

def Laws.bsv_brc102_cloud_uri_mismatch():
  {==}

def Laws.bsv_brc145_anchor_tv1():
  {==}

def Laws.bsv_brc145_ik1_unknown_version():
  {==}

def Laws.bsv_brc145_short_code_cannot_bind_build():
  {==}

def Laws.bsv_brc145_fingerprint_tv6():
  {==}

def Laws.bsv_brc145_signed_output_tv7():
  {==}

def Laws.bsv_brc145_signed_marker_mismatch():
  {==}

# BRC-224 closed media contract vectors.
def Laws.bsv_plan_cat_media_cue_manifest():
  {==}

def Laws.bsv_plan_cat_media_bad_cue_seconds():
  {==}

def Laws.bsv_plan_cat_media_json_manifest():
  {==}

def Laws.bsv_plan_cat_media_descending_cues():
  {==}

def Laws.bsv_plan_cat_media_chain_precedence():
  {==}

def Laws.bsv_plan_cat_media_invalid_chain_has_no_local_fallback():
  {==}

def Laws.bsv_plan_cat_media_complete_bundle():
  {==}

def Laws.bsv_plan_cat_media_missing_bundle_member():
  {==}

def Laws.bsv_plan_cat_media_exact_range():
  {==}

def Laws.bsv_plan_cat_media_range_member_mismatch():
  {==}

def Laws.bsv_plan_cat_media_range_length_mismatch():
  {==}

# BRC-173 closed BASIC contract vectors.

def Laws.bsv_brc173_section6_compile():
  {==}

def Laws.bsv_brc173_section6_precedence():
  {==}

def Laws.bsv_brc173_missing_operand():
  {==}

def Laws.bsv_brc173_power_right_associative():
  {==}

def Laws.bsv_brc173_dim_width():
  {==}

def Laws.bsv_brc173_dim_standalone():
  {==}

def Laws.bsv_brc173_numeric_equality():
  {==}

def Laws.bsv_brc173_byte_equality():
  {==}

def Laws.bsv_brc173_section6_recompile():
  {==}

def Laws.bsv_brc173_section6_stack_underflow():
  {==}

def Laws.bsv_brc173_truncated_script():
  {==}

# Batch XIII appended proof bodies.

def Laws.bsv_plan_cat_identity_tokens_fungible_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_fungible_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_nft_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_nft_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_genesis_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_genesis_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_output_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_output_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_compliance_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_compliance_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_transfer_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_transfer_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_proof_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_attestation_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_attestation_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_transfer_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_transfer_reject():
  {==}


def Laws.bsv_plan_cat_identity_tokens_hash32_valid():
  {==}

def Laws.bsv_plan_cat_identity_tokens_hash32_bad_byte_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_proof_input_match_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_proof_input_mismatch_reject():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_transfer_input_match_ok():
  {==}

def Laws.bsv_plan_cat_identity_tokens_identity_transfer_input_mismatch_reject():
  {==}

def Laws.bsv_plan_cat_proof_tokens_merkle_claim_ok():
  {==}

def Laws.bsv_plan_cat_proof_tokens_merkle_claim_reject():
  {==}

def Laws.bsv_plan_cat_proof_tokens_identity_det_ok():
  {==}

def Laws.bsv_plan_cat_proof_tokens_identity_det_reject():
  {==}

def Laws.bsv_plan_cat_proof_tokens_indexing_ok():
  {==}

def Laws.bsv_plan_cat_proof_tokens_indexing_reject():
  {==}

def Laws.bsv_plan_cat_onboarding_derived_ok():
  {==}

def Laws.bsv_plan_cat_onboarding_derived_reject():
  {==}

def Laws.bsv_plan_cat_onboarding_voucher_ok():
  {==}

def Laws.bsv_plan_cat_onboarding_voucher_reject():
  {==}

def Laws.bsv_plan_cat_onboarding_voucher_all_u32_indices(index):
  {==}

def Laws.bsv_plan_cat_onboarding_campaign_ok():
  {==}

def Laws.bsv_plan_cat_onboarding_campaign_reject():
  {==}

def Laws.bsv_plan_cat_onboarding_confidence_join_asserted(c):
  match c:
    case Onboarding.EpSettled{}:
      {==}
    case Onboarding.EpProbable{}:
      {==}
    case Onboarding.EpWitnessed{}:
      {==}
    case Onboarding.EpEstimated{}:
      {==}
    case Onboarding.EpAsserted{}:
      {==}

def Laws.bsv_plan_cat_onboarding_chooser_slots_rejects_one(s):
  {==}

def Laws.bsv_plan_cat_onboarding_signer_unavailable():
  {==}

def Laws.bsv_plan_cat_onboarding_sponsor_unavailable():

  {==}

def Laws.bsv_plan_cat_token_markets_exchange_ok():
  {==}

def Laws.bsv_plan_cat_token_markets_exchange_reject():
  {==}

def Laws.bsv_plan_cat_token_markets_accumulating_ok():
  {==}

def Laws.bsv_plan_cat_token_markets_accumulating_reject():
  {==}

def Laws.bsv_plan_cat_token_markets_royalty_ok():
  {==}

def Laws.bsv_plan_cat_token_markets_royalty_reject():
  {==}

def Laws.bsv_plan_cat_licensed_content_licensed_ok():
  {==}

def Laws.bsv_plan_cat_licensed_content_licensed_reject():
  {==}

def Laws.bsv_plan_cat_licensed_content_room_ok():
  {==}

def Laws.bsv_plan_cat_licensed_content_room_reject():
  {==}

def Laws.bsv_plan_cat_licensed_content_acq_ok():
  {==}

def Laws.bsv_plan_cat_licensed_content_acq_reject():
  {==}

def Laws.bsv_plan_cat_licensed_content_binding_ok():
  {==}

def Laws.bsv_plan_cat_licensed_content_binding_reject():
  {==}

def Laws.bsv_plan_cat_licensed_content_lch_empty_periods_rejected(seg_count):
  {==}

def Laws.bsv_plan_cat_licensed_content_lch_detached_requires_locator(exp_len, exp_dig, frame):
  {==}

def Laws.bsv_plan_cat_licensed_content_gate_third_party_redacts_shortfall(sf):
  {==}

def Laws.bsv_plan_cat_licensed_content_gate_bad_sig_indeterminate(counter, prev, max_len):
  {==}

def Laws.bsv_plan_cat_licensed_content_entitlement_unavailable():
  {==}

def Laws.bsv_plan_cat_licensed_content_service_unavailable():


  {==}

def Laws.bsv_plan_cat_state_machines_event_ok():
  {==}

def Laws.bsv_plan_cat_state_machines_event_reject():
  {==}

def Laws.bsv_plan_cat_state_machines_state_field_ok():
  {==}

def Laws.bsv_plan_cat_state_machines_state_field_reject():
  {==}

def Laws.bsv_plan_cat_state_machines_wrong_push_width():
  {==}

def Laws.bsv_plan_cat_state_machines_covenant_state_ok():
  {==}

def Laws.bsv_plan_cat_state_machines_covenant_state_reject():
  {==}

def Laws.bsv_plan_cat_state_machines_driver_missing_policy(tx):
  {==}

def Laws.bsv_plan_cat_state_machines_driver_empty_transaction(policy):
  {==}

def Laws.bsv_plan_cat_state_machines_vehicle_action_unavailable():
  {==}

def Laws.bsv_plan_cat_state_machines_wallet_authority_unavailable():
  {==}

def Laws.bsv_plan_cat_state_machines_covenant_execution_unavailable():
  {==}

def Laws.bsv_plan_cat_documents_party_ok():
  {==}

def Laws.bsv_plan_cat_documents_party_reject():
  {==}

def Laws.bsv_plan_cat_documents_document_hash_ok():
  {==}

def Laws.bsv_plan_cat_documents_document_hash_reject():
  {==}

def Laws.bsv_plan_cat_documents_signing_order_ok():
  {==}

def Laws.bsv_plan_cat_documents_duplicate_party_id(rest):
  {==}

def Laws.bsv_plan_cat_documents_signing_order_reject():
  {==}

def Laws.bsv_plan_cat_documents_consent_envelope_reject():
  {==}

def Laws.bsv_plan_cat_documents_spv_payload_ok():
  {==}

def Laws.bsv_plan_cat_documents_spv_payload_reject():
  {==}

def Laws.bsv_plan_cat_documents_signature_missing_key(step, sig):
  {==}

def Laws.bsv_plan_cat_documents_notary_spv_missing(cert, view):
  {==}

def Laws.bsv_plan_cat_app_compute_compute_job_ok():
  {==}

def Laws.bsv_plan_cat_app_compute_compute_job_reject():
  {==}

def Laws.bsv_plan_cat_app_compute_time_allocation_ok():
  {==}

def Laws.bsv_plan_cat_app_compute_time_allocation_reject():
  {==}

def Laws.bsv_plan_cat_app_compute_execution_evidence_ok():
  {==}

def Laws.bsv_plan_cat_app_compute_execution_evidence_reject():
  {==}

def Laws.bsv_plan_cat_app_compute_audit_record_ok():
  {==}

def Laws.bsv_plan_cat_app_compute_audit_record_reject():
  {==}

def Laws.bsv_plan_cat_app_compute_inference_unavailable():
  {==}

def Laws.bsv_plan_cat_app_compute_time_proof_unavailable():
  {==}

# BRC overlay transitions closed vectors.
def Laws.bsv_plan_cat_overlay_transitions_topic_admission_ok():
  {==}

def Laws.bsv_plan_cat_overlay_transitions_topic_admission_reject():
  {==}

def Laws.bsv_plan_cat_overlay_transitions_overlay_event_ok():
  {==}

def Laws.bsv_plan_cat_overlay_transitions_overlay_event_reject():
  {==}

def Laws.bsv_plan_cat_overlay_transitions_transition_ok():
  {==}


# Reopened Batch XIV vectors.
def Laws.bsv_plan_cat_state_machines_event_chain_empty_hash_rejected():
  {==}

def Laws.bsv_plan_cat_state_machines_event_chain_reject():
  {==}

def Laws.bsv_plan_cat_state_machines_state_field_layout_reject():
  {==}

def Laws.bsv_plan_cat_documents_consent_envelope_party_binding_ok():
  {==}

def Laws.bsv_plan_cat_documents_consent_envelope_party_binding_reject():
  {==}

def Laws.bsv_plan_cat_app_compute_audit_record_mismatched_job_reject():
  {==}

def Laws.bsv_plan_cat_overlay_transitions_spent_retained():
  {==}

def Laws.bsv_plan_cat_overlay_transitions_unknown_retention(point):
  {==}

def Laws.bsv_plan_cat_overlay_transitions_transition_duplicate_reject():
  {==}

def Laws.bsv_plan_cat_overlay_transitions_transition_stale_reject():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_envelope_parse_ok():
  {==}

def Laws.bsv_plan_cat_ordinal_provenance_envelope_parse_reject():
  {==}

# (3 legacy Fe64 high-limb proofs retired in bsv-plan-law-apply-core-raw-amount;
# see planning/LEGACY-LAW-SCOPE.md.)

# bsv-plan-primitives-byte-guards

def Laws.bsv_plan_primitives_byte_guards_codec_invalid(xs, width, invalid):
  match width:
    case True{}:
      invalid
    case False{}:
      {==}

def Laws.bsv_plan_primitives_byte_guards_le8_valid():
  {==}

def Laws.bsv_plan_primitives_byte_guards_le8_invalid(xs, invalid):
  Equal.cong(Bool, Maybe<U64.U64>, ok => U64.from_le_maybe(ok, xs),
    U64.codec_bytes_ok(xs, U64.exactly_8(xs)), False{},
    Laws.bsv_plan_primitives_byte_guards_codec_invalid(xs, U64.exactly_8(xs), invalid))

def Laws.bsv_plan_primitives_byte_guards_be8_valid():
  {==}

def Laws.bsv_plan_primitives_byte_guards_be8_invalid(xs, invalid):
  Equal.cong(Bool, Maybe<U64.U64>, ok => U64.from_be_maybe(ok, xs),
    U64.codec_bytes_ok(xs, U64.exactly_8(xs)), False{},
    Laws.bsv_plan_primitives_byte_guards_codec_invalid(xs, U64.exactly_8(xs), invalid))

def Laws.bsv_plan_primitives_byte_guards_single_invalid(byte, rest, invalid):
  Equal.cong(Bool, Result<&2, &2, Cursor.ParseError, Cursor.CursorU32>,
    ok => Cursor.read_byte_checked(ok, byte, rest), U32.is_lt(byte, 256), False{}, invalid)

def Laws.bsv_plan_primitives_byte_guards_exact_invalid():
  {==}

def Laws.bsv_plan_primitives_byte_guards_u32_invalid():
  {==}

def Laws.bsv_plan_primitives_byte_guards_u64_invalid():
  {==}

def Laws.bsv_plan_primitives_byte_guards_exact_limit(limit, n, c, exceeds):
  Equal.cong(Bool, Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>,
    too_big => Cursor.read_exact_limit_go(too_big, n, c), U32.is_lt(limit, n), True{}, exceeds)

def Laws.bsv_plan_primitives_byte_guards_exact_hostile_count():
  {==}

def Laws.bsv_plan_primitives_byte_guards_exact_keeps_unread_suffix():
  {==}

def Laws.bsv_plan_primitives_byte_guards_exact_reconstructs(limit, n, xs, prefix, rest, accepted):
  +too_big = U32.is_lt(limit, n)
  +fits = Cursor.fits(xs, n)
  +read = Cursor.read_exact_with_limit(limit, n, Cursor.Cursor{xs})
  +done : Result<&2, &2, Cursor.ParseError, Cursor.CursorExact> =
    Done{Cursor.CursorExact{prefix, Cursor.Cursor{rest}}}
  +checked = Cursor.read_exact_checked_worker(too_big, fits, xs, n)
  Equal.trans(+List<U32>, List.append(&2, U32, prefix, rest),
    CursorProofs.exact_preserve(read, xs), xs,
    Equal.cong(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +List<U32>,
      r => CursorProofs.exact_preserve(r, xs), done, read,
      Equal.sym(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, read, done, accepted)),
    Equal.trans(+List<U32>, CursorProofs.exact_preserve(read, xs),
      CursorProofs.exact_preserve(checked, xs), xs,
      Equal.cong(Result<&2, &2, Cursor.ParseError, Cursor.CursorExact>, +List<U32>,
        r => CursorProofs.exact_preserve(r, xs), read, checked,
        CursorProofs.exact_limit_dispatch(too_big, n, xs)),
      CursorProofs.exact_dispatch_preserves(too_big, fits, n, xs,
        Laws.bsv_plan_proof_cursor_split_take_prefix_rest(n, xs))))

def Laws.bsv_plan_primitives_byte_guards_compact_valid():
  {==}

def Laws.bsv_plan_primitives_byte_guards_compact_invalid_tag():
  {==}

def Laws.bsv_plan_primitives_byte_guards_compact_invalid_u16():
  {==}

def Laws.bsv_plan_primitives_byte_guards_compact_invalid_u32():
  {==}

def Laws.bsv_plan_primitives_byte_guards_compact_invalid_u64():
  {==}

def Laws.bsv_plan_primitives_byte_guards_hex_wide():
  {==}

def Laws.bsv_plan_primitives_byte_guards_nat_small():
  {==}

def Laws.bsv_plan_primitives_byte_guards_nat_next_overflows(n):
  {==}

def Laws.bsv_plan_bump_spv_security_fix_offset_bound(hash):
  {==}

def Laws.bsv_plan_bump_spv_security_fix_level_count():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_unique_root(hash, extra):
  {==}

def Laws.bsv_plan_bump_spv_security_fix_missing_final_mark(hash):
  {==}

def Laws.bsv_plan_bump_spv_security_fix_missing_sole_mark():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_duplicate_side():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_negative_compact():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_compact_overflow():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_compact_truncated_to_zero():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_pow_hash_field_shape():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_pow_tail_zero_target(timestamp, nonce):
  {==}

def Laws.bsv_plan_bump_spv_security_fix_pow_mainnet():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_tsc_singleton():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_tsc_json_wire_order():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_stump_marker():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_stump_block_level_count():
  {==}

def Laws.bsv_plan_bump_spv_security_fix_tree_odd_tail_index(a, b, c):
  {==}

def Laws.bsv_plan_rabin_verify_key_field_length_bound(tail):
  {==}

def Laws.bsv_plan_rabin_verify_unsupported_width(message, key_result, sign_result):
  {==}

def Laws.bsv_plan_rabin_verify_message_cap(byte, tail):
  {==}

def Laws.bsv_plan_rabin_verify_unknown_module():
  {==}

def Laws.bsv_plan_rabin_verify_verify_is_not_carrier():
  {==}

def Laws.bsv_plan_rabin_verify_signer_unavailable():
  {==}


def Laws.bsv_plan_crypto_guard_der_full_width_roundtrip():
  {==}

def Laws.bsv_plan_crypto_guard_der_33_nonzero_leading(b0, bs, rest, nonzero):
  Equal.cong(Bool, Result<&2, &2, Der.DerError, Der.ScalarOut>,
    reject => Der.parse_int.check.width(reject, b0, bs, rest, 33),
    U32.is_ne(b0, 0), True{}, nonzero)

def Laws.bsv_plan_crypto_guard_der_33_positive_prefix_01():
  {==}

def Laws.bsv_plan_crypto_guard_der_33_positive_prefix_7f():
  {==}

def Laws.bsv_plan_crypto_guard_zero_z_normalizes(x, y):
  {==}

def Laws.bsv_plan_crypto_guard_affine_x_range():
  {==}

def Laws.bsv_plan_crypto_guard_field_p_minus_zero():
  {==}

def Laws.bsv_plan_crypto_guard_sec_encode_off_curve():
  {==}

def Laws.bsv_plan_crypto_guard_wide_digest():
  {==}

def Laws.bsv_plan_crypto_guard_invalid_nonce():
  {==}

def Laws.bsv_plan_crypto_guard_last_nonce_accepted():
  {==}

def Laws.bsv_plan_crypto_guard_last_nonce_exhausted():
  {==}

def Laws.bsv_plan_crypto_guard_bad_tag():
  {==}

def Laws.bsv_plan_crypto_guard_wide_gcm_tag():
  {==}

def Laws.bsv_plan_crypto_guard_wide_hash_inputs():
  {==}

def Laws.bsv_plan_crypto_guard_wide_kdf_input():
  {==}

def Laws.bsv_plan_crypto_sign_then_verify(d, priv, sk, z, k0, v0, v1, ks, ax, r, s, pub, dok, pok, init_ok, z_ok, cand_ok, v_ok, sp_ok, spp_ok, ver_ok):
  sign_eq = EcdsaProofs.compose_ecdsa_sign(d, priv, sk, z, k0, v0, v1, ks, ax, Ecl.EcdsaSignature{r, s}, dok, pok, init_ok, z_ok, cand_ok, v_ok, sp_ok, spp_ok)
  EcdsaProofs.compose_sign_then_verify(d, priv, r, s, pub, sign_eq, ver_ok)

def Laws.bsv_plan_tx_beef_security_requires_inputs(outputs):
  {==}

def Laws.bsv_plan_tx_beef_security_max_money_accepted():
  {==}

def Laws.bsv_plan_tx_beef_security_above_max_money():
  {==}

def Laws.bsv_plan_tx_beef_security_negative_money():
  {==}

def Laws.bsv_plan_tx_beef_security_graph_agreement_status():
  {==}

# Script consensus vectors.

def Laws.bsv_plan_script_consensus_size_positive_128():
  {==}

def Laws.bsv_plan_script_consensus_size_positive_181():
  {==}

def Laws.bsv_plan_script_consensus_depth_empty():
  {==}

def Laws.bsv_plan_script_consensus_depth_positive_sign_pad():
  {==}

def Laws.bsv_plan_script_consensus_split_negative_zero():
  {==}

def Laws.bsv_plan_script_consensus_padding_budget():
  {==}

def Laws.bsv_plan_script_consensus_shift_negative_zero():
  {==}

def Laws.bsv_plan_script_consensus_shift_byte_carry():
  {==}

def Laws.bsv_plan_script_consensus_find_delete_empty_signature():
  {==}

def Laws.bsv_plan_script_consensus_chronicle_forkid_find_delete():
  {==}

def Laws.bsv_plan_script_consensus_return_opaque_tail_parse():
  {==}

def Laws.bsv_plan_script_consensus_return_opaque_tail_serialization():
  {==}

def Laws.bsv_plan_script_consensus_rpuzzle_digest_width():
  {==}

def Laws.bsv_plan_script_consensus_find_delete_preserves_noncanonical_empty_push():
  {==}

def Laws.bsv_plan_script_consensus_policy_updates_signature_context():
  {==}

def Laws.bsv_plan_script_consensus_multisig_no_signature_skips_uninspected_key():
  {==}

def Laws.bsv_plan_script_consensus_strict_parser_rejects_opaque_tail():
  {==}

def Laws.bsv_plan_script_consensus_genesis_nop_and_splice_alias():
  {==}

def Laws.bsv_plan_script_consensus_chronicle_splice_alias_activated():
  {==}

def Laws.bsv_plan_script_consensus_multisig_der_required():
  {==}

# BRC-42/43 scalar guard, SEC validation and public target wiring.
def Laws.bsv_plan_brc42_child_private_zero_sum_rejected():
  {==}

def Laws.bsv_plan_brc43_counterparty_off_curve_rejected():
  {==}

def Laws.bsv_plan_brc43_counterparty_infinity_rejected():
  {==}

def Laws.bsv_plan_brc43_counterparty_hybrid_rejected():
  {==}

def Laws.bsv_plan_brc43_public_target_counterparty(priv, inv, c):
  {==}

def Laws.bsv_plan_brc43_public_target_local_private_image(priv, inv, c):
  {==}

def Laws.bsv_plan_brc43_public_target_compresses_child_private(child):
  {==}

def Laws.bsv_plan_brc42_child_private_rejects_any_zero_sum(priv, tweak, zero):
  %Equal.sym(Bool, Scalar.scalar_is_zero(Scalar.add256s(priv, tweak)), True{}, zero) :
    {Brc42Limb.brc42_child_private.nonzero(Scalar.add256s(priv, tweak), _) == Fail{Brc42Limb.Internal{}} : Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>}
  {==}

def Laws.bsv_plan_brc43_public_target_permitted_private_agreement(priv, level, name, key, c, permitted):
  %Equal.sym(Bool, Brc43Contract.namespace_permits(name, Brc43Contract.Private{}), True{}, permitted) :
    {Brc43Contract.derive_public_key_with_target(priv, Brc43Contract.Invoice43{level, name, key}, c, True{}) == Brc43Contract.derived_public_sec(Brc43Contract.derive_child_named(level, name, key, priv, c, Brc43Contract.Private{}, _)) : Result<&2, &2, Common.Diagnostic, +List<U32>>}
  {==}

# BRC-32 and BRC-75 execution boundaries (bsv-plan-hd-keys)

def Laws.bsv_plan_hd_keys_seed_length():
  {==}

def Laws.bsv_plan_hd_keys_hardened_public_boundary():
  {==}

def Laws.bsv_plan_hd_keys_normal_public_boundary():
  {==}

def Laws.bsv_plan_hd_keys_retry_next_index():
  {==}

def Laws.bsv_plan_hd_keys_retry_normal_end():
  {==}

def Laws.bsv_plan_hd_keys_retry_index_exhausted():
  {==}

def Laws.bsv_plan_hd_keys_zero_tweak_allowed():
  {==}

def Laws.bsv_plan_hd_keys_order_tweak_rejected():
  {==}

def Laws.bsv_plan_hd_keys_invalid_child_zero_sum():
  {==}

def Laws.bsv_plan_hd_keys_binary_parse_truncated():
  {==}

def Laws.bsv_plan_hd_keys_retry_private_enters_hardened_range():
  {==}

# Wave 2 Batch B: Wallet Coin Builder
def Laws.bsv_plan_wallet_coin_builder_short_secret():
  {==}

def Laws.bsv_plan_wallet_coin_builder_wide_secret_rejected():
  {==}

def Laws.bsv_plan_wallet_coin_builder_r13_interleaved_canonical_order():
  {==}

def Laws.bsv_plan_wallet_coin_builder_strict_group_keys_reject_equal():
  {==}

def Laws.bsv_plan_wallet_coin_builder_checked_insert_name():
  {==}

def Laws.bsv_plan_wallet_coin_builder_checked_remove_name():
  {==}

def Laws.bsv_plan_wallet_coin_builder_fee_u32_max():
  {==}

def Laws.bsv_plan_wallet_coin_builder_fee_ceiling():
  {==}

def Laws.bsv_plan_wallet_coin_builder_evaluate_change_created():
  {==}

def Laws.bsv_plan_wallet_coin_builder_evaluate_dust_rolled_to_fee():
  {==}

# Wave 2 Batch B: Verifiable Certificates & Signed/Encrypted Messages
def Laws.bsv_plan_certs_messages_complete_unsigned_reveal_rejected(ciphertext, keyring, decrypter):
  {==}

def Laws.bsv_plan_certs_messages_complete_short_certificate_type_rejected():
  {==}

def Laws.bsv_plan_certs_messages_complete_non_der_signature_rejected(signer, verifier, kid):
  {==}

def Laws.bsv_plan_certs_messages_complete_truncated_der_signature_rejected(signer, verifier, kid):
  {==}

def Laws.bsv_plan_certs_messages_complete_signed_non_byte_rejected(rest):
  Equal.cong(Bool, Result<&2, &2, MessagesReal.MsgError, MessagesReal.SignedEnvelope>,
    ok => MessagesReal.parse_signed.bytes(ok, 256 <> rest),
    Validated.bytes_ok(256 <> rest), False{}, ByteProofs.bytes_ok_step(256, rest))

def Laws.bsv_plan_certs_messages_complete_encrypted_non_byte_rejected(rest):
  Equal.cong(Bool, Result<&2, &2, MessagesReal.MsgError, MessagesReal.EncryptedEnvelope>,
    ok => MessagesReal.parse_encrypted.bytes(ok, 256 <> rest),
    Validated.bytes_ok(256 <> rest), False{}, ByteProofs.bytes_ok_step(256, rest))

def Laws.bsv_plan_certs_messages_complete_encrypted_anyone_recipient_rejected(sender, version, tail):
  match tail:
    case Nil{}:
      {==}
    case _ <> _:
      {==}

def Laws.bsv_plan_certs_messages_complete_encrypt_anyone_rejected(plaintext, from_priv, kid, iv):
  {==}

def Laws.bsv_plan_certs_messages_complete_decrypt_scalar_one_rejected(version, from_sec, to_sec, kid, ciphertext):
  {==}

def Laws.bsv_plan_certs_messages_complete_encrypted_below_minimum_rejected():
  {==}

# Wave 2 Batch B: Ordinals & Inscriptions
def Laws.bsv_plan_ordinals_inscriptions_real_reject_r_equal_n():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_reject_s_equal_n_minus_one():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_reject_s_above_n():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_lands_at_output_boundary():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_reject_out_of_range_input():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_reject_out_of_range_offset():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_reject_amount_overflow():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_find_fee_burn():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_legacy_issuer_never_approves():
  {==}

def Laws.bsv_plan_ordinals_inscriptions_real_minimal_empty_body():
  {==}

# Wave 2 Batch B: BRC-9 / BRC-67 SPV Package Engine
def Laws.bsv_plan_spv_package_missing_anchor():
  {==}

def Laws.bsv_plan_spv_package_txid_only_parent():
  {==}

def Laws.bsv_plan_spv_package_fee_underflow():
  {==}

def Laws.bsv_plan_spv_package_script_invalid():
  {==}

def Laws.bsv_plan_spv_package_finality_boundary():
  {==}

def Laws.bsv_plan_spv_package_final_sequence_bypasses_locktime():
  {==}

def Laws.bsv_plan_spv_package_script_verified_terminal(stack, idx):
  {==}

# Wave 2 Batch B: Push-TX & Deadline Covenants
def Laws.bsv_plan_covenants_invalid_zero_deadline():
  {==}

def Laws.bsv_plan_covenants_invalid_timestamp_deadline():
  {==}

def Laws.bsv_plan_covenants_missing_authenticated_height(txid, vout):
  {==}

def Laws.bsv_plan_covenants_height_at_locktime_not_final(txid, vout):
  {==}

def Laws.bsv_plan_covenants_height_above_locktime_final(txid, vout):
  {==}

def Laws.bsv_plan_covenants_final_sequence_rejected(txid, vout):
  {==}

def Laws.bsv_plan_covenants_locktime_below_deadline_rejected(txid, vout):
  {==}

def Laws.bsv_plan_covenants_non_forkid_preimage_rejected(preimage):
  {==}

# BRC-100 Action Lifecycle (bsv-plan-wallet-brc100-actions)
def Laws.bsv_plan_wallet_brc100_actions_or_bool_true_right(a):
  match a:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_actions_bytes_eq_refl(bs):
  match bs:
    case Nil{}:
      {==}
    case +h <> +t:
      Equal.trans(Bool,
        Actions100.andb(U32.is_eq(h, h), Actions100.bytes_eq(t, t)),
        Actions100.andb(True{}, Actions100.bytes_eq(t, t)),
        True{},
        Equal.cong(Bool, Bool,
          c => Actions100.andb(c, Actions100.bytes_eq(t, t)),
          U32.is_eq(h, h),
          True{},
          Laws.bsv_plan_proof_u32_is_eq_refl(h)),
        Laws.bsv_plan_wallet_brc100_actions_bytes_eq_refl(t))

def Laws.bsv_plan_wallet_brc100_actions_outpoint_eq_refl(op):
  match op:
    case Prevout.Outpoint{+txid, +idx}:
      Equal.trans(Bool,
        Actions100.andb(Actions100.bytes_eq(txid, txid), U32.is_eq(idx, idx)),
        Actions100.andb(True{}, U32.is_eq(idx, idx)),
        True{},
        Equal.cong(Bool, Bool,
          c => Actions100.andb(c, U32.is_eq(idx, idx)),
          Actions100.bytes_eq(txid, txid),
          True{},
          Laws.bsv_plan_wallet_brc100_actions_bytes_eq_refl(txid)),
        Laws.bsv_plan_proof_u32_is_eq_refl(idx))

def Laws.bsv_plan_wallet_brc100_actions_mem_outpoint_head(op, rest):
  Equal.cong(Bool, Bool,
    c => Actions100.or_bool(c, Actions100.mem_outpoint(rest, op)),
    Actions100.outpoint_eq(op, op),
    True{},
    Laws.bsv_plan_wallet_brc100_actions_outpoint_eq_refl(op))

def Laws.bsv_plan_wallet_brc100_actions_mem_outpoint_cons_tail(h, t, op, hit):
  Equal.trans(Bool,
    Actions100.or_bool(Actions100.outpoint_eq(h, op), Actions100.mem_outpoint(t, op)),
    Actions100.or_bool(Actions100.outpoint_eq(h, op), True{}),
    True{},
    Equal.cong(Bool, Bool,
      c => Actions100.or_bool(Actions100.outpoint_eq(h, op), c),
      Actions100.mem_outpoint(t, op),
      True{},
      hit),
    Laws.bsv_plan_wallet_brc100_actions_or_bool_true_right(Actions100.outpoint_eq(h, op)))

def Laws.bsv_plan_wallet_brc100_actions_pending_draft_reserves_head(ref, tx, sources, op, rest_ops, new_outs):
  Laws.bsv_plan_wallet_brc100_actions_mem_outpoint_head(op, rest_ops)

def Laws.bsv_plan_wallet_brc100_actions_any_pending_reserves_head(d, ds, op, hit):
  Equal.cong(Bool, Bool,
    c => Actions100.or_bool(c, Actions100.any_pending_reserves_op(ds, op)),
    Actions100.pending_draft_reserves(d, op),
    True{},
    hit)

def Laws.bsv_plan_wallet_brc100_actions_any_pending_reserves_cons_tail(d, ds, op, hit):
  Equal.trans(Bool,
    Actions100.or_bool(Actions100.pending_draft_reserves(d, op), Actions100.any_pending_reserves_op(ds, op)),
    Actions100.or_bool(Actions100.pending_draft_reserves(d, op), True{}),
    True{},
    Equal.cong(Bool, Bool,
      c => Actions100.or_bool(Actions100.pending_draft_reserves(d, op), c),
      Actions100.any_pending_reserves_op(ds, op),
      True{},
      hit),
    Laws.bsv_plan_wallet_brc100_actions_or_bool_true_right(Actions100.pending_draft_reserves(d, op)))

def Laws.bsv_plan_wallet_brc100_actions_any_pending_conflict_head(ds, op, rest_ops, hit):
  Equal.cong(Bool, Bool,
    c => Actions100.or_bool(c, Actions100.any_pending_conflict(ds, rest_ops)),
    Actions100.any_pending_reserves_op(ds, op),
    True{},
    hit)

def Laws.bsv_plan_wallet_brc100_actions_any_pending_conflict_cons_tail(ds, h, rest_ops, hit):
  Equal.trans(Bool,
    Actions100.or_bool(Actions100.any_pending_reserves_op(ds, h), Actions100.any_pending_conflict(ds, rest_ops)),
    Actions100.or_bool(Actions100.any_pending_reserves_op(ds, h), True{}),
    True{},
    Equal.cong(Bool, Bool,
      c => Actions100.or_bool(Actions100.any_pending_reserves_op(ds, h), c),
      Actions100.any_pending_conflict(ds, rest_ops),
      True{},
      hit),
    Laws.bsv_plan_wallet_brc100_actions_or_bool_true_right(Actions100.any_pending_reserves_op(ds, h)))

def Laws.bsv_plan_wallet_brc100_actions_conflict_gate_rejects(state, ref, tx, sources, reserved, new_outs, no_send, send_with):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_two_pending_same_outpoint_rejected(ref1, tx1, src1, op, r1, no1, ds, rel, outs, nst, ref2, tx2, src2, r2, no2, no_send, sw):
  Equal.cong(Bool, Result<&2, &2, Actions100.ActionError, Actions100.CreateOutcome>,
    c => Actions100.create_action.conflict_gate(
      c,
      Actions100.WalletState{Con{Actions100.Draft{ref1, tx1, src1, Con{op, r1}, no1, Actions100.Pending{}}, ds}, rel, outs, nst},
      ref2, tx2, src2, Con{op, r2}, no2, no_send, sw),
    Actions100.any_pending_conflict(Con{Actions100.Draft{ref1, tx1, src1, Con{op, r1}, no1, Actions100.Pending{}}, ds}, Con{op, r2}),
    True{},
    Laws.bsv_plan_wallet_brc100_actions_any_pending_conflict_head(
      Con{Actions100.Draft{ref1, tx1, src1, Con{op, r1}, no1, Actions100.Pending{}}, ds},
      op, r2,
      Laws.bsv_plan_wallet_brc100_actions_any_pending_reserves_head(
        Actions100.Draft{ref1, tx1, src1, Con{op, r1}, no1, Actions100.Pending{}},
        ds, op,
        Laws.bsv_plan_wallet_brc100_actions_pending_draft_reserves_head(ref1, tx1, src1, op, r1, no1))))

def Laws.bsv_plan_wallet_brc100_actions_dup_reserved_rejected(state, ref, tx, sources, reserved, new_outs, no_send, send_with):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_tracked_reserved_rejected(dref):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_tracked_spent_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_actions_create_invalid_beef_rejected(err, beef_sources, state, ref, tx, sources, reserved, new_outs, no_send, send_with):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_aborted_draft_reserves_nothing(ref, tx, src, res, no, op):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_mark_draft_aborted_one_aux(b, d, ref, eq):
  match b:
    case True{}:
      match d:
        case Actions100.Draft{dref, tx, src, res, no, st}:
          {==}
    case False{}:
      match d:
        case Actions100.Draft{dref, tx, src, res, no, st}:
          match st:
            case Actions100.Pending{}:
              eq
            case Actions100.Signed{}:
              {==}
            case Actions100.Aborted{}:
              {==}

def Laws.bsv_plan_wallet_brc100_actions_mark_draft_aborted_clears_pending(drafts, ref):
  match drafts:
    case Nil{}:
      {==}
    case +d <> +rest:
      Equal.trans(Bool,
        Actions100.or_bool(
          Actions100.pending_draft_for_ref(Actions100.mark_draft_aborted_one(Actions100.bytes_eq(Actions100.draft_ref_of(d), ref), d), ref),
          Actions100.has_pending_draft_for(Actions100.mark_draft_aborted(rest, ref), ref)),
        Actions100.or_bool(
          False{},
          Actions100.has_pending_draft_for(Actions100.mark_draft_aborted(rest, ref), ref)),
        False{},
        Equal.cong(Bool, Bool,
          c => Actions100.or_bool(c, Actions100.has_pending_draft_for(Actions100.mark_draft_aborted(rest, ref), ref)),
          Actions100.pending_draft_for_ref(Actions100.mark_draft_aborted_one(Actions100.bytes_eq(Actions100.draft_ref_of(d), ref), d), ref),
          False{},
          Laws.bsv_plan_wallet_brc100_actions_mark_draft_aborted_one_aux(
            Actions100.bytes_eq(Actions100.draft_ref_of(d), ref), d, ref, {==})),
        Laws.bsv_plan_wallet_brc100_actions_mark_draft_aborted_clears_pending(rest, ref))

def Laws.bsv_plan_wallet_brc100_actions_release_reserved_pick_aux(b, dref, ref, op, sats, sc, bsk, tags, ci, eq):
  match b:
    case True{}:
      {==}
    case False{}:
      eq

def Laws.bsv_plan_wallet_brc100_actions_release_status_clears_ref(status, ref):
  match status:
    case Actions100.Unspent{}:
      {==}
    case Actions100.Spent{}:
      {==}
    case Actions100.Reserved{+dref}:
      Laws.bsv_plan_wallet_brc100_actions_release_reserved_pick_aux(
        Actions100.bytes_eq(dref, ref), dref, ref, Prevout.Outpoint{[], 0},
        U64.U64{0, 0}, [], None{}, [], None{}, {==})
    case Actions100.ChainObserved{local, _, _}:
      Laws.bsv_plan_wallet_brc100_actions_release_status_clears_ref(local, ref)

def Laws.bsv_plan_wallet_brc100_actions_release_one_output_clears_ref(o, ref):
  match o:
    case Actions100.TrackedOutput{_, _, _, _, _, _, status}:
      Laws.bsv_plan_wallet_brc100_actions_release_status_clears_ref(status, ref)

def Laws.bsv_plan_wallet_brc100_actions_release_tracked_outputs_clears_ref(outputs, ref):
  match outputs:
    case Nil{}:
      {==}
    case +o <> +rest:
      Equal.trans(Bool,
        Actions100.or_bool(
          Actions100.output_reserved_for(Actions100.release_one_output(o, ref), ref),
          Actions100.has_output_reserved_for(Actions100.release_tracked_outputs(rest, ref), ref)),
        Actions100.or_bool(
          False{},
          Actions100.has_output_reserved_for(Actions100.release_tracked_outputs(rest, ref), ref)),
        False{},
        Equal.cong(Bool, Bool,
          c => Actions100.or_bool(c, Actions100.has_output_reserved_for(Actions100.release_tracked_outputs(rest, ref), ref)),
          Actions100.output_reserved_for(Actions100.release_one_output(o, ref), ref),
          False{},
          Laws.bsv_plan_wallet_brc100_actions_release_one_output_clears_ref(o, ref)),
        Laws.bsv_plan_wallet_brc100_actions_release_tracked_outputs_clears_ref(rest, ref))

def Laws.bsv_plan_wallet_brc100_actions_release_preserves_spent(op, sats, sc, bsk, tags, ci, ref):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_release_preserves_other_draft(other_ref, ref, neq):
  Equal.cong(Bool, Actions100.OutputStatus,
    c => Actions100.release_reserved_pick(c, other_ref),
    Actions100.bytes_eq(other_ref, ref),
    False{},
    neq)

def Laws.bsv_plan_wallet_brc100_actions_abort_sole_pending_clears_op(ref, tx, src, res, no, op):
  Equal.cong(Bool, Bool,
    c => Actions100.or_bool(
      Actions100.pending_draft_reserves(Actions100.mark_draft_aborted_one(c, Actions100.Draft{ref, tx, src, res, no, Actions100.Pending{}}), op),
      False{}),
    Actions100.bytes_eq(ref, ref),
    True{},
    Laws.bsv_plan_wallet_brc100_actions_bytes_eq_refl(ref))

def Laws.bsv_plan_wallet_brc100_actions_abort_signed_rejected(dref, tx, src, res, no, state, ref):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_sign_released_rejected(state, ref, spends, policy, no_send, send_with):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_sign_script_failure_rejected(err, state, ref, signed_tx, reserved, new_outs, no_send, send_with):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_send_with_nosend_conflict_rejected(tid, rest, ns):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_sign_delivery_nosend(sw, txid):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_sign_delivery_broadcast(txid):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_sign_delivery_send_with(h, t, txid):
  {==}

def Laws.bsv_plan_wallet_brc100_actions_internalize_spv_failure_rejected(err, atomic_bytes, state, wallet_priv, specs):
  {==}

# BRC-100 Interface Validation & Engine Routing (bsv-plan-wallet-brc100-engine)
def Laws.bsv_plan_wallet_brc100_engine_https_short_host_ok():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_https_leading_hyphen_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_https_trailing_hyphen_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_https_double_dot_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_https_single_label_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_https_credentials_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_https_port_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_https_query_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_protocol_specific_linkage_ok():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_protocol_p_prefix_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_protocol_admin_prefix_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_protocol_trailing_protocol_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_protocol_bad_byte_aux(b, rest):
  match b:
    case True{}:
      Equal.cong(Bool, Bool,
        valid => Bool.and(valid, Interface100.brc43_protocol_from_decoded(Common.utf8_decode(256 <> rest))),
        Validated.bytes_ok(256 <> rest), False{}, ByteProofs.bytes_ok_step(256, rest))
    case False{}:
      {==}

def Laws.bsv_plan_wallet_brc100_engine_protocol_bad_byte_rejected(sec, rest):
  Laws.bsv_plan_wallet_brc100_engine_protocol_bad_byte_aux(Interface100.level_num_ok(sec), rest)

def Laws.bsv_plan_wallet_brc100_engine_ident_multibyte_latin_ok():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_ident_multibyte_cjk_ok():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_ident_leading_space_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_ident_trailing_space_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_ident_control_c0_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_ident_control_c1_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_abort_response_false_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_abort_response_true_ok():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_ciphertext_bad_byte_rejected(rest):
  Equal.cong(Bool, Bool,
    valid => Bool.and(valid, Nat.is_ge(Interface100.list_len_u32(256 <> rest), 48n)),
    Validated.bytes_ok(256 <> rest), False{}, ByteProofs.bytes_ok_step(256, rest))

def Laws.bsv_plan_wallet_brc100_engine_encrypt_response_short_rejected():
  {==}

def Laws.bsv_plan_wallet_brc100_engine_decrypt_response_bad_byte_rejected(rest):
  ByteProofs.bytes_ok_step(256, rest)

def Laws.bsv_plan_wallet_brc100_engine_invalid_request_returns_error(d, priv, iv, st, view, policy, pd, orows, arows, perm, req):
  {==}

# PROOF: bsv-gd6i strict-prefix rejection across 12 sibling pkgs/protocols modules

def Laws.bsv_plan_proto_bytes_eq_actions_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_actions_go_strict_prefix_false(t, x, suffix, Act.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_actions_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_actions_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_asset_permissions_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_asset_permissions_go_strict_prefix_false(t, x, suffix, AP.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_asset_permissions_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_asset_permissions_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_labels_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_labels_go_strict_prefix_false(t, x, suffix, Lbls.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_labels_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_labels_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_live_services_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_live_services_go_strict_prefix_false(t, x, suffix, Live.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_live_services_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_live_services_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_overlay_core_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_overlay_core_go_strict_prefix_false(t, x, suffix, Ovc.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_overlay_core_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_overlay_core_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_overlay_sessions_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_overlay_sessions_go_strict_prefix_false(t, x, suffix, Sessions.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_overlay_sessions_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_overlay_sessions_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_overlay_sync_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_overlay_sync_go_strict_prefix_false(t, x, suffix, Osy.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_overlay_sync_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_overlay_sync_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_receive_discovery_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_receive_discovery_go_strict_prefix_false(t, x, suffix, Rcv.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_receive_discovery_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_receive_discovery_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_resolution_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_resolution_go_strict_prefix_false(t, x, suffix, Resolution.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_resolution_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_resolution_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_spend_policy_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_spend_policy_go_strict_prefix_false(t, x, suffix, Spd.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_spend_policy_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_spend_policy_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_tx_envelopes_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_tx_envelopes_go_strict_prefix_false(t, x, suffix, Txe.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_tx_envelopes_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_tx_envelopes_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_proto_bytes_eq_wallet_assets_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_proto_bytes_eq_wallet_assets_go_strict_prefix_false(t, x, suffix, WA.andb(eq, U32.is_eq(h, h)))

def Laws.bsv_plan_proto_bytes_eq_wallet_assets_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_proto_bytes_eq_wallet_assets_go_strict_prefix_false(a, x, suffix, True{})

# ==============================================================================
# BRC-103/104 mutual authentication transcript transitions (bsv-plan-auth-real)
# ==============================================================================

def Laws.bsv_plan_auth_real_bytes_eq_go_strict_prefix_false(a, x, suffix, eq):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_auth_real_bytes_eq_go_strict_prefix_false(t, x, suffix, eq && U32.is_eq(h, h))

def Laws.bsv_plan_auth_real_bytes_eq_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_auth_real_bytes_eq_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_auth_real_bytes_list_contains_go_true(xs, needle):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_auth_real_bytes_list_contains_go_true(t, needle)

def Laws.bsv_plan_auth_real_replay_list_contains_go_true(xs, peer, nonce):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_auth_real_replay_list_contains_go_true(t, peer, nonce)

def Laws.bsv_plan_auth_real_receive_initial_request_replayed_rejected(existing, state, time, local_priv, server_nonce, peer_pub, peer_nonce, server_policy, certs_to_send):
  {==}

def Laws.bsv_plan_auth_real_receive_initial_response_replayed_rejected(state, sess, time, local_priv, peer_pub, peer_nonce, sig, certs):
  {==}

def Laws.bsv_plan_auth_real_receive_general_replayed_rejected(state, sess, time, local_priv, peer_pub, msg_nonce, payload, sig):
  {==}

def Laws.bsv_plan_auth_real_receive_cert_resp_replayed_rejected(state, sess, time, local_priv, peer_pub, msg_nonce, sig, certs):
  {==}

def Laws.bsv_plan_auth_real_initial_response_bad_sig_rejected(state, sess, time, local_priv, peer_pub, peer_nonce, certs):
  {==}

def Laws.bsv_plan_auth_real_general_bad_sig_rejected(state, sess, time, peer_pub, msg_nonce, payload):
  {==}

def Laws.bsv_plan_auth_real_cert_resp_bad_sig_rejected(state, sess, time, local_priv, peer_pub, msg_nonce, certs):
  {==}

def Laws.bsv_plan_auth_real_initial_response_wrong_identity_rejected(state, sess, time, local_priv, peer_pub, peer_nonce, sig, certs):
  {==}

def Laws.bsv_plan_auth_real_general_wrong_identity_rejected(state, sess, time, local_priv, peer_pub, msg_nonce, payload, sig):
  {==}

def Laws.bsv_plan_auth_real_cert_subject_mismatch_rejected(cert, type_id, entries, peer_pub, policy, local_priv):
  {==}

def Laws.bsv_plan_auth_real_general_expired_rejected(state, sess, time, local_priv, peer_pub, msg_nonce, payload, sig):
  {==}

def Laws.bsv_plan_auth_real_general_clock_violation_rejected(state, sess, time, local_priv, peer_pub, msg_nonce, payload, sig):
  {==}

def Laws.bsv_plan_auth_real_general_cert_required_blocks(state, sess, time, peer_pub, msg_nonce, payload):
  match sess time:
    case AuthReal.AuthSession{_, _, _, _, _, _, _, _, _} AuthReal.TimePolicy{_, _, _}:
      {==}

def Laws.bsv_plan_auth_real_cert_sig_invalid_rejected(cert, type_id, entries, peer_pub, policy, local_priv):
  match policy:
    case _:
      {==}

def Laws.bsv_plan_auth_real_cert_revoked_rejected(cert, type_id, entries, peer_pub, policy, local_priv):
  match policy:
    case _:
      {==}

def Laws.bsv_plan_auth_real_cert_untrusted_rejected(cert, type_id, entries, peer_pub, policy, local_priv):
  match policy:
    case _:
      {==}

def Laws.bsv_plan_auth_real_cert_empty_exchange_rejected(peer_pub, policy, local_priv):
  {==}

def Laws.bsv_plan_auth_real_http_response_req_id_mismatch_rejected(state, time, local_priv, resp, version, peer_pub, msg_nonce, your_nonce, signature):
  {==}

def Laws.bsv_plan_auth_real_http_query_missing_qmark_rejected():
  {==}

def Laws.bsv_plan_auth_real_time_policy_ttl_boundary():
  {==}

def Laws.bsv_plan_auth_real_time_policy_ttl_exceeded():
  {==}

def Laws.bsv_plan_auth_real_time_policy_skew_exceeded():
  {==}

def Laws.bsv_plan_bsv21_validate_bytes_eq_go_strict_prefix_false(a, x, suffix, acc):
  match a:
    case Nil{}:
      {==}
    case +h <> +t:
      Laws.bsv_plan_bsv21_validate_bytes_eq_go_strict_prefix_false(t, x, suffix, acc && U32.is_eq(h, h))

def Laws.bsv_plan_bsv21_validate_bytes_eq_strict_prefix_false(a, x, suffix):
  Laws.bsv_plan_bsv21_validate_bytes_eq_go_strict_prefix_false(a, x, suffix, True{})

def Laws.bsv_plan_bsv21_validate_indexer_claim_never_proof(claim):
  {==}

def Laws.bsv_plan_bsv21_validate_atomic_beef_rejected(tail):
  {==}

def Laws.bsv_plan_bsv21_validate_spv_policy_rejects_structural():
  {==}

def Laws.bsv_plan_bsv21_validate_spv_policy_rejects_untrusted_anchor():
  {==}

def Laws.bsv_plan_bsv21_validate_spv_policy_rejects_known_assumed():
  {==}

def Laws.bsv_plan_bsv21_validate_spv_policy_accepts_verified():
  {==}

def Laws.bsv_plan_bsv21_validate_conservation_in_overflow_rejected(in_lo, in_hi, out_sum):
  match out_sum:
    case OneColor.Sum128{_, _, _}:
      {==}

def Laws.bsv_plan_bsv21_validate_conservation_out_overflow_rejected(in_sum, out_lo, out_hi):
  match in_sum:
    case OneColor.Sum128{_, _, in_over}:
      match in_over:
        case True{}:
          {==}
        case False{}:
          {==}

def Laws.bsv_plan_bsv21_validate_conservation_lt_rejected():
  {==}

def Laws.bsv_plan_bsv21_validate_cycle_on_stack_hard_fails(src_op, spent, skind, src_tx, cur_next, frest, memo, memo_hits):
  {==}

def Laws.bsv_plan_bsv21_validate_fuel_zero_fails_closed(frames, memo, memo_hits, bag):
  {==}

def Laws.bsv_plan_bsv21_validate_duplicate_input_bag_rejected(bag):
  match bag:
    case Nil{}:
      {==}
    case Bsv21Validate.BagTxidOnly{_} <> _:
      {==}
    case Bsv21Validate.BagRaw{_, tx} <> _:
      match tx:
        case TBytes.TransactionBytes{_, _, _, _}:
          {==}

def Laws.bsv_plan_bsv21_validate_json_transfer_always_needs_conservation(has_auth):
  {==}

def Laws.bsv_plan_bsv21_validate_json_burn_always_needs_conservation(has_auth):
  {==}

def Laws.bsv_plan_bsv21_validate_burn_input_adds_zero(parent, tid, amt, enc):
  {==}

def Laws.bsv_plan_bsv21_validate_u64_max_boundary_ok():
  {==}

def Laws.bsv_plan_bsv21_validate_u64_max_plus_one_overflow():
  {==}

def Laws.bsv_plan_bsv21_validate_u64_21_digits_overflow():
  {==}

def Laws.bsv_plan_bsv21_validate_u64_leading_zero_rejected():
  {==}

def Laws.bsv_plan_bsv21_validate_basket_rejects_auth_kind(op, tid, amt, enc, meta):
  match meta:
    case Bsv21Validate.BasketMetadata{_, _, _, _}:
      {==}

def Laws.bsv_plan_bsv21_validate_basket_rejects_burn_kind(op, tid, amt, enc, meta):
  match meta:
    case Bsv21Validate.BasketMetadata{_, _, _, _}:
      {==}

def Laws.bsv_plan_bsv21_validate_basket_rejects_deploy_auth_kind(op, tid, amt, enc, meta):
  match meta:
    case Bsv21Validate.BasketMetadata{_, _, _, _}:
      {==}

# ==============================================================================
# Quantified actual U64 LE8 / BE8 codec roundtrip and byte-validity proofs
# (bsv-plan-u64-codec-proof)
# ==============================================================================

def Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(a):
  match a:
    case U32{w}:
      WCon{b0, t1} = w
      WCon{b1, t2} = t1
      WCon{b2, t3} = t2
      WCon{b3, t4} = t3
      WCon{b4, t5} = t4
      WCon{b5, t6} = t5
      WCon{b6, t7} = t6
      WCon{b7, hi24} = t7
      +hz = Laws.bsv_plan_proof_word_and_zero(24n, hi24)
      Equal.cong(
        Word(24n),
        Bool,
        hi => Cmp.is_lt(
          Word.cmp(32n,
            WCon{Bool.and(b0, True{}),
            WCon{Bool.and(b1, True{}),
            WCon{Bool.and(b2, True{}),
            WCon{Bool.and(b3, True{}),
            WCon{Bool.and(b4, True{}),
            WCon{Bool.and(b5, True{}),
            WCon{Bool.and(b6, True{}),
            WCon{Bool.and(b7, True{}), hi}}}}}}}},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{False{},
            WCon{True{}, Word.zero(23n)}}}}}}}}}
          )
        ),
        Word.and(24n, hi24, Word.zero(24n)),
        Word.zero(24n),
        hz
      )

def Laws.bsv_plan_proof_u64_codec_lane_bit_id(lane, b):
  match lane b:
    case U64Proofs.Lane0{} False{}:
      {==}
    case U64Proofs.Lane0{} True{}:
      {==}
    case U64Proofs.Lane1{} False{}:
      {==}
    case U64Proofs.Lane1{} True{}:
      {==}
    case U64Proofs.Lane2{} False{}:
      {==}
    case U64Proofs.Lane2{} True{}:
      {==}
    case U64Proofs.Lane3{} False{}:
      {==}
    case U64Proofs.Lane3{} True{}:
      {==}

def Laws.bsv_plan_proof_u64_codec_word_map_append_id(n, m, lane, w, t1, t2, pt):
  match n:
    case 0n:
      match w:
        case WNil{}:
          pt
    case 1n+p:
      match w:
        case WCon{+b, +wt}:
          +hb = Equal.sym(Bool, U64Proofs.lane_bit(lane, b), b, Laws.bsv_plan_proof_u64_codec_lane_bit_id(lane, b))
          %hb
            : {WCon{_, U64Proofs.word_append(p, m, U64Proofs.word_map_lane(p, lane, wt), t1)} == WCon{b, U64Proofs.word_append(p, m, wt, t2)} : Word(1n+Nat.add(p, m))}
          Equal.cong(
            Word(Nat.add(p, m)),
            Word(1n+Nat.add(p, m)),
            tail => WCon{b, tail},
            U64Proofs.word_append(p, m, U64Proofs.word_map_lane(p, lane, wt), t1),
            U64Proofs.word_append(p, m, wt, t2),
            Laws.bsv_plan_proof_u64_codec_word_map_append_id(p, m, lane, wt, t1, t2, pt)
          )

def Laws.bsv_plan_proof_u64_codec_u32_le4_roundtrip(w):
  match w:
    case U32{x}:
      WCon{+b0, t1} = x
      WCon{+b1, t2} = t1
      WCon{+b2, t3} = t2
      WCon{+b3, t4} = t3
      WCon{+b4, t5} = t4
      WCon{+b5, t6} = t5
      WCon{+b6, t7} = t6
      WCon{+b7, t8} = t7
      WCon{+b8, t9} = t8
      WCon{+b9, t10} = t9
      WCon{+b10, t11} = t10
      WCon{+b11, t12} = t11
      WCon{+b12, t13} = t12
      WCon{+b13, t14} = t13
      WCon{+b14, t15} = t14
      WCon{+b15, t16} = t15
      WCon{+b16, t17} = t16
      WCon{+b17, t18} = t17
      WCon{+b18, t19} = t18
      WCon{+b19, t20} = t19
      WCon{+b20, t21} = t20
      WCon{+b21, t22} = t21
      WCon{+b22, t23} = t22
      WCon{+b23, t24} = t23
      WCon{+b24, t25} = t24
      WCon{+b25, t26} = t25
      WCon{+b26, t27} = t26
      WCon{+b27, t28} = t27
      WCon{+b28, t29} = t28
      WCon{+b29, t30} = t29
      WCon{+b30, t31} = t30
      WCon{+b31, t32} = t31
      match t32:
        case WNil{}:
          +o0 = {WCon{b0, WCon{b1, WCon{b2, WCon{b3, WCon{b4, WCon{b5, WCon{b6, WCon{b7, WNil{}}}}}}}}} : Word(8n)}
          +o1 = {WCon{b8, WCon{b9, WCon{b10, WCon{b11, WCon{b12, WCon{b13, WCon{b14, WCon{b15, WNil{}}}}}}}}} : Word(8n)}
          +o2 = {WCon{b16, WCon{b17, WCon{b18, WCon{b19, WCon{b20, WCon{b21, WCon{b22, WCon{b23, WNil{}}}}}}}}} : Word(8n)}
          +o3 = {WCon{b24, WCon{b25, WCon{b26, WCon{b27, WCon{b28, WCon{b29, WCon{b30, WCon{b31, WNil{}}}}}}}}} : Word(8n)}
          +l3 = U64Proofs.word_append(8n, 0n, U64Proofs.word_map_lane(8n, U64Proofs.Lane3{}, o3), WNil{})
          +r3 = U64Proofs.word_append(8n, 0n, o3, WNil{})
          p3 = Laws.bsv_plan_proof_u64_codec_word_map_append_id(8n, 0n, U64Proofs.Lane3{}, o3, WNil{}, WNil{}, {==})
          +l2 = U64Proofs.word_append(8n, 8n, U64Proofs.word_map_lane(8n, U64Proofs.Lane2{}, o2), l3)
          +r2 = U64Proofs.word_append(8n, 8n, o2, r3)
          p2 = Laws.bsv_plan_proof_u64_codec_word_map_append_id(8n, 8n, U64Proofs.Lane2{}, o2, l3, r3, p3)
          +l1 = U64Proofs.word_append(8n, 16n, U64Proofs.word_map_lane(8n, U64Proofs.Lane1{}, o1), l2)
          +r1 = U64Proofs.word_append(8n, 16n, o1, r2)
          p1 = Laws.bsv_plan_proof_u64_codec_word_map_append_id(8n, 16n, U64Proofs.Lane1{}, o1, l2, r2, p2)
          +l0 = U64Proofs.word_append(8n, 24n, U64Proofs.word_map_lane(8n, U64Proofs.Lane0{}, o0), l1)
          +r0 = U64Proofs.word_append(8n, 24n, o0, r1)
          p0 = Laws.bsv_plan_proof_u64_codec_word_map_append_id(8n, 24n, U64Proofs.Lane0{}, o0, l1, r1, p1)
          Equal.cong(Word(32n), U32, u => U32{u}, l0, r0, p0)

def Laws.bsv_plan_proof_u64_codec_to_le_bytes_valid(x):
  CodecProofs.u64_to_le_bytes_ok_pf(x)

def Laws.bsv_plan_proof_u64_codec_to_be_bytes_valid(x):
  match x:
    case U64.U64{+lo, +hi}:
      +b0 = U32.and(U32.shrn(hi, 24n), 255)
      +b1 = U32.and(U32.shrn(hi, 16n), 255)
      +b2 = U32.and(U32.shrn(hi, 8n), 255)
      +b3 = U32.and(hi, 255)
      +b4 = U32.and(U32.shrn(lo, 24n), 255)
      +b5 = U32.and(U32.shrn(lo, 16n), 255)
      +b6 = U32.and(U32.shrn(lo, 8n), 255)
      +b7 = U32.and(lo, 255)
      ByteProofs.bytes_ok_cons(b0, [b1, b2, b3, b4, b5, b6, b7], Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(U32.shrn(hi, 24n)),
        ByteProofs.bytes_ok_cons(b1, [b2, b3, b4, b5, b6, b7], Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(U32.shrn(hi, 16n)),
          ByteProofs.bytes_ok_cons(b2, [b3, b4, b5, b6, b7], Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(U32.shrn(hi, 8n)),
            ByteProofs.bytes_ok_cons(b3, [b4, b5, b6, b7], Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(hi),
              ByteProofs.bytes_ok_cons(b4, [b5, b6, b7], Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(U32.shrn(lo, 24n)),
                ByteProofs.bytes_ok_cons(b5, [b6, b7], Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(U32.shrn(lo, 16n)),
                  ByteProofs.bytes_ok_cons(b6, [b7], Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(U32.shrn(lo, 8n)),
                    ByteProofs.bytes_ok_cons(b7, Nil{}, Laws.bsv_plan_proof_u64_codec_u32_and_255_lt_256(lo), {==}))))))))

def Laws.bsv_plan_proof_u64_codec_to_be_bytes_len(x):
  match x:
    case U64.U64{lo, hi}:
      {==}

def Laws.bsv_plan_proof_u64_codec_from_le_to_le_roundtrip(x):
  match x:
    case U64.U64{+lo, +hi}:
      +bok = Equal.sym(Bool, Validated.bytes_ok(U64.to_le_bytes(U64.U64{lo, hi})), True{}, Laws.bsv_plan_proof_u64_codec_to_le_bytes_valid(U64.U64{lo, hi}))
      %bok
        : {U64.from_le_maybe(_, U64.to_le_bytes(U64.U64{lo, hi})) == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      +elo = Equal.sym(
        U32,
        U64.reasm_word(U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255), U32.and(U32.shrn(lo, 16n), 255), U32.and(U32.shrn(lo, 24n), 255)),
        lo,
        Laws.bsv_plan_proof_u64_codec_u32_le4_roundtrip(lo)
      )
      +ehi = Equal.sym(
        U32,
        U64.reasm_word(U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255)),
        hi,
        Laws.bsv_plan_proof_u64_codec_u32_le4_roundtrip(hi)
      )
      %elo
        : {Some{U64.U64{_, U64.reasm_word(U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255))}} == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      %ehi
        : {Some{U64.U64{lo, _}} == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      {==}

def Laws.bsv_plan_proof_u64_codec_from_be_to_be_roundtrip(x):
  match x:
    case U64.U64{+lo, +hi}:
      +bok = Equal.sym(Bool, Validated.bytes_ok(U64.to_be_bytes(U64.U64{lo, hi})), True{}, Laws.bsv_plan_proof_u64_codec_to_be_bytes_valid(U64.U64{lo, hi}))
      %bok
        : {U64.from_be_maybe(_, U64.to_be_bytes(U64.U64{lo, hi})) == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      +elo = Equal.sym(
        U32,
        U64.reasm_word(U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255), U32.and(U32.shrn(lo, 16n), 255), U32.and(U32.shrn(lo, 24n), 255)),
        lo,
        Laws.bsv_plan_proof_u64_codec_u32_le4_roundtrip(lo)
      )
      +ehi = Equal.sym(
        U32,
        U64.reasm_word(U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255)),
        hi,
        Laws.bsv_plan_proof_u64_codec_u32_le4_roundtrip(hi)
      )
      %elo
        : {Some{U64.U64{_, U64.reasm_word(U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255))}} == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      %ehi
        : {Some{U64.U64{lo, _}} == Some{U64.U64{lo, hi}} : Maybe<U64.U64>}
      {==}

def Laws.bsv_plan_proof_u64_codec_from_le_rejects_wrong_len(xs, h):
  +sh = Equal.sym(Bool, U64.exactly_8(xs), False{}, h)
  %sh
    : {U64.from_le_maybe(U64.codec_bytes_ok(xs, _), xs) == None{} : Maybe<U64.U64>}
  {==}

def Laws.bsv_plan_proof_u64_codec_from_le_maybe_rejects_invalid_bytes(ex, xs, h):
  match ex:
    case False{}:
      {==}
    case True{}:
      +sh = Equal.sym(Bool, Validated.bytes_ok(xs), False{}, h)
      %sh
        : {U64.from_le_maybe(_, xs) == None{} : Maybe<U64.U64>}
      {==}

def Laws.bsv_plan_proof_u64_codec_from_le_rejects_invalid_bytes(xs, h):
  Laws.bsv_plan_proof_u64_codec_from_le_maybe_rejects_invalid_bytes(U64.exactly_8(xs), xs, h)

# ==============================================================================
# Quantified U64 widened binary-word carry/borrow preservation proofs
# (bsv-plan-proof-u64)
# ==============================================================================

def Laws.bsv_plan_proof_u64_word_adc_carry_fst(n, a, b, c):
  U64Proofs.word_adc_carry_fst_pf(n, a, b, c)

def Laws.bsv_plan_proof_u64_word_sbb_borrow_fst(n, a, b, bor):
  U64Proofs.word_sbb_borrow_fst_pf(n, a, b, bor)

def Laws.bsv_plan_proof_u64_word_adc_carry_detect(n, a, b, c):
  U64Proofs.word_adc_carry_detect_pf(n, a, b, c)

def Laws.bsv_plan_proof_u64_word_sbb_borrow_detect(n, a, b, bor):
  U64Proofs.word_sbb_borrow_detect_pf(n, a, b, bor)

def Laws.bsv_plan_proof_u64_word_adc_carry_append(n, m, al, ah, bl, bh, c):
  U64Proofs.word_adc_carry_append_pf(n, m, al, ah, bl, bh, c)

def Laws.bsv_plan_proof_u64_word_sbb_borrow_append(n, m, al, ah, bl, bh, bor):
  U64Proofs.word_sbb_borrow_append_pf(n, m, al, ah, bl, bh, bor)

def Laws.bsv_plan_proof_u64_add_with_flags_widened(x, y):
  U64Proofs.u64_add_with_flags_widened_pf(x, y)

def Laws.bsv_plan_proof_u64_sub_with_flags_widened(x, y):
  U64Proofs.u64_sub_with_flags_widened_pf(x, y)

def Laws.bsv_plan_proof_u64_add_agrees_with_widened(x, y):
  Equal.trans(Result<&2, &2, U64.AmountError, U64.U64>,
    U64.add_pair(U64.add_with_flags(x, y)),
    U64.add_pair(U64Proofs.u64_widened_add(x, y)),
    U64Proofs.add_from_widened(U64Proofs.u64_widened_add(x, y)),
    Equal.cong((U64.U64 & Bool), Result<&2, &2, U64.AmountError, U64.U64>, U64.add_pair,
      U64.add_with_flags(x, y), U64Proofs.u64_widened_add(x, y),
      Laws.bsv_plan_proof_u64_add_with_flags_widened(x, y)),
    U64Proofs.add_pair_eq_from_widened(U64Proofs.u64_widened_add(x, y)))

def Laws.bsv_plan_proof_u64_sub_agrees_with_widened(x, y):
  Equal.trans(Result<&2, &2, U64.AmountError, U64.U64>,
    U64.sub_pair(U64.sub_with_flags(x, y)),
    U64.sub_pair(U64Proofs.u64_widened_sub(x, y)),
    U64Proofs.sub_from_widened(U64Proofs.u64_widened_sub(x, y)),
    Equal.cong((U64.U64 & Bool), Result<&2, &2, U64.AmountError, U64.U64>, U64.sub_pair,
      U64.sub_with_flags(x, y), U64Proofs.u64_widened_sub(x, y),
      Laws.bsv_plan_proof_u64_sub_with_flags_widened(x, y)),
    U64Proofs.sub_pair_eq_from_widened(U64Proofs.u64_widened_sub(x, y)))

def Laws.bsv_plan_proof_u64_cmp_eq_word64(x, y):
  U64Proofs.u64_cmp_eq_word64_pf(x, y)

def Laws.bsv_plan_proof_u64_sub_underflow_iff_lt(x, y):
  +p1 = Equal.cong((U64.U64 & Bool), Bool, U64Proofs.snd_u64_flag,
    U64.sub_with_flags(x, y), U64Proofs.u64_widened_sub(x, y),
    Laws.bsv_plan_proof_u64_sub_with_flags_widened(x, y))
  +p2 = U64Proofs.snd_unpack_u64_flag(U64Proofs.word_sbb_borrow(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y), False{}))
  +p3 = Equal.sym(Bool,
    Cmp.is_lt(Word.cmp(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y))),
    U64Proofs.snd_w(64n, U64Proofs.word_sbb_borrow(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y), False{})),
    Laws.bsv_plan_proof_u64_word_sbb_borrow_detect(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y), False{}))
  +p4 = Equal.sym(Bool,
    Cmp.is_lt(U64.cmp_u64(x, y)),
    Cmp.is_lt(Word.cmp(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y))),
    Equal.cong(Cmp, Bool, Cmp.is_lt,
      U64.cmp_u64(x, y),
      Word.cmp(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y)),
      Laws.bsv_plan_proof_u64_cmp_eq_word64(x, y)))
  Equal.trans(Bool,
    U64Proofs.snd_u64_flag(U64.sub_with_flags(x, y)),
    U64Proofs.snd_w(64n, U64Proofs.word_sbb_borrow(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y), False{})),
    Cmp.is_lt(U64.cmp_u64(x, y)),
    Equal.trans(Bool,
      U64Proofs.snd_u64_flag(U64.sub_with_flags(x, y)),
      U64Proofs.snd_u64_flag(U64Proofs.u64_widened_sub(x, y)),
      U64Proofs.snd_w(64n, U64Proofs.word_sbb_borrow(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y), False{})),
      p1, p2),
    Equal.trans(Bool,
      U64Proofs.snd_w(64n, U64Proofs.word_sbb_borrow(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y), False{})),
      Cmp.is_lt(Word.cmp(64n, U64Proofs.u64_to_word64(x), U64Proofs.u64_to_word64(y))),
      Cmp.is_lt(U64.cmp_u64(x, y)),
      p3, p4))

# ==============================================================================
# Quantified DER 33-byte canonicality, BUMP root/mark soundness, and
# OP_SIZE / ScriptNum non-negativity & minimality proofs
# (bsv-plan-proof-spv-der-script-core)
# ==============================================================================

def Laws.bsv_plan_proof_spv_der_script_der33_nonzero_b0_rejected(b0, b1, bs31, rest, hlen, hnz):
  DerProofs.parse_int_33_nonzero_b0_pf(b0, b1, bs31, rest, hlen, hnz)

def Laws.bsv_plan_proof_spv_der_script_der33_low_b1_rejected(b0, b1, bs31, rest, hlen, hz, hlo):
  DerProofs.parse_int_33_low_b1_pf(b0, b1, bs31, rest, hlen, hz, hlo)

def Laws.bsv_plan_proof_spv_der_script_der33_done_implies_b0_zero(b0, b1, bs31, rest, out, hlen, hdone):
  DerProofs.parse_int_33_done_implies_b0_zero_pf(b0, b1, bs31, rest, out, hlen, hdone)

def Laws.bsv_plan_proof_spv_der_script_der33_done_implies_high_bit(b0, b1, bs31, rest, out, hlen, hdone):
  DerProofs.parse_int_33_done_implies_high_bit_pf(b0, b1, bs31, rest, out, hlen, hdone)

def Laws.bsv_plan_proof_spv_der_script_bump_marked_all_present_sound(marked, current, h, m, hok, hmem):
  BumpProofs.marked_all_present_sound_pf(marked, current, h, m, hok, hmem)

def Laws.bsv_plan_proof_spv_der_script_bump_marked_sole_present(m, current, h, hok):
  BumpProofs.marked_sole_present_pf(m, current, h, hok)

def Laws.bsv_plan_proof_spv_der_script_bump_marked_at_root_offset_zero(marked, current, th, bh, th32, ok, m, hslot, hmark, hmem):
  BumpProofs.marked_at_root_offset_zero_pf(marked, current, th, bh, th32, ok, m, hslot, hmark, hmem)

def Laws.bsv_plan_proof_spv_der_script_bump_slot0_only_singleton_zero(current, bh, th, ok, hslot):
  BumpProofs.slot0_only_singleton_zero_pf(current, bh, th, ok, hslot)

def Laws.bsv_plan_proof_spv_der_script_bump_slot0_rejects_multi(n1, n2, rest, bh, th):
  BumpProofs.slot0_rejects_multi_pf(n1, n2, rest, bh, th)

def Laws.bsv_plan_proof_spv_der_script_bump_slot0_rejects_empty(bh, th):
  BumpProofs.slot0_rejects_empty_pf(bh, th)

def Laws.bsv_plan_proof_spv_der_script_encode_u32_minimal(u):
  ScriptNumProofs.encode_u32_is_minimal_pf(u)

def Laws.bsv_plan_proof_spv_der_script_encode_u32_nonneg(u):
  ScriptNumProofs.encode_u32_is_nonneg_pf(u)

def Laws.bsv_plan_proof_spv_der_script_op_size_minimal(item):
  ScriptNumProofs.op_size_is_minimal_pf(item)

def Laws.bsv_plan_proof_spv_der_script_op_size_nonneg(item):
  ScriptNumProofs.op_size_is_nonneg_pf(item)

# ==============================================================================
# Quantified checked raw transaction codec composition proofs
# (bsv-plan-proof-raw)
# ==============================================================================

def Laws.bsv_plan_proof_raw_read_u32_le_put_roundtrip(x, rest):
  CodecProofs.read_u32_le_put_pf(x, rest)

def Laws.bsv_plan_proof_raw_compact_encode_u32_bytes_ok(lo):
  CodecProofs.compact_encode_u32_bytes_ok_pf(lo)

def Laws.bsv_plan_proof_raw_compact_roundtrip_u32(lo, rest):
  CodecProofs.compact_roundtrip_u32_pf(lo, rest)

def Laws.bsv_plan_proof_raw_read_script_roundtrip(script, rest, hok, hfit):
  CodecProofs.read_script_serialize_pf(script, rest, hok, hfit)

def Laws.bsv_plan_proof_raw_parse_input_roundtrip(inp, rest, hwf):
  CodecProofs.parse_input_serialize_pf(inp, rest, hwf)

def Laws.bsv_plan_proof_raw_parse_inputs_roundtrip(ins, rest, hwf):
  CodecProofs.parse_inputs_serialize_pf(ins, rest, hwf)

def Laws.bsv_plan_proof_raw_parse_output_roundtrip(out, rest, hwf):
  CodecProofs.parse_output_serialize_pf(out, rest, hwf)

def Laws.bsv_plan_proof_raw_parse_outputs_roundtrip(outs, rest, hwf):
  CodecProofs.parse_outputs_serialize_pf(outs, rest, hwf)

def Laws.bsv_plan_proof_raw_serialize_bytes_ok(tx, hwf):
  CodecProofs.serialize_tx_bytes_ok_pf(tx, hwf)

def Laws.bsv_plan_proof_raw_parse_prefix_roundtrip(tx, rest, hwf, hrest):
  CodecProofs.parse_prefix_roundtrip_pf(tx, rest, hwf, hrest)

def Laws.bsv_plan_proof_raw_deserialize_checked_roundtrip(tx, hwf):
  CodecProofs.deserialize_checked_roundtrip_pf(tx, hwf)

def Laws.bsv_plan_proof_raw_deserialize_checked_rejects_trailing(tx, b, rest, hwf, hb, hrest):
  CodecProofs.deserialize_checked_rejects_trailing_pf(tx, b, rest, hwf, hb, hrest)

def Laws.bsv_plan_proof_raw_deserialize_transaction_valid_roundtrip(tx, hwf, hvalid):
  CodecProofs.deserialize_transaction_valid_roundtrip_pf(tx, hwf, hvalid)

def Laws.bsv_plan_proof_raw_u64_satoshi_wf_output(amount, script, hok, hfit):
  CodecProofs.u64_to_le_wf_output_pf(amount, script, hok, hfit)

# ==============================================================================
# Universal BEEF source resolution, membership, and spent-set witness proofs
# (bsv-plan-beef-resolution-proof)
# ==============================================================================

def Laws.bsv_plan_proof_beef_resolution_hash_eq_refl(xs):
  BeefProofs.hash_eq_refl_pf(xs)

def Laws.bsv_plan_proof_beef_resolution_hash_eq_sound(xs, ys, h):
  BeefProofs.hash_eq_sound_pf(xs, ys, h)

def Laws.bsv_plan_proof_beef_resolution_list_contains_split(pre, key, post):
  BeefProofs.list_contains_split_complete_pf(pre, key, post)

def Laws.bsv_plan_proof_beef_resolution_list_contains_sound(xs, key, hmem):
  BeefProofs.list_contains_sound_pf(xs, key, hmem)

def Laws.bsv_plan_proof_beef_resolution_known_contains_sound(txid, known, hmem):
  BeefProofs.known_contains_sound_pf(txid, known, hmem)

def Laws.bsv_plan_proof_beef_resolution_seen_find_raw_witness(seen, find, n_outputs, hraw):
  BeefProofs.seen_find_raw_witness_pf(seen, find, n_outputs, hraw)

def Laws.bsv_plan_proof_beef_resolution_seen_find_agr_witness(seen, find, hagr):
  BeefProofs.seen_find_agr_witness_pf(seen, find, hagr)

def Laws.bsv_plan_proof_beef_resolution_seen_find_missing_absent(seen, find, hmiss):
  BeefProofs.seen_find_missing_not_contained_pf(seen, find, hmiss)

def Laws.bsv_plan_proof_beef_resolution_outputs_in_range_zero_false(vout):
  BeefProofs.outputs_in_range_zero_false_pf(vout)

def Laws.bsv_plan_proof_beef_resolution_spend_rejects_split(seen, known, pre, post, ptxid, vout):
  BeefProofs.inputs_spend_rejects_split_pf(seen, known, pre, post, ptxid, vout)

def Laws.bsv_plan_proof_beef_resolution_spend_ok_exact(seen, known, spent, ptxid, vout, spent_out, hok):
  BeefProofs.inputs_spend_ok_exact_pf(seen, known, spent, ptxid, vout, spent_out, hok)

def Laws.bsv_plan_proof_beef_resolution_spend_ok_fresh(seen, known, spent, ptxid, vout, spent_out, hok):
  BeefProofs.inputs_spend_ok_fresh_pf(seen, known, spent, ptxid, vout, spent_out, hok)

def Laws.bsv_plan_proof_beef_resolution_resolve_ok_witness(seen, known, spent, ptxid, vout, spent_out, hok):
  BeefProofs.inputs_resolve_ok_witness_valid_pf(seen, known, spent, ptxid, vout, spent_out, hok)

def Laws.bsv_plan_proof_beef_resolution_resolve_raw_in_range(seen, known, spent, ptxid, vout, n_outputs, spent_out, hraw, hok):
  BeefProofs.inputs_resolve_raw_in_range_pf(seen, known, spent, ptxid, vout, n_outputs, spent_out, hraw, hok)

def Laws.bsv_plan_proof_beef_resolution_resolve_known_witness(seen, known, spent, ptxid, vout, spent_out, hmiss, hok):
  BeefProofs.inputs_resolve_known_witness_pf(seen, known, spent, ptxid, vout, spent_out, hmiss, hok)

def Laws.bsv_plan_proof_beef_resolution_resolve_seen_agr_vout_indep(seen, known, spent, ptxid, vout, hagr):
  BeefProofs.inputs_resolve_seen_agr_vout_indep_pf(seen, known, spent, ptxid, vout, hagr)

def Laws.bsv_plan_proof_beef_resolution_resolve_known_agr_vout_indep(seen, known, spent, ptxid, vout, hmiss, hmem):
  BeefProofs.inputs_resolve_known_agr_vout_indep_pf(seen, known, spent, ptxid, vout, hmiss, hmem)

def Laws.bsv_plan_proof_beef_resolution_resolve_absent_missing_dep(seen, known, spent, ptxid, vout, hmiss, hnot):
  BeefProofs.inputs_resolve_absent_missing_dep_pf(seen, known, spent, ptxid, vout, hmiss, hnot)

def Laws.bsv_plan_proof_beef_resolution_resolve_raw_oor_rejects(seen, known, spent, ptxid, vout, n_outputs, hraw, hoor):
  BeefProofs.inputs_resolve_raw_oor_rejects_pf(seen, known, spent, ptxid, vout, n_outputs, hraw, hoor)

def Laws.bsv_plan_proof_beef_resolution_resolve_rejects_prior_spent(seen, known, spent, ptxid, vout, hmem):
  BeefProofs.inputs_resolve_rejects_prior_spent_pf(seen, known, spent, ptxid, vout, hmem)

def Laws.bsv_plan_proof_beef_resolution_resolve_inputs_spent_exact(inputs, seen, spent, known, spent_out, hok):
  BeefProofs.resolve_inputs_spent_exact_pf(inputs, seen, spent, known, spent_out, hok)

def Laws.bsv_plan_proof_beef_resolution_resolve_inputs_preserves_spent(inputs, seen, spent, known, spent_out, old_key, hok, hmem):
  BeefProofs.resolve_inputs_preserves_spent_pf(inputs, seen, spent, known, spent_out, old_key, hok, hmem)

def Laws.bsv_plan_proof_beef_resolution_resolve_inputs_records_input(pre_in, txid, vout, sig, seq, post_in, seen, spent, known, spent_out, hok):
  BeefProofs.resolve_inputs_records_input_pf(pre_in, txid, vout, sig, seq, post_in, seen, spent, known, spent_out, hok)

def Laws.bsv_plan_proof_beef_resolution_resolve_inputs_rejects_prior_spent(pre_in, txid, vout, sig, seq, post_in, seen, spent, known, hmem):
  BeefProofs.resolve_inputs_rejects_prior_spent_pf(pre_in, txid, vout, sig, seq, post_in, seen, spent, known, hmem)

def Laws.bsv_plan_proof_beef_resolution_resolve_inputs_rejects_dup_inputs(pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, seen, spent, known):
  BeefProofs.resolve_inputs_rejects_dup_inputs_pf(pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, seen, spent, known)

def Laws.bsv_plan_proof_beef_resolution_resolve_inputs_all_witnessed(pre_in, txid, vout, sig, seq, post_in, seen, spent, known, spent_out, hok):
  BeefProofs.resolve_inputs_all_witnessed_pf(pre_in, txid, vout, sig, seq, post_in, seen, spent, known, spent_out, hok)

# --- BEEF accepted-prefix dependency safety, duplicate exclusion, conditional anchors, and explicit agreements (bsv-plan-proof-beef) ---

def Laws.bsv_plan_proof_beef_omitted_known_excludes_included(pre, rec, post, known):
  BeefProofs.omitted_known_excludes_included_pf(pre, rec, post, known)

def Laws.bsv_plan_proof_beef_track_outpoints_spent_exact(inputs, spent, spent_out, hok):
  BeefProofs.track_outpoints_spent_exact_pf(inputs, spent, spent_out, hok)

def Laws.bsv_plan_proof_beef_track_outpoints_rejects_prior_spent(pre_in, txid, vout, sig, seq, post_in, spent, hncb, hmem):
  BeefProofs.track_outpoints_rejects_prior_spent_pf(pre_in, txid, vout, sig, seq, post_in, spent, hncb, hmem)

def Laws.bsv_plan_proof_beef_track_outpoints_rejects_dup_non_coinbase(pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, spent, hncb):
  BeefProofs.track_outpoints_rejects_dup_non_coinbase_pf(pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, spent, hncb)

def Laws.bsv_plan_proof_beef_bump_mode_ok_witness(index, txid, bumps, view, n_anc, unv, strict, n_anc1, unv1, hok):
  BeefProofs.graph_bump_mode_ok_witness_pf(index, txid, bumps, view, n_anc, unv, strict, n_anc1, unv1, hok)

def Laws.bsv_plan_proof_beef_unmined_prefix_witness(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, view, known, strict, ok, hacc):
  BeefProofs.graph_verify_unmined_prefix_witness_pf(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, view, known, strict, ok, hacc)

def Laws.bsv_plan_proof_beef_unmined_raw_source_in_range(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, view, known, strict, n_outputs, ok, hraw, hacc):
  BeefProofs.graph_verify_unmined_raw_source_in_range_pf(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, view, known, strict, n_outputs, ok, hraw, hacc)

def Laws.bsv_plan_proof_beef_rejects_dup_txid(bumps, pre, r1, mid, r2, post, view, known, strict, heq):
  BeefProofs.graph_verify_rejects_dup_txid_pf(bumps, pre, r1, mid, r2, post, view, known, strict, heq)

def Laws.bsv_plan_proof_beef_rejects_self_edge(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, view, known, strict, hself):
  BeefProofs.graph_verify_rejects_self_edge_pf(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, view, known, strict, hself)

def Laws.bsv_plan_proof_beef_rejects_forward_edge(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, mid, rj, post, view, known, strict, hfwd):
  BeefProofs.graph_verify_rejects_forward_edge_pf(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, mid, rj, post, view, known, strict, hfwd)

def Laws.bsv_plan_proof_beef_rejects_dup_outpoint_cross_record(bumps, pre, ver1, pre1, txid, vout, sig1, seq1, post1, outs1, lt1, bi1, mid, ver2, pre2, sig2, seq2, post2, outs2, lt2, bi2, post, view, known, strict, hncb):
  BeefProofs.graph_verify_rejects_dup_outpoint_cross_record_pf(bumps, pre, ver1, pre1, txid, vout, sig1, seq1, post1, outs1, lt1, bi1, mid, ver2, pre2, sig2, seq2, post2, outs2, lt2, bi2, post, view, known, strict, hncb)

def Laws.bsv_plan_proof_beef_rejects_dup_outpoint_same_record(bumps, pre, ver, pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, outs, lt, bi, post, view, known, strict, hncb):
  BeefProofs.graph_verify_rejects_dup_outpoint_same_record_pf(bumps, pre, ver, pre_in, txid, vout, sig1, seq1, mid_in, sig2, seq2, post_in, outs, lt, bi, post, view, known, strict, hncb)

def Laws.bsv_plan_proof_beef_bumped_anchor_witness(bumps, pre, tx, idx, post, view, known, strict, ok, hacc):
  BeefProofs.graph_verify_bumped_anchor_witness_pf(bumps, pre, tx, idx, post, view, known, strict, ok, hacc)

def Laws.bsv_plan_proof_beef_untrusted_anchor_status(bumps, pre, tx, idx, bump, post, view, known, strict, nr, na, nag, status, hbat, huntr, hacc):
  BeefProofs.graph_verify_untrusted_anchor_status_pf(bumps, pre, tx, idx, bump, post, view, known, strict, nr, na, nag, status, hbat, huntr, hacc)

def Laws.bsv_plan_proof_beef_txid_only_known_witness(bumps, pre, txid, post, view, known, strict, ok, hacc):
  BeefProofs.graph_verify_txid_only_known_witness_pf(bumps, pre, txid, post, view, known, strict, ok, hacc)

def Laws.bsv_plan_proof_beef_txid_only_not_verified(bumps, pre, txid, post, view, known, strict, nr, na, nag, status, hacc):
  BeefProofs.graph_verify_txid_only_not_verified_pf(bumps, pre, txid, post, view, known, strict, nr, na, nag, status, hacc)

def Laws.bsv_plan_proof_beef_omitted_input_not_verified(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, view, known, strict, nr, na, nag, status, hmiss, hacc):
  BeefProofs.graph_verify_omitted_input_not_verified_pf(bumps, pre, ver, pre_in, ptxid, vout, sig, seq, post_in, outs, lt, post, view, known, strict, nr, na, nag, status, hmiss, hacc)

# PROOF: BRC-67 bounded receipt-profile quantified laws (bsv-spv-receipt-profile)
def Laws.bsv_plan_spv_receipt_zero_subject_fee_rejected(txid, tx, total, terms, allow_mined):
  {==}

def Laws.bsv_plan_spv_receipt_mined_strict_rejected(txid, tx, total, terms):
  {==}

def Laws.bsv_plan_spv_receipt_mined_confirmed_allowed(txid, tx, total, terms):
  {==}

def Laws.bsv_plan_spv_receipt_terms_locktime_mismatch_rejected(ver, inputs, outputs, locktime, exp_locktime, exp_seqs, hne):
  %hne : {SpvPackage.terms.check_locktime(U32.is_eq(locktime, exp_locktime), inputs, exp_seqs) == SpvPackage.terms.check_locktime(_, inputs, exp_seqs) : Result<&2, &2, SpvPackage.PackageError, Unit>}
  {==}

def Laws.bsv_plan_spv_receipt_terms_seq_count_mismatch_rejected(ver, inputs, outputs, locktime, exp_locktime, exp_seqs, hlt, hne):
  %hne : {SpvPackage.terms.check_locktime(U32.is_eq(locktime, exp_locktime), inputs, SpvPackage.ExactSequences{exp_seqs}) == SpvPackage.terms.check_exact_len(_, inputs, exp_seqs) : Result<&2, &2, SpvPackage.PackageError, Unit>}
  %hlt : {SpvPackage.terms.check_locktime(U32.is_eq(locktime, exp_locktime), inputs, SpvPackage.ExactSequences{exp_seqs}) == SpvPackage.terms.check_locktime(_, inputs, SpvPackage.ExactSequences{exp_seqs}) : Result<&2, &2, SpvPackage.PackageError, Unit>}
  {==}

def Laws.bsv_plan_proof_message_codecs_signed_parse_sound(wire, env, hdone):
  MessageCodecProofs.signed_parse_sound(wire, env, hdone)

def Laws.bsv_plan_proof_message_codecs_signed_parse_serialize(wire, env, hdone):
  MessageCodecProofs.signed_parse_serialize(wire, env, hdone)

def Laws.bsv_plan_proof_message_codecs_signed_serialize_parse_designated(signer, verifier, key_id, signature, der, hs_ok, hv_ok, hk_ok, hg_ok, hs_vc, hv_vc, hk_len, hder):
  MessageCodecProofs.signed_serialize_parse_designated(signer, verifier, key_id, signature, der, hs_ok, hv_ok, hk_ok, hg_ok, hs_vc, hv_vc, hk_len, hder)

def Laws.bsv_plan_proof_message_codecs_signed_serialize_parse_anyone(signer, key_id, signature, der, hs_ok, hk_ok, hg_ok, hs_vc, hk_len, hder):
  MessageCodecProofs.signed_serialize_parse_anyone(signer, key_id, signature, der, hs_ok, hk_ok, hg_ok, hs_vc, hk_len, hder)

def Laws.bsv_plan_proof_message_codecs_signed_serialize_parse_anyone_nil_alias(signer, key_id, signature, der, hs_ok, hk_ok, hg_ok, hs_vc, hk_len, hder):
  MessageCodecProofs.signed_serialize_parse_anyone_nil_alias(signer, key_id, signature, der, hs_ok, hk_ok, hg_ok, hs_vc, hk_len, hder)

def Laws.bsv_plan_proof_message_codecs_encrypted_parse_sound(wire, env, hdone):
  MessageCodecProofs.encrypted_parse_sound(wire, env, hdone)

def Laws.bsv_plan_proof_message_codecs_encrypted_parse_serialize(wire, env, hdone):
  MessageCodecProofs.encrypted_parse_serialize(wire, env, hdone)

def Laws.bsv_plan_proof_message_codecs_encrypted_serialize_parse_roundtrip(version, sender, recipient, key_id, ciphertext, hv, hs_ok, hr_ok, hk_ok, hc_ok, hs_vr, hr_vr, hk_len, hct_le):
  MessageCodecProofs.encrypted_serialize_parse_roundtrip(version, sender, recipient, key_id, ciphertext, hv, hs_ok, hr_ok, hk_ok, hc_ok, hs_vr, hr_vr, hk_len, hct_le)

def Laws.bsv_plan_proof_message_codecs_encrypted_short_body_rejected(version, body, hv, hbok, hlt98):
  MessageCodecProofs.encrypted_short_body_rejected(version, body, hv, hbok, hlt98)

def Laws.bsv_plan_proof_message_codecs_encrypted_short_ciphertext_rejected(version, body, hv, hbok, hge98, hlt146):
  MessageCodecProofs.encrypted_short_ciphertext_rejected(version, body, hv, hbok, hge98, hlt146)

def Laws.bsv_plan_proof_message_codecs_parse_encrypted_anyone_sender_rejected(version, tail, hv, htok, hge113):
  MessageCodecProofs.parse_encrypted_anyone_sender_rejected(version, tail, hv, htok, hge113)

def Laws.bsv_plan_proof_message_codecs_decrypt_encrypted_anyone_sender_rejected(version, recipient, key_id, ciphertext, recipient_priv):
  MessageCodecProofs.decrypt_encrypted_anyone_sender_rejected(version, recipient, key_id, ciphertext, recipient_priv)

def Laws.bsv_plan_proof_message_codecs_encrypt_encrypted_anyone_sender_rejected(plaintext, recipient_pub_sec, key_id, iv):
  MessageCodecProofs.encrypt_encrypted_anyone_sender_rejected(plaintext, recipient_pub_sec, key_id, iv)

def Laws.bsv_plan_proof_certificate_prefix_accepted_wire(wire, cert, accepted):
  CertificatePrefixProofs.accepted_wire(wire, cert, accepted)

def Laws.bsv_plan_proof_certificate_prefix_verified_revelation(cert, name, authorized, wrapped, peer, secret, kind, out, revealed):
  CertificatePrefixProofs.reveal_success(cert, name, authorized, wrapped, peer, secret, kind, out, revealed)

def Laws.bsv_plan_proof_certificate_prefix_signed_field_span(wire, cert, name, authorized, wrapped, peer, secret, kind, out, accepted, revealed):
  CertificatePrefixProofs.wire_revelation(wire, cert, name, authorized, wrapped, peer, secret, kind, out, accepted, revealed)

def Laws.bsv_plan_proof_certificate_prefix_first_failure(cert, name, allowed, wrapped, peer, secret, kind, failure):
  CertificatePrefixProofs.reveal_fails_early(cert, name, allowed, wrapped, peer, secret, kind, failure)

def Laws.bsv_plan_proof_keyed_message_contracts_symmetric_domain():
  {==}

def Laws.bsv_plan_proof_keyed_message_contracts_commitment_domain():
  {==}

def Laws.bsv_plan_proof_keyed_message_contracts_hash_inputs_distinct(key, same):
  KeyedMessageProofs.inputs_distinct(key, same)

def Laws.bsv_plan_proof_keyed_message_contracts_symmetric_hash(key, octets, width):
  KeyedMessageProofs.symmetric_hash(key, octets, width)

def Laws.bsv_plan_proof_keyed_message_contracts_commitment_hash(key, octets, width):
  KeyedMessageProofs.commitment_hash(key, octets, width)

def Laws.bsv_plan_proof_keyed_message_contracts_release_hash(id, epoch, octets, width):
  KeyedMessageProofs.release_hash(id, epoch, octets, width)

def Laws.bsv_plan_proof_keyed_message_contracts_epoch_four_octets(epoch):
  {==}

def Laws.bsv_plan_proof_keyed_message_contracts_epoch_be4_inverse(epoch):
  Laws.bsv_plan_proof_u64_codec_from_be_to_be_roundtrip(U64.U64{epoch, 0})

def Laws.bsv_plan_proof_keyed_message_contracts_iv_frame(salt, index, octets, width):
  KeyedMessageProofs.iv_frame(salt, index, octets, width)

def Laws.bsv_plan_proof_keyed_message_contracts_iv_width(salt, index, width):
  KeyedMessageProofs.iv_width(salt, index, width)

def Laws.bsv_plan_proof_keyed_message_contracts_payee_sound(payees, accepted):
  KeyedMessageProofs.payee_sound(payees, accepted)

def Laws.bsv_plan_proof_keyed_message_contracts_payee_complete(payees, sum):
  KeyedMessageProofs.payee_complete(payees, sum)

def Laws.bsv_plan_proof_keyed_message_contracts_payee_failed_prefix_rejected(rest, acc, seen):
  KeyedMessageProofs.false_stays_false(rest, acc, seen)


def Laws.bsv_plan_proof_compactsize_wide_encode(lo, hi, high_nonzero):
  U64Proofs.compact_wide_encode(lo, hi, U64Proofs.compact_high_order(hi, high_nonzero))

def Laws.bsv_plan_proof_compactsize_wide_roundtrip(lo, hi, suffix, high_nonzero, suffix_bytes):
  +value : U64.U64 = U64.U64{lo, hi}
  U64Proofs.compact_wide_roundtrip(lo, hi, suffix, U64Proofs.compact_high_order(hi, high_nonzero),
    Laws.bsv_plan_proof_u64_codec_from_le_to_le_roundtrip(value),
    Laws.bsv_plan_raw_decoder_compactsize_tag_255_consumes_declared_prefix(
      U32.and(lo, 255), U32.and(U32.shrn(lo, 8n), 255), U32.and(U32.shrn(lo, 16n), 255), U32.and(U32.shrn(lo, 24n), 255),
      U32.and(hi, 255), U32.and(U32.shrn(hi, 8n), 255), U32.and(U32.shrn(hi, 16n), 255), U32.and(U32.shrn(hi, 24n), 255), suffix))

def Laws.bsv_plan_proof_compactsize_wide_rejects_zero_high(a, b, c, d, suffix, bytes_ok, suffix_bytes):
  -R = Result<&2, &2, CompactSize.CompactError, CompactSize.CompactOut>
  +low = U64.reasm_word(a, b, c, d)
  +bytes : +List<U32> = [a, b, c, d, 0, 0, 0, 0]
  +tail : Cursor.Cursor = Cursor.Cursor{suffix}
  %Equal.sym(R, CompactSize.decode(Cursor.Cursor{255 <> a <> b <> c <> d <> 0 <> 0 <> 0 <> 0 <> suffix}),
    CompactSize.read64_compose(bytes, tail),
    Laws.bsv_plan_raw_decoder_compactsize_tag_255_consumes_declared_prefix(a, b, c, d, 0, 0, 0, 0, suffix)) :
    {_ == Fail{CompactSize.NonMinimal{}} : R}
  U64Proofs.compact_reject_low_only(low, bytes, tail, U64Proofs.low_only_payload(a, b, c, d, bytes_ok),
    CodecProofs.u32_cmp_not_gt_max(low))

def Laws.bsv_plan_bump_merge_p1_validated_root():
  BumpOpsProofs.p1_checked()

# ==============================================================================
# Shared protocol primitives toolkit proofs (bsv-plan-proto-common-primitives)
# ==============================================================================

def Laws.bsv_plan_proto_common_flip_cmp_involutive(c):
  match c:
    case LT{}:
      {==}
    case EQ{}:
      {==}
    case GT{}:
      {==}

def Laws.bsv_plan_proto_common_cmp_is_eq_flip(c):
  match c:
    case LT{}:
      {==}
    case EQ{}:
      {==}
    case GT{}:
      {==}

def Laws.bsv_plan_proto_common_cmp_then_antisym(c, d):
  match c d:
    case LT{} LT{}: {==}
    case LT{} EQ{}: {==}
    case LT{} GT{}: {==}
    case EQ{} LT{}: {==}
    case EQ{} EQ{}: {==}
    case EQ{} GT{}: {==}
    case GT{} LT{}: {==}
    case GT{} EQ{}: {==}
    case GT{} GT{}: {==}

def Laws.bsv_plan_proto_common_word_cmp_fin_antisym(a, b, c):
  match a b c:
    case False{} False{} LT{}: {==}
    case False{} False{} EQ{}: {==}
    case False{} False{} GT{}: {==}
    case False{} True{} LT{}: {==}
    case False{} True{} EQ{}: {==}
    case False{} True{} GT{}: {==}
    case True{} False{} LT{}: {==}
    case True{} False{} EQ{}: {==}
    case True{} False{} GT{}: {==}
    case True{} True{} LT{}: {==}
    case True{} True{} EQ{}: {==}
    case True{} True{} GT{}: {==}

def Laws.bsv_plan_proto_common_word_cmp_antisym(n, a, b):
  match n:
    case 0n:
      {==}
    case 1n++p:
      match a b:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          +cmp1 = Word.cmp(p, at, bt)
          +cmp2 = Word.cmp(p, bt, at)
          +ih = Laws.bsv_plan_proto_common_word_cmp_antisym(p, at, bt)
          +mid = Equal.cong(Cmp, Cmp, c => Word.cmp.fin(ab, bb, c),
            cmp1, Common.flip_cmp(cmp2), ih)
          +fin = Laws.bsv_plan_proto_common_word_cmp_fin_antisym(ab, bb, Common.flip_cmp(cmp2))
          +inv = Laws.bsv_plan_proto_common_flip_cmp_involutive(cmp2)
          +right = Equal.cong(Cmp, Cmp, c => Common.flip_cmp(Word.cmp.fin(bb, ab, c)),
            Common.flip_cmp(Common.flip_cmp(cmp2)), cmp2, inv)
          Equal.trans(Cmp, Word.cmp.fin(ab, bb, cmp1),
            Word.cmp.fin(ab, bb, Common.flip_cmp(cmp2)),
            Common.flip_cmp(Word.cmp.fin(bb, ab, cmp2)), mid,
            Equal.trans(Cmp, Word.cmp.fin(ab, bb, Common.flip_cmp(cmp2)),
              Common.flip_cmp(Word.cmp.fin(bb, ab, Common.flip_cmp(Common.flip_cmp(cmp2)))),
              Common.flip_cmp(Word.cmp.fin(bb, ab, cmp2)), fin, right))

def Laws.bsv_plan_proto_common_u32_cmp_antisym(a, b):
  match a b:
    case U32{wa} U32{wb}:
      Laws.bsv_plan_proto_common_word_cmp_antisym(32n, wa, wb)

def Laws.bsv_plan_proto_common_u32_is_eq_sym(a, b):
  +c_ab = U32.cmp(a, b)
  +c_ba = U32.cmp(b, a)
  +anti = Laws.bsv_plan_proto_common_u32_cmp_antisym(a, b)
  +step1 = Equal.cong(Cmp, Bool, c => Cmp.is_eq(c), c_ab, Common.flip_cmp(c_ba), anti)
  +step2 = Laws.bsv_plan_proto_common_cmp_is_eq_flip(c_ba)
  Equal.trans(Bool, Cmp.is_eq(c_ab), Cmp.is_eq(Common.flip_cmp(c_ba)), Cmp.is_eq(c_ba), step1, step2)

def Laws.bsv_plan_proto_common_bytes_eq_refl(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      Equal.trans(Bool,
        Bool.and(U32.is_eq(h, h), Common.bytes_eq(t, t)),
        Bool.and(True{}, Common.bytes_eq(t, t)),
        Bool.and(True{}, True{}),
        Equal.cong(Bool, Bool, c1 => Bool.and(c1, Common.bytes_eq(t, t)),
          U32.is_eq(h, h), True{}, Laws.bsv_plan_proof_u32_is_eq_refl(h)),
        Equal.cong(Bool, Bool, c2 => Bool.and(True{}, c2),
          Common.bytes_eq(t, t), True{}, Laws.bsv_plan_proto_common_bytes_eq_refl(t)))

def Laws.bsv_plan_proto_common_bytes_eq_sym(xs, ys):
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          {==}
        case +yh <> +yt:
          {==}
    case +xh <> +xt:
      match ys:
        case Nil{}:
          {==}
        case +yh <> +yt:
          Equal.trans(Bool,
            Bool.and(U32.is_eq(xh, yh), Common.bytes_eq(xt, yt)),
            Bool.and(U32.is_eq(yh, xh), Common.bytes_eq(xt, yt)),
            Bool.and(U32.is_eq(yh, xh), Common.bytes_eq(yt, xt)),
            Equal.cong(Bool, Bool, c1 => Bool.and(c1, Common.bytes_eq(xt, yt)),
              U32.is_eq(xh, yh), U32.is_eq(yh, xh), Laws.bsv_plan_proto_common_u32_is_eq_sym(xh, yh)),
            Equal.cong(Bool, Bool, c2 => Bool.and(U32.is_eq(yh, xh), c2),
              Common.bytes_eq(xt, yt), Common.bytes_eq(yt, xt), Laws.bsv_plan_proto_common_bytes_eq_sym(xt, yt)))

def Laws.bsv_plan_proto_common_lex_cmp_be_refl(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      Equal.trans(Cmp,
        Common.cmp_then(U32.cmp(h, h), Common.lex_cmp_be(t, t)),
        Common.cmp_then(EQ{}, Common.lex_cmp_be(t, t)),
        EQ{},
        Equal.cong(Cmp, Cmp, c => Common.cmp_then(c, Common.lex_cmp_be(t, t)),
          U32.cmp(h, h), EQ{}, Laws.bsv_plan_proof_u32_cmp_refl(h)),
        Laws.bsv_plan_proto_common_lex_cmp_be_refl(t))

def Laws.bsv_plan_proto_common_lex_cmp_be_antisym(xs, ys):
  match xs:
    case Nil{}:
      match ys:
        case Nil{}:
          {==}
        case +yh <> +yt:
          {==}
    case +xh <> +xt:
      match ys:
        case Nil{}:
          {==}
        case +yh <> +yt:
          +hc1 = U32.cmp(xh, yh)
          +hc2 = U32.cmp(yh, xh)
          +tc1 = Common.lex_cmp_be(xt, yt)
          +tc2 = Common.lex_cmp_be(yt, xt)
          +h_anti = Laws.bsv_plan_proto_common_u32_cmp_antisym(xh, yh)
          +t_anti = Laws.bsv_plan_proto_common_lex_cmp_be_antisym(xt, yt)
          +step1 = Equal.cong(Cmp, Cmp, c => Common.cmp_then(c, tc1),
            hc1, Common.flip_cmp(hc2), h_anti)
          +step2 = Equal.cong(Cmp, Cmp, d => Common.cmp_then(Common.flip_cmp(hc2), d),
            tc1, Common.flip_cmp(tc2), t_anti)
          +step3 = Laws.bsv_plan_proto_common_cmp_then_antisym(Common.flip_cmp(hc2), Common.flip_cmp(tc2))
          +step4 = Equal.cong(Cmp, Cmp, c => Common.flip_cmp(Common.cmp_then(c, Common.flip_cmp(Common.flip_cmp(tc2)))),
            Common.flip_cmp(Common.flip_cmp(hc2)), hc2, Laws.bsv_plan_proto_common_flip_cmp_involutive(hc2))
          +step5 = Equal.cong(Cmp, Cmp, d => Common.flip_cmp(Common.cmp_then(hc2, d)),
            Common.flip_cmp(Common.flip_cmp(tc2)), tc2, Laws.bsv_plan_proto_common_flip_cmp_involutive(tc2))
          Equal.trans(Cmp,
            Common.cmp_then(hc1, tc1),
            Common.cmp_then(Common.flip_cmp(hc2), tc1),
            Common.flip_cmp(Common.cmp_then(hc2, tc2)),
            step1,
            Equal.trans(Cmp,
              Common.cmp_then(Common.flip_cmp(hc2), tc1),
              Common.cmp_then(Common.flip_cmp(hc2), Common.flip_cmp(tc2)),
              Common.flip_cmp(Common.cmp_then(hc2, tc2)),
              step2,
              Equal.trans(Cmp,
                Common.cmp_then(Common.flip_cmp(hc2), Common.flip_cmp(tc2)),
                Common.flip_cmp(Common.cmp_then(Common.flip_cmp(Common.flip_cmp(hc2)), Common.flip_cmp(Common.flip_cmp(tc2)))),
                Common.flip_cmp(Common.cmp_then(hc2, tc2)),
                step3,
                Equal.trans(Cmp,
                  Common.flip_cmp(Common.cmp_then(Common.flip_cmp(Common.flip_cmp(hc2)), Common.flip_cmp(Common.flip_cmp(tc2)))),
                  Common.flip_cmp(Common.cmp_then(hc2, Common.flip_cmp(Common.flip_cmp(tc2)))),
                  Common.flip_cmp(Common.cmp_then(hc2, tc2)),
                  step4, step5))))

def Laws.bsv_plan_proto_common_lex_lt_be_irrefl(xs):
  Equal.cong(Cmp, Bool, c => Cmp.is_lt(c),
    Common.lex_cmp_be(xs, xs), EQ{}, Laws.bsv_plan_proto_common_lex_cmp_be_refl(xs))

def Laws.bsv_plan_proto_common_lex_le_be_refl(xs):
  Equal.cong(Cmp, Bool, c => Bool.not(Cmp.is_gt(c)),
    Common.lex_cmp_be(xs, xs), EQ{}, Laws.bsv_plan_proto_common_lex_cmp_be_refl(xs))

def Laws.bsv_plan_proto_common_lex_cmp_be_big_endian_order():
  {==}

def Laws.bsv_plan_proto_common_lex_cmp_be_prefix_lt():
  {==}

def Laws.bsv_plan_proto_common_hash32_ok_valid():
  {==}

def Laws.bsv_plan_proto_common_hash32_ok_rejects_head_bad_byte():
  {==}

def Laws.bsv_plan_proto_common_hash32_ok_rejects_tail_bad_byte():
  {==}

def Laws.bsv_plan_proto_common_hash32_ok_rejects_short():
  {==}

def Laws.bsv_plan_proto_common_hash32_ok_rejects_long():
  {==}

def Laws.bsv_plan_proto_common_hash20_ok_valid():
  {==}

def Laws.bsv_plan_proto_common_hash20_ok_rejects_bad_byte():
  {==}

def Laws.bsv_plan_proto_common_outpoint_ok_valid():
  {==}

def Laws.bsv_plan_proto_common_outpoint_ok_rejects_bad_txid():
  {==}

def Laws.bsv_plan_proto_common_sec_compressed_02_delegates(rest):
  {==}

def Laws.bsv_plan_proto_common_sec_compressed_03_delegates(rest):
  {==}

def Laws.bsv_plan_proto_common_sec_compressed_rejects_uncompressed(rest):
  {==}

def Laws.bsv_plan_proto_common_sec_compressed_rejects_short():
  {==}

def Laws.bsv_plan_proto_common_sec_compressed_rejects_bad_byte():
  {==}

def Laws.bsv_plan_proto_common_sec_compressed_rejects_coord_ge_p():
  {==}

def Laws.bsv_plan_proto_common_sec_pubkey_rejects_off_curve():
  {==}

def Laws.bsv_plan_proto_common_der_sig_ok_valid_low_s():
  {==}

def Laws.bsv_plan_proto_common_der_sig_ok_rejects_high_s_policy():
  {==}

def Laws.bsv_plan_proto_common_der_sig_ok_accepts_high_s_when_unforced():
  {==}

def Laws.bsv_plan_proto_common_der_sig_ok_rejects_trailing_sighash():
  {==}

def Laws.bsv_plan_proto_common_verify_der_ecdsa_sound_delegation(digest32, der_bytes, pub_sec, require_low_s, r, s, h_ok, d_ok, l_ok):
  -R = Result<&2, &2, Common.Diagnostic, Bool>
  +step1 = Equal.cong(Bool, R,
    ok => Common.verify_der_ecdsa.digest(ok, digest32, der_bytes, pub_sec, require_low_s),
    Common.hash32_ok(digest32), True{}, h_ok)
  +step2 = Equal.cong(Result<&2, &2, Der.DerError, Der.DerSignature>, R,
    parsed => Common.verify_der_ecdsa.parsed(parsed, digest32, pub_sec, require_low_s),
    Der.der_parse(der_bytes), Done{Der.DerSig{r, s}}, d_ok)
  +step3 = Equal.cong(Bool, R,
    bad => Common.verify_der_ecdsa.lows(bad, digest32, r, s, pub_sec, require_low_s),
    (require_low_s && Ecl.low_s_violation(s)), False{}, l_ok)
  Equal.trans(R,
    Common.verify_der_ecdsa(digest32, der_bytes, pub_sec, require_low_s),
    Common.verify_der_ecdsa.parsed(Der.der_parse(der_bytes), digest32, pub_sec, require_low_s),
    Common.verify_der_ecdsa.result(
      Ecl.ecdsa_verify(digest32, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), pub_sec, require_low_s)),
    step1,
    Equal.trans(R,
      Common.verify_der_ecdsa.parsed(Der.der_parse(der_bytes), digest32, pub_sec, require_low_s),
      Common.verify_der_ecdsa.lows((require_low_s && Ecl.low_s_violation(s)), digest32, r, s, pub_sec, require_low_s),
      Common.verify_der_ecdsa.result(
        Ecl.ecdsa_verify(digest32, Scalar.scalar_to_be_bytes(r), Scalar.scalar_to_be_bytes(s), pub_sec, require_low_s)),
      step2, step3))

def Laws.bsv_plan_proto_common_verify_der_ecdsa_rejects_short_digest():
  {==}

def Laws.bsv_plan_proto_common_verify_der_ecdsa_rejects_bad_digest_byte():
  {==}

def Laws.bsv_plan_proto_common_verify_der_ecdsa_rejects_bad_der():
  {==}

def Laws.bsv_plan_proto_common_verify_der_ecdsa_rejects_high_s_policy():
  {==}

def Laws.bsv_plan_proto_common_verify_der_ecdsa_rejects_off_curve_pub():
  {==}

def Laws.bsv_plan_proto_common_u64_add_checked_ok():
  {==}

def Laws.bsv_plan_proto_common_u64_add_checked_overflow():
  {==}

def Laws.bsv_plan_proto_common_u64_sub_checked_ok():
  {==}

def Laws.bsv_plan_proto_common_u64_sub_checked_underflow():
  {==}

# ==============================================================================
# Script driver progress, state-shape preservation, and terminal-result
# separation proofs (bsv-plan-proof-script)
# ==============================================================================

def Laws.bsv_plan_proof_script_work_measure_strictly_decreases(q, h, t):
  InterpreterProofs.work_measure_strictly_decreases(q, h, t)

def Laws.bsv_plan_proof_script_step_consumes_fuel_and_instruction(q, stack, alt, frames, else_used, returning, code_separator, h, t, ctx, sctx):
  {==}

def Laws.bsv_plan_proof_script_zero_fuel_nonempty_is_work_limit(stack, alt, frames, else_used, returning, code_separator, h, t, ctx, sctx):
  {==}

def Laws.bsv_plan_proof_script_halted_stops_immediately(fuel, stack, alt, frames, else_used, returning, code_separator, rem, ctx, sctx):
  InterpreterProofs.run_engine_halted_stops(fuel, stack, alt, frames, else_used, returning, code_separator, rem, ctx, sctx)

def Laws.bsv_plan_proof_script_nil_finishes_immediately(fuel, stack, alt, frames, else_used, returning, code_separator, ctx, sctx):
  InterpreterProofs.run_engine_nil_finishes(fuel, stack, alt, frames, else_used, returning, code_separator, ctx, sctx)

def Laws.bsv_plan_proof_script_unclosed_frames_rejected(stack, alt, fh, ft, else_used, returning, code_separator, halted):
  {==}

def Laws.bsv_plan_proof_script_fail_absorbs(fuel, e, rem, ctx, sctx):
  InterpreterProofs.run_engine_go_fail_absorbs(fuel, e, rem, ctx, sctx)

def Laws.bsv_plan_proof_script_issue_terminal_never_verified(e):
  InterpreterProofs.issue_terminal_never_verified(e)

def Laws.bsv_plan_proof_script_issue_terminal_kind_never_one(e):
  InterpreterProofs.issue_terminal_kind_never_one(e)

def Laws.bsv_plan_proof_script_issue_terminal_unsup_separated(u):
  {==}

def Laws.bsv_plan_proof_script_issue_terminal_work_limit_separated():
  {==}

def Laws.bsv_plan_proof_script_issue_terminal_alloc_limit_separated():
  {==}

def Laws.bsv_plan_proof_script_evaluate_lock_false_top_invalid(stack, lock_cs, unlock_cs, falsy):
  InterpreterProofs.evaluate_lock_false_top_is_invalid(stack, lock_cs, unlock_cs, falsy)

def Laws.bsv_plan_proof_script_evaluate_script_unlock_fail_never_verified(u_fuel, l_fuel, unlocking, locking, policy, sig, e, unlock_fails):
  InterpreterProofs.evaluate_script_unlock_fail_never_verified(u_fuel, l_fuel, unlocking, locking, policy, sig, e, unlock_fails)

def Laws.bsv_plan_proof_script_evaluate_script_lock_fail_never_verified(u_fuel, l_fuel, unlocking, locking, policy, sig, u_stack, u_cs, e, unlock_ok, lock_fails):
  InterpreterProofs.evaluate_script_lock_fail_never_verified(u_fuel, l_fuel, unlocking, locking, policy, sig, u_stack, u_cs, e, unlock_ok, lock_fails)

def Laws.bsv_plan_proof_script_evaluate_script_verified_witness(u_fuel, l_fuel, unlocking, locking, policy, sig, spend, eq):
  InterpreterProofs.evaluate_script_verified_witness(u_fuel, l_fuel, unlocking, locking, policy, sig, spend, eq)

def Laws.bsv_plan_proof_script_machine_exec_preserves_machine(m):
  InterpreterProofs.machine_exec_preserves_machine(m)

def Laws.bsv_plan_proof_script_step_if_preserves_frame_shape(negate, m, ok):
  InterpreterProofs.step_if_preserves_frame_shape(negate, m, ok)

def Laws.bsv_plan_proof_script_step_else_preserves_frame_shape(m, ok):
  InterpreterProofs.step_else_preserves_frame_shape(m, ok)

def Laws.bsv_plan_proof_script_step_endif_preserves_frame_shape(m, ok):
  InterpreterProofs.step_endif_preserves_frame_shape(m, ok)

def Laws.bsv_plan_proof_script_step_small_int_preserves_frame_shape(m, opcode, offset, ctx, sctx, ok):
  InterpreterProofs.step_small_int_preserves_frame_shape(m, opcode, offset, ctx, sctx, ok)

def Laws.bsv_plan_proof_script_step_push_preserves_frame_shape(m, enc, data, offset, nonmin, ctx, sctx, ok):
  InterpreterProofs.step_push_instr_preserves_frame_shape(m, enc, data, offset, nonmin, ctx, sctx, ok)

def Laws.bsv_plan_proof_script_step_cs_preserves_frame_shape(m, offset, ctx, sctx, ok):
  InterpreterProofs.step_cs_instr_preserves_frame_shape(m, offset, ctx, sctx, ok)

def Laws.bsv_plan_proof_script_driver_preserves_invariant(fuel, inv, r, remaining, ctx, sctx, h_inv, h_shape, obligations):
  InterpreterProofs.run_engine_go_preserves_invariant(fuel, inv, r, remaining, ctx, sctx, h_inv, h_shape, obligations)

# ==============================================================================
# PROOFS: BRC-221 Coin Selection Canonicalization, Permutation Invariance,
# Grouping, and Sufficiency (bsv-plan-proof-coins)
# ==============================================================================

def Laws.bsv_plan_proof_coins_bytes_cmp_refl(a):
  CoinProofs.bytes_cmp_refl(a)

def Laws.bsv_plan_proof_coins_bytes_cmp_antisym(a, b):
  CoinProofs.bytes_cmp_antisym(a, b)

def Laws.bsv_plan_proof_coins_bytes_cmp_eq_eq(a, b, h):
  CoinProofs.bytes_cmp_eq_eq(a, b, h)

def Laws.bsv_plan_proof_coins_bytes_cmp_trans_lt(a, b, c, h1, h2):
  CoinProofs.bytes_cmp_trans_lt(a, b, c, h1, h2)

def Laws.bsv_plan_proof_coins_le_candidate_total(x, y, h):
  CoinProofs.le_candidate_total(x, y, h)

def Laws.bsv_plan_proof_coins_le_candidate_trans(x, y, z, hxy, hyz):
  CoinProofs.le_candidate_trans(x, y, z, hxy, hyz)

def Laws.bsv_plan_proof_coins_sort_cands_is_sorted(xs):
  CoinProofs.sort_cands_is_sorted(xs)

def Laws.bsv_plan_proof_coins_sort_cands_count_ser(k, xs):
  CoinProofs.sort_cands_count_ser(k, xs)

def Laws.bsv_plan_proof_coins_dup_flow_some_absorbs(xs, prev, e):
  CoinProofs.dup_flow_some_absorbs(xs, prev, e)

def Laws.bsv_plan_proof_coins_dup_flow_rejects_adjacent_dup(a, b, rest, heq):
  CoinProofs.dup_flow_rejects_adjacent_dup(a, b, rest, heq)

def Laws.bsv_plan_proof_coins_sort_cands_swap_invariant(swaps, xs, uniq):
  CoinProofs.sort_cands_swap_invariant(swaps, xs, uniq)

def Laws.bsv_plan_proof_coins_canonical_candidates_swap_invariant(swaps, xs, uniq):
  CoinProofs.canonical_candidates_swap_invariant(swaps, xs, uniq)

def Laws.bsv_plan_proof_coins_canonical_serialisations_swap_invariant(swaps, xs, uniq):
  CoinProofs.canonical_serialisations_swap_invariant(swaps, xs, uniq)

def Laws.bsv_plan_proof_coins_seed_key_swap_invariant(w, swaps, xs, uniq):
  CoinProofs.seed_key_swap_invariant(w, swaps, xs, uniq)

def Laws.bsv_plan_proof_coins_choose_with_budget_swap_invariant(w, swaps, xs, target, cap, uniq):
  CoinProofs.choose_with_budget_swap_invariant(w, swaps, xs, target, cap, uniq)

def Laws.bsv_plan_proof_coins_choose_swap_invariant(w, swaps, xs, target, uniq):
  CoinProofs.choose_swap_invariant(w, swaps, xs, target, uniq)

def Laws.bsv_plan_proof_coins_walk_go_sufficiency(remaining, acc, total, count, target, ge, hge, hcnt):
  CoinProofs.walk_go_sufficiency_invariant(remaining, acc, total, count, target, ge, hge, hcnt)

def Laws.bsv_plan_proof_coins_strip_go_count(remaining, target, acc, acc_total, count, ge, hcnt):
  CoinProofs.strip_go_count_invariant(remaining, target, acc, acc_total, count, ge, hcnt)

def Laws.bsv_plan_proof_coins_singles_go_sufficiency(remaining, target, acc, out_rev, hacc):
  CoinProofs.singles_go_sufficiency_invariant(remaining, target, acc, out_rev, hacc)

def Laws.bsv_plan_proof_coins_all_or_nothing_grouping(g, c, gs, tot, hg, hc):
  CoinProofs.all_or_nothing_selected_canonical(g, c, gs, tot, hg, hc)

def Laws.bsv_plan_proof_coins_choose_rejects_canon_err(reason, r_seed, target, cap):
  CoinProofs.choose_work_rejects_canon_err(reason, r_seed, target, cap)

def Laws.bsv_plan_proof_coins_choose_rejects_bad_secret(groups, total_sats, e, target, cap):
  CoinProofs.choose_work_rejects_bad_secret(groups, total_sats, e, target, cap)

def Laws.bsv_plan_proof_coins_choose_zero_target_empty(groups, total_sats, k, cap):
  CoinProofs.choose_work_zero_target_empty(groups, total_sats, k, cap)

def Laws.bsv_plan_proof_coins_choose_rejects_insufficient(groups, total_sats, k, target, cap, hnz, hinsuff):
  CoinProofs.choose_work_rejects_insufficient(groups, total_sats, k, target, cap, hnz, hinsuff)


# PROOF: Scalar256 emitted CIOS row correctness (bsv-plan-scalar-row-proof)
def Laws.bsv_plan_scalar_row_word_mul_comm(n, a, b):
  WordProofs.word_mul_comm(n, a, b)

def Laws.bsv_plan_scalar_row_word_mul_distrib_l(n, a, b, c):
  WordProofs.word_mul_distrib_l(n, a, b, c)

def Laws.bsv_plan_scalar_row_word_add_assoc(n, a, b, c):
  WordProofs.word_add_assoc(n, a, b, c)

def Laws.bsv_plan_scalar_row_u32_and_65535_lo16(x):
  WordProofs.u32_and_65535_eq_zext_lo16(x)

def Laws.bsv_plan_scalar_row_u32_shrn_16_hi16(x):
  WordProofs.u32_shrn_16_eq_zext_hi16(x)

def Laws.bsv_plan_scalar_row_mac32_exact(r, t, a, b, c):
  ScalarProofs.mac32_exact(r, t, a, b, c)

def Laws.bsv_plan_scalar_row_low_digit_cancels(s0):
  ScalarProofs.low_digit_cancels_u32(s0)

def Laws.bsv_plan_scalar_row_mac_vec_exact(k, ts, xs, y, c):
  ScalarProofs.mac_vec_exact(k, ts, xs, y, c)

def Laws.bsv_plan_scalar_row_trace_eq_structured(st, a, bi):
  ScalarProofs.cios_row_trace_eq_structured(st, a, bi)

def Laws.bsv_plan_scalar_row_row0_eq_row_zero(a, b0):
  ScalarProofs.cios_row0_eq_row_zero(a, b0)

def Laws.bsv_plan_scalar_row_word288_eq(r, a, bi):
  ScalarProofs.cios_row_word288_eq(r, a, bi)

def Laws.bsv_plan_scalar_row_emitted_correct(r, a, bi, hr, ha):
  ScalarProofs.cios_row_emitted_correct(r, a, bi, hr, ha)


# PROOF: Scalar256 16-row Montgomery composition, cond_sub_n, conversions & mul256s (bsv-plan-scalar-composition-proof)
def Laws.bsv_plan_scalar_composition_cond_sub_n_correct(r, hlt2):
  ScalarProofs.cond_sub_n_correct(r, hlt2)

def Laws.bsv_plan_scalar_composition_pre_sub_lt_2n(a, b, ha, hb):
  ScalarProofs.mont256s_from_rows_pre_sub_lt_2n(a, b, ha, hb)

def Laws.bsv_plan_scalar_composition_mont256s_wf(a, b, ha, hb):
  ScalarProofs.mont256s_from_rows_wf(a, b, ha, hb)

def Laws.bsv_plan_scalar_composition_mont256s_lift_correct(pad, a, b, ha):
  ScalarProofs.mont256s_from_rows_lift_correct(pad, a, b, ha)

def Laws.bsv_plan_scalar_composition_to_mont256_wf(a, ha):
  ScalarProofs.to_mont256_from_rows_wf(a, ha)

def Laws.bsv_plan_scalar_composition_to_mont256_euclid544(a, ha):
  ScalarProofs.to_mont_lv_euclid_544(a, ha)

def Laws.bsv_plan_scalar_composition_from_mont256_wf(a, ha):
  ScalarProofs.from_mont256_from_rows_wf(a, ha)

def Laws.bsv_plan_scalar_composition_from_mont256_euclid544(a, ha):
  ScalarProofs.from_mont_lv_euclid_544(a, ha)

def Laws.bsv_plan_scalar_composition_from_to_mont256_roundtrip(s, hs):
  ScalarProofs.from_to_mont256_roundtrip(s, hs)

def Laws.bsv_plan_scalar_composition_to_from_mont256_roundtrip(s, hs):
  ScalarProofs.to_from_mont256_roundtrip(s, hs)

def Laws.bsv_plan_scalar_composition_mul256s_wf(a, b, ha, hb):
  ScalarProofs.mul256s_from_rows_wf(a, b, ha, hb)

def Laws.bsv_plan_scalar_composition_mul256s_euclid544(a, b, ha):
  ScalarProofs.mul256s_lv_euclid_544(a, b, ha)

def Laws.bsv_plan_scalar_composition_to_mont256_mul_homomorphism(a, b, ha, hb):
  ScalarProofs.to_mont256_mul_homomorphism(a, b, ha, hb)

def Laws.bsv_plan_keylink_envelope_zero_empty_ok():
  {==}

def Laws.bsv_plan_keylink_envelope_empty_rejected():
  {==}

def Laws.bsv_plan_keylink_envelope_zero_nonempty_rejected(b, rest, hok):
  Equal.cong(Bool, Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
    ok => KeyLink.parse_proof_envelope.bytes(ok, 0 <> b <> rest),
    Validated.bytes_ok(0 <> b <> rest), True{}, hok)

def Laws.bsv_plan_keylink_envelope_unsupported_type(tag, payload, hnonzero, hok):
  Equal.trans(Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
    KeyLink.parse_proof_envelope(tag <> payload),
    KeyLink.parse_proof_envelope.tag(U32.is_eq(tag, 0), tag, payload),
    Fail{KeyLink.UnsupportedProofType{tag}},
    Equal.cong(Bool, Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
      ok => KeyLink.parse_proof_envelope.bytes(ok, tag <> payload),
      Validated.bytes_ok(tag <> payload), True{}, hok),
    Equal.cong(Bool, Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
      eq => KeyLink.parse_proof_envelope.tag(eq, tag, payload),
      U32.is_eq(tag, 0), False{}, hnonzero))

def Laws.bsv_plan_keylink_envelope_bad_byte_rejected(bs, hbad):
  Equal.cong(Bool, Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
    ok => KeyLink.parse_proof_envelope.bytes(ok, bs),
    Validated.bytes_ok(bs), False{}, hbad)

def Laws.bsv_plan_keylink_scalar_empty_rejected():
  {==}

def Laws.bsv_plan_keylink_scalar_zero_rejected():
  {==}

def Laws.bsv_plan_keylink_scalar_order_n_rejected():
  {==}

def Laws.bsv_plan_keylink_scalar_oversized_rejected():
  {==}

def Laws.bsv_plan_keylink_proof_bytes_empty_rejected():
  {==}

def Laws.bsv_plan_keylink_proof_bytes_66_rejected():
  {==}

def Laws.bsv_plan_keylink_proof_bytes_99_rejected():
  {==}

def Laws.bsv_plan_keylink_proof_bytes_bad_r_prefix_rejected():
  {==}

def Laws.bsv_plan_keylink_specific_invoice_exact():
  {==}

# ==============================================================================
# PROOFS: Native-Token Proof & Countersignature Validation (bsv-plan-native-assets)
# ==============================================================================

def Laws.bsv_plan_native_assets_capabilities_explicit():
  {==}

def Laws.bsv_plan_native_assets_deploy_unsupported_version_rejected(
    deploy_ef, deploy_vout, ver, cls, iss_id, is_item, has_auth, max_supply, max_members, spv_policy, hne):
  Equal.cong(Bool, Result<&2, &2, NativeAssetsValidate.NativeValidError, NativeAssetsValidate.CheckedDeploy>,
    ok => NativeAssetsValidate.validate_deploy.ver(
      ok, deploy_ef, deploy_vout,
      NativeAssetsValidate.DeployPolicy{ver, cls, iss_id, is_item, has_auth, max_supply, max_members},
      spv_policy),
    U32.is_eq(ver, 1), False{}, hne)

def Laws.bsv_plan_native_assets_bnt_walk_rejects_ipt_policy(
    deploy_ef, deploy_vout, ver, iss_id, is_item, has_auth, max_supply, max_members, pkg, spv_policy, max_hops):
  {==}

def Laws.bsv_plan_native_assets_ipt_live_rejects_bnt_policy(
    deploy_ef, deploy_vout, ver, iss_id, is_item, has_auth, max_supply, max_members, transfer_ef, spv_policy):
  {==}

def Laws.bsv_plan_native_assets_step_unsupported_type_rejected(proof_type, env, vk, txid, aid, hne):
  Equal.cong(Bool, Result<&2, &2, NativeAssetsValidate.NativeValidError, NativeAssetsValidate.VerifiedStepCommitment>,
    is_step1 => NativeAssetsValidate.verify_step_proof_commitment.type(is_step1, proof_type, env, vk, txid, aid),
    String.eq(proof_type, "bnt-step-1"), False{}, hne)

def Laws.bsv_plan_native_assets_step_walk_skip_fails_closed(proof_type, env, vk, txid, aid, commit, hok):
  Equal.cong(
    Result<&2, &2, NativeAssetsValidate.NativeValidError, NativeAssetsValidate.VerifiedStepCommitment>,
    Result<&2, &2, NativeAssetsValidate.NativeValidError, Unit>,
    r => NativeAssetsValidate.request_step_proof_walk_skip.res(r),
    NativeAssetsValidate.verify_step_proof_commitment(proof_type, env, vk, txid, aid),
    Done{commit}, hok)

def Laws.bsv_plan_native_assets_step_zero_vk_rejected(env, txid, aid):
  {==}

def Laws.bsv_plan_native_assets_ipt_decision_invalid_reason_rejected(trusted, iss_id, asset_hex, req_hex, sig):
  {==}

def Laws.bsv_plan_native_assets_ipt_decision_cancelled_nonempty_reason_rejected(trusted, iss_id, asset_hex, req_hex, sig):
  {==}

def Laws.bsv_plan_native_assets_ipt_decision_refused_preimage_exact():
  {==}

def Laws.bsv_plan_native_assets_ipt_terms_preimage_exact():
  {==}

def Laws.bsv_plan_native_assets_ipt_holder_sighash_policy():
  {==}

def Laws.bsv_plan_native_assets_sum128_carry_boundary():
  {==}

def Laws.bsv_plan_native_assets_sum128_diff_borrow_boundary():
  {==}

def Laws.bsv_plan_native_assets_classify_slot_small_ints():
  {==}

def Laws.bsv_plan_native_assets_classify_slot_small_1_to_16_held(op, off, hne0, hsmall):
  Equal.trans(Nat,
    NativeAssets.classify_slot.small(U32.is_eq(op, 0), NativeAssets.is_small_one_to_sixteen(op)),
    NativeAssets.classify_slot.small(False{}, NativeAssets.is_small_one_to_sixteen(op)),
    1n,
    Equal.cong(Bool, Nat,
      z => NativeAssets.classify_slot.small(z, NativeAssets.is_small_one_to_sixteen(op)),
      U32.is_eq(op, 0), False{}, hne0),
    Equal.cong(Bool, Nat,
      s => NativeAssets.classify_slot.small(False{}, s),
      NativeAssets.is_small_one_to_sixteen(op), True{}, hsmall))

# ==============================================================================
# PROOFS: Partitioned Batch Verification (bsv-plan-batch-verify)
# ==============================================================================

def Laws.bsv_plan_batch_verify_default_config():
  {==}

def Laws.bsv_plan_batch_verify_small_batch_no_split(min_chunk, len, h):
  Equal.cong(Bool, Nat,
    b => BatchVerify.nat_add_if(b, BatchVerify.partition_depth.step(15n, min_chunk, BatchVerify.nat_half(len))),
    BatchVerify.should_split(min_chunk, len), False{}, h)

def Laws.bsv_plan_batch_verify_split_at_append(n, xs):
  BatchVerify.split_at_append(U32, n, xs)

def Laws.bsv_plan_batch_verify_flatten_partition_bumps(depth, len, xs):
  BatchVerify.flatten_partition(BumpWire.Bump, depth, len, xs)

def Laws.bsv_plan_batch_verify_bumps_indexed_par_eq_seq(min_chunk, ctx, bumps):
  BatchVerify.verify_bumps_indexed_par_eq_seq(min_chunk, ctx, bumps)

def Laws.bsv_plan_batch_verify_bumps_batch_par_eq_seq(cfg, view, bumps):
  BatchVerify.verify_bumps_batch_par_eq_seq(cfg, view, bumps)

def Laws.bsv_plan_batch_verify_beefs_indexed_par_eq_seq(min_chunk, ctx, known, beefs):
  BatchVerify.verify_beefs_indexed_par_eq_seq(min_chunk, ctx, known, beefs)

def Laws.bsv_plan_batch_verify_beefs_batch_par_eq_seq(cfg, view, known, beefs):
  BatchVerify.verify_beefs_batch_par_eq_seq(cfg, view, known, beefs)

def Laws.bsv_plan_batch_verify_shared_children_par_eq_seq(min_chunk, idx, children):
  BatchVerify.verify_shared_children_par_eq_seq(min_chunk, idx, children)

def Laws.bsv_plan_batch_verify_empty_chain_fails_fast(anchor, base_height, strict_pow):
  {==}

# ==============================================================================
# PROOFS: Identity & Token Markets Real Crypto (bsv-plan-proto-identity-markets-real)
# ==============================================================================

def Laws.bsv_plan_proto_id_mkt_names_field_sig_available():
  {==}

def Laws.bsv_plan_proto_id_mkt_names_lock_key_available():
  {==}

def Laws.bsv_plan_proto_id_mkt_names_non_der_hex_rejected():
  {==}

def Laws.bsv_plan_proto_id_mkt_idisc_cert_sig_available():
  {==}

def Laws.bsv_plan_proto_id_mkt_idisc_image_hash_available():
  {==}

def Laws.bsv_plan_proto_id_mkt_idapp_issuer_meta_available():
  {==}

def Laws.bsv_plan_proto_id_mkt_ap_event_verify_available():
  {==}

def Laws.bsv_plan_proto_id_mkt_idtok_compliance_bad_shape_rejected(sig, pub, dig):
  {==}

def Laws.bsv_plan_proto_id_mkt_idtok_cert_binding_bad_hash_rejected(sc, h, rc, ts):
  {==}

def Laws.bsv_plan_proto_id_mkt_tm_settle_overflow_rejected(e1, e2, price):
  {==}

def Laws.bsv_plan_proto_id_mkt_onecolor_bad_outpoint_rejected(vout):
  {==}

def Laws.bsv_plan_proto_id_mkt_ap_bad_event_gate_denied(req, ev, dig, pub, sig, reg):
  {==}

# ==============================================================================
# PROOFS: Payments, Channels, Swaps & AirGap Real Crypto
# (bsv-plan-proto-payments-swaps-real)
# ==============================================================================

def Laws.bsv_plan_proto_pay_swaps_remit_verify_available():
  {==}

def Laws.bsv_plan_proto_pay_swaps_remit_sign_available():
  {==}

def Laws.bsv_plan_proto_pay_swaps_http_pay_verify_available():
  {==}

def Laws.bsv_plan_proto_pay_swaps_pcw_sig_verify_available():
  {==}

def Laws.bsv_plan_proto_pay_swaps_payid_sig_verify_available():
  {==}

def Laws.bsv_plan_proto_pay_swaps_swaps_htlc_available():
  {==}

def Laws.bsv_plan_proto_pay_swaps_remit_sep_fail_closed(rpriv, eph, pref, suf, idx, sats, beef, view, pol):
  {==}

def Laws.bsv_plan_proto_pay_swaps_http_pay_unbound_rejected(spriv, ppub, sats, pref, msuf, b64, idx, view, pol):
  {==}

def Laws.bsv_plan_proto_pay_swaps_http402_bad_gate_rejected(amt, scr, raw, sig, pub):
  {==}

def Laws.bsv_plan_proto_pay_swaps_pcw_channel_htlc_mismatch_rejected(dig, pa, sa, pb, sb):
  {==}

def Laws.bsv_plan_proto_pay_swaps_swaps_timelock_overflow_rejected(e, tot):
  {==}

def Laws.bsv_plan_proto_pay_swaps_dpp_bad_beef_domain_rejected(bs, view, pol):
  {==}

def Laws.bsv_plan_proto_pay_swaps_payid_cert_non_self_rejected(cert):
  {==}

def Laws.bsv_plan_proto_pay_swaps_airgap_bad_byte_rejected(rest):
  Equal.cong(Bool, Result<&2, &2, Common.Diagnostic, Unit>,
    ok => Ag.verify_airgap_payload_bytes_ok.go(ok),
    Validated.bytes_ok(256 <> rest), False{}, ByteProofs.bytes_ok_step(256, rest))

def Laws.bsv_scalar_cios_emitted_link(a, b):
  match b:
    case Scalar.Scalar256{b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15}:
      {==}

def Laws.bsv_plan_proto_wallet_ecpm_missing_root(privileged, request):
  match privileged:
    case True{}: {==}
    case False{}: {==}

def Laws.bsv_plan_proto_wallet_key_id_rejects_256():
  {==}

def Laws.bsv_plan_cat_multicast_control_group_index_checked_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_multicast_anchors_stream_decision_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_multicast_data_verify_124_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_multicast_fragments_announce_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_relay_identity_key_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_block_frames_subtree_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_tx_envelopes_header_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_legacy_merkle_is_32_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_asm_encode_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_basic_decompile_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_commands_parse_utf8_rejects_nonbyte(x):
  {==}

def Laws.bsv_plan_cat_media_component_bytes_rejects_nonbyte(x):
  {==}

# ==============================================================================
# Pure PoW Header-Chain, Cumulative Work & Competing-Fork Reorg Proofs
# (bsv-net-header-chain)
# ==============================================================================

def Laws.bsv_net_header_chain_u256_cmp_refl(x):
  HeaderChainProofs.u256_cmp_refl(x)

def Laws.bsv_net_header_chain_u256_zero_add_right(x):
  HeaderChainProofs.u256_zero_add_right(x)

def Laws.bsv_net_header_chain_u256_zero_add_left(x):
  HeaderChainProofs.u256_zero_add_left(x)

def Laws.bsv_net_header_chain_u256_add_strict_monotonic(a, d, s, nz, ok):
  HeaderChainProofs.u256_add_strict_monotonic(a, d, s, nz, ok)

def Laws.bsv_net_header_chain_u256_le32_bytes_valid(x):
  HeaderChainProofs.u256_to_le_bytes_valid(x)

def Laws.bsv_net_header_chain_u256_le32_roundtrip(x):
  HeaderChainProofs.u256_le32_roundtrip(x)

def Laws.bsv_net_header_chain_u256_be32_roundtrip(x):
  HeaderChainProofs.u256_be32_roundtrip(x)

def Laws.bsv_net_header_chain_block_work_invalid_bits_rejected(bits, h):
  HeaderChainProofs.block_work_invalid_bits(bits, h)

def Laws.bsv_net_header_chain_block_work_strictly_positive(bits, w, ok):
  HeaderChainProofs.block_work_strictly_positive(bits, w, ok)

def Laws.bsv_net_header_chain_extend_tip_rejects_empty(tip, ok):
  %Equal.sym(Bool, HeaderChain.valid_tip(tip), True{}, ok) :
    {HeaderChain.extend_tip.check(tip, Nil{}, _) == Fail{HeaderChain.EmptyHeaders{}} : Result<&2, &2, HeaderChain.HeaderChainError, HeaderChain.BatchResult>}
  {==}

def Laws.bsv_net_header_chain_extend_tip_rejects_invalid_tip(tip, hs, bad):
  %Equal.sym(Bool, HeaderChain.valid_tip(tip), False{}, bad) :
    {HeaderChain.extend_tip.check(tip, hs, _) == Fail{HeaderChain.InvalidTip{}} : Result<&2, &2, HeaderChain.HeaderChainError, HeaderChain.BatchResult>}
  {==}

def Laws.bsv_net_header_chain_compare_fork_rejects_invalid_ancestor(anc, cur, cand, bad):
  %Equal.sym(Bool, HeaderChain.valid_tip(anc), False{}, bad) :
    {HeaderChain.compare_fork.check(anc, cur, cand, _) == Fail{HeaderChain.InvalidTip{}} : Result<&2, &2, HeaderChain.HeaderChainError, HeaderChain.ForkDecision>}
  {==}

def Laws.bsv_net_header_chain_extend_step_broken_link_rejected(ch, cid, cw, v, prev, root, ts, bits, nonce, neq):
  %Equal.sym(Bool, Spv.hash_eq(prev, cid, True{}), False{}, neq) :
    {HeaderChain.extend_step.linked(ch, cw, Spv.BlockHeader{v, prev, root, ts, bits, nonce}, bits, _) == Fail{HeaderChain.SpvError{Spv.BrokenLink{}}} : Result<&2, &2, HeaderChain.HeaderChainError, HeaderChain.StepOk>}
  {==}

def Laws.bsv_net_header_chain_extend_many_fail_propagates(hs, e):
  match hs:
    case Nil{}: {==}
    case Con{_, _}: {==}

def Laws.bsv_net_header_chain_decide_fork_equal_keeps_current(ah, det, cur, cand, eq):
  %Equal.sym(Cmp, HeaderChain.cmp_u256(HeaderChain.tip_work(cand), HeaderChain.tip_work(cur)), EQ{}, eq) :
    {HeaderChain.decide_fork.cmp(ah, det, cur, cand, _) == HeaderChain.KeepCurrent{cur, cand} : HeaderChain.ForkDecision}
  {==}

def Laws.bsv_net_header_chain_decide_fork_less_keeps_current(ah, det, cur, cand, lt):
  %Equal.sym(Cmp, HeaderChain.cmp_u256(HeaderChain.tip_work(cand), HeaderChain.tip_work(cur)), LT{}, lt) :
    {HeaderChain.decide_fork.cmp(ah, det, cur, cand, _) == HeaderChain.KeepCurrent{cur, cand} : HeaderChain.ForkDecision}
  {==}

def Laws.bsv_net_header_chain_decide_fork_greater_reorgs(ah, det, cur, cand, gt):
  %Equal.sym(Cmp, HeaderChain.cmp_u256(HeaderChain.tip_work(cand), HeaderChain.tip_work(cur)), GT{}, gt) :
    {HeaderChain.decide_fork.cmp(ah, det, cur, cand, _) == HeaderChain.ReorgTo{ah, det, cand} : HeaderChain.ForkDecision}
  {==}

def Laws.bsv_net_header_chain_extend_tip_strict_work_increase(tip, hs, ftip, fcnt, fw, ok):
  HeaderChainProofs.extend_tip_strict_work_increase(tip, hs, ftip, fcnt, fw, ok)

def Laws.bsv_net_header_chain_compare_fork_empty_cand_keeps_current(anc, cur_hs, dec, ok):
  HeaderChainProofs.compare_fork_empty_cand_keeps(anc, cur_hs, dec, ok)

def Laws.bsv_plan_cat_hd_reject_wrap_suffix(tail):
  match tail:
    case Nil{}: {==}
    case _ <> _: {==}

def Laws.bsv_plan_cat_receive_discovery_verification_retry(state, index, op):
  {==}

def Laws.bsv_plan_cat_receive_discovery_verification_cursor(event, state):
  {==}

def Laws.bsv_plan_cat_receive_discovery_storage_retry(state, index, op):
  {==}

def Laws.bsv_plan_cat_receive_discovery_storage_cursor(event, state):
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_hit_resets(next, misses, hits, gap_limit):
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_unavailable_preserves(p):
  match p:
    case Rcv.GapScanning{next, misses, hits, gap_limit}: {==}
    case Rcv.GapStopped{stop, hits}: {==}

def Laws.bsv_plan_cat_receive_discovery_gap_stopped_ignores(stop, hits, obs):
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_fold_stopped(stop, hits, obs, rest):
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_exact_stop():
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_before_stop():
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_incomplete_cannot_finalize(next, misses, hits, gap_limit, state, frontier):
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_stopped_finalize(stop, hits, state, force, frontier):
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_zero_limit():
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_prefix_8_incomplete():
  {==}

def Laws.bsv_plan_cat_receive_discovery_gap_prefix_9_stops():
  {==}

def Laws.bsv_plan_wallet_brc100_permissions_no_seek(reason):
  {==}

def Laws.bsv_plan_wallet_brc100_engine_denied_no_effect(priv, iv, st, view, policy, pd, orows, arows, reason, req):
  {==}

def Laws.bsv_plan_cat_wallet_assets_209_at_limit():
  {==}

def Laws.bsv_plan_cat_airgap_internal_zero():
  {==}

def Laws.bsv_plan_cat_airgap_decimal_overflow():
  {==}

def Laws.bsv_plan_cat_recovery_no_shares():
  {==}

def Laws.bsv_plan_brc43_utf8_transport():
  {==}

def Laws.bsv_plan_brc43_policy_normalized(level, peer):
  {==}

def Laws.bsv_plan_wallet_brc100_engine_draft_mismatch(st, args, view, policy, pd, perm):
  {==}

def Laws.bsv_plan_wallet_brc100_engine_missing_output(head, tail, specs, ordered):
  {==}

def Laws.bsv_av1e_brc100_empty_create():
  {==}

def Laws.bsv_av1e_brc100_deferred(ref, tx):
  {==}

def Laws.bsv_av1e_brc100_exclusive(id, ref, tx):
  {==}

def Laws.bsv_av1e_brc42_invalid_octet(priv, pub, tail):
  match tail:
    case Nil{}: {==}
    case h <> t: {==}

def Laws.bsv_av1e_brc100_default_page():
  {==}

def Laws.bsv_av1e_brc100_explicit_page(n):
  {==}

def Laws.bsv_av1e_brc100_hidden_script(script):
  {==}

def Laws.bsv_av1e_brc100_description_short():
  {==}

def Laws.bsv_av1e_brc42_identity_denied(child, digest, st):
  {==}

def Laws.bsv_av1e_brc43_scope_congruence(a, b, level, peer, fallback, same):
  %same : {Interface100.policy_crypto(Interface100.WalletProtocol{level, a}, peer, fallback) == Interface100.policy_protocol(level, Interface100.policy_peer(peer, fallback), _) : Interface100.RequestScope}
  {==}

def Laws.bsv_av1e_brc100_newest_offset(n):
  {==}

def Laws.bsv_av1e_brc100_newest_order(rows):
  {==}

def Laws.bsv_av1e_brc100_missing_beef(rows, total, st):
  {==}

def Laws.bsv_av1e_brc100_omit_proof(proof, rest):
  {==}

def Laws.bsv_av1e_brc100_empty_tags():
  {==}

def Laws.bsv_av1e_brc100_page_missing_output(amount):
  {==}

def Laws.bsv_av1e_brc100_page_txid_only(id, idx, amount, key, rest):
  {==}

def Laws.bsv_av1e_brc42_child_infinity():
  {==}

def Laws.bsv_av1e_brc42_shared_infinity(invoice):
  {==}

def Laws.bsv_av1e_brc43_invoice_fields(level, text, name, key):
  {==}

def Laws.bsv_av1e_brc43_open_scope(origin, token, name, peer):
  {==}

def Laws.bsv_av1e_brc43_protocol_scope(granted, requested, stored, a, b):
  {==}

def Laws.bsv_av1e_brc43_peer_scope(granted, requested, stored, peer):
  {==}

def Laws.bsv_av1e_brc42_message_guard(msg, root, peer, key, child):
  {==}

def Laws.bsv_av1e_brc42_message_equal(msg, peer, key):
  {==}

def Laws.bsv_av1e_brc100_change_default(items):
  {==}

def Laws.bsv_av1e_brc100_change_false(items):
  {==}

def Laws.bsv_av1e_brc100_held_batch(head, tail):
  {==}

def Laws.bsv_av1e_brc100_zero_unlock_length():
  {==}

def Laws.bsv_av1e_spv_payment_empty_expectation_rejected(outputs):
  {==}

def Laws.bsv_av1e_spv_payment_fail_sticky(expected, err, idx):
  match expected:
    case Nil{}:
      {==}
    case Con{_, rest}:
      Laws.bsv_av1e_spv_payment_fail_sticky(rest, err, U32.add(idx, 1))

def Laws.bsv_av1e_spv_payment_absent_script_rejected(exp_script, exp_sats, rest):
  Laws.bsv_av1e_spv_payment_fail_sticky(rest, SpvPackage.PaymentScriptMismatch{0}, 1)

def Laws.bsv_av1e_spv_payment_short_amount_distinct(sats_bytes, lock, exp_script, exp_sats, actual, hscript, hsat, hlt):
  %hlt : {SpvPackage.verify_payment_outputs([TBytes.TxOutBytes{sats_bytes, lock}], [SpvPackage.ExpectedOutput{exp_script, exp_sats}]) == SpvPackage.verify_payment_outputs.done(SpvPackage.verify_payment_one.res(SpvPackage.finish_scan(SpvPackage.scan_step(SpvPackage.ScanSearching{Nil{}, False{}}, TBytes.TxOutBytes{sats_bytes, lock}, SpvPackage.classify_output.go(True{}, SpvPackage.fee_allowed(_)))), 0)) : Result<&2, &2, SpvPackage.PackageError, Unit>}
  %hsat : {SpvPackage.verify_payment_outputs([TBytes.TxOutBytes{sats_bytes, lock}], [SpvPackage.ExpectedOutput{exp_script, exp_sats}]) == SpvPackage.verify_payment_outputs.done(SpvPackage.verify_payment_one.res(SpvPackage.finish_scan(SpvPackage.scan_step(SpvPackage.ScanSearching{Nil{}, False{}}, TBytes.TxOutBytes{sats_bytes, lock}, SpvPackage.classify_output.go(True{}, SpvPackage.match_output.amount(_, exp_sats)))), 0)) : Result<&2, &2, SpvPackage.PackageError, Unit>}
  %hscript : {SpvPackage.verify_payment_outputs([TBytes.TxOutBytes{sats_bytes, lock}], [SpvPackage.ExpectedOutput{exp_script, exp_sats}]) == SpvPackage.verify_payment_outputs.done(SpvPackage.verify_payment_one.res(SpvPackage.finish_scan(SpvPackage.scan_step(SpvPackage.ScanSearching{Nil{}, False{}}, TBytes.TxOutBytes{sats_bytes, lock}, SpvPackage.classify_output.go(_, SpvPackage.match_output.amount(TValidate.sat_u64(TBytes.TxOutBytes{sats_bytes, lock}), exp_sats)))), 0)) : Result<&2, &2, SpvPackage.PackageError, Unit>}
  {==}

def Laws.bsv_av1e_spv_payment_no_double_count(sats_bytes, lock, exp_script, exp_sats, actual, second, hscript, hsat, hge):
  match second:
    case SpvPackage.ExpectedOutput{s2, a2}:
      %hge : {SpvPackage.verify_payment_outputs([TBytes.TxOutBytes{sats_bytes, lock}], [SpvPackage.ExpectedOutput{exp_script, exp_sats}, SpvPackage.ExpectedOutput{s2, a2}]) == SpvPackage.verify_payment_outputs.go([SpvPackage.ExpectedOutput{s2, a2}], SpvPackage.verify_payment_one.res(SpvPackage.finish_scan(SpvPackage.scan_step(SpvPackage.ScanSearching{Nil{}, False{}}, TBytes.TxOutBytes{sats_bytes, lock}, SpvPackage.classify_output.go(True{}, _))), 0), 1) : Result<&2, &2, SpvPackage.PackageError, Unit>}
      %hsat : {SpvPackage.verify_payment_outputs([TBytes.TxOutBytes{sats_bytes, lock}], [SpvPackage.ExpectedOutput{exp_script, exp_sats}, SpvPackage.ExpectedOutput{s2, a2}]) == SpvPackage.verify_payment_outputs.go([SpvPackage.ExpectedOutput{s2, a2}], SpvPackage.verify_payment_one.res(SpvPackage.finish_scan(SpvPackage.scan_step(SpvPackage.ScanSearching{Nil{}, False{}}, TBytes.TxOutBytes{sats_bytes, lock}, SpvPackage.classify_output.go(True{}, SpvPackage.match_output.amount(_, exp_sats)))), 0), 1) : Result<&2, &2, SpvPackage.PackageError, Unit>}
      %hscript : {SpvPackage.verify_payment_outputs([TBytes.TxOutBytes{sats_bytes, lock}], [SpvPackage.ExpectedOutput{exp_script, exp_sats}, SpvPackage.ExpectedOutput{s2, a2}]) == SpvPackage.verify_payment_outputs.go([SpvPackage.ExpectedOutput{s2, a2}], SpvPackage.verify_payment_one.res(SpvPackage.finish_scan(SpvPackage.scan_step(SpvPackage.ScanSearching{Nil{}, False{}}, TBytes.TxOutBytes{sats_bytes, lock}, SpvPackage.classify_output.go(_, SpvPackage.match_output.amount(TValidate.sat_u64(TBytes.TxOutBytes{sats_bytes, lock}), exp_sats)))), 0), 1) : Result<&2, &2, SpvPackage.PackageError, Unit>}
      {==}

def Laws.bsv_av1e_spv_payment_inclusion_failure_preserved(err, outputs, expected):
  {==}

def Laws.bsv_av1e_atomic_missing_subject_rejected(view, known, subject, bumps, vertices, recs, strict):
  {==}

def Laws.bsv_av1e_atomic_all_visited_false_sticky(vertices, visited):
  match vertices:
    case Nil{}:
      {==}
    case Con{v, rest}:
      match v:
        case AtomicBeef.VertexRaw{_, _, _, _}:
          Laws.bsv_av1e_atomic_all_visited_false_sticky(rest, visited)
        case AtomicBeef.VertexAgreement{_}:
          Laws.bsv_av1e_atomic_all_visited_false_sticky(rest, visited)

def Laws.bsv_av1e_atomic_unrelated_rejected(subject, vertices, n_anchored, n_agreement, any_unverified, any_agreement):
  {==}

def Laws.bsv_av1e_atomic_agreement_never_verified(n_anchored):
  {==}

def Laws.bsv_av1e_atomic_untrusted_dominates_status(n_anchored, any_agreement):
  {==}

def Laws.bsv_av1e_atomic_absent_agreement_rejected(h, rest, known, visited, na, ag, au):
  {==}

def Laws.bsv_av1e_spv_known_assumed_rejected(beef, view, policy, subject):
  {==}

def Laws.bsv_av1e_brc155_unsee_resurrects_pruned(i, seen, op):
  {==}

def Laws.bsv_av1e_brc155_unsee_absent_preserves_pruned(i, seen, op):
  {==}

def Laws.bsv_av1e_brc155_discover_ineligible_unchanged(state, index, op, change):
  {==}

def Laws.bsv_av1e_brc29_internalize_duplicate_rejected(txid, tx_outs, idx, protocol, wallet_priv):
  {==}

def Laws.bsv_av1e_brc29_internalize_brc29_fail_no_output(err, op, sats, script):
  {==}

def Laws.bsv_av1e_brc29_internalize_commit_fail_preserves(err, state, txid):
  {==}

def Laws.bsv_av1e_brc98_p_protocol_reserved(lvl, tail, cp):
  match tail:
    case Nil{}:
      {==}
    case Con{_, t1}:
      match t1:
        case Nil{}:
          {==}
        case Con{_, t2}:
          match t2:
            case Nil{}:
              {==}
            case Con{_, t3}:
              match t3:
                case Nil{}:
                  {==}
                case Con{_, _}:
                  {==}

def Laws.bsv_av1e_brc116_admin_basket_reserved(tail):
  match tail:
    case Nil{}:
      {==}
    case Con{_, _}:
      {==}

def Laws.bsv_av1e_brc116_default_basket_reserved(d):
  {==}

def Laws.bsv_av1e_brc116_whitelist_excludes_self(orig, pid, cpol, toks, now, wl, pset):
  {==}

def Laws.bsv_av1e_brc116_whitelist_excludes_anyone(orig, pid, cpol, toks, now, wl, pset):
  {==}

def Laws.bsv_av1e_brc99_p_basket_reaches_registry(tail):
  match tail:
    case Nil{}:
      {==}
    case Con{_, t1}:
      match t1:
        case Nil{}:
          {==}
        case Con{_, t2}:
          match t2:
            case Nil{}:
              {==}
            case Con{_, t3}:
              match t3:
                case Nil{}:
                  {==}
                case Con{_, t4}:
                  match t4:
                    case Nil{}:
                      {==}
                    case Con{_, t5}:
                      match t5:
                        case Nil{}:
                          {==}
                        case Con{_, _}:
                          {==}

def Laws.bsv_av1e_brc116_require_both_denial_dominates(r1, r2):
  {==}

def Laws.bsv_av1e_brc32_xpub_hardened_rejected(fp, ci, cc, kd, idx):
  {==}

def Laws.bsv_av1e_brc32_parse_path_limit_overflow_rejected(tail):
  match tail:
    case Nil{}:
      {==}
    case Con{_, _}:
      {==}

def Laws.bsv_av1e_brc38_row_update_mismatch_rejected(oid, uid, tid, bid, vout, sats, txid, change, spendable, ci, spent_by):
  {==}

def Laws.bsv_av1e_brc39_open_invalid_header_before_key(err, key):
  {==}

def Laws.bsv_av1e_brc39_bounds_reject_excess_iterations(mem, par):
  {==}

def Laws.bsv_av1e_brc140_mixed_shares_rejected(fresh, pt, pts, n, tag):
  match fresh:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_av1e_brc140_duplicate_coordinate_rejected(pt, pts, n, tag):
  {==}

def Laws.bsv_av1e_brc140_wrong_integrity_rejected(key):
  {==}

def Laws.bsv_av1e_brc157_import_zero_entropy_rejected(bs):
  {==}

def Laws.bsv_av1e_brc157_share_integrity_mismatch_rejected(key, w):
  {==}

def Laws.bsv_av1e_brc44_root_linkage_always_rejected(p):
  {==}

def Laws.bsv_av1e_brc44_admin_alias_matches_canonical(m):
  match m:
    case Kp.PublicDerivation{}:
      {==}
    case Kp.SignatureVerify{}:
      {==}
    case Kp.Sign{}:
      {==}
    case Kp.Encrypt{}:
      {==}
    case Kp.Decrypt{}:
      {==}
    case Kp.Hmac{}:
      {==}
    case Kp.Linkage{}:
      {==}
    case Kp.RootLinkage{}:
      {==}

def Laws.bsv_av1e_brc44_brc29_alias_matches_canonical(m):
  match m:
    case Kp.PublicDerivation{}:
      {==}
    case Kp.SignatureVerify{}:
      {==}
    case Kp.Sign{}:
      {==}
    case Kp.Encrypt{}:
      {==}
    case Kp.Decrypt{}:
      {==}
    case Kp.Hmac{}:
      {==}
    case Kp.Linkage{}:
      {==}
    case Kp.RootLinkage{}:
      {==}

def Laws.bsv_av1e_brc44_brc29_private_all_levels_denied(lvl, k, priv, cp):
  {==}

def Laws.bsv_av1e_brc44_brc29_sym_key_denied(lvl, k, priv, cp):
  {==}

def Laws.bsv_av1e_brc44_specific_linkage_payment_alias_denied(lvl, cp, ver, ki, pr, prr, st):
  {==}

def Laws.bsv_av1e_brc44_root_linkage_engine_denied(priv, iv, st, view, pol, fund, outs, acts, perm, args):
  {==}

def Laws.bsv_av1e_brc44_specific_linkage_suffix_unsupported(lvl, cp, ver, ki, pr, prr, st):
  {==}

def Laws.bsv_av1e_brc100_discover_id_omitted_seek_no_prompt(ik, lim, off, reason):
  {==}

def Laws.bsv_av1e_brc100_discover_attr_omitted_seek_no_prompt(attrs, lim, off, reason):
  {==}

def Laws.bsv_av1e_brc100_discover_false_seek_no_prompt(reason):
  {==}

def Laws.bsv_av1e_brc100_discover_true_seek_preserves_prompt(reason):
  {==}

def Laws.bsv_av1e_brc100_discover_true_seek_preserves_denial(reason):
  {==}

def Laws.bsv_av1e_brc100_privileged_without_host_key_unsupported(req, priv, iv, st):
  {==}

def Laws.bsv_av1e_brc100_host_fallback_unsupported_no_effects(req, st):
  {==}

def Laws.bsv_av1e_brc100_host_mismatched_reply_rejected(valid, resp, st):
  match valid:
    case Done{b}:
      match b:
        case True{}:
          {==}
        case False{}:
          {==}
    case Fail{_}:
      {==}

def Laws.bsv_av1e_brc100_basket_default_app_rejected():
  {==}

def Laws.bsv_av1e_brc100_host_basket_default_accepted():
  {==}

def Laws.bsv_av1e_brc100_basket_admin_prefix_all_rejected(tail):
  match tail:
    case SNil{}:
      {==}
    case SCon{Chr{_}, _}:
      {==}

def Laws.bsv_av1e_brc100_basket_p_prefix_all_rejected(tail):
  match tail:
    case SNil{}:
      {==}
    case SCon{Chr{_}, rest}:
      Laws.bsv_av1e_brc100_basket_p_prefix_all_rejected(rest)

def Laws.bsv_av1e_brc100_basket_adjacent_space_all_rejected(tail):
  match tail:
    case SNil{}:
      {==}
    case SCon{Chr{_}, rest}:
      Laws.bsv_av1e_brc100_basket_adjacent_space_all_rejected(rest)

def Laws.bsv_av1e_brc100_satoshis_zero_rejected():
  {==}

def Laws.bsv_av1e_brc100_tx_output_satoshis_zero_accepted():
  {==}

def Laws.bsv_av1e_brc100_satoshis_max_plus1_rejected():
  {==}

def Laws.bsv_av1e_brc100_engine_err_wallet_error_ok(code, desc, ok_c, ok_d, hc, hd):
  match ok_c ok_d:
    case True{} True{}:
      %hc : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == (True{} && _ && True{} && True{}) : Bool}
      %hd : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == (True{} && Interface100.str_len_in(code, 10n, 40n) && _ && True{}) : Bool}
      %hc : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code_pick(_, code), Interface100.normalize_error_desc_pick(True{}, desc, "wallet operation failed validation or policy check"), None{}}) : Bool}
      %hd : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc_pick(_, desc, "wallet operation failed validation or policy check"), None{}}) : Bool}
      {==}
    case True{} False{}:
      %hc : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == (True{} && _ && True{} && True{}) : Bool}
      %hc : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code_pick(_, code), Interface100.normalize_error_desc_pick(False{}, desc, "wallet operation failed validation or policy check"), None{}}) : Bool}
      %hd : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc_pick(_, desc, "wallet operation failed validation or policy check"), None{}}) : Bool}
      {==}
    case False{} True{}:
      %hd : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == (True{} && True{} && _ && True{}) : Bool}
      %hc : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code_pick(_, code), Interface100.normalize_error_desc_pick(True{}, desc, "wallet operation failed validation or policy check"), None{}}) : Bool}
      %hd : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc_pick(_, desc, "wallet operation failed validation or policy check"), None{}}) : Bool}
      {==}
    case False{} False{}:
      %hc : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code_pick(_, code), Interface100.normalize_error_desc_pick(False{}, desc, "wallet operation failed validation or policy check"), None{}}) : Bool}
      %hd : {Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc(desc), None{}}) == Interface100.wallet_error_ok(Interface100.WalletError{"error", Interface100.normalize_error_code(code), Interface100.normalize_error_desc_pick(_, desc, "wallet operation failed validation or policy check"), None{}}) : Bool}
      {==}

def Laws.bsv_av1e_brc100_invalid_policy_no_state_change(diag, priv, iv, st, view, spv, draft, outs, acts, perm, req, orig, grants, evs, now, reg, ledger, ids, host):
  {==}

def Laws.bsv_av1e_brc100_version_empty_vendor_all_rejected(tail):
  match tail:
    case SNil{}:
      {==}
    case SCon{Chr{_}, rest}:
      Laws.bsv_av1e_brc100_version_empty_vendor_all_rejected(rest)

def Laws.bsv_av1e_brc36_absent_script_sentinel():
  {==}

def Laws.bsv_av1e_brc36_empty_script_zero_len():
  {==}

def Laws.bsv_av1e_brc36_decode_absent_script_roundtrip(rest):
  match rest:
    case Nil{}:
      {==}
    case Con{_, _}:
      {==}

def Laws.bsv_av1e_brc36_decode_empty_script_roundtrip(rest):
  match rest:
    case Nil{}:
      {==}
    case Con{_, _}:
      {==}

def Laws.bsv_av1e_brc36_subject_mismatch_rejected(parts, claim, view, policy):
  {==}

def Laws.bsv_av1e_brc36_missing_output_rejected(claim):
  {==}

def Laws.bsv_av1e_brc36_amount_mismatch_rejected(script_ok, point, amount, script):
  {==}

def Laws.bsv_av1e_brc36_script_mismatch_rejected(point, amount, script):
  {==}

def Laws.bsv_av1e_brc36_package_error_preserved(err, beef, claim):
  {==}

def Laws.bsv_av1e_brc36_verified_output_binding(point, claimed_sats, actual_sats, claimed_script, actual_script, hsat, hscr):
  %hsat : {OutpointMetadata.outpoint_evidence_amount(Done{actual_sats}, OutpointMetadata.OutpointClaim{point, claimed_sats, claimed_script}, actual_script) == OutpointMetadata.outpoint_evidence_match(_, True{}, point, actual_sats, actual_script) : Result<&2, &2, OutpointMetadata.OutpointEvidenceError, OutpointMetadata.VerifiedOutpoint>}
  %hscr : {OutpointMetadata.outpoint_evidence_amount(Done{actual_sats}, OutpointMetadata.OutpointClaim{point, claimed_sats, claimed_script}, actual_script) == OutpointMetadata.outpoint_evidence_match(Common.u64_eq(actual_sats, claimed_sats), _, point, actual_sats, actual_script) : Result<&2, &2, OutpointMetadata.OutpointEvidenceError, OutpointMetadata.VerifiedOutpoint>}
  {==}

def Laws.bsv_av1e_brc36_binary_empty_tx_rejected(txid, vout, sats, script):
  {==}

def Laws.bsv_av1e_brc36_json_empty_tx_rejected(txid, vout, sats, script):
  {==}

def Laws.bsv_av1e_wire100_call_code_roundtrip(m):
  match m:
    case MethodTypes.CreateAction{}: {==}
    case MethodTypes.SignAction{}: {==}
    case MethodTypes.AbortAction{}: {==}
    case MethodTypes.ListActions{}: {==}
    case MethodTypes.InternalizeAction{}: {==}
    case MethodTypes.ListOutputs{}: {==}
    case MethodTypes.RelinquishOutput{}: {==}
    case MethodTypes.GetPublicKey{}: {==}
    case MethodTypes.RevealCounterpartyKeyLinkage{}: {==}
    case MethodTypes.RevealSpecificKeyLinkage{}: {==}
    case MethodTypes.Encrypt{}: {==}
    case MethodTypes.Decrypt{}: {==}
    case MethodTypes.CreateHmac{}: {==}
    case MethodTypes.VerifyHmac{}: {==}
    case MethodTypes.CreateSignature{}: {==}
    case MethodTypes.VerifySignature{}: {==}
    case MethodTypes.AcquireCertificate{}: {==}
    case MethodTypes.ListCertificates{}: {==}
    case MethodTypes.ProveCertificate{}: {==}
    case MethodTypes.RelinquishCertificate{}: {==}
    case MethodTypes.DiscoverByIdentityKey{}: {==}
    case MethodTypes.DiscoverByAttributes{}: {==}
    case MethodTypes.IsAuthenticated{}: {==}
    case MethodTypes.WaitForAuthentication{}: {==}
    case MethodTypes.GetHeight{}: {==}
    case MethodTypes.GetHeaderForHeight{}: {==}
    case MethodTypes.GetNetwork{}: {==}
    case MethodTypes.GetVersion{}: {==}

def Laws.bsv_av1e_wire100_unknown_code_zero_rejected(rest):
  {==}

def Laws.bsv_av1e_wire100_unknown_code_29_rejected(rest):
  {==}

def Laws.bsv_av1e_wire100_originator_over_250_rejected(m, rest):
  {==}

def Laws.bsv_av1e_wire100_opt_bool_roundtrip(mb, rest):
  match mb:
    case None{}: {==}
    case Some{False{}}: {==}
    case Some{True{}}: {==}

def Laws.bsv_av1e_wire100_opt_bool_invalid_flag_rejected(rest):
  {==}

def Laws.bsv_av1e_wire100_opt_bytes_absent_sentinel(rest):
  match rest:
    case Nil{}: {==}
    case Con{_, _}: {==}

def Laws.bsv_av1e_wire100_opt_bytes_empty_zero_len(rest):
  match rest:
    case Nil{}: {==}
    case Con{_, _}: {==}

def Laws.bsv_av1e_wire100_error_stack_absent():
  {==}

def Laws.bsv_av1e_wire100_error_stack_empty():
  {==}

def Laws.bsv_av1e_wire100_empty_success_trailing_rejected(b, rest):
  {==}

def Laws.bsv_av1e_wire100_legacy_list_outputs_rejects_nonspendable():
  {==}

def Laws.bsv_av1e_wire100_ext1_list_outputs_spendable_bool(sp):
  match sp:
    case False{}: {==}
    case True{}: {==}

def Laws.bsv_av1e_wire100_list_outputs_ext1_requires_ack(is_bal, rest):
  match rest:
    case Nil{}: {==}
    case Con{_, _}: {==}

def Laws.bsv_av1e_wire100_signed_offset_newest_minus1(rest):
  match rest:
    case Nil{}: {==}
    case Con{_, _}: {==}

def Laws.bsv_av1e_wire100_get_network_hand_oracle():
  {==}

def Laws.bsv_av1e_brc77_designated_rejects_noncompressed_verifier(msg, priv, ver, kid, hbad):
  %hbad : {MessagesReal.sign_message_designated(msg, priv, ver, kid) == MessagesReal.sign_message_designated.gate(_, msg, priv, ver, kid) : Result<&2, &2, MessagesReal.MsgError, MessagesReal.SignedEnvelope>}
  {==}

def Laws.bsv_av1e_brc77_verify_false_never_authenticates(msg, env):
  {==}

def Laws.bsv_av1e_brc78_wrong_recipient_rejected(ver, sender, kid, ct, rpriv, env):
  {==}

def Laws.bsv_av1e_brc2_verify_hmac_mismatch_errors(st):
  {==}

def Laws.bsv_av1e_brc3_verify_sig_false_errors(st):
  {==}

def Laws.bsv_av1e_tsc_to_bump_height_mismatch_rejected(idx, ft, tx, h1, h2, nodes, hneq):
  %hneq : {TscWire.to_bump(TscWire.TscProof{idx, ft, tx, TscWire.TscHeight{h1}, nodes}, h2) == TscWire.to_bump.height_gate(_, h2, TscWire.transaction_id(ft, tx, Validated.bytes_ok(tx) && (ft || Validated.exactly_32(tx))), idx, nodes, TscWire.TscHeight{h1}) : Result<&2, &2, TscWire.TscWireError, BumpWire.Bump>}
  {==}

def Laws.bsv_av1e_tsc_deprecated_target_rejected(idx, txid, nodes, target, entries, pow, claimed):
  {==}

def Laws.bsv_av1e_tsc_subject_mismatch_rejected(idx, txid, nodes, target, entries, pol):
  {==}

def Laws.bsv_av1e_tsc_verify_height_mismatch_rejected(idx, txid, nodes, target, entries, pow, claimed):
  {==}

def Laws.bsv_av1e_tsc_unknown_chain_context_distinct(txid, root, pow):
  {==}

def Laws.bsv_av1e_tsc_untrusted_no_anchor_rejected(proof, exp, anchor, base, hdrs, pol):
  {==}

def Laws.bsv_av1e_tsc_root_mismatch_rejected(h, hid, txid, root):
  {==}

def Laws.bsv_av1e_tsc_header_json_wire_order():
  {==}

def Laws.bsv_av1e_hist_brc111_p_label_rejected(suffix, rest, rows, lim, off, mode):
  Equal.cong(WQ.ActionQueryParse, WQ.ActionOutcome,
    p => WQ.query_actions_parsed(WQ.ActFilter{Some{Con{Con{112, Con{32, suffix}}, rest}}, mode, None{}, None{}, None{}}, lim, off, rows, p),
    WQ.parse_action_labels.go(rest, WQ.ActionQueryBad{"unsupported p-label"}),
    WQ.ActionQueryBad{"unsupported p-label"},
    WQProofs.parse_bad_sticky(rest, "unsupported p-label"))

def Laws.bsv_av1e_hist_brc111_upper_p_label_rejected(suffix, rest, rows, lim, off, mode):
  Equal.cong(WQ.ActionQueryParse, WQ.ActionOutcome,
    p => WQ.query_actions_parsed(WQ.ActFilter{Some{Con{Con{80, Con{32, suffix}}, rest}}, mode, None{}, None{}, None{}}, lim, off, rows, p),
    WQ.parse_action_labels.go(rest, WQ.ActionQueryBad{"unsupported p-label"}),
    WQ.ActionQueryBad{"unsupported p-label"},
    WQProofs.parse_bad_sticky(rest, "unsupported p-label"))

def Laws.bsv_av1e_hist_brc112_empty_balance_rejected(rows, lim, off, mode):
  {==}

def Laws.bsv_av1e_hist_brc112_double_space_balance_rejected(tail, rows, lim, off, mode):
  {==}

def Laws.bsv_av1e_hist_brc112_upper_p_balance_rejected(tail, rows, lim, off, mode):
  {==}

def Laws.bsv_av1e_hist_brc114_missing_timestamp_excluded(id, labels, sats, t, status, from_ms, to_ms):
  {==}

def Laws.bsv_av1e_hist_brc114_inclusive_from_exclusive_to():
  {==}

def Laws.bsv_av1e_hist_brc114_near_miss_ordinary():
  {==}

def Laws.bsv_av1e_hist_brc153_include_labels_false_hides_synthetic(tf, xs, ms, ref_bs):
  {==}

def Laws.bsv_av1e_hist_brc153_replaces_forged_reference():
  {==}

def Laws.bsv_av1e_hist_brc164_id_tag_ci_vs_ordinary_exact():
  {==}

def Laws.bsv_av1e_hist_brc46_relinquish_empty_fails(drafts, rel, ns, basket, op):
  {==}

def Laws.bsv_plan_auth_real_initial_response_consumed_challenge(state, time, local_priv, challenge, old_nonce, key, authenticated, required, validated, policy, last_used, used, peer_pub, fresh_nonce, sig, certs):
  {==}

def Laws.bsv_plan_certificates_real_master_keyring_empty_incomplete(field, rest):
  {==}

def Laws.bsv_av1e_brc52_wrong_revocation_vout_unknown(txid, observed_txid, observed_state):
  {==}

def Laws.bsv_av1e_brc52_spent_observation_dominates_unspent(matched):
  match matched:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_av1e_brc52_disabled_revocation_without_type_policy(type_id, txid, vout, observations):
  {==}

def Laws.bsv_av1e_brc103_request_keeps_revocation_local(certifiers, types, view):
  {==}

def Laws.bsv_av1e_brc52_lifecycle_field_without_grant(request, tail):
  match request:
    case CertificatesReal.RevealRequest{_, _}:
      {==}

def Laws.bsv_av1e_brc52_lifecycle_wrong_origin(first, origin_tail, selected, verifier, fields, requests):
  {==}

def Laws.bsv_av1e_brc52_lifecycle_unrequested_issuance_fields(field, tail):
  {==}

def Laws.bsv_core_brc213_reserved_refusal(priv, iv, st, view, pol, fund, outs, acts, perm, host, req, h):
  %h : {Interface100.execute_engine_with_host.authorized(Interface100.WalletEngineContext{priv, iv, st, view, pol, fund, outs, acts, perm}, host, req) == Interface100.execute_engine_with_host.admit(_, Interface100.WalletEngineContext{priv, iv, st, view, pol, fund, outs, acts, perm}, host, req) : Interface100.EngineOutcome}
  {==}
# ---------------------------------------------------------------------------
# Wave-4 laws (EMBER-SWEEP-4): E06 exclusivity, F09 supplied-reference
# predicate, D12 privileged premise, G lifecycle/supersession, K08 depth.
# ---------------------------------------------------------------------------

def Laws.bsv_av1e_brc100_unlocking_both_present_form(s, l):
  {==}

def Laws.bsv_av1e_brc100_unlocking_script_only_form(s):
  {==}

def Laws.bsv_av1e_brc100_unlocking_length_only_form(l):
  {==}

def Laws.bsv_av1e_brc100_unlocking_neither_form():
  {==}

def Laws.bsv_av1e_brc100_unlocking_both_present_rejected(s, l):
  {==}

def Laws.bsv_av1e_hist_brc153_legacy_row_no_reference(id, labels, sats, t, status, ins, outs):
  {==}

def Laws.bsv_av1e_hist_brc153_meta_none_reference(id, labels, sats, t, status, ins, outs, ms):
  {==}

def Laws.bsv_av1e_hist_brc153_meta_empty_reference(id, labels, sats, t, status, ins, outs):
  {==}

def Laws.bsv_av1e_hist_brc153_meta_supplied_reference(id, labels, sats, t, status, ins, outs, b, bs):
  {==}

def Laws.bsv_av1e_hist_brc153_rows_legacy_not_supplied(id, labels, sats, t, status):
  {==}

def Laws.bsv_av1e_hist_brc153_rows_meta_supplied(id, labels, sats, t, status, b, bs):
  {==}

def Laws.bsv_plan_wallet_brc100_privileged_decision_ignores_standing_grants(policy, method, op, reason):
  {==}

def Laws.bsv_plan_cat_spend_policy_supersession_stale_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_supersession_replay_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_lifecycle_double_commit_inert():
  {==}

def Laws.bsv_plan_cat_spend_policy_lifecycle_rollback_by_seq_spent():
  {==}

def Laws.bsv_plan_cat_spend_policy_lifecycle_rollback_by_seq_period():
  {==}

def Laws.bsv_plan_cat_spend_policy_lifecycle_changed_txid_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_frozen_signing_refused(entries, seq, presented, now, expiry_epoch, candidate, durable, reason, ps, st, aw, dsd, pnd, bc, ns):
  {==}

def Laws.bsv_plan_cat_spend_policy_envelope_mismatch_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_envelope_incomplete_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_signing_short_presented_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_reserve_short_commitment_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_input_already_reserved_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_authority_superseded_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_authority_current_equal_allowed():
  {==}

def Laws.bsv_plan_cat_spend_policy_authority_unavailable_refused():
  {==}

# PROOF (wave 6, A04): signing-time expiry/supersession/authority gates are
# closed reductions; the permitted neighbour reduces through lookup.
def Laws.bsv_plan_cat_spend_policy_signing_expired_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_signing_superseded_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_signing_authority_unavailable_refused():
  {==}

def Laws.bsv_plan_cat_spend_policy_signing_current_permitted():
  {==}

def Laws.bsv_plan_cat_spend_policy_authority_candidate_missing():
  {==}

def Laws.bsv_net_header_chain_confirmations_exact():
  {==}

def Laws.bsv_net_header_chain_confirmations_insufficient():
  {==}

def Laws.bsv_net_header_chain_confirmations_future_height():
  {==}

def Laws.bsv_bkds_shared_encoding(x, y, z, invoice):
  {==}

def Laws.bsv_bkds_sender_invoice(secret, peer, invoice, h):
  %Equal.sym(Bool, Common.utf8_validate(invoice), True{}, h) :
    {Bkds.derive.valid(_, Bkds.Sender{}, secret, peer, invoice) == Brc42Limb.brc42_child_public(secret, peer, invoice) : Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>}
  {==}

def Laws.bsv_bkds_recipient_invoice(secret, peer, invoice, h):
  %Equal.sym(Bool, Common.utf8_validate(invoice), True{}, h) :
    {Bkds.derive.valid(_, Bkds.Recipient{}, secret, peer, invoice) == Brc42Limb.brc42_child_private(secret, peer, invoice) : Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>}
  {==}

def Laws.bsv_bkds_invalid_invoice(role, secret, peer, invoice, h):
  %Equal.sym(Bool, Common.utf8_validate(invoice), False{}, h) :
    {Bkds.derive.valid(_, role, secret, peer, invoice) == Fail{Brc42Limb.BadInvoice{}} : Result<&2, &2, Brc42Limb.Brc42Error, +List<U32>>}
  {==}

def Laws.bsv_bkds_recipient_projection(secret, peer, invoice):
  {==}

def Laws.bsv_bkds_identity_refused(master, child, digest, h):
  %Equal.sym(Bool, Common.bytes_eq(master, child), True{}, h) :
    {Bkds.sign.guard(_, child, digest) == Fail{Ecl.PrivateKeyInvalid{}} : Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>}
  {==}

def Laws.bsv_bkds_failed_derivation(e, master, digest):
  {==}

def Laws.bsv_bkds_bytes_reflexive(xs):
  match xs:
    case Nil{}: {==}
    case +h <> +t:
      Equal.trans(Bool,
        Bool.and(U32.is_eq(h, h), Common.bytes_eq(t, t)),
        Bool.and(True{}, Common.bytes_eq(t, t)),
        Bool.and(True{}, True{}),
        Equal.cong(Bool, Bool, c => Bool.and(c, Common.bytes_eq(t, t)),
          U32.is_eq(h, h), True{}, Laws.bsv_plan_proof_u32_is_eq_refl(h)),
        Equal.cong(Bool, Bool, c => Bool.and(True{}, c),
          Common.bytes_eq(t, t), True{}, Laws.bsv_bkds_bytes_reflexive(t)))

def Laws.bsv_bkds_never_sign_master(master, digest):
  Equal.cong(Result<&2, &2, Ecl.EcdsaSignError, Ecl.EcdsaSignature>,
    Result<&2, &2, Bkds.SignError, Ecl.EcdsaSignature>, Bkds.sign.result,
    Bkds.sign.child(master, digest, master), Fail{Ecl.PrivateKeyInvalid{}},
    Laws.bsv_bkds_identity_refused(master, master, digest, Laws.bsv_bkds_bytes_reflexive(master)))

def Laws.bsv_brc43_level0_decision(origin, method, op, grants, events, now, ledger):
  {==}

def Laws.bsv_brc43_revoked_grant_rejected(token, op, now, originator, prior_spent):
  {==}

def Laws.bsv_brc43_andb_false_r(b):
  match b:
    case True{}: {==}
    case False{}: {==}

def Laws.bsv_brc43_invalid_token_rejected(token_origin, expiry, scope, op, now, req_origin, prior_spent, h):
  %Equal.sym(Bool, Perms.token_valid(Perms.Token{token_origin, expiry, scope}, now), False{}, h) :
    {WP.andb(WP.bytes_eq(token_origin, req_origin), WP.andb(_, WP.scope_matches_scope(token_origin, scope, op, prior_spent))) == False{} : Bool}
  Laws.bsv_brc43_andb_false_r(WP.bytes_eq(token_origin, req_origin))

def Laws.bsv_brc43_tail_rejects_suffix(normalized, bytes, p_prefix, admin_prefix):
  {==}

def Laws.bsv_brc43_tail_rejects_reserved_p(normalized, bytes, admin_prefix):
  {==}

def Laws.bsv_brc43_tail_rejects_reserved_admin(normalized, bytes):
  {==}

def Laws.bsv_brc43_public_always_permitted(name):
  {==}

def Laws.bsv_brc43_anyone_uses_scalar_one(priv):
  {==}

def Laws.bsv_brc43_explicit_passthrough(priv, sec):
  {==}

def Laws.bsv_brc44_admin_gate_nonroot_denied(p, m, h_root, h_admin):
  %Equal.sym(Bool, Kp.is_root_linkage(m), False{}, h_root) :
    {Kp.protocol_gate_method(_, Brc43Contract.is_admin_reserved_namespace(Brc43Contract.normalize_protocol_name(p)), Brc43Contract.is_brc29_payment_namespace(Brc43Contract.normalize_protocol_name(p)), Kp.privacy_method_classify(m)) == Fail{Kp.AdminReserved{}} : Result<&2, &2, Kp.KeyProtocolsError, Kp.KeyProtocolsOk>}
  %Equal.sym(Bool, Brc43Contract.is_admin_reserved_namespace(Brc43Contract.normalize_protocol_name(p)), True{}, h_admin) :
    {Kp.protocol_gate_method(False{}, _, Brc43Contract.is_brc29_payment_namespace(Brc43Contract.normalize_protocol_name(p)), Kp.privacy_method_classify(m)) == Fail{Kp.AdminReserved{}} : Result<&2, &2, Kp.KeyProtocolsError, Kp.KeyProtocolsOk>}
  {==}

def Laws.bsv_brc44_payment_normalized_eq_canonical(p, m, h):
  %Equal.sym(String, Brc43Contract.normalize_protocol_name(p), "3241645161d8", h) :
    {Kp.protocol_gate_method(Kp.is_root_linkage(m), Brc43Contract.is_admin_reserved_namespace(_), Brc43Contract.is_brc29_payment_namespace(_), Kp.privacy_method_classify(m)) == Kp.protocol_ok("3241645161d8", m) : Result<&2, &2, Kp.KeyProtocolsError, Kp.KeyProtocolsOk>}
  {==}

def Laws.bsv_brc44_payment_public_carveout(p, h):
  %Equal.sym(String, Brc43Contract.normalize_protocol_name(p), "3241645161d8", h) :
    {Kp.protocol_gate_method(False{}, Brc43Contract.is_admin_reserved_namespace(_), Brc43Contract.is_brc29_payment_namespace(_), False{}) == Done{Kp.KeyProtocolsOk{}} : Result<&2, &2, Kp.KeyProtocolsError, Kp.KeyProtocolsOk>}
  {==}

def Laws.bsv_brc44_payment_verify_carveout(p, h):
  %Equal.sym(String, Brc43Contract.normalize_protocol_name(p), "3241645161d8", h) :
    {Kp.protocol_gate_method(False{}, Brc43Contract.is_admin_reserved_namespace(_), Brc43Contract.is_brc29_payment_namespace(_), False{}) == Done{Kp.KeyProtocolsOk{}} : Result<&2, &2, Kp.KeyProtocolsError, Kp.KeyProtocolsOk>}
  {==}

def Laws.bsv_brc44_crypto_route_ignores_privileged(is_priv, ppriv, req, primary_priv, iv, st):
  {==}

def Laws.bsv_brc44_specific_linkage_with_host_denied(lvl, name, cp, ver, ki, pr, prr, reply, st, h):
  %Equal.sym(Result<&2, &2, Common.Diagnostic, Brc43Contract.ProtocolName>, Brc43Contract.protocol_utf8(name), Done{Brc43Contract.ProtocolName{"3241645161d8", [51, 50, 52, 49, 54, 52, 53, 49, 54, 49, 100, 56]}}, h) :
    {Interface100.exec_reveal_specific_key_linkage.name(_, Interface100.ReqRevealSpecificKeyLinkage{Interface100.RevealSpecificKeyLinkageArgs{cp, ver, Interface100.WalletProtocol{lvl, name}, ki, pr, prr}}, reply, st) == Interface100.EngineOutcome{st, Interface100.RespError{Interface100.WalletError{"error", "ERR_NOT_PERMITTED", "BRC-44 forbids specific key linkage revelation in the payment namespace", None{}}}, Nil{}} : Interface100.EngineOutcome}
  {==}

def Laws.bsv_brc44_specific_linkage_invalid_never_dispatches(lvl, name, d, cp, ver, ki, pr, prr, reply, st, h):
  %Equal.sym(Result<&2, &2, Common.Diagnostic, Brc43Contract.ProtocolName>, Brc43Contract.protocol_utf8(name), Fail{d}, h) :
    {Interface100.exec_reveal_specific_key_linkage.name(_, Interface100.ReqRevealSpecificKeyLinkage{Interface100.RevealSpecificKeyLinkageArgs{cp, ver, Interface100.WalletProtocol{lvl, name}, ki, pr, prr}}, reply, st) == Interface100.EngineOutcome{st, Interface100.RespError{Interface100.WalletError{"error", "ERR_INVALID_PROTOCOL", "invalid BRC-43 protocolID", None{}}}, Nil{}} : Interface100.EngineOutcome}
  {==}

def Laws.bsv_brc44_root_linkage_with_host_denied(priv, iv, st, view, pol, fund, outs, acts, perm, host, args):
  match host:
    case Interface100.HostAdapter{_, _}:
      {==}

def Laws.bsv_brc44_policy_admin_protocol_denied(origin, grants, events, now, registry, ledger, ids, method, lvl, tail, cp):
  match origin:
    case Nil{}:
      {==}
    case _ <> _:
      match tail:
        case Nil{}:
          {==}
        case _ <> _:
          {==}

def Laws.bsv_brc12_frame_bad_magic(c):
  {==}

def Laws.bsv_brc12_frame_bad_magic_header(rest, h):
  match rest:
    case Nil{}:
      {==}
    case +x <> +xs:
      %Equal.sym(Bool, Validated.bytes_ok(x <> xs), True{}, h) :
        {TxF.len_stage(TxF.txid_stage(TxF.res_stage(TxF.ver_stage(TxF.proto_stage(TxF.magic_stage(TxF.cursor_of_some(Cursor.new_cursor_go(List.append(&2, U32, [0, 225, 243, 232], x <> xs), _)))))))) == Fail{TxF.BadMagic{}} : Result<&2, &2, TxF.TxFrameError, TxF.TxFrameHeader>}
      {==}

def Laws.bsv_brc12_frame_bad_version(proto, c):
  {==}

def Laws.bsv_brc12_frame_bad_reserved(proto, c):
  {==}

def Laws.bsv_brc12_frame_proto_informational(b0, b1, rest):
  {==}

def Laws.bsv_brc12_frame_exact_rejects_trailing(slice):
  {==}

def Laws.bsv_brc12_frame_stream_preserves_leftover(is_nil, slice):
  {==}

def Laws.bsv_brc12_frame_txid_mismatch_rejected(slice):
  {==}

def Laws.bsv_brc12_frame_resource_limit_rejected(proto, txid, declared, rest):
  {==}

def Laws.bsv_brc12_frame_bytes_eq_refl(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      %Equal.sym(Bool, U32.is_eq(h, h), True{}, Laws.bsv_plan_proof_u32_is_eq_refl(h)) :
        {TxF.bytes_eq_go(t, t, _) == True{} : Bool}
      Laws.bsv_brc12_frame_bytes_eq_refl(t)

def Laws.bsv_brc12_frame_txid_self_matches(proto, declared, rest, payload, leftover):
  %Equal.sym(Bool, TxF.bytes_eq(Hash.hash256(payload), Hash.hash256(payload)), True{},
    Laws.bsv_brc12_frame_bytes_eq_refl(Hash.hash256(payload))) :
    {TxF.txid_stage2(_, TxF.FrameSlice{TxF.TxFrameHeader{proto, Hash.hash256(payload), declared, rest}, payload, leftover}) == Done{TxF.FrameSlice{TxF.TxFrameHeader{proto, Hash.hash256(payload), declared, rest}, payload, leftover}} : Result<&2, &2, TxF.TxFrameError, TxF.FrameSlice>}
  {==}

def Laws.bsv_brc12_frame_bad_payload_propagates(wire, slice):
  {==}

def Laws.bsv_w6e_bump_leaf_shape_none_flag0(off, h, h32, hok):
  BumpOpsProofs.leaf_shape_none_flag0(off, h, h32, hok)

def Laws.bsv_w6e_bump_leaf_shape_none_flag2(off, h, h32, hok):
  BumpOpsProofs.leaf_shape_none_flag2(off, h, h32, hok)

def Laws.bsv_w6e_bump_encode_rejects_duplicate_offset(lv, hshape, hdup, hne):
  BumpOpsProofs.encode_rejects_dup(lv, hshape, hdup, hne)

def Laws.bsv_w6e_bump_encode_rejects_bad_order(lv, hshape, hnodup, hord, hne):
  BumpOpsProofs.encode_rejects_bad_order(lv, hshape, hnodup, hord, hne)

def Laws.bsv_w6e_bump_u64_cmp_refl(x):
  BumpOpsProofs.u64_cmp_refl(x)

def Laws.bsv_w6e_bump_list_eq_refl(xs):
  BumpOpsProofs.list_eq_refl_acc(xs, True{})

def Laws.bsv_w6e_bump_merge_leaves_self_flag0(off, h):
  BumpOpsProofs.merge_leaves_self_flag0(off, h)

def Laws.bsv_w6e_bump_merge_leaves_self_flag1(off):
  BumpOpsProofs.merge_leaves_self_flag1(off)

def Laws.bsv_w6e_bump_merge_leaves_self_flag2(off, h):
  BumpOpsProofs.merge_leaves_self_flag2(off, h)

def Laws.bsv_brc74_parse_bad_height_zero(rest, bh):
  {==}

def Laws.bsv_brc74_parse_bad_height_65(rest, bh):
  {==}

def Laws.bsv_brc74_combine_height_mismatch_rejected(a, b):
  {==}

def Laws.bsv_brc74_combine_root_mismatch_rejected(a, b, root):
  match a:
    case BumpWire.Bump{_, _, _}:
      match b:
        case BumpWire.Bump{_, _, _}:
          {==}

def Laws.bsv_brc74_combine_mark_upgrade(off, h):
  BumpOpsProofs.merge_leaves_mark_upgrade(off, h)

def Laws.bsv_brc62_v1_bad_version_rejected(value, rest):
  {==}

def Laws.bsv_brc62_v1_presence_zero_no_bump(tx, rest):
  {==}

def Laws.bsv_brc62_v1_bad_presence_flag_2(tx, rest):
  {==}

def Laws.bsv_brc62_v1_bad_presence_flag_ff(tx, rest):
  {==}

def Laws.bsv_brc62_v1_trailing_rejected(rest, bumps, txs):
  {==}

def Laws.bsv_brc62_v1_count_gate_overflow_rejected():
  {==}

def Laws.bsv_brc62_v1_serialize_gate_propagates(beef, e):
  {==}

def Laws.bsv_brc62_v1_serialize_checked_propagates(beef, e):
  {==}

def Laws.bsv_brc62_v1_check_bump_index_empty_rejected(tx, idx):
  match idx:
    case 0n:
      {==}
    case 1n+_:
      {==}

def Laws.w6f_beef_wire_list_eq_refl(xs):
  match xs:
    case Nil{}:
      {==}
    case +h <> +t:
      %Equal.sym(Bool, U32.is_eq(h, h), True{}, Laws.bsv_plan_proof_u32_is_eq_refl(h)) :
        {BeefWireS.list_eq(t, t, _) == True{} : Bool}
      Laws.w6f_beef_wire_list_eq_refl(t)

def Laws.bsv_brc95_parse_too_short_rejected(bs):
  {==}

def Laws.bsv_brc95_parse_bad_prefix_rejected(bs):
  {==}

def Laws.bsv_brc95_parse_bad_subject_byte_rejected(inner, subject):
  {==}

def Laws.bsv_brc95_parse_inner_trailing_maps_to_trailing(subject):
  {==}

def Laws.bsv_brc95_parse_inner_bad_version_wrapped(subject):
  {==}

def Laws.bsv_brc95_serialize_bad_subject_byte_rejected(subject, inner):
  {==}

def Laws.bsv_brc95_serialize_inner_fail_propagates(subject, inner, e):
  {==}

def Laws.bsv_brc95_serialize_emits_prefix_and_subject(subject, inner, bs):
  {==}

def Laws.bsv_brc95_ordered_spends_forward_ref_rejected(step):
  {==}

def Laws.bsv_brc95_atomic_status_no_anchors_structural(any_agreement):
  match any_agreement:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.bsv_brc67_script_invalid_rejected(failure, index):
  {==}

def Laws.bsv_brc67_script_budget_rejected(index):
  {==}

def Laws.bsv_brc67_unmined_fee_below_policy_rejected(tx, sources, policy, fee):
  {==}

def Laws.bsv_brc67_unmined_insufficient_value_rejected(tx, sources, policy):
  {==}

def Laws.bsv_brc67_receipt_untrusted_anchor_rejected(beef, policy, terms):
  {==}

def Laws.bsv_brc67_receipt_known_assumed_rejected(beef, policy, terms):
  {==}

def Laws.bsv_brc67_finality_unspecified_rejected(locktime):
  {==}

def Laws.bsv_brc67_finality_zero_locktime_always_final(inputs, context):
  {==}

def Laws.bsv_brc67_payment_empty_expectation_rejected(outputs):
  {==}

def Laws.bsv_brc67_payment_script_mismatch_rejected(index):
  {==}

def Laws.bsv_brc67_payment_amount_short_rejected(index):
  {==}

def Laws.bsv_brc29_brc197_fixed_child_rejected_ordinary(wallet_priv, actual_script):
  {==}

def Laws.bsv_brc29_fixed_prefix_alone_not_brc197(sender_pub):
  {==}

def Laws.bsv_brc29_anyone_alone_not_brc197(suffix):
  {==}

def Laws.bsv_brc29_authority_non_anyone_not_brc197(tail):
  {==}

def Laws.bsv_brc29_fixed_child_optin_rejects_ordinary(wallet_priv, suffix, sender_pub, actual_script):
  {==}

def Laws.bsv_brc29_empty_prefix_rejected(wallet_priv, suffix, sender_pub, actual_script):
  {==}

def Laws.bsv_brc29_empty_suffix_rejected(wallet_priv, prefix, sender_pub, actual_script):
  match prefix:
    case SNil{}:
      {==}
    case SCon{_, _}:
      {==}

def Laws.bsv_brc29_invoice_preserves_base64_looking_text():
  {==}

def Laws.bsv_brc29_peerpay_encode_empty_rejected():
  {==}

def Laws.bsv_brc29_peerpay_encode_nonbyte_rejected(rest):
  Equal.cong(Bool, Result<&2, &2, Common.Diagnostic, String>,
    ok => Brc29Enc.encode_peerpay_tx_bytes.gate(ok, Con{256, rest}),
    Validated.bytes_ok.go(rest, False{}),
    False{},
    ByteProofs.bytes_ok_step.guard(rest, False{}))

def Laws.bsv_brc29_peerpay_conformance_vector_encode():
  {==}

def Laws.bsv_brc29_peerpay_conformance_vector_decode():
  {==}

def Laws.bsv_brc29_base64_conformance_vector_roundtrip():
  {==}

def Laws.bsv_brc29_peerpay_rejects_base64_string():
  {==}

def Laws.bsv_brc29_peerpay_rejects_numeric_key_object():
  {==}

def Laws.bsv_brc29_peerpay_rejects_gt255_and_negative_and_float_and_str():
  {==}

def Laws.bsv_brc3_create_sig_brc44_not_permitted(master, reason, digest, st):
  {==}

def Laws.bsv_brc3_create_sig_identity_signing_forbidden(child, digest, st):
  {==}

def Laws.bsv_brc3_create_sig_invalid_protocol_rejected(d, priv, cp, digest, st):
  {==}

def Laws.bsv_brc3_create_sig_der_encode_fail_errors(e, st):
  {==}

def Laws.bsv_brc3_create_sig_der_emits_signature_result(der_bs, st):
  {==}

def Laws.bsv_brc3_verify_sig_bad_der_errors(e, digest, pub_sec, st):
  {==}

def Laws.bsv_brc3_verify_sig_valid_returns_true(st):
  {==}

def Laws.bsv_brc3_verify_sig_ecdsa_err_errors(e, st):
  {==}

def Laws.bsv_brc3_verify_sig_key_derivation_fail_errors(d, digest, sig_bs, st):
  {==}

def Laws.bsv_brc3_sig_digest_direct_hash_preserves(h):
  {==}

def Laws.bsv_brc3_exactly_one_payload_mode_enforced():
  {==}

def Laws.bsv_brc2_encrypt_invalid_iv_errors(args, priv, iv, st):
  {==}

def Laws.bsv_brc2_encrypt_brc44_not_permitted(pt, iv, st):
  {==}

def Laws.bsv_brc2_encrypt_gcm_frames_iv_ct_tag(ct, tag, iv, st):
  {==}

def Laws.bsv_brc2_encrypt_gcm_fail_errors(e, iv, st):
  {==}

def Laws.bsv_brc2_decrypt_brc44_not_permitted(packet, st):
  {==}

def Laws.bsv_brc2_decrypt_auth_fail_no_plaintext(e, st):
  {==}

def Laws.bsv_brc2_decrypt_gcm_ok_emits_plaintext(pt, st):
  {==}

def Laws.bsv_brc2_gcm_release_false_never_decrypts(ct, j0b, key):
  {==}

def Laws.bsv_brc2_create_hmac_brc44_not_permitted(msg, st):
  {==}

def Laws.bsv_brc2_verify_hmac_brc44_not_permitted(msg, mac, st):
  {==}

def Laws.bsv_brc2_verify_hmac_true_returns_valid(st):
  {==}

def Laws.bsv_brc2_brc56_minimal_strips_leading_zeros(rest):
  {==}

def Laws.bsv_brc2_brc56_minimal_all_zeros_single_zero():
  {==}

def Laws.bsv_brc77_sign_identity_key_forbidden(msg, spriv, venv, kid, cpriv):
  {==}

def Laws.bsv_brc77_parse_bad_version_rejected(bs):
  {==}

def Laws.bsv_brc77_parse_short_fields_rejected(body):
  {==}

def Laws.bsv_brc77_verify_wrong_recipient_rejected(rpriv):
  {==}

def Laws.bsv_brc77_verify_anyone_marker_selects_scalar_one(rpriv):
  {==}

def Laws.bsv_brc77_verify_nonzero_1byte_verifier_rejected(b, rpriv):
  {==}

def Laws.bsv_brc77_invoice_bad_keyid_rejected(prefix, kid):
  {==}

def Laws.bsv_brc77_parse_trailing_der_rejected(sig, ver, kid, signer):
  {==}

def Laws.bsv_brc77_parse_truncated_der_rejected(sig, ver, kid, signer):
  {==}

def Laws.bsv_brc78_parse_bad_version_rejected(bs):
  {==}

def Laws.bsv_brc78_parse_short_header_rejected(body, rest, ver):
  {==}

def Laws.bsv_brc78_parse_short_ciphertext_rejected(rest, ver):
  {==}

def Laws.bsv_brc78_encrypt_bad_keyid_rejected(pt, spriv, rpub, kid, iv):
  {==}

def Laws.bsv_brc78_encrypt_bad_iv_rejected(pt, spriv, rpub, kid, iv):
  {==}

def Laws.bsv_brc78_decrypt_short_ct_rejected(ct, sym, env):
  {==}

def Laws.bsv_brc78_decrypt_gcm_fail_no_plaintext(env, e):
  {==}

def Laws.bsv_brc78_decrypt_gcm_ok_emits_plaintext(env, pt):
  {==}

def Laws.bsv_brc78_encrypt_emits_sdk_version_and_iv_ct_tag(rpub, kid, iv, ct, tag, spub):
  {==}

def Laws.bsv_brc52_preimage_excludes_signature(t, s, sub, cert, txid, vout, fs, sig1, sig2):
  {==}

def Laws.bsv_brc52_verify_bad_der_sig_invalid(e, cert):
  {==}

def Laws.bsv_brc52_verify_invalid_preimage_sig_invalid(e, der, t, s, c):
  {==}

def Laws.bsv_brc52_sign_certifier_mismatch_rejected(t, s, spriv, wire):
  {==}

def Laws.bsv_brc52_decrypt_wrapped_short_fails(w, k, n):
  {==}

def Laws.bsv_brc52_decrypt_wrapped_gcm_fail_no_plaintext(e):
  {==}

def Laws.bsv_brc52_encrypt_wrapped_bad_iv_rejected(pt, k, iv):
  {==}

def Laws.bsv_brc52_trust_revoked_overrides_certifier(authorized):
  match authorized:
    case True{}: {==}
    case False{}: {==}

def Laws.bsv_brc52_decode_envelope_trailing_rejected(t, s, sub, c, txid, vout, fs, sig, raw, b, tail):
  {==}

def Laws.bsv_brc103_init_req_bad_version_rejected(k_ok, n_ok, ss, rs, tm, priv, sn, pp, pn, pol, certs):
  match k_ok n_ok:
    case True{} True{}: {==}
    case True{} False{}: {==}
    case False{} True{}: {==}
    case False{} False{}: {==}

def Laws.bsv_brc103_init_req_bad_key_rejected(n_ok, ss, rs, tm, priv, sn, pp, pn, pol, certs):
  match n_ok:
    case True{}: {==}
    case False{}: {==}

def Laws.bsv_brc103_init_req_bad_nonce_rejected(ss, rs, tm, priv, sn, pp, pn, pol, certs):
  {==}

def Laws.bsv_brc103_init_resp_missing_session_rejected(st, tm, priv, pp, pn, sig, certs):
  {==}

def Laws.bsv_brc103_send_general_unauthenticated_rejected(st, sn, pn, pk, creq, cval, pol, lu, used, tm, priv, mn, pl):
  match pn pk:
    case Some{_} Some{_}: {==}
    case Some{_} None{}: {==}
    case None{} Some{_}: {==}
    case None{} None{}: {==}

def Laws.bsv_brc103_send_general_cert_required_blocks(st, sess, tm, priv, mn, pp, pn, pl):
  {==}

def Laws.bsv_brc103_cert_req_bad_sig_rejected(st, sess, tm, pp, mn, req):
  match sess tm:
    case AuthReal.AuthSession{_, _, _, _, _, _, _, _, _} AuthReal.TimePolicy{_, _, _}:
      {==}

def Laws.bsv_brc103_cert_resp_unknown_revocation_rejected(cert, tid, entries, pp, pol, priv):
  {==}

def Laws.bsv_brc104_nonempty_path_preserved(b, rest):
  {==}

def Laws.bsv_brc104_nonempty_opt_bytes_len_prefixed(b, t):
  {==}

def Laws.bsv_brc104_req_preimage_invalid_rejected(req):
  match req:
    case Auth.HttpRequestAuth{_, _, _, _, _, _}: {==}

def Laws.bsv_brc104_resp_preimage_invalid_rejected(resp):
  match resp:
    case Auth.HttpResponseAuth{_, _, _, _}: {==}

def Laws.bsv_brc104_parse_req_trailing_rejected(body, b, tail, rid, m, p, q, hs):
  {==}

def Laws.bsv_brc104_parse_resp_trailing_rejected(body, b, tail, rid, st, hs):
  {==}

def Laws.bsv_brc104_parse_resp_bad_status_rejected(rid, st, rest):
  {==}

def Laws.bsv_brc104_verify_http_req_bad_preimage_fails(e, st, tm, priv, req, ver, pp, mn, yn, sig):
  {==}

def Laws.bsv_brc46_insertion_empty_basket_rejected(ci):
  {==}

def Laws.bsv_brc46_insertion_p_prefix_rejected(rest, ci):
  {==}

def Laws.bsv_brc46_insertion_admin_prefix_rejected(rest, ci):
  {==}

def Laws.bsv_brc46_insertion_default_rejected(ci):
  {==}

def Laws.bsv_brc46_relinquish_hit_clears_basket_preserves_status(op, sats, lock, b, tags, ci, st, found, tail):
  {==}

def Laws.bsv_brc46_relinquish_miss_preserves_output(h, found, tail):
  match h:
    case Actions100.TrackedOutput{_, _, _, _, _, _, _}: {==}

def Laws.bsv_brc46_create_draft_spec_mismatch_fails(tx_ok):
  match tx_ok:
    case True{}: {==}
    case False{}: {==}

def Laws.bsv_brc46_create_draft_missing_basket_spec_fails(b, et, ec):
  match et ec:
    case Nil{} None{}: {==}
    case Nil{} Some{_}: {==}
    case _ <> _ None{}: {==}
    case _ <> _ Some{_}: {==}

def Laws.bsv_brc46_list_outputs_nonspendable_excluded(txid, idx, b, tags, sats, ts, flt):
  {==}

def Laws.bsv_brc116_u64_zero_expiry_projects_to_never(now):
  {==}

def Laws.bsv_brc116_u64_lt_now_is_expired(orig, sc):
  {==}

def Laws.bsv_brc116_u64_ge_now_is_unexpired(orig, sc):
  {==}

def Laws.bsv_brc116_privileged_strips_standing_grants(grants):
  {==}

def Laws.bsv_brc116_privileged_forces_individual_route(grouped, pact, origin, op, grants, now, prior, man):
  {==}

def Laws.bsv_brc116_expired_token_triggers_renewal(grouped, pact, origin, op, grants, now, man):
  {==}

def Laws.bsv_brc116_explicit_denial_overrides_seeking_disabled(origin, op, priv, seek, sdis, grp, pact, grants, eff, now, ledger, prior, wl, man):
  {==}

def Laws.bsv_brc116_cert_manifest_exact_set_rejects_strict_subset():
  {==}

def Laws.bsv_brc116_empty_origin_denied_ledger_unchanged(kind_ok, lvl_ok, cp_ok, m, op, priv, seek, adm, sdis, grp, pact, grants, events, now, reg, ledger, wl, man):
  {==}

def Laws.bsv_brc100_invalid_request_preserves_state_no_events(diag, priv, iv, st, view, pol, fund, outs, acts, perm, req, host):
  {==}

def Laws.bsv_brc100_denied_decision_preserves_state_no_events(reason, priv, iv, st, view, pol, fund, outs, acts, perm, req, host):
  {==}

def Laws.bsv_brc100_discovery_seek_defaults_false():
  {==}

def Laws.bsv_brc100_root_linkage_unconditionally_refused(priv, iv, st, view, pol, fund, outs, acts, perm, ppriv, reply, args):
  {==}

def Laws.bsv_brc100_host_reply_absent_fails_closed_unsupported(req, st):
  {==}

def Laws.bsv_brc100_host_reply_mismatch_rejected(valid, resp, st):
  match valid:
    case Fail{_}: {==}
    case Done{True{}}: {==}
    case Done{False{}}: {==}

def Laws.bsv_brc100_wire100_unknown_call_code_zero_rejected(ext, bal, bs):
  {==}

def Laws.bsv_brc100_wire100_unknown_call_code_29_rejected(ext, bal, bs):
  {==}

def Laws.bsv_brc100_linkage_specific_brc44_pay_denied(priv, a_sc, prover_comp, ver_comp, cp_comp, b_pk, level, norm, key_id, inner_bs, iv_l, iv_p):
  {==}

def Laws.bsv_brc100_linkage_specific_self_rejected(priv, a_sc, prover_comp, cp_comp, b_pk, ver_sec, level, proto, key_id, iv_l, iv_p):
  {==}

def Laws.bsv_brc100_linkage_specific_bad_priv_rejected(cp_sec, ver_sec, level, proto, key_id, iv_l, iv_p):
  {==}

def Laws.bsv_brc100_linkage_counterparty_bad_priv_rejected(cp_sec, ver_sec, rtime, nonce_r, iv_l, iv_p):
  {==}

def Laws.bsv_brc96_v2_bad_version_rejected(value, rest):
  {==}

def Laws.bsv_brc96_v2_bad_format_flag_3(rest):
  {==}

def Laws.bsv_brc96_v2_bad_format_flag_ff(rest):
  {==}

def Laws.bsv_brc96_v2_trailing_rejected(b, tail, bumps, txs):
  {==}

def Laws.bsv_brc96_v2_serialize_txid_short_rejected(txid, big):
  {==}

def Laws.bsv_brc96_v2_serialize_txid_long_rejected(txid):
  {==}

def Laws.bsv_brc96_v2_serialize_txid_bad_byte_rejected(txid):
  {==}

def Laws.bsv_brc96_v2_serialize_bump_out_of_range_rejected(tx, index):
  {==}

def Laws.bsv_brc96_known_spv_untrusted_anchor_rejected(beef, policy, known):
  {==}

def Laws.bsv_brc96_known_spv_structural_rejected(beef, policy, known):
  {==}

def Laws.bsv_brc96_known_spv_unknown_txid_rejected(txid, prefix, policy):
  {==}

def Laws.bsv_brc96_known_spv_agreement_yields_known_assumed(sources, fee, txid):
  {==}

def Laws.bsv_brc96_known_spv_full_yields_full_spv(sources, fee, txid):
  {==}

def Laws.bsv_brc96_known_spv_empty_records_rejected(assumed, bumps, policy, known):
  {==}

def Laws.bsv_brc69_root_self_linkage_rejected(a_sc, b_pk):
  {==}

def Laws.bsv_brc69_root_bad_priv_rejected(cp_sec):
  {==}

def Laws.bsv_brc69_specific_payment_namespace_rejected(prover_priv, cp_sec, inner_bytes):
  {==}

def Laws.bsv_brc69_specific_bad_priv_rejected(cp_sec, inner_bytes):
  {==}

def Laws.bsv_brc69_brc2_from_root_self_rejected(s_pk, a_pk, b_pk, inv):
  {==}

def Laws.bsv_brc69_brc2_from_root_bad_inv_rejected(s, a, b, inv):
  {==}

def Laws.bsv_brc69_call9_unprivileged_false_rejected(cp, ver, reason, reply, st):
  {==}

def Laws.bsv_brc69_call9_unprivileged_none_rejected(cp, ver, reason, reply, st):
  {==}

def Laws.bsv_brc72_cp_encrypt_self_rejected(priv, a_sc, p_comp, cp_comp, b_pk, ver_sec, rtime, iv_l):
  {==}

def Laws.bsv_brc72_cp_encrypt_anyone_verifier_rejected(priv, a_sc, p_comp, v_comp, cp_comp, b_pk, rtime, iv_l):
  {==}

def Laws.bsv_brc72_cp_encrypt_bad_iso_time_rejected(priv, a_sc, p_comp, v_comp, cp_comp, b_pk, rtime, iv_l):
  {==}

def Laws.bsv_brc72_cp_decrypt_wrong_verifier_rejected(vpriv, prover, cp, rtime, enc_l):
  {==}

def Laws.bsv_brc72_cp_decrypt_self_rejected(vpriv, prover, cp, rtime, enc_l):
  {==}

def Laws.bsv_brc72_cp_decrypt_bad_iso_time_rejected(vpriv, prover, cp, rtime, enc_l):
  {==}

def Laws.bsv_brc72_sp_encrypt_self_rejected(priv, a_sc, p_comp, cp_comp, b_pk, ver_sec, lv, proto, kid, iv_l):
  {==}

def Laws.bsv_brc72_sp_encrypt_anyone_verifier_rejected(priv, a_sc, p_comp, v_comp, cp_comp, b_pk, lv, proto, kid, iv_l):
  {==}

def Laws.bsv_brc72_sp_encrypt_brc44_pay_rejected(priv, a_sc, p_comp, v_comp, cp_comp, b_pk, lv, norm, kid, inner, iv_l):
  {==}

def Laws.bsv_brc72_sp_decrypt_wrong_verifier_rejected(vpriv, prover, cp, lv, proto, kid, enc_l):
  {==}

def Laws.bsv_brc72_iso_empty_rejected():
  {==}

def Laws.bsv_brc72_iso_spec_example_valid():
  {==}

def Laws.bsv_brc72_anyone_pubkey_detected():
  {==}

def Laws.bsv_brc94_prove_self_linkage_rejected(a_sc, r_sc, a_comp, b_comp, b_pk):
  {==}

def Laws.bsv_brc94_prove_zero_z_rejected(a_comp, s_comp, r_comp, sp_comp, z_sc):
  {==}

def Laws.bsv_brc94_prove_empty_priv_rejected(cp_sec, nonce_r):
  {==}

def Laws.bsv_brc94_prove_invalid_nonce_rejected(a_sc, cp_sec):
  {==}

def Laws.bsv_brc94_verify_eq1_fail_rejected(a_comp, b_comp, s_comp, b_pt, s_pt, sp_pt, z_fe, e_fe, e_bytes):
  {==}

def Laws.bsv_brc94_verify_eq2_fail_rejected(a_comp, b_comp, s_comp, e_bytes):
  {==}

def Laws.bsv_brc94_verify_self_linkage_rejected(a_pk, b_pk, s_sec, r_sec, sp_sec, z_bytes):
  {==}

def Laws.bsv_brc94_verify_empty_proof_rejected(a_sec, b_sec, s_sec):
  {==}

def Laws.bsv_brc94_transcript_exact_order(a, b, s, sp, r):
  {==}

def Laws.bsv_brc97_envelope_zero_empty_accepted():
  {==}

def Laws.bsv_brc97_envelope_empty_rejected():
  {==}

def Laws.bsv_brc97_envelope_zero_nonempty_rejected(b, rest, hok):
  Equal.cong(Bool, Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
    ok => KeyLink.parse_proof_envelope.bytes(ok, 0 <> b <> rest),
    Validated.bytes_ok(0 <> b <> rest), True{}, hok)

def Laws.bsv_brc97_envelope_reserved_types_rejected(tag, payload, hok, hnz):
  Equal.trans(Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
    KeyLink.parse_proof_envelope(tag <> payload),
    KeyLink.parse_proof_envelope.tag(U32.is_eq(tag, 0), tag, payload),
    Fail{KeyLink.UnsupportedProofType{tag}},
    Equal.cong(Bool, Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
      ok => KeyLink.parse_proof_envelope.bytes(ok, tag <> payload),
      Validated.bytes_ok(tag <> payload), True{}, hok),
    Equal.cong(Bool, Result<&2, &2, KeyLink.KeyLinkError, KeyLink.SpecificProofEnvelope>,
      is_z => KeyLink.parse_proof_envelope.tag(is_z, tag, payload),
      U32.is_eq(tag, 0), False{}, hnz))

def Laws.bsv_brc97_counterparty_proof_bad_width_rejected(bs):
  {==}

def Laws.bsv_brc97_counterparty_proof_bad_r_rejected(r_sec, sp_sec, z_bs):
  {==}

def Laws.bsv_brc97_counterparty_proof_bad_sp_rejected(r_sec, sp_sec, z_bs):
  {==}

def Laws.bsv_brc97_interface100_proof_type_gt255_rejected(enc_l, enc_p, prover, verifier, cp, pid, kid, pt, hgt):
  Equal.cong(Bool, Bool,
    ok => (ok && Interface100.key_linkage_result_ok(enc_l, enc_p, prover, verifier, cp) && Interface100.wp_ok(pid) && Interface100.key_id_valid(kid)),
    U32.is_le(pt, 255), False{}, hgt)

def Laws.bsv_brc32_derivation_request_bad_version_rejected(ver, depth, fp, ci, cc, kd, comps, hbad):
  Equal.cong(Bool, Result<&2, &2, Hd.HdError, +List<Hd.DerivationStep>>,
    ok => Hd.derivation_request.go(ok, Hd.remaining_depth_ok(depth, Hd.list_len_pc(comps)), Hd.any_hardened(comps, False{}) && Hd.is_xpub(ver), Hd.components_in_range(comps), Hd.derivation_steps(comps)),
    Hd.version_ok(ver), False{}, hbad)

def Laws.bsv_brc32_derivation_request_component_overflow_rejected(fp, ci, cc, kd, idx, hge):
  Equal.cong(Bool, Result<&2, &2, Hd.HdError, +List<Hd.DerivationStep>>,
    ok => Hd.derivation_request.go(True{}, True{}, False{}, ok && True{}, Hd.derivation_steps(Con{Hd.PathComponent{idx, True{}}, Nil{}})),
    U32.is_lt(idx, 2147483648), False{}, hge)

def Laws.bsv_brc32_derivation_request_depth_255_rejected(fp, ci, cc, kd, idx, hard):
  {==}

def Laws.bsv_brc32_runtime_derive_depth_255_rejected(forbidden, priv, kd, chain, ver, depth, idx):
  {==}

def Laws.bsv_brc32_runtime_derive_xpub_hardened_rejected(priv, kd, chain, ver, depth, idx):
  {==}

def Laws.bsv_brc32_retry_max_u32_stops(pub_only):
  match pub_only:
    case True{}: {==}
    case False{}: {==}

def Laws.bsv_brc32_retry_xpub_normal_boundary_stops():
  {==}

def Laws.bsv_brc32_parse_path_empty_rejected():
  {==}

def Laws.bsv_brc75_seed_bad_passphrase_rejected(words, pass):
  {==}

def Laws.bsv_brc75_seed_profile_error_propagates(err, words, pass):
  {==}

def Laws.bsv_brc75_key_invalid_scalar_rejected():
  {==}

def Laws.bsv_brc75_key_seed_error_propagates(err):
  {==}

def Laws.bsv_brc75_word_count_12_accepted():
  {==}

def Laws.bsv_brc75_word_count_13_rejected():
  {==}

def Laws.bsv_brc75_empty_mnemonic_rejected():
  {==}

def Laws.bsv_brc140_threshold_one_rejected(m):
  {==}

def Laws.bsv_brc140_split_bad_threshold_rejected(bounded, key_ok, seed_ok, key, n, m, seed, blocks):
  match bounded key_ok seed_ok:
    case True{} True{} True{}: {==}
    case True{} True{} False{}: {==}
    case True{} False{} True{}: {==}
    case True{} False{} False{}: {==}
    case False{} True{} True{}: {==}
    case False{} True{} False{}: {==}
    case False{} False{} True{}: {==}
    case False{} False{} False{}: {==}

def Laws.bsv_brc140_split_over_cap_rejected(key_ok, seed_ok, key, n, m, seed, blocks):
  match key_ok seed_ok:
    case True{} True{}: {==}
    case True{} False{}: {==}
    case False{} True{}: {==}
    case False{} False{}: {==}

def Laws.bsv_brc140_split_bad_secret_rejected(seed_ok, key, n, m, seed, blocks):
  match seed_ok:
    case True{}: {==}
    case False{}: {==}

def Laws.bsv_brc140_split_bad_seed_rejected(key, n, m, seed, blocks):
  {==}

def Laws.bsv_brc140_reconstruct_empty_rejected():
  {==}

def Laws.bsv_brc140_reconstruct_below_threshold_rejected(points, n, tag):
  {==}

def Laws.bsv_brc140_decode_wrong_field_count_rejected(tag):
  {==}

def Laws.bsv_brc157_entropy_length_rejected(bs, width):
  {==}

def Laws.bsv_brc157_entropy_zero_rejected(bs, width):
  {==}

def Laws.bsv_brc157_entropy_scalar_range_rejected():
  {==}

def Laws.bsv_brc157_import_over_24_words_rejected(words):
  {==}

def Laws.bsv_brc157_import_bad_mnemonic_propagates(err):
  {==}

def Laws.bsv_brc157_restore_width_bad_rejected(key, drop):
  {==}

def Laws.bsv_brc157_recorded_width_honored(width, key):
  {==}

def Laws.bsv_brc157_fallback_width_boundaries():
  {==}

def Laws.bsv_brc154_info_bad_name_rejected(list_nonempty, items_ok, usable):
  match list_nonempty items_ok usable:
    case True{} True{} True{}: {==}
    case True{} True{} False{}: {==}
    case True{} False{} True{}: {==}
    case True{} False{} False{}: {==}
    case False{} True{} True{}: {==}
    case False{} True{} False{}: {==}
    case False{} False{} True{}: {==}
    case False{} False{} False{}: {==}

def Laws.bsv_brc154_info_empty_auth_rejected(name):
  match name:
    case SNil{}: {==}
    case SCon{_, _}: {==}

def Laws.bsv_brc154_info_circular_sole_auth_rejected():
  {==}

def Laws.bsv_brc154_enroll_sunset_rejected(share):
  {==}

def Laws.bsv_brc154_enroll_retired_rejected(share):
  {==}

def Laws.bsv_brc154_retrieve_retired_rejected(ret, now):
  {==}

def Laws.bsv_brc154_deposit_plan_duplicate_origin_rejected(fits_ok, shares_ok):
  match fits_ok shares_ok:
    case True{} True{}: {==}
    case True{} False{}: {==}
    case False{} True{}: {==}
    case False{} False{}: {==}

def Laws.bsv_brc154_deposit_plan_empty_allowed():
  {==}

def Laws.bsv_brc38_timestamp_feb30_rejected():
  {==}

def Laws.bsv_brc38_timestamp_nonleap_feb29_rejected():
  {==}

def Laws.bsv_brc38_timestamp_leap_feb29_accepted():
  {==}

def Laws.bsv_brc38_timestamp_year0000_rejected():
  {==}

def Laws.bsv_brc38_secret_key_detected():
  {==}

def Laws.bsv_brc38_import_plan_validation_error_propagates(err, doc):
  {==}

def Laws.bsv_brc38_import_plan_parse_error_rejected(err):
  {==}

def Laws.bsv_brc39_seal_header_vector1_exact():
  {==}

def Laws.bsv_brc39_seal_bad_salt_rejected(err, r_n, r_z, r_f, r_b, k_ok, pt, key, salt, nonce, sl, nl, it, mk, par):
  {==}

def Laws.bsv_brc39_seal_bounds_rejected(err, k_ok, pt, key, salt, nonce, sl, nl, it, mk, par):
  {==}

def Laws.bsv_brc39_seal_bad_key_len_rejected(pt, key, salt, nonce, sl, nl, it, mk, par):
  {==}

def Laws.bsv_brc39_seal_doc_invalid_brc38_rejected(err, pt, key, salt, nonce, it, mk, par):
  {==}

def Laws.bsv_brc39_open_doc_envelope_error_propagates(err):
  {==}

def Laws.bsv_brc39_open_doc_invalid_brc38_rejected(err, pt):
  {==}

def Laws.bsv_brc40_entity_names_count_12():
  {==}

def Laws.bsv_brc40_empty_offsets_rejected():
  {==}

def Laws.bsv_brc40_cursor_bad_calendar_since_rejected():
  {==}

def Laws.bsv_brc40_incomplete_cycle_retains_cursor(since, counts, cmax):
  {==}

def Laws.bsv_brc40_complete_none_resets_counts(since, counts):
  {==}

def Laws.bsv_brc40_id_map_same_accepted(pid, lid):
  {==}

def Laws.bsv_brc40_id_map_conflict_rejected(pid, lid):
  {==}

def Laws.bsv_brc76_next_step_missing_tx_requests_tx(meta_ok):
  match meta_ok:
    case True{}: {==}
    case False{}: {==}

def Laws.bsv_brc76_next_step_known_matching_no_action():
  {==}

def Laws.bsv_brc76_next_step_known_diff_meta_requests_meta():
  {==}

def Laws.bsv_brc76_scan_unbound_bump_rejected(bump, view):
  {==}

def Laws.bsv_brc76_scan_failed_package_rejected(err, id):
  {==}

def Laws.bsv_brc76_scan_txid_mismatch_rejected(proof, id, view, policy):
  match proof:
    case Gs.MinedBump{_}: {==}
    case Gs.AtomicAncestry{_}: {==}

def Laws.bsv_brc76_inv_inputs_bound_parse_fail_false(err, spent):
  {==}

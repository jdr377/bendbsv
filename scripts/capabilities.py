#!/usr/bin/env python3
# ==============================================================================
# Capability report generator (bsv-plan-capability-report)
#
# Combines the pinned local-BRC requirement ledgers (planning/brc-coverage.json),
# the live backlog (planning/backlog.json), live Beads status and the live law /
# proof inventory (LAWS.bend / PROOF.bend) into per-capability evidence.
#
# Honest-coverage doctrine (from planning/README.md):
#   * A contract bead delivers a bounded specification/codec slice. It does NOT
#     certify the whole BRC. "Contract coverage is not whole-standard
#     conformance."
#   * The 250 ledger entries (231 planned + 19 deferred incl. opinions,
#     withdrawn BRCs and BRC-20) are ALL reported; nothing is dropped.
#   * Evidence flags are INDEPENDENT (contract / wire_compatible / validated /
#     quantified / kernel_checked). No blended score exists anywhere.
#   * An unimplemented or unevidenced capability can NEVER appear fully
#     conformant. fully_conformant requires every flag true AND zero gap
#     classifications; this tree has no capability with an empty gap list, so
#     every capability reports fully_conformant = false by construction.
#   * Every gap carries an explicit classification:
#       gap        â€” normative clause not implemented / not evidenced
#       dependency â€” normative clause blocked on an undelivered dependency
#       adapter    â€” normative clause is a network/storage/UI/clock/entropy/
#                    wallet-service boundary (out of pure-Bend scope by design)
#       deferred   â€” pinned ledger defers the entry (opinions/withdrawn/BRC-20)
#
# Evidence flag semantics (independent, each derived from the explicit
# bindings in planning/capability-evidence.json - NEVER from law name
# inference, parameter counts or Fail-text scanning):
#   contract        - a bounded slice delivered: at least one DELIVERED bead
#                     observed closed in live Beads status. Never whole-BRC.
#   wire_compatible - contract AND the delivered slice cites at least one
#                     bind-valid ref with scope "wire" (fixtures or laws).
#   validated       - contract AND the slice cites at least one bind-valid
#                     ref with scope "validation" (rejection behaviour pinned,
#                     not just happy paths).
#   quantified      - contract AND the slice cites at least one bind-valid
#                     law whose current LAWS.bend block carries a `  for `
#                     parameter line. A parameterized length or Bool lemma
#                     does NOT promote an arithmetic/prefix/path claim for a
#                     clause - the promotion rule (same-scope required) is
#                     enforced by scripts/check_capability_evidence.py.
#   kernel_checked  - false at whole-BRC level. Scoped release profiles may
#                     bind a kernel verdict independently. No BRC clause may bind a
#                     kernel result; the word-bridge isolated --verdict is
#                     recorded per-theorem, not per-capability.
#
# Bindings cite EVERYTHING explicitly: fixture ids, law statement-block
# sha256, fixture-file sha256. Staleness invalidates exactly that ref; the
# bound capability degrades to unknown flags plus a "stale" gap, never to
# delivered conformance. scripts/check_capability_evidence.py is the hard
# gate; this generator uses the same resolution, so both agree on what
# "resolvable" means.
#
# Assignment of laws to beads is by the reviewed LAW_PREFIX table below.
# Unassigned laws are reported as infrastructure evidence in the summary.
#
# Usage:
#   python scripts/capabilities.py [--bd-json PATH] [--out PATH]
#   --bd-json injects a canned `bd list --all --json --limit 0` dump for
#   reproducible regeneration; otherwise `bd list --json --limit 0` is
#   executed live. Without bd availability the bead states degrade to
#   "unknown" and the tool FAILS LOUDLY rather than claiming delivery.
#
# Exit codes: 0 success, 1 assertion failure.
# ==============================================================================
import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
COVERAGE = ROOT / "planning" / "brc-coverage.json"
BACKLOG = ROOT / "planning" / "backlog.json"
LAW_EVIDENCE = ROOT / "planning" / "law-evidence.json"
CAP_EVIDENCE = ROOT / "planning" / "capability-evidence.json"
LAWS = ROOT / "LAWS.bend"
PROOF = ROOT / "PROOF.bend"
OUT = ROOT / "planning" / "capabilities.json"

import check_capability_evidence as cce

# --------------------------------------------------------------------------
# Reviewed mappings (explicit, audited; extend by editing this table only)
# --------------------------------------------------------------------------

# Law-name prefix -> bead id (longest prefix wins at match time)
LAW_PREFIX = {
    "bsv_plan_cat_airgap_": "bsv-plan-cat-airgap",
    "bsv_plan_airgap_": "bsv-plan-cat-airgap",
    "bsv_plan_cat_legacy_auth_": "bsv-plan-cat-legacy-auth",
    "bsv_plan_legacy_auth_": "bsv-plan-cat-legacy-auth",
    "bsv_plan_cat_relay_": "bsv-plan-cat-relay",
    "bsv_plan_relay_": "bsv-plan-cat-relay",
    "bsv_plan_cat_identity_discovery_": "bsv-plan-cat-identity-discovery",
    "bsv_plan_identity_discovery_": "bsv-plan-cat-identity-discovery",
    "bsv_plan_cat_names_": "bsv-plan-cat-names",
    "bsv_plan_names_": "bsv-plan-cat-names",
    "bsv_plan_cat_offline_swaps_": "bsv-plan-cat-offline-swaps",
    "bsv_plan_offline_swaps_": "bsv-plan-cat-offline-swaps",
    "bsv_plan_cat_app_compute_": "bsv-plan-cat-app-compute",
    "bsv_brc102_": "bsv-plan-cat-app-provenance",
    "bsv_brc145_": "bsv-plan-cat-app-provenance",
    "bsv_plan_cat_auth_": "bsv-plan-cat-auth",
    "bsv_brc173_": "bsv-plan-cat-basic",
    "bsv_plan_cat_basic_": "bsv-plan-cat-basic",
    "bsv_plan_cat_baskets_": "bsv-plan-cat-baskets",
    "bsv_plan_cat_certificates_": "bsv-plan-cat-certificates",
    "bsv_plan_cat_commands_": "bsv-plan-cat-commands",
    "bsv_plan_cat_documents_": "bsv-plan-cat-documents",
    "bsv_plan_cat_graph_sync_": "bsv-plan-cat-graph-sync",
    "bsv_plan_cat_hd_": "bsv-plan-cat-hd",
    "bsv_plan_hd_keys_": "bsv-plan-hd-keys",
    "bsv_plan_cat_identity_app_": "bsv-plan-cat-identity-app",
    "bsv_plan_cat_identity_tokens_": "bsv-plan-cat-identity-tokens",
    "bsv_plan_cat_licensed_content_": "bsv-plan-cat-licensed-content",
    "bsv_plan_keylink_": "bsv-plan-keylink-proofs",
    "bsv_plan_cat_media_": "bsv-plan-cat-media",
    "bsv_plan_cat_messages_": "bsv-plan-cat-messages",
    "bsv_plan_cat_onboarding_": "bsv-plan-cat-onboarding",
    "bsv_plan_cat_overlay_core_": "bsv-plan-cat-overlay-core",
    "bsv_plan_cat_overlay_sync_": "bsv-plan-cat-overlay-sync",
    "bsv_plan_cat_overlay_transitions_": "bsv-plan-proto-overlays-real",
    "bsv_plan_cat_prompt_errors_": "bsv-plan-cat-prompt-errors",
    "bsv_plan_cat_proof_tokens_": "bsv-plan-cat-proof-tokens",
    "bsv_plan_cat_state_machines_": "bsv-plan-cat-state-machines",
    "bsv_plan_timed_reveal_": "bsv-plan-cat-timed-reveal",
    "bsv_plan_cat_token_markets_": "bsv-plan-cat-token-markets",
    "bsv_plan_cat_tx_envelopes_": "bsv-plan-cat-tx-envelopes",
    "bsv_plan_covenants_": "bsv-plan-covenants",
    "bsv_plan_ordinals_inscriptions_real_": "bsv-plan-ordinals-inscriptions-real",
    "bsv_plan_proto_id_mkt_": "bsv-plan-proto-identity-markets-real",
    "bsv_plan_proto_pay_swaps_": "bsv-plan-proto-payments-swaps-real",
    "bsv_plan_proto_common_": "bsv-plan-proto-common-primitives",
    "bsv_plan_proto_bytes_eq_": "bsv-plan-proto-common-primitives",
    "bsv_plan_cat_wallet_crypto_": "bsv-plan-protocol-wallet-crypto-linkage",
    "bsv_plan_batch_verify_": "bsv-plan-batch-verify",
    "bsv_plan_ecdsa_sign_": "bsv-plan-ecdsa-sign",
    "bsv_plan_ecdsa_verify_": "bsv-plan-ecdsa-sign",
    "bsv_plan_rabin_verify_": "bsv-plan-rabin-verify",
    "bsv_plan_sha512_kdf_": "bsv-plan-sha512-kdf",
    "bsv_plan_sighash_legacy_": "bsv-plan-sighash-legacy",
    "bsv_plan_script_arithmetic_": "bsv-plan-script-arithmetic",
    "bsv_plan_script_checksig_": "bsv-plan-script-checksig",
    "bsv_plan_script_checkmultisig_": "bsv-plan-script-checksig",
    "bsv_plan_script_consensus_": "bsv-plan-script-consensus",
    "bsv_plan_script_engine_": "bsv-plan-proof-script",
    "bsv_plan_native_assets_": "bsv-plan-native-assets-validate",
    "bsv_plan_wallet_coin_builder_": "bsv-plan-wallet-coin-builder",
    "bsv_plan_checked_tx_count_bounds_": "bsv-plan-checked-tx-count-bounds",
    "bsv_plan_coin_stream_read_bounds_": "bsv-plan-coin-stream-read-bounds",
    "bsv_plan_coin_search_": "bsv-plan-coin-search",
    "bsv_plan_script_binary_": "bsv-plan-script-codec",
    "bsv_plan_script_flow_": "bsv-plan-script-flow",
    "bsv_plan_script_bytes_": "bsv-plan-script-bytes",
    "bsv_plan_stack_": "bsv-plan-script-stack",
    "bsv_plan_script_stack_": "bsv-plan-script-stack",
    "bsv_script_stack_": "bsv-script-stack",
    "bsv_script_opcodes_": "bsv-script-opcodes",
    "bsv_plan_scriptnum_": "bsv-plan-scriptnum",
    "bsv_plan_script_templates_": "bsv-plan-script-templates",
    "bsv_plan_p2pkh_": "bsv-plan-p2pkh",
    "bsv_plan_sighash_forkid_": "bsv-plan-sighash-forkid",
    "bsv_p2pkh_": "bsv-plan-p2pkh",
    "bsv_plan_spv_": "bsv-plan-spv",
    "bsv_spv_": "bsv-plan-spv",
    "bsv_plan_tsc_": "bsv-plan-tsc-wire",
    "bsv_tsc_": "bsv-plan-tsc-wire",
    "bsv_plan_stump_": "bsv-plan-stump-wire",
    "bsv_stump_": "bsv-plan-stump-wire",
    "bsv_plan_bump_": "bsv-plan-bump-codec",
    "bsv_bump_": "bsv-plan-bump-codec",
    "bsv_plan_tree_": "bsv-plan-tree-shape",
    "bsv_merkle_tree_": "bsv-merkle-tree",
    "bsv_plan_beef_": "bsv-plan-beef-v1",
    "bsv_beef_": "bsv-tx-beef",
    "bsv_plan_raw_": "bsv-plan-raw-wire",
    "bsv_tx_raw_": "bsv-tx-raw",
    "bsv_plan_tx_": "bsv-plan-tx-values",
    "bsv_tx_ef_": "bsv-plan-ef-wire",
    "bsv_plan_ef_": "bsv-plan-ef-wire",
    "bsv_ef_": "bsv-plan-ef-wire",
    "bsv_plan_compactsize_": "bsv-plan-compactsize",
    "bsv_compactsize_": "bsv-plan-compactsize",
    "bsv_plan_brc42_": "bsv-brc42",
    "bsv_brc42_": "bsv-brc42",
    "bsv_plan_brc43_": "bsv-plan-brc43-real",
    "bsv_brc43_": "bsv-brc43",
    "bsv_baskets_": "bsv-baskets",
    "bsv_plan_brc100_": "bsv-brc100",
    "bsv_brc100_": "bsv-brc100",
    "bsv_plan_coin_": "bsv-coin-select",
    "bsv_coin_": "bsv-coin-select",
    "bsv_plan_u64_": "bsv-plan-u64",
    "bsv_u64_": "bsv-plan-u64",
    "bsv_plan_cursor_": "bsv-plan-cursor",
    "bsv_cursor_": "bsv-plan-cursor",
    "bsv_plan_validated_": "bsv-plan-validated-bytes",
    "bsv_validated_": "bsv-plan-validated-bytes",
    "bsv_plan_cat_modules_": "bsv-plan-cat-modules",
    "bsv_plan_cat_permissions_": "bsv-plan-cat-permissions",
    "bsv_plan_cat_labels_": "bsv-plan-cat-labels",
    "bsv_plan_cat_spend_policy_": "bsv-plan-cat-spend-policy",
    "bsv_plan_cat_receive_discovery_": "bsv-plan-cat-receive-discovery",
    "bsv_plan_cat_ordinal_provenance_": "bsv-plan-cat-ordinal-provenance",
    "bsv_plan_cat_inscriptions_": "bsv-plan-cat-inscriptions",
    "bsv_plan_cat_bsv21_": "bsv-plan-cat-bsv21",
    "bsv_plan_cat_onecolor_": "bsv-plan-cat-onecolor",
    "bsv_plan_cat_native_assets_": "bsv-plan-cat-native-assets",
    "bsv_plan_wallet_permissions_": "bsv-plan-wallet-permissions",
    "bsv_plan_wallet_queries_": "bsv-plan-wallet-queries",
    "bsv_plan_wallet_brc100_queries_": "bsv-plan-wallet-brc100-queries",
    "bsv_plan_wallet_brc100_permissions_": "bsv-plan-wallet-brc100-permissions",
    "bsv_plan_wallet_brc100_actions_": "bsv-plan-wallet-brc100-actions",
    "bsv_plan_wallet_brc100_engine_": "bsv-plan-wallet-brc100-engine",
    "bsv_plan_wallet_amounts_": "bsv-plan-wallet-amounts",
    "bsv_plan_wallet_methods_": "bsv-brc100",
    "bsv_plan_spv_package_": "bsv-plan-spv-package-engine",
    "bsv_plan_certs_messages_complete_": "bsv-plan-certs-messages-complete",
    "bsv_plan_certificates_real_": "bsv-plan-certificates-real",
    "bsv_plan_messages_real_": "bsv-plan-messages-real",
    "bsv_plan_auth_real_": "bsv-plan-auth-real",
    "bsv_plan_bsv21_validate_": "bsv-plan-bsv21-validity",
    "bsv_plan_aesgcm_": "bsv-plan-aesgcm",
    "bsv_plan_raw_decoder_": "bsv-plan-raw-wire",
    "bsv_plan_cat_wallet_discovery_": "bsv-plan-cat-wallet-discovery",
    "bsv_plan_cat_features_": "bsv-plan-cat-features",
    "bsv_plan_cat_pcw_": "bsv-plan-cat-pcw",
    "bsv_plan_cat_overlay_adverts_": "bsv-plan-cat-overlay-adverts",
    "bsv_plan_cat_resolution_": "bsv-plan-cat-resolution",
    "bsv_plan_cat_private_overlays_": "bsv-plan-cat-private-overlays",
    "bsv_plan_cat_overlay_sessions_": "bsv-plan-cat-overlay-sessions",
    "bsv_plan_overlay_session_order_": "bsv-plan-overlay-session-order",
    "bsv_plan_coin_canonical_": "bsv-plan-coin-canonical",
    "bsv_plan_coin_group_membership_": "bsv-plan-coin-group-membership",
    "bsv_plan_coin_stream_": "bsv-plan-coin-stream",
    "bsv_plan_cat_substrates_": "bsv-plan-cat-substrates",
    "bsv_plan_cat_multicast_data_": "bsv-plan-cat-multicast-data",
    "bsv_plan_cat_multicast_control_": "bsv-plan-cat-multicast-control",
    "bsv_plan_cat_multicast_fragments_": "bsv-plan-cat-multicast-fragments",
    "bsv_plan_cat_multicast_anchors_": "bsv-plan-cat-multicast-anchors",
    "bsv_plan_cat_vaults_": "bsv-plan-cat-vaults",
    "bsv_plan_cat_block_frames_": "bsv-plan-cat-block-frames",
    "bsv_plan_cat_recovery_": "bsv-plan-cat-recovery",
    "bsv_plan_cat_wallet_math_": "bsv-plan-cat-wallet-math",
    "bsv_plan_cat_linkage_": "bsv-plan-cat-linkage",
    "bsv_plan_cat_key_protocols_": "bsv-plan-cat-key-protocols",
    "bsv_plan_cat_pay_identifiers_": "bsv-plan-cat-pay-identifiers",
    "bsv_plan_cat_dpp_": "bsv-plan-cat-dpp",
    "bsv_plan_cat_http_payments_": "bsv-plan-cat-http-payments",
    "bsv_plan_cat_http402_": "bsv-plan-cat-http402",
    "bsv_plan_cat_private_remittance_": "bsv-plan-cat-private-remittance",
    "bsv_plan_cat_live_services_": "bsv-plan-cat-live-services",
    "bsv_plan_cat_actions_": "bsv-plan-cat-actions",
    "bsv_plan_cat_asm_": "bsv-plan-cat-asm",
    "bsv_plan_cat_outpoint_metadata_": "bsv-plan-cat-outpoint-metadata",
    "bsv_plan_cat_legacy_merkle_": "bsv-plan-cat-legacy-merkle",
    "bsv_plan_cat_subject_evidence_": "bsv-plan-cat-subject-evidence",
    "bsv_plan_cat_output_knowledge_": "bsv-plan-cat-output-knowledge",
    "bsv_plan_cat_asset_permissions_": "bsv-plan-cat-asset-permissions",
    "bsv_plan_cat_wallet_assets_": "bsv-plan-cat-wallet-assets",
    "bsv_plan_contract_": "bsv-plan-contract-base",
    "bsv_contract_": "bsv-plan-contract-base",
    "bsv_eval_": "bsv-script-eval",
    "bsv_crypto_ops_": "bsv-script-crypto-ops",
    "bsv_plan_hash_": "bsv-plan-hash-extensions",
    "bsv_hash_": "bsv-hash",
    "bsv_bytes_": "bsv-bytes",
    "bsv_plan_field_": "bsv-field",
    "bsv_field_": "bsv-field",
    "bsv_secp256k1_": "bsv-secp256k1",
    "bsv_limb_": "bsv-secp256k1",
    "bsv_scalar_": "bsv-secp256k1",
    "bsv_plan_scalar_": "bsv-plan-scalar-field",
    "bsv_plan_fastfield_": "bsv-plan-fastfield",
    "bsv_plan_inverse_": "bsv-plan-inverse-runtime",
    "bsv_plan_der_": "bsv-plan-der",
    "bsv_ecdsa_": "bsv-ecdsa",
    "bsv_plan_hmac_": "bsv-plan-hmac",
    "bsv_hmac_": "bsv-plan-hmac",
    "bsv_plan_rfc6979_": "bsv-plan-rfc6979",
    "bsv_plan_publickey_": "bsv-plan-publickey-codec",
    "bsv_publickey_": "bsv-plan-publickey-codec",
    "bsv_varint_": "bsv-varint",
    "bsv_plan_fastfield_": "bsv-plan-fastfield",
    "bsv_plan_proof_": "bsv-plan-proof-representation",
    "bsv_proof_": "bsv-plan-proof-representation",
}

# Delivered slices: BRC -> delivering beads (all must be closed; checked at
# generation time). `wire` marks whether the slice pins a wire roundtrip law
# set. This table is the reviewed claim of delivery; everything not listed is
# not claimed, regardless of bead labels.
DELIVERED = {
    2: {"beads": ["bsv-plan-aesgcm", "bsv-plan-hmac", "bsv-plan-wallet-brc100-engine"], "wire": False},
    3: {"beads": ["bsv-plan-ecdsa-sign", "bsv-plan-der", "bsv-plan-wallet-brc100-engine"], "wire": False},
    12: {"beads": ["bsv-plan-raw-wire", "bsv-plan-compactsize", "bsv-tx-raw", "bsv-plan-checked-tx-count-bounds"], "wire": True},
    14: {"beads": ["bsv-plan-script-codec"], "wire": True},
    52: {"beads": ["bsv-plan-certificates-real", "bsv-plan-certs-messages-complete"], "wire": True},
    53: {"beads": ["bsv-plan-certificates-real", "bsv-plan-certs-messages-complete"], "wire": False},
    77: {"beads": ["bsv-plan-messages-real", "bsv-plan-certs-messages-complete"], "wire": True},
    78: {"beads": ["bsv-plan-messages-real", "bsv-plan-certs-messages-complete"], "wire": True},
    106: {"beads": ["bsv-plan-script-flow", "bsv-plan-script-bytes",
                    "bsv-plan-script-stack", "bsv-plan-scriptnum",
                    "bsv-script-opcodes", "bsv-script-eval",
                    "bsv-script-crypto-ops", "bsv-script-stack"],
          "wire": False},
    109: {"beads": ["bsv-plan-cat-pcw"], "wire": False},
    112: {"beads": ["bsv-plan-wallet-queries", "bsv-plan-wallet-brc100-queries"], "wire": False},
    179: {"beads": ["bsv-plan-cat-features"], "wire": False},
    184: {"beads": ["bsv-plan-cat-features"], "wire": False},
    205: {"beads": ["bsv-plan-cat-features"], "wire": False},
    212: {"beads": ["bsv-plan-cat-features"], "wire": False},
    185: {"beads": ["bsv-plan-cat-wallet-discovery"], "wire": False},
    325: {"beads": ["bsv-plan-cat-wallet-discovery"], "wire": False},
    23: {"beads": ["bsv-plan-cat-overlay-adverts"], "wire": False},
    25: {"beads": ["bsv-plan-cat-overlay-adverts"], "wire": False},
    87: {"beads": ["bsv-plan-cat-overlay-adverts"], "wire": False},
    101: {"beads": ["bsv-plan-cat-overlay-adverts"], "wire": False},
    180: {"beads": ["bsv-plan-cat-overlay-adverts"], "wire": False},
    26: {"beads": ["bsv-plan-cat-resolution"], "wire": False},
    35: {"beads": ["bsv-plan-cat-resolution"], "wire": False},
    167: {"beads": ["bsv-plan-cat-resolution"], "wire": False},
    81: {"beads": ["bsv-plan-cat-private-overlays"], "wire": False},
    183: {"beads": ["bsv-plan-cat-private-overlays"], "wire": False},
    195: {"beads": ["bsv-plan-cat-private-overlays"], "wire": False},
    178: {"beads": ["bsv-plan-cat-overlay-sessions"], "wire": False},
    194: {"beads": ["bsv-plan-cat-overlay-sessions", "bsv-plan-overlay-session-order"], "wire": False},
    196: {"beads": ["bsv-plan-cat-overlay-sessions"], "wire": False},
    193: {"beads": ["bsv-plan-cat-live-services"], "wire": False},
    199: {"beads": ["bsv-plan-cat-live-services"], "wire": False},
    211: {"beads": ["bsv-plan-cat-live-services"], "wire": False},
    257: {"beads": ["bsv-plan-cat-live-services"], "wire": False},
    16: {"beads": ["bsv-plan-p2pkh"], "wire": True},
    17: {"beads": ["bsv-plan-script-templates"], "wire": True},
    18: {"beads": ["bsv-plan-script-templates"], "wire": True},
    19: {"beads": ["bsv-plan-script-templates"], "wire": True},
    47: {"beads": ["bsv-plan-script-templates"], "wire": True},
    48: {"beads": ["bsv-plan-script-templates"], "wire": True},
    29: {"beads": ["bsv-plan-p2pkh"], "wire": True},
    30: {"beads": ["bsv-plan-ef-wire", "bsv-tx-ef", "bsv-plan-checked-tx-count-bounds"], "wire": True},
    36: {"beads": ["bsv-plan-tx-values", "bsv-plan-cat-outpoint-metadata"], "wire": True},
    9: {"beads": ["bsv-plan-spv", "bsv-plan-spv-package-engine"], "wire": False},
    67: {"beads": ["bsv-plan-spv", "bsv-plan-spv-package-engine"], "wire": False},
    10: {"beads": ["bsv-plan-tsc-wire", "bsv-merkle-tsc"], "wire": True},
    11: {"beads": ["bsv-plan-tsc-wire", "bsv-merkle-tsc"], "wire": True},
    74: {"beads": ["bsv-plan-bump-codec", "bsv-merkle-bump", "bsv-plan-bump-merge",
                    "bsv-plan-bump-root", "bsv-plan-tree-shape"], "wire": True},
    119: {"beads": ["bsv-plan-stump-wire", "bsv-merkle-stump"], "wire": True},
    62: {"beads": ["bsv-plan-beef-v1", "bsv-tx-beef", "bsv-plan-beef-merge",
                    "bsv-plan-beef-graph"], "wire": True},
    95: {"beads": ["bsv-plan-beef-atomic"], "wire": True},
    96: {"beads": ["bsv-plan-beef-v2"], "wire": True},
    42: {"beads": ["bsv-brc42"], "wire": False},
    43: {"beads": ["bsv-plan-brc43-real", "bsv-brc43", "bsv-plan-guard-invoice-level"], "wire": False},
    46: {"beads": ["bsv-plan-repair-baskets", "bsv-baskets", "bsv-plan-wallet-amounts"], "wire": False},
    100: {"beads": ["bsv-brc100", "bsv-plan-wallet-brc100-queries", "bsv-plan-wallet-brc100-permissions", "bsv-plan-wallet-brc100-actions", "bsv-plan-wallet-brc100-engine"], "wire": False},
    98: {"beads": ["bsv-plan-cat-modules"], "wire": False},
    99: {"beads": ["bsv-plan-cat-modules"], "wire": False},
    111: {"beads": ["bsv-plan-cat-modules"], "wire": False},
    123: {"beads": ["bsv-plan-cat-modules"], "wire": False},
    73: {"beads": ["bsv-plan-cat-permissions", "bsv-plan-wallet-brc100-permissions"], "wire": False},
    116: {"beads": ["bsv-plan-cat-permissions", "bsv-plan-wallet-brc100-permissions"], "wire": False},
    65: {"beads": ["bsv-plan-cat-labels"], "wire": False},
    114: {"beads": ["bsv-plan-cat-labels"], "wire": False},
    153: {"beads": ["bsv-plan-cat-labels"], "wire": False},
    164: {"beads": ["bsv-plan-cat-labels"], "wire": False},
    177: {"beads": ["bsv-plan-cat-spend-policy"], "wire": False},
    181: {"beads": ["bsv-plan-cat-spend-policy"], "wire": False},
    204: {"beads": ["bsv-plan-cat-spend-policy"], "wire": False},
    155: {"beads": ["bsv-plan-cat-receive-discovery"], "wire": False},
    147: {"beads": ["bsv-plan-cat-ordinal-provenance"], "wire": False},
    150: {"beads": ["bsv-plan-cat-ordinal-provenance"], "wire": False},
    159: {"beads": ["bsv-plan-cat-ordinal-provenance", "bsv-plan-ordinals-inscriptions-real"], "wire": False},
    160: {"beads": ["bsv-plan-cat-inscriptions", "bsv-plan-ordinals-inscriptions-real"], "wire": False},
    217: {"beads": ["bsv-plan-cat-inscriptions", "bsv-plan-ordinals-inscriptions-real"], "wire": False},
    370: {"beads": ["bsv-plan-cat-inscriptions"], "wire": False},
    161: {"beads": ["bsv-plan-cat-bsv21", "bsv-plan-bsv21-validity"], "wire": False},
    163: {"beads": ["bsv-plan-cat-bsv21"], "wire": False},
    176: {"beads": ["bsv-plan-cat-bsv21", "bsv-plan-bsv21-validity"], "wire": False},
    103: {"beads": ["bsv-plan-cat-auth", "bsv-plan-auth-real"], "wire": False},
    104: {"beads": ["bsv-plan-cat-auth", "bsv-plan-auth-real"], "wire": False},
    162: {"beads": ["bsv-plan-cat-onecolor"], "wire": False},
    251: {"beads": ["bsv-plan-cat-native-assets"], "wire": False},
    252: {"beads": ["bsv-plan-cat-native-assets"], "wire": False},
    253: {"beads": ["bsv-plan-cat-native-assets"], "wire": False},
    255: {"beads": ["bsv-plan-cat-native-assets"], "wire": False},
    1: {"beads": ["bsv-plan-cat-actions"], "wire": False},
    4: {"beads": ["bsv-plan-cat-actions"], "wire": False},
    50: {"beads": ["bsv-plan-cat-actions"], "wire": False},
    15: {"beads": ["bsv-plan-cat-asm"], "wire": False},
    37: {"beads": ["bsv-plan-cat-outpoint-metadata"], "wire": False},
    38: {"beads": ["bsv-plan-cat-outpoint-metadata"], "wire": False},
    39: {"beads": ["bsv-plan-cat-outpoint-metadata"], "wire": False},
    40: {"beads": ["bsv-plan-cat-outpoint-metadata"], "wire": False},
    58: {"beads": ["bsv-plan-cat-legacy-merkle"], "wire": False},
    61: {"beads": ["bsv-plan-cat-legacy-merkle"], "wire": False},
    71: {"beads": ["bsv-plan-cat-legacy-merkle"], "wire": False},
    158: {"beads": ["bsv-plan-cat-subject-evidence"], "wire": False},
    233: {"beads": ["bsv-plan-cat-subject-evidence"], "wire": False},
    237: {"beads": ["bsv-plan-cat-subject-evidence"], "wire": False},
    192: {"beads": ["bsv-plan-cat-output-knowledge"], "wire": False},
    165: {"beads": ["bsv-plan-cat-asset-permissions"], "wire": False},
    207: {"beads": ["bsv-plan-cat-wallet-assets"], "wire": False},
    209: {"beads": ["bsv-plan-cat-wallet-assets"], "wire": False},
    213: {"beads": ["bsv-plan-cat-wallet-assets"], "wire": False},
    214: {"beads": ["bsv-plan-cat-wallet-assets"], "wire": False},
    221: {"beads": ["bsv-plan-coin-canonical", "bsv-plan-coin-group-membership", "bsv-plan-coin-stream", "bsv-plan-coin-stream-read-bounds", "bsv-plan-coin-search"], "wire": False},
    206: {"beads": ["bsv-plan-cat-wallet-math"], "wire": False},
    229: {"beads": ["bsv-plan-cat-wallet-math"], "wire": False},
    69: {"beads": ["bsv-plan-cat-linkage"], "wire": False},
    72: {"beads": ["bsv-plan-cat-linkage"], "wire": False},
    94: {"beads": ["bsv-plan-cat-linkage"], "wire": False},
    97: {"beads": ["bsv-plan-cat-linkage"], "wire": False},
    44: {"beads": ["bsv-plan-cat-key-protocols"], "wire": False},
    84: {"beads": ["bsv-plan-cat-key-protocols"], "wire": False},
    86: {"beads": ["bsv-plan-cat-key-protocols"], "wire": False},
    125: {"beads": ["bsv-plan-cat-pay-identifiers"], "wire": False},
    235: {"beads": ["bsv-plan-cat-pay-identifiers"], "wire": False},
    27: {"beads": ["bsv-plan-cat-dpp"], "wire": False},
    28: {"beads": ["bsv-plan-cat-dpp"], "wire": False},
    54: {"beads": ["bsv-plan-cat-dpp"], "wire": False},
    55: {"beads": ["bsv-plan-cat-dpp"], "wire": False},
    70: {"beads": ["bsv-plan-cat-dpp"], "wire": False},
    41: {"beads": ["bsv-plan-cat-http-payments"], "wire": False},
    105: {"beads": ["bsv-plan-cat-http-payments"], "wire": False},
    118: {"beads": ["bsv-plan-cat-http-payments"], "wire": False},
    120: {"beads": ["bsv-plan-cat-http402"], "wire": False},
    121: {"beads": ["bsv-plan-cat-http402"], "wire": False},
    166: {"beads": ["bsv-plan-cat-http402"], "wire": False},
    228: {"beads": ["bsv-plan-cat-private-remittance"], "wire": False},
    5: {"beads": ["bsv-plan-cat-substrates"], "wire": False},
    6: {"beads": ["bsv-plan-cat-substrates"], "wire": False},
    7: {"beads": ["bsv-plan-cat-substrates"], "wire": False},
    56: {"beads": ["bsv-plan-cat-substrates"], "wire": False},
    154: {"beads": ["bsv-plan-cat-vaults"], "wire": False},
    188: {"beads": ["bsv-plan-cat-vaults"], "wire": False},
    208: {"beads": ["bsv-plan-cat-vaults"], "wire": False},
    249: {"beads": ["bsv-plan-cat-vaults"], "wire": False},
    250: {"beads": ["bsv-plan-cat-vaults"], "wire": False},
    140: {"beads": ["bsv-plan-cat-recovery"], "wire": False},
    157: {"beads": ["bsv-plan-cat-recovery"], "wire": False},
    124: {"beads": ["bsv-plan-cat-multicast-data"], "wire": False},
    128: {"beads": ["bsv-plan-cat-multicast-data", "bsv-plan-multicast-checked-ef"], "wire": False},
    142: {"beads": ["bsv-plan-cat-multicast-data", "bsv-plan-multicast-checked-ef"], "wire": False},
    149: {"beads": ["bsv-plan-cat-multicast-data"], "wire": False},
    82: {"beads": ["bsv-plan-cat-multicast-control"], "wire": False},
    126: {"beads": ["bsv-plan-cat-multicast-control"], "wire": False},
    127: {"beads": ["bsv-plan-cat-multicast-control"], "wire": False},
    129: {"beads": ["bsv-plan-cat-multicast-control"], "wire": False},
    139: {"beads": ["bsv-plan-cat-multicast-control"], "wire": False},
    130: {"beads": ["bsv-plan-cat-multicast-fragments"], "wire": False},
    131: {"beads": ["bsv-plan-cat-multicast-fragments"], "wire": False},
    132: {"beads": ["bsv-plan-cat-multicast-fragments"], "wire": False},
    133: {"beads": ["bsv-plan-cat-multicast-anchors"], "wire": False},
    134: {"beads": ["bsv-plan-cat-multicast-anchors"], "wire": False},
    135: {"beads": ["bsv-plan-cat-multicast-anchors"], "wire": False},
    143: {"beads": ["bsv-plan-cat-block-frames"], "wire": False},
    144: {"beads": ["bsv-plan-cat-block-frames"], "wire": False},
    148: {"beads": ["bsv-plan-cat-block-frames"], "wire": False},
    141: {"beads": ["bsv-plan-cat-airgap"], "wire": False},
    225: {"beads": ["bsv-plan-cat-airgap"], "wire": False},
    31: {"beads": ["bsv-plan-cat-legacy-auth"], "wire": False},
    33: {"beads": ["bsv-plan-cat-relay"], "wire": False},
    34: {"beads": ["bsv-plan-cat-relay"], "wire": False},
    231: {"beads": ["bsv-plan-cat-relay"], "wire": False},
    232: {"beads": ["bsv-plan-cat-relay"], "wire": False},
    246: {"beads": ["bsv-plan-cat-relay"], "wire": False},
    68: {"beads": ["bsv-plan-cat-identity-discovery"], "wire": False},
    169: {"beads": ["bsv-plan-cat-identity-discovery"], "wire": False},
    202: {"beads": ["bsv-plan-cat-identity-discovery"], "wire": False},
    247: {"beads": ["bsv-plan-cat-identity-discovery"], "wire": False},
    248: {"beads": ["bsv-plan-cat-identity-discovery"], "wire": False},
    174: {"beads": ["bsv-plan-cat-names"], "wire": False},
    175: {"beads": ["bsv-plan-cat-offline-swaps"], "wire": False},
    256: {"beads": ["bsv-plan-cat-offline-swaps"], "wire": False},
    # Remaining 55 closed planned BRCs (reconciled in bsv-x9d4)
    8: {"beads": ["bsv-plan-cat-tx-envelopes", "bsv-plan-protocol-p2p-wire"], "wire": False},
    13: {"beads": ["bsv-plan-cat-tx-envelopes", "bsv-plan-protocol-p2p-wire"], "wire": False},
    21: {"beads": ["bsv-plan-covenants"], "wire": False},
    22: {"beads": ["bsv-plan-cat-overlay-core", "bsv-plan-proto-overlays-real"], "wire": False},
    24: {"beads": ["bsv-plan-cat-overlay-core", "bsv-plan-proto-overlays-real"], "wire": False},
    32: {"beads": ["bsv-plan-cat-hd", "bsv-plan-hd-keys"], "wire": True},
    45: {"beads": ["bsv-plan-cat-ordinal-provenance"], "wire": False},
    60: {"beads": ["bsv-plan-cat-state-machines", "bsv-plan-proto-state-docs-compute-real"], "wire": False},
    63: {"beads": ["bsv-plan-cat-certificates", "bsv-plan-certificates-real"], "wire": False},
    64: {"beads": ["bsv-plan-cat-overlay-core", "bsv-plan-proto-overlays-real"], "wire": False},
    66: {"beads": ["bsv-plan-cat-baskets", "bsv-plan-protocol-custody-policy"], "wire": False},
    75: {"beads": ["bsv-plan-cat-hd", "bsv-plan-hd-keys"], "wire": False},
    76: {"beads": ["bsv-plan-cat-graph-sync", "bsv-plan-proto-overlays-real"], "wire": False},
    79: {"beads": ["bsv-plan-cat-token-markets", "bsv-plan-proto-identity-markets-real"], "wire": False},
    83: {"beads": ["bsv-plan-cat-graph-sync", "bsv-plan-proto-overlays-real"], "wire": False},
    85: {"beads": ["bsv-plan-cat-messages", "bsv-plan-messages-real"], "wire": False},
    88: {"beads": ["bsv-plan-cat-overlay-sync", "bsv-plan-proto-overlays-real"], "wire": True},
    93: {"beads": ["bsv-plan-cat-linkage", "bsv-plan-keylink-proofs"], "wire": False},
    102: {"beads": ["bsv-plan-cat-app-provenance", "bsv-plan-protocol-content-evidence"], "wire": False},
    107: {"beads": ["bsv-plan-cat-identity-tokens", "bsv-plan-proto-identity-markets-real"], "wire": False},
    108: {"beads": ["bsv-plan-cat-identity-tokens", "bsv-plan-proto-identity-markets-real"], "wire": False},
    113: {"beads": ["bsv-plan-cat-proof-tokens", "bsv-plan-proto-identity-markets-real"], "wire": False},
    115: {"beads": ["bsv-plan-cat-proof-tokens", "bsv-plan-proto-identity-markets-real"], "wire": False},
    117: {"beads": ["bsv-plan-cat-proof-tokens", "bsv-plan-proto-identity-markets-real"], "wire": False},
    122: {"beads": ["bsv-plan-cat-app-compute", "bsv-plan-proto-state-docs-compute-real"], "wire": False},
    136: {"beads": ["bsv-plan-cat-overlay-sync", "bsv-plan-proto-overlays-real"], "wire": False},
    138: {"beads": ["bsv-plan-cat-auth", "bsv-plan-auth-real"], "wire": False},
    145: {"beads": ["bsv-plan-cat-app-provenance", "bsv-plan-protocol-content-evidence"], "wire": False},
    168: {"beads": ["bsv-plan-cat-app-compute", "bsv-plan-proto-state-docs-compute-real"], "wire": False},
    170: {"beads": ["bsv-plan-cat-licensed-content", "bsv-plan-protocol-content-evidence"], "wire": False},
    171: {"beads": ["bsv-plan-cat-state-machines", "bsv-plan-proto-state-docs-compute-real"], "wire": False},
    172: {"beads": ["bsv-plan-cat-state-machines", "bsv-plan-proto-state-docs-compute-real"], "wire": False},
    173: {"beads": ["bsv-plan-cat-basic", "bsv-plan-protocol-p2p-wire"], "wire": True},
    182: {"beads": ["bsv-plan-cat-auth", "bsv-plan-auth-real"], "wire": False},
    189: {"beads": ["bsv-plan-cat-identity-app", "bsv-plan-proto-identity-markets-real"], "wire": False},
    190: {"beads": ["bsv-plan-cat-licensed-content", "bsv-plan-protocol-content-evidence"], "wire": False},
    197: {"beads": ["bsv-plan-cat-token-markets", "bsv-plan-proto-identity-markets-real"], "wire": False},
    198: {"beads": ["bsv-plan-cat-licensed-content", "bsv-plan-protocol-content-evidence"], "wire": False},
    200: {"beads": ["bsv-plan-cat-certificates", "bsv-plan-certificates-real"], "wire": False},
    201: {"beads": ["bsv-plan-cat-certificates", "bsv-plan-certificates-real"], "wire": False},
    203: {"beads": ["bsv-plan-cat-certificates", "bsv-plan-certificates-real"], "wire": False},
    210: {"beads": ["bsv-plan-cat-onboarding", "bsv-plan-protocol-content-evidence"], "wire": False},
    215: {"beads": ["bsv-plan-covenants"], "wire": False},
    216: {"beads": ["bsv-plan-cat-timed-reveal", "bsv-plan-protocol-content-evidence"], "wire": True},
    218: {"beads": ["bsv-plan-cat-commands", "bsv-plan-protocol-p2p-wire"], "wire": False},
    219: {"beads": ["bsv-plan-cat-prompt-errors", "bsv-plan-protocol-custody-policy"], "wire": False},
    220: {"beads": ["bsv-plan-cat-documents", "bsv-plan-proto-state-docs-compute-real"], "wire": False},
    222: {"beads": ["bsv-plan-cat-documents", "bsv-plan-proto-state-docs-compute-real"], "wire": False},
    224: {"beads": ["bsv-plan-cat-media", "bsv-plan-protocol-p2p-wire"], "wire": False},
    226: {"beads": ["bsv-plan-cat-token-markets", "bsv-plan-proto-identity-markets-real"], "wire": False},
    227: {"beads": ["bsv-plan-cat-onboarding", "bsv-plan-protocol-content-evidence"], "wire": False},
    254: {"beads": ["bsv-plan-cat-token-markets", "bsv-plan-proto-identity-markets-real"], "wire": False},
    300: {"beads": ["bsv-plan-cat-onboarding", "bsv-plan-protocol-content-evidence"], "wire": False},
    326: {"beads": ["bsv-plan-cat-prompt-errors", "bsv-plan-protocol-custody-policy"], "wire": False},
    369: {"beads": ["bsv-plan-cat-messages", "bsv-plan-messages-real"], "wire": False},
}

# Categories whose normative clauses are inherently network/storage/UI/clock/
# entropy/wallet-service boundaries; flagged adapter, never pure conformance.
ADAPTER_CATEGORIES = {
    "peer-to-peer", "overlays", "payments", "apps", "tokens", "wallet",
    "state-machines",
}

EXPECTED_STANDARDS = 250


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_law_inventory():
    src = LAWS.read_text(encoding="utf-8")
    blocks = re.findall(r"(?m)^(law [a-z0-9_]+):\n((?:  .*\n)+)", src)
    names = [m[0][4:] for m in blocks]
    parametrized = [m[0][4:] for m in blocks if re.search(r"(?m)^  for ", m[1])]
    fail_body = [m[0][4:] for m in blocks if re.search(r"Fail\{", m[1])]
    proof_names = re.findall(r"(?m)^def Laws\.([a-z0-9_]+)\(", PROOF.read_text(encoding="utf-8"))
    return {
        "law_count": len(names),
        "parameterized": parametrized,
        "fail_body": fail_body,
        "proof_count": len(proof_names),
        "law_names": set(names),
        "proof_names": set(proof_names),
    }


def load_bd_states(bd_json):
    if bd_json:
        raw = Path(bd_json).read_text(encoding="utf-8-sig")
    else:
        raw = None
        for candidate in (["bd"], ["bd.exe"]):
            proc = subprocess.run(candidate + ["list", "--all", "--json", "--limit", "0"],
                                  capture_output=True, encoding="utf-8", errors="replace")
            if proc.returncode == 0 and (proc.stdout or "").strip():
                raw = proc.stdout
                break
            print("bd candidate %r returned rc=%d (%s bytes stdout)" % (
                candidate[0], proc.returncode, len((proc.stdout or "").encode("utf-8", "ignore"))), file=sys.stderr)
        if raw is None:
            print("FATAL: `bd` (or `bd.exe`) not available; run with --bd-json for an injected snapshot.", file=sys.stderr)
            sys.exit(1)
    items = json.loads(raw)
    if not isinstance(items, list):
        print("FATAL: `bd list --json` did not yield a JSON list of issues.", file=sys.stderr)
        sys.exit(1)
    if len(items) == 0:
        print("FATAL: `bd list --json --limit 0` returned zero items; refusing to report every bead as 'unknown'.", file=sys.stderr)
        sys.exit(1)
    return {item["id"]: item.get("status", "unknown") for item in items if isinstance(item, dict) and "id" in item}


def assign_law(name: str):
    best = None
    for prefix, bead in LAW_PREFIX.items():
        if name.startswith(prefix) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, bead)
    return best[1] if best else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bd-json", default=None, help="canned `bd list --json --limit 0` dump")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()

    coverage = json.loads(COVERAGE.read_text(encoding="utf-8"))
    standards = coverage["standards"]
    backlog = json.loads(BACKLOG.read_text(encoding="utf-8"))
    tasks = backlog["tasks"]
    seeds = {t["id"]: t for t in tasks}
    bd = load_bd_states(args.bd_json)
    inv = load_law_inventory()

    # law assignment from the live inventory
    law_to_bead = {}
    unassigned = []
    for name in inv["law_names"]:
        bead = assign_law(name)
        if bead:
            law_to_bead[name] = bead
        else:
            unassigned.append(name)

    # laws assigned to a bead -> validation/quantified evidence, mechanical
    bead_laws = {}
    for name, bead in law_to_bead.items():
        bead_laws.setdefault(bead, []).append(name)

    problems = []
    # explicit evidence bindings (planning/capability-evidence.json)
    cap_evidence_caps = None
    if CAP_EVIDENCE.exists():
        cap_doc = json.loads(CAP_EVIDENCE.read_text(encoding="utf-8"))
        cap_evidence_caps = cap_doc.get("capabilities", {})
        completeness = cce.completeness_problems(cap_doc, ROOT)
        for cp in completeness:
            problems.append("capability-evidence completeness: " + cp)
    else:
        problems.append(f"capability evidence file missing: {CAP_EVIDENCE.relative_to(ROOT)}")

    # shared load of LAWS.bend blocks (promotion parameter check + cce re-resolution)
    _laws_src = LAWS.read_text(encoding="utf-8")
    _laww = list(cce._LAW_RE.finditer(_laws_src))
    law_blocks = {}
    for _i, _m in enumerate(_laww):
        _end = _laww[_i + 1].start() if _i + 1 < len(_laww) else len(_laws_src)
        law_blocks[_m.group(1)] = _laws_src[_m.start():_end].rstrip("\n") + "\n"

    delivery_rows = []
    for brc, entry in sorted(DELIVERED.items()):
        for bead in entry["beads"]:
            state = bd.get(bead, "unknown")
            delivery_rows.append({"brc": brc, "bead": bead, "state": state})
            if state != "closed":
                problems.append(f"DELIVERED claims bsv BRC {brc} via {bead} but bd state is {state}")

    capabilities = []
    fully_conformant_count = 0
    for spec in standards:
        number = spec["number"]
        disposition = spec["disposition"]
        owner = spec.get("bead")
        owner_state = bd.get(owner, "unknown") if owner else None
        category = spec.get("category", "unknown")

        # delivered slice evidence: EXPLICIT bindings, not name inference
        delivered = DELIVERED.get(number, {"beads": [], "wire": False})
        delivered_closed = [b for b in delivered["beads"] if bd.get(b) == "closed"]
        cap_bindings = cap_evidence_caps.get(str(number)) if cap_evidence_caps else None
        cited_refs = []
        if cap_bindings:
            for _clause in cap_bindings.get("clauses", []):
                cited_refs.extend(_clause.get("evidence", []))
        resolved = [(r, cce.resolve_ref(r, ROOT)) for r in cited_refs]
        valid_refs = [r for r, (ok, _msg) in resolved if ok]
        stale_refs = [r.get("id") for r, (ok, _msg) in resolved if not ok]

        contract = bool(delivered_closed)
        wire = bool(contract and delivered["wire"] and any(r.get("scope") == "wire" for r in valid_refs))
        validated = bool(contract and any(r.get("scope") == "validation" for r in valid_refs))
        quantified = False
        if contract:
            for r in valid_refs:
                if r.get("type") == "law":
                    block = law_blocks.get(r.get("id"), "")
                    if re.search(r"(?m)^  for ", block):
                        quantified = True
                        break
        kernel_checked = False
        for r in cited_refs:
            if r.get("type") == "kernel":
                problems.append(f"BRC-{number}: kernel binding present; kernel evidence is not permitted at BRC level")

        if delivered_closed and cap_bindings is None:
            problems.append(
                f"DELIVERED BRC {number} ({', '.join(delivered_closed)}) carries no bindings in planning/capability-evidence.json")

        assumptions = []
        if cap_bindings:
            for _clause in cap_bindings.get("clauses", []):
                assumptions.extend(_clause.get("assumptions", []))
        valid_fixtures = [r.get("id") for r in valid_refs if r.get("type") == "fixture"]
        valid_laws = sorted({r.get("id") for r in valid_refs if r.get("type") == "law"})

        gaps = []
        if disposition == "deferred":
            gaps.append({
                "clause": "wholesale ledger deferral",
                "classification": "deferred",
                "note": "Pinned local ledger defers this entry (opinions / withdrawn / BRC-20 absence of an executable protocol). No implementation evidence exists or is claimed.",
            })
        else:
            if contract:
                gaps.append({
                    "clause": "complete normative conformance of this BRC",
                    "classification": "dependency",
                    "note": ("Bounded slice delivered only (beads: %s); remaining MUST clauses are not all evidenced. "
                             "Full conformance depends on undelivered beads (catalog owner %s is %s)."
                             % (", ".join(delivered_closed), owner, owner_state)),
                })
            else:
                gaps.append({
                    "clause": "bounded implementation slice",
                    "classification": "gap",
                    "note": ("No delivery evidence for this BRC. Catalog owner %s state: %s. "
                             "Per the ledger, full conformance is not claimed for any BRC without a delivered, reviewed slice."
                             % (owner, owner_state)),
                })
            if category in ADAPTER_CATEGORIES:
                gaps.append({
                    "clause": "network / storage / UI / clock / entropy / wallet-service clauses",
                    "classification": "adapter",
                    "note": "Out of pure-Bend scope by design; external services remain explicit adapters (see external_behavior in brc-coverage.json).",
                })

        if stale_refs:
            gaps.append({
                "clause": "bound evidence fingerprints",
                "classification": "stale",
                "note": "Stale or missing evidence fingerprints for: %s. The bound capability degrades to unknown/false evidence flags; not delivered conformance. See evidence_bindings.stale_refs." % ", ".join(sorted(stale_refs)),
            })

        fully = bool(contract and wire and validated and quantified and kernel_checked and not gaps)
        if fully:
            fully_conformant_count += 1
        elif not gaps:
            problems.append(f"BRC-{number}: capability not fully conformant but has no gap classification")

        release_profiles = []
        for profile in (cap_evidence_caps or {}).get(str(number), {}).get("release_profiles", []):
            problem = cce.resolve_profile(str(number), profile, ROOT)
            if problem:
                problems.append(f"BRC-{number} release profile: {problem}")
            else:
                release_profiles.append({**profile, "kernel_checked": True, "esm_qualified": True})
        capabilities.append({
            "brc": number,
            "title": spec.get("title"),
            "category": category,
            "path": spec.get("path"),
            "file_sha256": spec.get("sha256"),
            "disposition": disposition,
            "upstream_status": spec.get("upstream_status"),
            "owner_bead": owner,
            "owner_state": owner_state,
            "delivered_by": delivered_closed,
            "evidence_bindings": {
                "fixtures_cited": valid_fixtures,
                "law_refs_cited": valid_laws,
                "kernel_refs": sum(1 for r in cited_refs if r.get("type") == "kernel"),
                "stale_refs": sorted(stale_refs),
                "assumptions": assumptions,
            },
            "evidence": {
                "contract": contract,
                "wire_compatible": wire,
                "validated": validated,
                "quantified": quantified,
                "kernel_checked": kernel_checked,
            },
            **({"release_profiles": release_profiles} if release_profiles else {}),
            "gaps": gaps,
            "fully_conformant": fully,
            "external_behavior": spec.get("external_behavior"),
        })

    # ---- summary and assertions -------------------------------------------
    from collections import Counter
    disp = Counter(c["disposition"] for c in capabilities)
    flags = {k: sum(1 for c in capabilities if c["evidence"][k]) for k in
             ["contract", "wire_compatible", "validated", "quantified", "kernel_checked"]}
    gap_classes = Counter(g["classification"] for c in capabilities for g in c["gaps"])
    no_evidence = [c["brc"] for c in capabilities
                   if c["disposition"] != "deferred" and not c["delivered_by"]]

    if len(capabilities) != EXPECTED_STANDARDS:
        problems.append(f"expected {EXPECTED_STANDARDS} capabilities, got {len(capabilities)}")
    if fully_conformant_count != 0:
        problems.append(f"fully_conformant must be false everywhere in this tree; got {fully_conformant_count}")
    for c in capabilities:
        if not c["gaps"]:
            problems.append(f"BRC-{c['brc']}: missing gap classification")

    law_evidence_stale = None
    if LAW_EVIDENCE.exists():
        stale = json.loads(LAW_EVIDENCE.read_text(encoding="utf-8"))
        law_evidence_stale = {
            "path": str(LAW_EVIDENCE.relative_to(ROOT)),
            "sha256": sha256_of(LAW_EVIDENCE),
            "recorded_law_count": stale.get("summary", {}).get("total_laws"),
            "note": "Superseded by the live inventory below at generation time; kept for provenance of batch-E baselines.",
        }

    evidence_stats = {"references": 0, "kernel_refs": 0}
    evidence_problems = []
    if CAP_EVIDENCE.exists():
        _p, evidence_stats = cce.verify_capability_evidence(json.loads(CAP_EVIDENCE.read_text(encoding="utf-8")), ROOT)
        evidence_problems = _p
    bd_snapshot_sha = None
    if args.bd_json:
        bd_snapshot_sha = hashlib.sha256(Path(args.bd_json).read_bytes()).hexdigest()

    report = {
        "schema_version": 1,
        "generator": "scripts/capabilities.py",
        "created": str(date.today()),
        "inputs": {
            "planning/brc-coverage.json": sha256_of(COVERAGE),
            "planning/backlog.json": sha256_of(BACKLOG),
            "LAWS.bend": sha256_of(LAWS),
            "PROOF.bend": sha256_of(PROOF),
            **({"bd_snapshot": bd_snapshot_sha} if bd_snapshot_sha else {}),
        },
        "law_inventory_live": {
            "laws": inv["law_count"],
            "parameterized_laws": len(inv["parameterized"]),
            "fail_body_laws": len(inv["fail_body"]),
            "proofs": inv["proof_count"],
            "laws_assigned_to_known_beads": len(law_to_bead),
            "unassigned_infrastructure_laws": len(unassigned),
            "law_evidence_json_recorded": law_evidence_stale,
        },
        "capability_evidence": {
            "file": str(CAP_EVIDENCE.relative_to(ROOT)),
            "sha256": sha256_of(CAP_EVIDENCE) if CAP_EVIDENCE.exists() else None,
            "bound_delivered_capabilities": len(cap_evidence_caps) if cap_evidence_caps else 0,
            "capabilities_with_stale_refs": sum(1 for c in capabilities if c.get("evidence_bindings", {}).get("stale_refs")),
            "references": evidence_stats["references"] if CAP_EVIDENCE.exists() else 0,
            "kernel_refs_at_brc_level": evidence_stats["kernel_refs"] if CAP_EVIDENCE.exists() else 0,
            "problems_at_generation_time": evidence_problems,
        },
        "summary": {
            "capabilities": len(capabilities),
            "by_disposition": dict(disp),
            "delivered_capabilities": sum(1 for c in capabilities if c["delivered_by"]),
            "evidence_flag_true_counts": flags,
            "gap_classifications": dict(gap_classes),
            "fully_conformant": fully_conformant_count,
            "assertion_problems": problems,
        },
        "assumptions": [
            "Beads status was read live (bd list --json --limit 0) or injected via --bd-json for reproducible regeneration.",
            "Delivered-slice claims come only from the explicit DELIVERED table in this script, cross-checked against live Beads status at generation time.",
            "A delivered slice is a bounded implementation/codec/validation unit. It is NEVER whole-BRC conformance.",
            "The aggregate kernel_checked flag remains false. A release profile can carry a scoped verdict for its named theorem and separate fixture evidence for its named export backend.",
            "Network/storage/UI/clock/entropy/wallet-service clauses (peer-to-peer, overlays, payments, apps, tokens, wallet, state-machines) are flagged as explicit adapter gaps; they are outside pure-Bend scope by design.",
            "The 19 deferred entries (16 opinions, withdrawn BRC-92 and BRC-156, and BRC-20's absence of an executable protocol) are reported with deferred classification and zero delivery claims.",
            "The evidence bindings (planning/capability-evidence.json) cite fixture ids, law names and sha256 fingerprints of law statement blocks and fixture files. Staleness invalidates exactly that ref and degrades the bound capability; it is recorded per capability in evidence_bindings and at gate time by scripts/check_capability_evidence.py (fail-closed). Law NAME-PREFIX matching, parameter counts and Fail-text scanning are NOT used for capability flags.",
        ],
        "delivery_audit": delivery_rows,
        "capabilities": capabilities,
    }

    if problems:
        print("CAPABILITY REPORT ASSERTIONS FAILED:", file=sys.stderr)
        for p in problems:
            print(" -", p, file=sys.stderr)
        return 1

    out = Path(args.out)
    out.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"capability report written to {out}")
    print(f"  capabilities        : {len(capabilities)}")
    print(f"  dispositions        : {dict(disp)}")
    print(f"  delivered slices    : {sum(1 for c in capabilities if c['delivered_by'])}")
    print(f"  flag true counts    : {flags}")
    print(f"  gap classifications : {dict(gap_classes)}")
    print(f"  kernel_checked      : {flags['kernel_checked']} (advisory gate, by design)")
    print(f"  fully_conformant    : 0 (none claimed; accepted)")
    print(f"  live inventory      : {inv['law_count']} laws / {len(inv['parameterized'])} parameterized / {inv['proof_count']} proofs")
    print(f"  laws assigned       : {len(law_to_bead)} (unassigned infrastructure: {len(unassigned)})")
    print(f"  evidence refs       : {evidence_stats['references']} (problems at generation: {len(evidence_problems)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

import Base

# ==============================================================================
# Canonical Bitcoin Test Vectors for Conformance Verification
# Cross-referenced from ReferenceRepos/ts-stack and Bitcoin Core
# ==============================================================================

# Genesis Block Merkle Root (32 bytes hex)
def genesis_merkle_root() -> String:
  "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"

# SHA256 of empty byte array
def sha256_empty() -> String:
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# Secp256k1 Generator Point G (uncompressed X coordinate)
def secp256k1_gx() -> String:
  "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

# Secp256k1 Generator Point G (uncompressed Y coordinate)
def secp256k1_gy() -> String:
  "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

# RIPEMD-160 of 1000 x-bytes (16 blocks) — reference digest string (not an
# executed test on its own; see AGENTS.md §6). The multi-block RIPEMD-160
# samples (x119, x200, x1000) moved from LAWS.bend to compiled native fixtures
# `ripemd160-x119`, `ripemd160-x200`, and `ripemd160-x1000` in
# `conformance/fixtures/crypto/fixtures.jsonl` (`bsv-plan-law-apply-core-legacy-merkle`),
# pinned against an independent ISO/IEC 10118-3 RIPEMD-160 oracle.
def ripemd160_x1000() -> String:
  "fba504122958c07e25fd60429663a7d839a98b01"

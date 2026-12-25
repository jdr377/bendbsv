#ifndef BENDBSV_H
#define BENDBSV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BENDBSV_ABI_VERSION 1u
#define BENDBSV_MAX_RAW_BYTES 65536u
#define BENDBSV_MAX_RECEIPT_BYTES 131072u
#define BENDBSV_MAX_DATA_BYTES 64512u
#define BENDBSV_MAX_REPLY_BYTES 65024u
#define BENDBSV_MAX_HEADERS 256u
#define BENDBSV_MAX_MAINNET_STATE_BYTES 5957u
#define BENDBSV_MAX_SEQUENCES 1024u
#define BENDBSV_MAX_SCRIPT_WORK 4096u
#define BENDBSV_MAX_BUILD_SOURCES 64u
#define BENDBSV_MAX_BUILD_RECIPIENTS 64u

typedef int32_t bendbsv_status;
enum {
    BENDBSV_OK = 0,
    BENDBSV_BAD_ARGUMENT = 1,
    BENDBSV_BAD_BYTE = 2,
    BENDBSV_TRUNCATED = 3,
    BENDBSV_TRAILING = 4,
    BENDBSV_NON_MINIMAL = 5,
    BENDBSV_TOO_LONG = 6,
    BENDBSV_UNSUPPORTED = 7,
    BENDBSV_NO_OUTPUT = 8,
    BENDBSV_INVALID_RECEIPT = 9,
    BENDBSV_UNTRUSTED_ANCHOR = 10,
    BENDBSV_MISSING_FINALITY_CONTEXT = 11,
    BENDBSV_MISSING_SPEND_EVIDENCE = 12,
    BENDBSV_SUBJECT_FEE_NOT_POSITIVE = 13,
    BENDBSV_PAYMENT_TERMS_MISMATCH = 14,
    BENDBSV_SCRIPT_INVALID = 15,
    BENDBSV_MISSING_DEPENDENCY = 16,
    BENDBSV_RESOURCE_LIMIT = 17,
    BENDBSV_FEE_BELOW_POLICY = 18,
    BENDBSV_WORKER_START_FAILED = 19,
    BENDBSV_WORKER_FAILED = 20,
    BENDBSV_WORKER_PROTOCOL = 21,
    BENDBSV_WORKER_DEADLINE = 22,
    BENDBSV_RUNTIME_FAILED = 23,
    BENDBSV_CRYPTO_INVALID = 24,
    BENDBSV_AUTH_FAILED = 25,
    BENDBSV_LOW_S_REQUIRED = 26,
    BENDBSV_BUFFER_TOO_SMALL = 27,
    BENDBSV_INSUFFICIENT_FUNDS = 28,
    BENDBSV_INVALID_FORMAT = 29,
    BENDBSV_DUPLICATE_REFERENCE = 30,
    BENDBSV_UNKNOWN_REFERENCE = 31,
    BENDBSV_RELEASED_REFERENCE = 32,
    BENDBSV_OUTPOINT_RESERVED = 33,
    BENDBSV_OUTPOINT_NOT_SPENDABLE = 34,
    BENDBSV_INVALID_TRANSITION = 35,
    BENDBSV_BRC29_MISMATCH = 36,
    BENDBSV_PERMISSION_DENIED = 37,
    BENDBSV_WRONG_RECIPIENT = 38,
    BENDBSV_INVALID_DIFFICULTY = 39,
    BENDBSV_PAYMENT_SCRIPT_MISMATCH = 40,
    BENDBSV_PAYMENT_AMOUNT_SHORT = 41,
    /* listActions with includeLabels: a selected action has no supplied reference. */
    BENDBSV_MISSING_REFERENCE = 42,
    /* BRC-16 Base58Check address conversion (W6-D). */
    BENDBSV_ADDRESS_BAD_CHECKSUM = 43,
    BENDBSV_ADDRESS_WRONG_VERSION = 44,
    BENDBSV_ADDRESS_NETWORK_MISMATCH = 45,
    /* BRC-12 transaction frame (OP 30, Wave 7 P05). */
    BENDBSV_FRAME_BAD_MAGIC = 46,
    BENDBSV_FRAME_BAD_VERSION = 47,
    BENDBSV_FRAME_BAD_RESERVED = 48,
    BENDBSV_FRAME_TXID_MISMATCH = 49,
    BENDBSV_FRAME_TRUNCATED_HEADER = 50,
    BENDBSV_FRAME_TRUNCATED_PAYLOAD = 51
};

enum { BENDBSV_BEEF = 0, BENDBSV_ATOMIC_BEEF = 1 };
enum {
    BENDBSV_FORK_ID = 1, BENDBSV_CHRONICLE = 2, BENDBSV_NULLFAIL = 4,
    BENDBSV_LOW_S = 8, BENDBSV_NULL_DUMMY = 16, BENDBSV_IGNORE_CHRONICLE = 32
};
enum {
    BENDBSV_HASH_SHA256 = 0,
    BENDBSV_HASH_HASH256 = 1,
    BENDBSV_HASH_HASH160 = 2,
    BENDBSV_HASH_RIPEMD160 = 3
};
enum {
    BENDBSV_SIGHASH_ALL = 0x01u,
    BENDBSV_SIGHASH_NONE = 0x02u,
    BENDBSV_SIGHASH_SINGLE = 0x03u,
    BENDBSV_SIGHASH_CHRONICLE = 0x20u,
    BENDBSV_SIGHASH_FORKID = 0x40u,
    BENDBSV_SIGHASH_ANYONECANPAY = 0x80u
};

typedef struct {
    uint8_t txid[32];  /* Internal byte order. */
    uint8_t amount_le[8];  /* First output amount, checked subject fee, or total SPV fee. */
} bendbsv_result;

typedef struct {
    uint8_t mode;
    uint8_t script_flags;
    uint8_t has_anchor;
    uint8_t has_finality;
    uint8_t exact_sequences;
    uint32_t script_work;
    uint32_t locktime;
    uint64_t base_height;
    uint64_t anchor_height;
    uint8_t anchor_id[32];
    uint64_t minimum_fee;
    uint64_t finality_height;
    uint64_t finality_mtp;
    const uint8_t (*headers)[80];
    size_t header_count;
    const uint32_t *sequences;
    size_t sequence_count;
} bendbsv_receipt_options;

typedef struct {
    uint8_t mode;
    uint8_t script_flags;
    uint8_t has_anchor;
    uint8_t has_finality;
    uint32_t script_work;
    uint64_t base_height;
    uint64_t anchor_height;
    uint8_t anchor_id[32];
    uint64_t minimum_fee;
    uint64_t finality_height;
    uint64_t finality_mtp;
    const uint8_t (*headers)[80];
    size_t header_count;
} bendbsv_spv_options;

/* Evidence from one caller-authenticated canonical chain snapshot.
 * IDs use internal byte order. Supply strictly increasing, distinct heights. */
typedef struct {
    uint64_t height;
    uint8_t id[32];
    uint8_t header[80];
} bendbsv_canonical_header;

typedef struct {
    uint8_t mode;
    uint8_t script_flags;
    uint8_t has_finality;
    uint32_t script_work;
    uint64_t minimum_fee;
    uint64_t finality_height;
    uint64_t finality_mtp;
    const bendbsv_canonical_header *headers;
    size_t header_count;
} bendbsv_sparse_spv_options;

typedef struct {
    uint8_t txid[32];  /* Wire-order prevout txid. */
    uint32_t vout;
    uint64_t satoshis;
    uint32_t unlocking_size;
    uint32_t sequence;
    const uint8_t *locking_script;
    size_t locking_script_len;
    const uint8_t *group_key;
    size_t group_key_len;
} bendbsv_funding_input;

typedef struct {
    uint64_t satoshis;
    const uint8_t *locking_script;
    size_t locking_script_len;
} bendbsv_recipient;

typedef struct {
    uint32_t version;
    uint32_t locktime;
    uint32_t sat_per_kb;
    uint64_t dust_floor;
    uint8_t max_attempts;
    uint8_t has_change;
    const uint8_t *change_script;
    size_t change_script_len;
    const uint8_t *secret;
    size_t secret_len;
    const bendbsv_funding_input *sources;
    size_t source_count;
    const bendbsv_recipient *recipients;
    size_t recipient_count;
} bendbsv_build_tx_request;

enum {
    BENDBSV_DISTRIBUTE_SWEEP = 1,
    BENDBSV_DISTRIBUTE_SPLIT = 2,
    BENDBSV_DISTRIBUTE_CONSOLIDATE = 3
};

typedef struct {
    uint64_t fee;
    uint64_t change;
    uint64_t input_total;
    uint64_t output_total;
    uint32_t signed_size;
} bendbsv_build_tx_result;

/* --- Pure PoW Header-Chain & Competing-Fork Reorg Types (BRC-9) --- */
enum {
    BENDBSV_FORK_KEEP_CURRENT = 0,
    BENDBSV_FORK_REORG = 1
};

typedef struct {
    uint64_t height;
    uint8_t header_id[32];        /* Internal byte order. */
    uint8_t cumulative_work[32];  /* 256-bit unsigned big-endian chainwork. */
} bendbsv_chain_tip;

typedef struct {
    bendbsv_chain_tip tip;
    uint64_t added_count;
    uint8_t batch_work[32];       /* 256-bit unsigned big-endian work added by this batch. */
} bendbsv_header_batch_result;

typedef struct {
    uint8_t decision;                /* BENDBSV_FORK_KEEP_CURRENT or BENDBSV_FORK_REORG. */
    uint64_t common_ancestor_height; /* Set on BENDBSV_FORK_REORG; 0 otherwise. */
    uint64_t detached_count;         /* Set on BENDBSV_FORK_REORG; 0 otherwise. */
    bendbsv_chain_tip current_tip;   /* Set on BENDBSV_FORK_KEEP_CURRENT; zeroed otherwise. */
    bendbsv_chain_tip candidate_tip; /* Set on BENDBSV_FORK_KEEP_CURRENT; zeroed otherwise. */
    bendbsv_chain_tip new_tip;       /* Set on BENDBSV_FORK_REORG; zeroed otherwise. */
} bendbsv_fork_decision;

/*
 * worker must be the trusted absolute path of the installed bendbsv-worker.
 * All inputs are borrowed and must remain readable and stable for the call.
 * A pointer to a zero-length byte or array input may be null. Outputs must
 * be non-null and must not overlap any input. Outputs are written only on
 * BENDBSV_OK (except *out_len on BENDBSV_BUFFER_TOO_SMALL where provided).
 * Calls may run on separate threads. The caller must leave the adapter's
 * child processes available for waitpid. Each call has a 5 second monotonic
 * deadline.
 */

/* --- BRC-12 & BRC-67 (ABI v1 baseline) --- */
bendbsv_status bendbsv_inspect_raw_tx(const char *worker, const uint8_t *raw,
                                      size_t raw_len, bendbsv_result *result);
bendbsv_status bendbsv_verify_receipt(const char *worker, const uint8_t *receipt,
                                      size_t receipt_len,
                                      const bendbsv_receipt_options *options,
                                      bendbsv_result *result);
bendbsv_status bendbsv_verify_payment(const char *worker, const uint8_t *receipt,
                                      size_t receipt_len,
                                      const bendbsv_receipt_options *options,
                                      const bendbsv_recipient *expected_outputs,
                                      size_t expected_count,
                                      bendbsv_result *result);

/* --- BRC-36 Portable Outpoint Metadata & Verified Output Binding --- */
enum {
    BENDBSV_BRC36_BINARY = 0,
    BENDBSV_BRC36_JSON = 1
};

typedef struct {
    uint8_t txid[32];             /* Internal byte order. */
    uint32_t vout;
    uint64_t satoshis;
    uint8_t has_locking_script;   /* 0 = absent (-1 / omitted), 1 = present (may be empty). */
    const uint8_t *locking_script;
    size_t locking_script_len;
    const uint8_t *tx;            /* Mandatory non-empty Atomic BEEF bytes. */
    size_t tx_len;
} bendbsv_brc36_record;

typedef struct {
    uint8_t txid[32];             /* Internal byte order. */
    uint32_t vout;
    uint64_t satoshis;
    uint8_t has_locking_script;   /* 0 = absent, 1 = present (may be empty). */
    size_t locking_script_len;
    size_t tx_len;
} bendbsv_brc36_decoded;

typedef struct {
    uint8_t txid[32];             /* Internal byte order. */
    uint32_t vout;
    uint64_t satoshis;
    size_t locking_script_len;
} bendbsv_verified_outpoint;

bendbsv_status bendbsv_brc36_encode(const char *worker, uint8_t format,
                                    const bendbsv_brc36_record *record,
                                    uint8_t *out, size_t out_cap,
                                    size_t *out_len);
bendbsv_status bendbsv_brc36_decode(const char *worker, uint8_t format,
                                    const uint8_t *payload, size_t payload_len,
                                    bendbsv_brc36_decoded *meta_out,
                                    uint8_t *script_out, size_t script_cap,
                                    uint8_t *tx_out, size_t tx_cap);
bendbsv_status bendbsv_brc36_verify(const char *worker, uint8_t format,
                                    const uint8_t *payload, size_t payload_len,
                                    const bendbsv_spv_options *options,
                                    bendbsv_verified_outpoint *outpoint_out,
                                    uint8_t *script_out, size_t script_cap);

/* --- BRC-10 / BRC-11 Target- and Height-Bound TSC Merkle Proof Verification --- */
typedef struct {
    uint8_t allow_legacy_targets; /* 0 = BRC-11 height-only; 1 = also allow hash/header/merkleRoot. */
    uint8_t check_pow;            /* 0 = header_id binding only; 1 = also check nBits PoW. */
    uint8_t has_claimed_height;   /* 1 = bind proof height/target to claimed_height. */
    uint8_t has_expected_txid;    /* 1 = require proof subject txid == expected_txid. */
    uint64_t claimed_height;
    uint8_t expected_txid[32];    /* Internal byte order. */
    const bendbsv_canonical_header *headers;
    size_t header_count;
} bendbsv_tsc_verify_options;

typedef struct {
    uint64_t height;
    uint8_t block_hash[32];       /* Internal byte order. */
    uint8_t txid[32];             /* Internal byte order. */
    uint8_t merkle_root[32];      /* Internal byte order. */
} bendbsv_tsc_verified;

bendbsv_status bendbsv_tsc_verify(const char *worker,
                                  const uint8_t *proof, size_t proof_len,
                                  const bendbsv_tsc_verify_options *options,
                                  bendbsv_tsc_verified *out);

/* --- BRC-9 / BRC-62 / BRC-96 general SPV package & header-chain verification --- */
enum {
    BENDBSV_SPV_FULL = 0,
    BENDBSV_SPV_KNOWN_ASSUMED = 1
};
enum {
    BENDBSV_KNOWN_RAW_TX = 0,
    BENDBSV_KNOWN_SOURCE_OUTPUTS = 1
};
typedef struct {
    uint8_t kind;            /* BENDBSV_KNOWN_RAW_TX (0) or BENDBSV_KNOWN_SOURCE_OUTPUTS (1). */
    const uint8_t *bytes;    /* Raw tx bytes (kind=0) or txid(32)||varint(n)||TxOut* (kind=1). */
    size_t len;
} bendbsv_known_parent;
typedef struct {
    uint8_t trust_tier;      /* BENDBSV_SPV_FULL (0) or BENDBSV_SPV_KNOWN_ASSUMED (1). */
    uint8_t txid[32];        /* Internal byte order. */
    uint8_t amount_le[8];    /* Total verified unmined SPV fee (LE). */
} bendbsv_known_spv_result;

bendbsv_status bendbsv_verify_spv(const char *worker, const uint8_t *pkg,
                                  size_t pkg_len,
                                  const bendbsv_spv_options *options,
                                  bendbsv_result *result);
bendbsv_status bendbsv_verify_spv_with_known(const char *worker, const uint8_t *pkg,
                                             size_t pkg_len,
                                             const bendbsv_spv_options *options,
                                             const bendbsv_known_parent *known_parents,
                                             size_t known_count,
                                             bendbsv_known_spv_result *result);
bendbsv_status bendbsv_verify_spv_at_heights(const char *worker, const uint8_t *pkg, size_t len,
    const bendbsv_sparse_spv_options *options, bendbsv_result *result);
bendbsv_status bendbsv_beef_required_heights(const char *worker, const uint8_t *pkg, size_t len,
    uint64_t *heights, size_t capacity, size_t *height_count);
bendbsv_status bendbsv_beef_merge(const char *worker, const uint8_t *left, size_t left_len,
    const uint8_t *right, size_t right_len, uint8_t *out, size_t capacity, size_t *out_len);
bendbsv_status bendbsv_atomic_beef_decode(const char *worker, const uint8_t *pkg, size_t len,
    uint8_t subject[32], uint8_t *beef, size_t capacity, size_t *beef_len);
bendbsv_status bendbsv_atomic_beef_encode(const char *worker, const uint8_t subject[32],
    const uint8_t *beef, size_t len, uint8_t *out, size_t capacity, size_t *out_len);
/* Opaque branch state produced by successful mainnet verification. Keep it in
 * authenticated local storage. Pass NULL for genesis or resume from the state
 * for the exact parent branch. State bytes from an untrusted peer are unsafe.
 * next may alias prior. Neither output is modified when verification fails. */
typedef struct {
    size_t len;
    uint8_t bytes[BENDBSV_MAX_MAINNET_STATE_BYTES];
} bendbsv_mainnet_state;

bendbsv_status bendbsv_header_chain_verify_mainnet_batch(const char *worker,
    const bendbsv_mainnet_state *prior, const uint8_t (*headers)[80],
    size_t count, bendbsv_chain_tip *tip, bendbsv_mainnet_state *next);

bendbsv_status bendbsv_header_chain_verify_batch(const char *worker,
                                                 const bendbsv_chain_tip *tip,
                                                 const uint8_t (*headers)[80],
                                                 size_t header_count,
                                                 bendbsv_header_batch_result *result);
bendbsv_status bendbsv_header_chain_compare_fork(const char *worker,
                                                 const bendbsv_chain_tip *ancestor,
                                                 const uint8_t (*current_headers)[80],
                                                 size_t current_count,
                                                 const uint8_t (*candidate_headers)[80],
                                                 size_t candidate_count,
                                                 bendbsv_fork_decision *result);

/* --- Hashing, secp256k1 keys, RFC 6979 ECDSA, BRC-42, HMAC & BRC-2 AES-GCM --- */
bendbsv_status bendbsv_hash(const char *worker, uint8_t alg,
                            const uint8_t *data, size_t data_len,
                            uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_public_key_from_private(const char *worker,
                                               const uint8_t priv[32],
                                               uint8_t pub_out[33]);
bendbsv_status bendbsv_ecdsa_sign(const char *worker,
                                  const uint8_t digest[32],
                                  const uint8_t priv[32], uint8_t low_s,
                                  uint8_t *der_out, size_t der_cap,
                                  size_t *der_len);
bendbsv_status bendbsv_ecdsa_verify(const char *worker,
                                    const uint8_t digest[32],
                                    const uint8_t *der_sig, size_t der_len,
                                    const uint8_t *pub_sec, size_t pub_len,
                                    uint8_t low_s);
/* Signer only. Invoice is exact UTF-8 including any NUL bytes. Authorize
 * before use. recipient_public returns SEC, sign_digest returns low-S DER.
 * derive_private returns secret bytes and must stay inside the signer. */
bendbsv_status bendbsv_brc42_recipient_public(const char *w, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, uint8_t out[33]);
bendbsv_status bendbsv_brc42_sign_digest(const char *w, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, const uint8_t digest[32], uint8_t *der_out, size_t der_cap, size_t *der_len);
bendbsv_status bendbsv_brc42_derive_private(const char *worker,
                                            const uint8_t priv[32],
                                            const uint8_t *pub_sec, size_t pub_len,
                                            const uint8_t *invoice, size_t invoice_len,
                                            uint8_t child_priv_out[32]);
bendbsv_status bendbsv_brc42_derive_public(const char *worker,
                                           const uint8_t priv[32],
                                           const uint8_t *pub_sec, size_t pub_len,
                                           const uint8_t *invoice, size_t invoice_len,
                                           uint8_t child_pub_out[33]);
bendbsv_status bendbsv_hmac_sha256(const char *worker,
                                   const uint8_t *key, size_t key_len,
                                   const uint8_t *data, size_t data_len,
                                   uint8_t mac_out[32]);
bendbsv_status bendbsv_aes_gcm_encrypt(const char *worker,
                                       const uint8_t *key, size_t key_len,
                                       const uint8_t *iv, size_t iv_len,
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t *pt, size_t pt_len,
                                       uint8_t tag_out[16],
                                       uint8_t *ct_out, size_t ct_cap);
bendbsv_status bendbsv_aes_gcm_decrypt(const char *worker,
                                       const uint8_t *key, size_t key_len,
                                       const uint8_t *iv, size_t iv_len,
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t tag[16],
                                       const uint8_t *ct, size_t ct_len,
                                       uint8_t *pt_out, size_t pt_cap);

/* --- BRC-32 HD keys & BRC-75 / BIP-39 mnemonics (NUL-terminated strings on C side) --- */
bendbsv_status bendbsv_hd_master(const char *worker,
                                 const uint8_t *seed, size_t seed_len,
                                 char *xprv_out, size_t xprv_cap,
                                 size_t *xprv_len);
bendbsv_status bendbsv_hd_derive_child(const char *worker,
                                       const char *key_b58, uint32_t index,
                                       char *child_out, size_t child_cap,
                                       size_t *child_len);
bendbsv_status bendbsv_hd_neuter(const char *worker, const char *xprv_b58,
                                 char *xpub_out, size_t xpub_cap,
                                 size_t *xpub_len);
bendbsv_status bendbsv_mnemonic_from_entropy(const char *worker,
                                             const uint8_t *entropy,
                                             size_t entropy_len,
                                             char *mnemonic_out,
                                             size_t mnemonic_cap,
                                             size_t *mnemonic_len);
/* BRC-75 / BRC-157 / BIP-39 seed & key derivation.
 * CONTRACT (BRC-75 R008): `passphrase` MUST be pre-normalized to Unicode NFKD
 * UTF-8 bytes by C callers before calling these functions (the JS consumer
 * normalizes string passphrases to NFKD automatically). Non-UTF-8 bytes fail
 * closed with BENDBSV_INVALID_FORMAT. */
bendbsv_status bendbsv_seed_from_mnemonic(const char *worker,
                                          const char *mnemonic,
                                          const uint8_t *passphrase,
                                          size_t passphrase_len,
                                          uint8_t seed_out[64]);
bendbsv_status bendbsv_brc157_seed_from_mnemonic(const char *worker,
                                          const char *mnemonic,
                                          const uint8_t *passphrase,
                                          size_t passphrase_len,
                                          uint8_t seed_out[64]);
bendbsv_status bendbsv_brc75_key_from_mnemonic(const char *worker,
                                               const char *mnemonic,
                                               const uint8_t *passphrase,
                                               size_t passphrase_len,
                                               uint8_t key_out[32]);

/* BRC-140/157 recovery shares (OP_HD subops 7-11). Shares are explicit
 * (ptr,len) pairs, never NUL-terminated strings. `width` is the recorded
 * entropy width (16/20/24/28/32) or -1 for the fallback heuristic.
 * Failures return a bare status with no secret payload. */
typedef struct {
    const uint8_t *data;
    size_t len;
} bendbsv_recovery_share;

bendbsv_status bendbsv_split_recovery_shares(const char *worker,
                                             const uint8_t *key, size_t key_len,
                                             uint32_t n, uint32_t m,
                                             const uint8_t *seed, size_t seed_len,
                                             const uint8_t *tape, size_t tape_len,
                                             uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_reconstruct_recovery_shares(const char *worker,
                                                   const bendbsv_recovery_share *shares,
                                                   size_t count,
                                                   uint8_t key_out[32]);
bendbsv_status bendbsv_recover_entropy(const char *worker,
                                       const char *tag,
                                       const uint8_t *key, size_t key_len,
                                       int width,
                                       uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_recover_mnemonic(const char *worker,
                                        const char *tag,
                                        const uint8_t *key, size_t key_len,
                                        int width,
                                        char *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_seed_from_recovery_shares(const char *worker,
                                                 const bendbsv_recovery_share *shares,
                                                 size_t count,
                                                 int width,
                                                 const uint8_t *passphrase,
                                                 size_t passphrase_len,
                                                 uint8_t seed_out[64]);

/* --- BRC-16 P2PKH scripts & BRC-106 ASM --- */
bendbsv_status bendbsv_p2pkh_lock_script(const char *worker,
                                         const uint8_t hash160[20],
                                         uint8_t script_out[25]);
bendbsv_status bendbsv_p2pkh_unlock_script(const char *worker,
                                           const uint8_t *der_sig, size_t der_len,
                                           uint8_t sighash_type,
                                           const uint8_t *pub_sec, size_t pub_len,
                                           uint8_t *script_out, size_t script_cap,
                                           size_t *script_len);
/* BRC-16 Base58Check addresses: network 0=mainnet, 1=testnet.
 * Decode network -1 detects from the address version byte; 0/1 require it.
 * detected_network_out (decode) receives the network code 0/1. */
bendbsv_status bendbsv_p2pkh_address_encode(const char *worker,
                                           uint8_t network,
                                           const uint8_t hash160[20],
                                           char *address_out, size_t address_cap,
                                           size_t *address_len);
bendbsv_status bendbsv_p2pkh_address_decode(const char *worker,
                                            const char *address, size_t address_len,
                                            int network,
                                            uint8_t pubkey_hash_out[20],
                                            uint8_t locking_script_out[25],
                                            uint8_t *detected_network_out);
bendbsv_status bendbsv_p2pkh_locking_script_to_address(const char *worker,
                                                      uint8_t network,
                                                      const uint8_t *script,
                                                      size_t script_len,
                                                      char *address_out,
                                                      size_t address_cap,
                                                      size_t *address_len);
/* BRC-12 transaction frame (OP 30): decode success payload is
 * txid(32) || payload_len_be(4) || leftover_len_be(4) || leftover || payload
 * (exact mode: leftover empty); encode_raw success payload is the framed
 * bytes. Frame-specific failures use BENDBSV_FRAME_* statuses. */
bendbsv_status bendbsv_tx_frame_decode_exact(const char *worker,
                                             const uint8_t *frame, size_t frame_len,
                                             uint8_t *out, size_t out_cap,
                                             size_t *out_len);
bendbsv_status bendbsv_tx_frame_decode_stream(const char *worker,
                                              const uint8_t *frame, size_t frame_len,
                                              uint8_t *out, size_t out_cap,
                                              size_t *out_len);
bendbsv_status bendbsv_tx_frame_encode_raw(const char *worker,
                                           const uint8_t *raw, size_t raw_len,
                                           uint8_t *out, size_t out_cap,
                                           size_t *out_len);
/* BRC-74 standalone BUMP operations (OP_BUMP, bsv-av1e.52).
 * validate parses & reduces a compound BUMP, writing block_height, tree_height,
 * and the computed internal-order 32-byte Merkle root (callers must still bind
 * the root to an authenticated header anchor). combine/to_json/from_json/trim
 * emit canonical bytes or UTF-8 JSON into caller-supplied buffers. */
bendbsv_status bendbsv_bump_validate(const char *worker,
                                     const uint8_t *bump, size_t bump_len,
                                     uint64_t *block_height_out,
                                     uint8_t *tree_height_out,
                                     uint8_t root_out[32]);
bendbsv_status bendbsv_bump_combine(const char *worker,
                                    const uint8_t *left, size_t left_len,
                                    const uint8_t *right, size_t right_len,
                                    uint8_t *out, size_t out_cap,
                                    size_t *out_len);
bendbsv_status bendbsv_bump_to_json(const char *worker,
                                    const uint8_t *bump, size_t bump_len,
                                    char *out, size_t out_cap,
                                    size_t *out_len);
bendbsv_status bendbsv_bump_from_json(const char *worker,
                                      const char *json, size_t json_len,
                                      uint8_t *out, size_t out_cap,
                                      size_t *out_len);
bendbsv_status bendbsv_bump_trim(const char *worker,
                                 const uint8_t *bump, size_t bump_len,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len);
bendbsv_status bendbsv_asm_encode(const char *worker,
                                  const uint8_t *script, size_t script_len,
                                  char *asm_out, size_t asm_cap,
                                  size_t *asm_len);
bendbsv_status bendbsv_asm_decode(const char *worker, const char *asm_text,
                                  uint8_t *script_out, size_t script_cap,
                                  size_t *script_len);

/* --- BIP-143/FORKID sighash & BRC-221 transaction builder --- */
bendbsv_status bendbsv_sighash_digest(const char *worker,
                                      const uint8_t *raw_tx, size_t raw_len,
                                      uint32_t input_index,
                                      uint64_t source_satoshis,
                                      const uint8_t *subscript,
                                      size_t subscript_len,
                                      uint32_t sighash_scope,
                                      uint8_t digest_out[32]);
/* Supply zero-valued recipient records for the output scripts and leave has_change clear. */
bendbsv_status bendbsv_build_distribution(const char *worker, uint8_t mode,
    const bendbsv_build_tx_request *req, bendbsv_build_tx_result *meta,
    uint8_t *out, size_t cap, size_t *olen);

/* Pack each requested outpoint as 32 internal-order txid bytes and four LE vout bytes.
 * Reply rows contain eight LE satoshi bytes, four LE script length bytes, and the script.
 * Verify SPV separately before relying on the decoded source output values. */
bendbsv_status bendbsv_beef_source_outputs(const char *worker,
    const uint8_t *beef, size_t beef_len, const uint8_t *points, size_t count,
    uint8_t *out, size_t cap, size_t *olen);
/* Include the first required_count sources in their supplied order, then select supplements. */
bendbsv_status bendbsv_build_tx_with_required(const char *worker,
    const bendbsv_build_tx_request *req, size_t required_count, bendbsv_build_tx_result *meta,
    uint8_t *out, size_t cap, size_t *olen);

bendbsv_status bendbsv_build_tx(const char *worker,
                                const bendbsv_build_tx_request *req,
                                bendbsv_build_tx_result *meta_out,
                                uint8_t *raw_tx_out, size_t raw_tx_cap,
                                size_t *raw_tx_len);

/* --- Wave 2 (modular wallet worker: libexec/bendbsv-wallet-worker) --- */
enum {
    BENDBSV_CP_SELF = 0,
    BENDBSV_CP_ANYONE = 1,
    BENDBSV_CP_EXPLICIT = 2
};

/* UTF-8 key ID with explicit byte length, including embedded NUL. */
bendbsv_status bendbsv_brc43_derive_bytes(const char *wallet_worker,
                                    uint8_t security_level,
                                    const char *protocol_name,
                                    const char *key_id, size_t key_id_len,
                                    uint8_t counterparty_mode,
                                    const uint8_t *counterparty_pub,
                                    size_t counterparty_pub_len,
                                    uint8_t for_self,
                                    uint8_t want_private,
                                    const uint8_t priv[32],
                                    uint8_t *out, size_t out_cap,
                                    size_t *out_len);

bendbsv_status bendbsv_brc43_derive(const char *wallet_worker,
                                    uint8_t security_level,
                                    const char *protocol_name,
                                    const char *key_id,
                                    uint8_t counterparty_mode,
                                    const uint8_t *counterparty_pub,
                                    size_t counterparty_pub_len,
                                    uint8_t for_self,
                                    uint8_t want_private,
                                    const uint8_t priv[32],
                                    uint8_t *out, size_t out_cap,
                                    size_t *out_len);

/* BRC-3 digital signature creation and verification (OP 71, bsv-av1e.57).
 * counterparty_mode: 0 = self, 1 = anyone, 2 = explicit 33-byte SEC pubkey.
 * is_direct_hash: 0 = payload is raw data (SHA-256 hashed), 1 = payload is 32-byte digest. */
bendbsv_status bendbsv_brc3_create_signature(const char *wallet_worker,
                                             uint8_t security_level,
                                             const char *protocol_name,
                                             const char *key_id,
                                             uint8_t counterparty_mode,
                                             const uint8_t *counterparty_pub,
                                             size_t counterparty_pub_len,
                                             uint8_t is_direct_hash,
                                             const uint8_t *payload,
                                             size_t payload_len,
                                             const uint8_t priv[32],
                                             uint8_t *sig_out, size_t sig_cap,
                                             size_t *sig_len);
bendbsv_status bendbsv_brc3_verify_signature(const char *wallet_worker,
                                             uint8_t security_level,
                                             const char *protocol_name,
                                             const char *key_id,
                                             uint8_t counterparty_mode,
                                             const uint8_t *counterparty_pub,
                                             size_t counterparty_pub_len,
                                             uint8_t for_self,
                                             uint8_t is_direct_hash,
                                             const uint8_t *payload,
                                             size_t payload_len,
                                             const uint8_t *signature,
                                             size_t signature_len,
                                             const uint8_t priv[32]);

/* BRC-2 data encryption, decryption, and HMAC (OP 72, bsv-av1e.58).
 * counterparty_mode: 0 = self, 1 = anyone, 2 = explicit 33-byte SEC pubkey.
 * Caller MUST supply a fresh CSPRNG 32-byte iv on every encrypt call;
 * counterparty_mode == 1 ('anyone') MUST NOT be represented as confidential. */
bendbsv_status bendbsv_brc2_encrypt(const char *wallet_worker,
                                    uint8_t security_level,
                                    const char *protocol_name,
                                    const char *key_id,
                                    uint8_t counterparty_mode,
                                    const uint8_t *counterparty_pub,
                                    size_t counterparty_pub_len,
                                    const uint8_t *iv, size_t iv_len,
                                    const uint8_t *plaintext,
                                    size_t plaintext_len,
                                    const uint8_t priv[32],
                                    uint8_t *ct_out, size_t ct_cap,
                                    size_t *ct_len);
bendbsv_status bendbsv_brc2_decrypt(const char *wallet_worker,
                                    uint8_t security_level,
                                    const char *protocol_name,
                                    const char *key_id,
                                    uint8_t counterparty_mode,
                                    const uint8_t *counterparty_pub,
                                    size_t counterparty_pub_len,
                                    const uint8_t *ciphertext,
                                    size_t ciphertext_len,
                                    const uint8_t priv[32],
                                    uint8_t *pt_out, size_t pt_cap,
                                    size_t *pt_len);
bendbsv_status bendbsv_brc2_create_hmac(const char *wallet_worker,
                                        uint8_t security_level,
                                        const char *protocol_name,
                                        const char *key_id,
                                        uint8_t counterparty_mode,
                                        const uint8_t *counterparty_pub,
                                        size_t counterparty_pub_len,
                                        const uint8_t *data, size_t data_len,
                                        const uint8_t priv[32],
                                        uint8_t hmac_out[32]);
bendbsv_status bendbsv_brc2_verify_hmac(const char *wallet_worker,
                                        uint8_t security_level,
                                        const char *protocol_name,
                                        const char *key_id,
                                        uint8_t counterparty_mode,
                                        const uint8_t *counterparty_pub,
                                        size_t counterparty_pub_len,
                                        const uint8_t *data, size_t data_len,
                                        const uint8_t *hmac, size_t hmac_len,
                                        const uint8_t priv[32]);

bendbsv_status bendbsv_brc77_sign(const char *wallet_worker,
                                  uint8_t designated,
                                  const uint8_t signer_priv[32],
                                  const uint8_t *verifier_pub,
                                  size_t verifier_pub_len,
                                  const uint8_t key_id[32],
                                  const uint8_t *message, size_t message_len,
                                  uint8_t *env_out, size_t env_cap,
                                  size_t *env_len);
bendbsv_status bendbsv_brc77_verify(const char *wallet_worker,
                                    const uint8_t *envelope, size_t env_len,
                                    const uint8_t *message, size_t message_len,
                                    const uint8_t *recipient_priv,
                                    size_t recipient_priv_len,
                                    uint8_t signer_pub_out[33]);

bendbsv_status bendbsv_brc78_encrypt(const char *wallet_worker,
                                     const uint8_t sender_priv[32],
                                     const uint8_t recipient_pub[33],
                                     const uint8_t key_id[32],
                                     const uint8_t iv[32],
                                     const uint8_t *plaintext, size_t pt_len,
                                     uint8_t *env_out, size_t env_cap,
                                     size_t *env_len);
bendbsv_status bendbsv_brc78_decrypt(const char *wallet_worker,
                                     const uint8_t *envelope, size_t env_len,
                                     const uint8_t recipient_priv[32],
                                     uint8_t sender_pub_out[33],
                                     uint8_t *pt_out, size_t pt_cap,
                                     size_t *pt_len);

/* Scoped BRC-100 working-set transitions (WST1 binary state + EVS1 outbox) */
/* Return 36-byte input outpoints in transaction order (wire txid and LE vout). */
bendbsv_status bendbsv_tx_input_outpoints(const char *worker,
    const uint8_t *raw, size_t raw_len, uint8_t *out, size_t out_cap, size_t *out_len);

/* Finite BRC-177 root adapter. See README for the ordered fields and
 * atomic persistence requirements for the state and protected record. */
enum {
    BENDBSV_NOSEND_QUOTE = 0,
    BENDBSV_NOSEND_SEAL = 1,
    BENDBSV_NOSEND_ADVANCE = 2,
    BENDBSV_NOSEND_PREPARE = 3,
    BENDBSV_NOSEND_CAN_SIGN = 4,
    BENDBSV_NOSEND_COMPLETE = 5,
    BENDBSV_NOSEND_QUOTE_CALLERS = 6,
    BENDBSV_NOSEND_PREPARE_CALLERS = 7,
    BENDBSV_NOSEND_COMPLETE_CALLERS = 8,
    BENDBSV_NOSEND_BEGIN_PUBLICATION = 9,
    BENDBSV_NOSEND_PLAN_BATCH = 10,
    BENDBSV_NOSEND_LIFECYCLE_MESSAGE = 11,
    BENDBSV_NOSEND_MERGE = 12,
    BENDBSV_NOSEND_MERGE_INTENT = 13,
    BENDBSV_NOSEND_FENCE = 14,
    BENDBSV_NOSEND_PLAN_DELIVERY = 15,
    BENDBSV_NOSEND_JOIN_DELIVERY = 16,
    BENDBSV_NOSEND_SIGN_CHILD = 17,
    BENDBSV_NOSEND_SIGN_DELIVERY_CHILD = 18,
    BENDBSV_NOSEND_DESCRIBE_TOKENS = 19,
    BENDBSV_NOSEND_RELEASE_HELD = 20
};
typedef struct { const uint8_t *bytes; size_t len; } bendbsv_nosend_field;

/* Trusted BRC-207 baseline projection. See CAPABILITIES.md for field order.
 * The host supplies the per-call decision and current admission. */
typedef struct { const uint8_t *bytes; size_t len; } bendbsv_color_field;

bendbsv_status bendbsv_wallet_color207(const char *worker, const bendbsv_color_field *fields,
    size_t count, uint8_t *out, size_t cap, size_t *len);

bendbsv_status bendbsv_wallet_nosend(const char *worker, uint8_t action,
    const bendbsv_nosend_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len);

bendbsv_status bendbsv_wallet_observe_mined(const char *w,
    const uint8_t *state, size_t state_len, const uint8_t *atomic, size_t atomic_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_wallet_reconcile_chain(const char *w,
    const uint8_t *state, size_t state_len, uint64_t tip, const bendbsv_canonical_header *headers, size_t header_count,
    uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_wallet_balance_breakdown(const char *w,
    const uint8_t *state, size_t state_len, const uint8_t *basket, size_t basket_len, uint64_t *confirmed, uint64_t *pending);

bendbsv_status bendbsv_wallet_create_action_at_heights(const char *worker,
    const uint8_t *state, size_t state_len,
    const uint8_t *ref, size_t ref_len, const uint8_t *draft, size_t draft_len,
    const uint8_t *payload, size_t payload_len, const uint8_t *beef, size_t beef_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_wallet_internalize_action_at_heights(const char *worker,
    const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t beef_len, const uint8_t priv[32], const uint8_t *specs, size_t specs_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_wallet_create_action(const char *wallet_worker,
                                            const uint8_t *state_wst1, size_t state_len,
                                            const uint8_t *ref, size_t ref_len,
                                            const uint8_t *draft_tx, size_t draft_tx_len,
                                            const uint8_t *create_payload, size_t payload_len,
                                            const uint8_t *input_beef, size_t input_beef_len,
                                            const bendbsv_spv_options *spv,
                                            uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_sign_action(const char *wallet_worker,
                                          const uint8_t *state_wst1, size_t state_len,
                                          const uint8_t *ref, size_t ref_len,
                                          const uint8_t *sign_payload, size_t payload_len,
                                          const bendbsv_spv_options *spv,
                                          uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_abort_action(const char *wallet_worker,
                                           const uint8_t *state_wst1, size_t state_len,
                                           const uint8_t *ref, size_t ref_len,
                                           uint8_t *next_state_out, size_t out_cap,
                                           size_t *out_len);
/* Host authorizes the exact basket and outpoint before applying this transition.
 * Outpoint is 32 internal-order TXID bytes plus a little-endian U32 index.
 * Success writes the next wallet state. INVALID_TRANSITION means no matching association. */
bendbsv_status bendbsv_wallet_relinquish_output(const char *wallet_worker,
                                               const uint8_t *state, size_t state_len,
                                               const uint8_t *basket, size_t basket_len,
                                               const uint8_t outpoint[36],
                                               uint8_t *out, size_t out_cap, size_t *out_len);
/* internalize spec payload (one field of bendbsv_wallet_internalize_action):
   u16le count, then per output:
     u32le outputIndex | u8 tag (0 wallet-payment, 1 basket-insertion)
     wallet-payment:   u16le prefixLen, prefix UTF-8 | u16le suffixLen, suffix UTF-8
                       | u16le senderLen (33), sender SEC compressed
     basket-insertion: u16le basketLen, basket | u8 0|1 [u16le ciLen, ci]
                       | u16le nTags, per tag u16le len, tag
   The prefix/suffix are the exact UTF-8 text used in the BRC-29 key ID
   "<prefix> <suffix>"; never base64-decode them (BRC-29:121). The JS reference
   encoder is adapters/consumer/wallet.mjs encodeInternalizeSpecs. */
bendbsv_status bendbsv_wallet_internalize_action(const char *wallet_worker,
                                                 const uint8_t *state_wst1, size_t state_len,
                                                 const uint8_t *atomic_beef, size_t atomic_len,
                                                 const uint8_t wallet_priv[32],
                                                 const uint8_t *specs_payload, size_t specs_len,
                                                 const bendbsv_spv_options *spv,
                                                 uint8_t *out, size_t out_cap, size_t *out_len);
/* Aggregate BEEF for an authorized listOutputs page. Pass the count and
 * rows from the listOutputs response (skip its first 12 bytes). */
bendbsv_status bendbsv_wallet_page_beef(const char *worker, const uint8_t *page, size_t plen,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len);

/* Pass the exact post-create state. Result is u16 LE reference length, raw reference, then partial Atomic BEEF. */
bendbsv_status bendbsv_wallet_signable_transaction(const char *worker, const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len);

/* Package a transaction with its parents. Verify the result before treating it as a signed payment. */
bendbsv_status bendbsv_wallet_action_beef(const char *worker, const uint8_t *raw_tx, size_t raw_tx_len,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len);

bendbsv_status bendbsv_wallet_list_outputs(const char *wallet_worker,
                                           const uint8_t *query_payload, size_t query_len,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_list_actions(const char *wallet_worker,
                                           const uint8_t *query_payload, size_t query_len,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_atomic_subject(const char *wallet_worker,
                                           const uint8_t *atomic_beef, size_t atomic_len,
                                           uint8_t *out, size_t out_cap, size_t *out_len);

/* BRC-155 receive transitions over RCV1 ReceiptState blobs. ingestion:
 * 0 = verification failed, 1 = persistence failed, 2 = internalized
 * durably (host supplies 2 only after OP_WALLET_INTERNALIZE succeeds).
 * Replies are ok_bytes(enc_blob(next_state)) except allocate, whose
 * payload is [1] u64le(index) enc_blob(next_state) or [0] when exhausted.
 * The host persists each candidate blob atomically with the wallet state
 * and index metadata, then adopts it via bendbsv_wallet_receive_adopt. */
bendbsv_status bendbsv_wallet_receive_discover(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           uint64_t index,
                                           const uint8_t *outpoint, size_t outpoint_len,
                                           uint8_t ingestion,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_receive_adopt(const char *wallet_worker,
                                           const uint8_t *candidate, size_t candidate_len,
                                           const uint8_t *live, size_t live_len,
                                           int saved,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_receive_allocate(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_receive_unsee(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           uint64_t index,
                                           const uint8_t *outpoint, size_t outpoint_len,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
/* Sweep 10 T15-T16 (ops 61-65, BRC-155 delivery + receipt extensions).
 * decide: state=DSV1 blob, event=EVT1 blob; reply payload [0] accept |
 * [1] skip-duplicate | [2,reason] (0 malformed,1 source,2 old-gen,
 * 3 unknown-gen,4 behind-cursor). finish: payload enc_blob(next DSV1);
 * supply ingestion=2 only after durable internalize, else state is
 * unchanged and the delivery stays retryable. prune: stale/funded are
 * one byte (0/1) per RCV1 entry, positional; payload enc_blob(next RCV1).
 * deep_resurrect: index u64, funded 0/1; payload enc_blob(next RCV1).
 * recover: force 0/1, counter u64 (= count, single-word bound), count u32;
 * payload [0] refused or [1] enc_blob(rebuilt RCV1). Malformed/truncated/
 * trailing input yields a failure status with no usable output. */
bendbsv_status bendbsv_wallet_receive_decide(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           const uint8_t *event, size_t event_len,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_receive_finish(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           const uint8_t *event, size_t event_len,
                                           uint8_t ingestion,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_receive_prune(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           const uint8_t *stale, size_t stale_len,
                                           const uint8_t *funded, size_t funded_len,
                                           uint8_t ingestion,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_receive_deep_resurrect(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           uint64_t index,
                                           int funded,
                                           uint8_t ingestion,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_wallet_receive_recover(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           int force,
                                           uint64_t counter,
                                           uint32_t count,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
/* Sweep 18 (op 69, BRC-155 line 71 gap completion). progress is GAP1
 * (magic "GAP1" | tag 0/1 | cursor u64 | misses u16 | gap_limit u16 |
 * n_hits u16 | hits u64 each); an empty progress starts from
 * gap_begin(gap_limit), otherwise gap_limit is ignored. Canonical frames
 * only: tag exactly 0/1, stopped carries misses=0 and gap_limit=0, scanning
 * keeps misses < gap_limit (Sweep 19). observations is one
 * byte per scanned address: 0 empty, 1 activity, 2 unavailable. force 0/1,
 * frontier u64. Reply payload: [0] + enc_blob(next GAP1) incomplete,
 * [1] + enc_blob(recovered RCV1), [2] refused. Malformed/truncated/trailing
 * or non-canonical input yields a failure status with no usable output.
 */bendbsv_status bendbsv_wallet_receive_gap(const char *wallet_worker,
                                           const uint8_t *state, size_t state_len,
                                           int force,
                                           const uint8_t *progress, size_t progress_len,
                                           uint32_t gap_limit,
                                           const uint8_t *observations, size_t observations_len,
                                           uint64_t frontier,
                                           uint8_t *out, size_t out_cap, size_t *out_len);

enum {
    BENDBSV_WIRE100_EXT_SPENDABLE = 1,
    BENDBSV_WIRE100_BALANCE = 2
};

bendbsv_status bendbsv_wallet_wire100_request(const char *wallet_worker,
                                              const uint8_t *frame, size_t frame_len,
                                              uint8_t *call_code_out,
                                              char *originator_out, size_t originator_cap,
                                              size_t *originator_len,
                                              uint8_t *canonical_out, size_t canonical_cap,
                                              size_t *canonical_len);

/* BRC-52 lifecycle over checked binary frames. See README.md for field layouts. */
typedef struct {
    const uint8_t *data;
    size_t len;
} bendbsv_certificate_field;

bendbsv_status bendbsv_wallet_certificate(const char *wallet_worker,
                                          uint8_t operation,
                                          const bendbsv_certificate_field *fields,
                                          size_t field_count,
                                          uint8_t *out, size_t out_cap, size_t *out_len);

/* BRC-103 mutual authentication & certificate exchange (OP 73, AST1 state). */
typedef struct {
    const uint8_t *data;
    size_t len;
} bendbsv_auth_field;

bendbsv_status bendbsv_brc103(const char *wallet_worker,
                              uint8_t operation,
                              const bendbsv_auth_field *fields,
                              size_t field_count,
                              uint8_t *out, size_t out_cap, size_t *out_len);

/* BRC-104 HTTP transport for BRC-103 mutual authentication (OP 74, AST1 state). */
bendbsv_status bendbsv_brc104(const char *wallet_worker,
                              uint8_t operation,
                              const bendbsv_auth_field *fields,
                              size_t field_count,
                              uint8_t *out, size_t out_cap, size_t *out_len);

/* BRC-116 / BRC-73 wallet permissions, PACT, DSAP & manifest routing (OP 75). */
bendbsv_status bendbsv_brc116(const char *wallet_worker,
                              uint8_t operation,
                              const bendbsv_auth_field *fields,
                              size_t field_count,
                              uint8_t *out, size_t out_cap, size_t *out_len);

/* BRC-69 / BRC-72 / BRC-94 / BRC-97 key linkage provers & verifiers (OP 76).
   meta = [subop, level] for subops 0..1, or [subop] for subops 2..4. */
bendbsv_status bendbsv_brc69_linkage(const char *wallet_worker,
                                     const uint8_t *meta, size_t meta_len,
                                     const bendbsv_auth_field *fields,
                                     size_t field_count,
                                     uint8_t *out, size_t out_cap, size_t *out_len);

/* BRC-154 pluggable share vault decisions (OP 78, subops 0..3). */
bendbsv_status bendbsv_vault154(const char *worker,
                                uint8_t operation,
                                const bendbsv_auth_field *fields,
                                size_t field_count,
                                uint8_t *out, size_t out_cap, size_t *out_len);

/* BRC-38/39/40 wallet data format, encryption & sync (OP 79, subops 0..9). */
bendbsv_status bendbsv_wallet_data(const char *worker,
                                   uint8_t operation,
                                   const bendbsv_auth_field *fields,
                                   size_t field_count,
                                   uint8_t *out, size_t out_cap, size_t *out_len);

/* BRC-76 GASP inventory validation, decision & scan (OP 80, subops 0..2). */
bendbsv_status bendbsv_gasp76(const char *worker,
                              uint8_t operation,
                              const bendbsv_auth_field *fields,
                              size_t field_count,
                              uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_wallet_wire100_response(const char *wallet_worker,
                                               uint8_t call_code, uint8_t flags,
                                               const uint8_t *frame, size_t frame_len,
                                               uint8_t *error_code_out,
                                               uint8_t *canonical_out, size_t canonical_cap,
                                               size_t *canonical_len);

/* --- Wave 4: Persistent C99 Worker Session Handle (Linux x86-64) ---
 * Optional reusable handle that amortizes POSIX worker spawn overhead across
 * repeated Wave 1 + Wave 2 calls while keeping the host store authoritative,
 * preserving per-call monotonic deadlines, thread safety, and fault recovery.
 */
enum {
    BENDBSV_DEFAULT_DEADLINE_MS = 5000,
    BENDBSV_MAX_DEADLINE_MS = 600000
};

typedef struct bendbsv_session bendbsv_session;

typedef struct {
    uint64_t core_calls;
    uint64_t wallet_calls;
    uint64_t core_spawns;
    uint64_t wallet_spawns;
    uint32_t deadline_ms;
    uint8_t core_alive;
    uint8_t wallet_alive;
} bendbsv_session_stats_info;

bendbsv_status bendbsv_session_open(const char *worker_path,
                                    const char *wallet_worker_path,
                                    uint32_t deadline_ms,
                                    bendbsv_session **out);
void bendbsv_session_close(bendbsv_session *session);
bendbsv_status bendbsv_session_reset(bendbsv_session *session);
bendbsv_status bendbsv_session_stats(const bendbsv_session *session,
                                     bendbsv_session_stats_info *out);

/* Session-backed variants of all Wave 1 & Wave 2 operations */
bendbsv_status bendbsv_session_inspect_raw_tx(bendbsv_session *session,
                                              const uint8_t *raw, size_t raw_len,
                                              bendbsv_result *result);
bendbsv_status bendbsv_session_verify_receipt(bendbsv_session *session,
                                              const uint8_t *receipt, size_t receipt_len,
                                              const bendbsv_receipt_options *options,
                                              bendbsv_result *result);
bendbsv_status bendbsv_session_verify_payment(bendbsv_session *session,
                                              const uint8_t *receipt, size_t receipt_len,
                                              const bendbsv_receipt_options *options,
                                              const bendbsv_recipient *expected_outputs,
                                              size_t expected_count,
                                              bendbsv_result *result);
bendbsv_status bendbsv_session_brc36_encode(bendbsv_session *session, uint8_t format,
                                            const bendbsv_brc36_record *record,
                                            uint8_t *out, size_t out_cap,
                                            size_t *out_len);
bendbsv_status bendbsv_session_brc36_decode(bendbsv_session *session, uint8_t format,
                                            const uint8_t *payload, size_t payload_len,
                                            bendbsv_brc36_decoded *meta_out,
                                            uint8_t *script_out, size_t script_cap,
                                            uint8_t *tx_out, size_t tx_cap);
bendbsv_status bendbsv_session_brc36_verify(bendbsv_session *session, uint8_t format,
                                            const uint8_t *payload, size_t payload_len,
                                            const bendbsv_spv_options *options,
                                            bendbsv_verified_outpoint *outpoint_out,
                                            uint8_t *script_out, size_t script_cap);
bendbsv_status bendbsv_session_tsc_verify(bendbsv_session *session,
                                          const uint8_t *proof, size_t proof_len,
                                          const bendbsv_tsc_verify_options *options,
                                          bendbsv_tsc_verified *out);
bendbsv_status bendbsv_session_verify_spv(bendbsv_session *session,
                                          const uint8_t *pkg, size_t pkg_len,
                                          const bendbsv_spv_options *options,
                                          bendbsv_result *result);
bendbsv_status bendbsv_session_verify_spv_with_known(bendbsv_session *session,
                                                     const uint8_t *pkg, size_t pkg_len,
                                                     const bendbsv_spv_options *options,
                                                     const bendbsv_known_parent *known_parents,
                                                     size_t known_count,
                                                     bendbsv_known_spv_result *result);
bendbsv_status bendbsv_session_verify_spv_at_heights(bendbsv_session *session, const uint8_t *pkg, size_t len,
    const bendbsv_sparse_spv_options *options, bendbsv_result *result);
bendbsv_status bendbsv_session_beef_required_heights(bendbsv_session *session, const uint8_t *pkg, size_t len,
    uint64_t *heights, size_t capacity, size_t *height_count);
bendbsv_status bendbsv_session_beef_merge(bendbsv_session *session, const uint8_t *left, size_t left_len,
    const uint8_t *right, size_t right_len, uint8_t *out, size_t capacity, size_t *out_len);
bendbsv_status bendbsv_session_atomic_beef_decode(bendbsv_session *session, const uint8_t *pkg, size_t len,
    uint8_t subject[32], uint8_t *beef, size_t capacity, size_t *beef_len);
bendbsv_status bendbsv_session_atomic_beef_encode(bendbsv_session *session, const uint8_t subject[32],
    const uint8_t *beef, size_t len, uint8_t *out, size_t capacity, size_t *out_len);
bendbsv_status bendbsv_session_header_chain_verify_mainnet_batch(bendbsv_session *session,
    const bendbsv_mainnet_state *prior, const uint8_t (*headers)[80],
    size_t count, bendbsv_chain_tip *tip, bendbsv_mainnet_state *next);

bendbsv_status bendbsv_session_header_chain_verify_batch(bendbsv_session *session,
                                                         const bendbsv_chain_tip *tip,
                                                         const uint8_t (*headers)[80],
                                                         size_t header_count,
                                                         bendbsv_header_batch_result *result);
bendbsv_status bendbsv_session_header_chain_compare_fork(bendbsv_session *session,
                                                         const bendbsv_chain_tip *ancestor,
                                                         const uint8_t (*current_headers)[80],
                                                         size_t current_count,
                                                         const uint8_t (*candidate_headers)[80],
                                                         size_t candidate_count,
                                                         bendbsv_fork_decision *result);
bendbsv_status bendbsv_session_hash(bendbsv_session *session, uint8_t alg,
                                    const uint8_t *data, size_t data_len,
                                    uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_public_key_from_private(bendbsv_session *session,
                                                       const uint8_t priv[32],
                                                       uint8_t pub_out[33]);
bendbsv_status bendbsv_session_ecdsa_sign(bendbsv_session *session,
                                          const uint8_t digest[32],
                                          const uint8_t priv[32], uint8_t low_s,
                                          uint8_t *der_out, size_t der_cap,
                                          size_t *der_len);
bendbsv_status bendbsv_session_ecdsa_verify(bendbsv_session *session,
                                            const uint8_t digest[32],
                                            const uint8_t *der_sig, size_t der_len,
                                            const uint8_t *pub_sec, size_t pub_len,
                                            uint8_t low_s);
/* Signer only. Invoice is exact UTF-8 including any NUL bytes. Authorize
 * before use. recipient_public returns SEC, sign_digest returns low-S DER.
 * derive_private returns secret bytes and must stay inside the signer. */
bendbsv_status bendbsv_session_brc42_recipient_public(bendbsv_session *s, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, uint8_t out[33]);
bendbsv_status bendbsv_session_brc42_sign_digest(bendbsv_session *s, const uint8_t priv[32], const uint8_t *pub, size_t plen, const uint8_t *inv, size_t ilen, const uint8_t digest[32], uint8_t *der_out, size_t der_cap, size_t *der_len);
bendbsv_status bendbsv_session_brc42_derive_private(bendbsv_session *session,
                                                    const uint8_t priv[32],
                                                    const uint8_t *pub_sec, size_t pub_len,
                                                    const uint8_t *invoice, size_t invoice_len,
                                                    uint8_t child_priv_out[32]);
bendbsv_status bendbsv_session_brc42_derive_public(bendbsv_session *session,
                                                   const uint8_t priv[32],
                                                   const uint8_t *pub_sec, size_t pub_len,
                                                   const uint8_t *invoice, size_t invoice_len,
                                                   uint8_t child_pub_out[33]);
bendbsv_status bendbsv_session_hmac_sha256(bendbsv_session *session,
                                           const uint8_t *key, size_t key_len,
                                           const uint8_t *data, size_t data_len,
                                           uint8_t mac_out[32]);
bendbsv_status bendbsv_session_aes_gcm_encrypt(bendbsv_session *session,
                                               const uint8_t *key, size_t key_len,
                                               const uint8_t *iv, size_t iv_len,
                                               const uint8_t *aad, size_t aad_len,
                                               const uint8_t *pt, size_t pt_len,
                                               uint8_t tag_out[16],
                                               uint8_t *ct_out, size_t ct_cap);
bendbsv_status bendbsv_session_aes_gcm_decrypt(bendbsv_session *session,
                                               const uint8_t *key, size_t key_len,
                                               const uint8_t *iv, size_t iv_len,
                                               const uint8_t *aad, size_t aad_len,
                                               const uint8_t tag[16],
                                               const uint8_t *ct, size_t ct_len,
                                               uint8_t *pt_out, size_t pt_cap);
bendbsv_status bendbsv_session_hd_master(bendbsv_session *session,
                                         const uint8_t *seed, size_t seed_len,
                                         char *xprv_out, size_t xprv_cap,
                                         size_t *xprv_len);
bendbsv_status bendbsv_session_hd_derive_child(bendbsv_session *session,
                                               const char *key_b58, uint32_t index,
                                               char *child_out, size_t child_cap,
                                               size_t *child_len);
bendbsv_status bendbsv_session_hd_neuter(bendbsv_session *session, const char *xprv_b58,
                                         char *xpub_out, size_t xpub_cap,
                                         size_t *xpub_len);
bendbsv_status bendbsv_session_mnemonic_from_entropy(bendbsv_session *session,
                                                     const uint8_t *entropy,
                                                     size_t entropy_len,
                                                     char *mnemonic_out,
                                                     size_t mnemonic_cap,
                                                     size_t *mnemonic_len);
bendbsv_status bendbsv_session_seed_from_mnemonic(bendbsv_session *session,
                                                  const char *mnemonic,
                                                  const uint8_t *passphrase,
                                                  size_t passphrase_len,
                                                  uint8_t seed_out[64]);
bendbsv_status bendbsv_session_brc157_seed_from_mnemonic(bendbsv_session *session,
                                                  const char *mnemonic,
                                                  const uint8_t *passphrase,
                                                  size_t passphrase_len,
                                                  uint8_t seed_out[64]);
bendbsv_status bendbsv_session_brc75_key_from_mnemonic(bendbsv_session *session,
                                                       const char *mnemonic,
                                                       const uint8_t *passphrase,
                                                       size_t passphrase_len,
                                                       uint8_t key_out[32]);
bendbsv_status bendbsv_session_split_recovery_shares(bendbsv_session *session,
                                             const uint8_t *key, size_t key_len,
                                             uint32_t n, uint32_t m,
                                             const uint8_t *seed, size_t seed_len,
                                             const uint8_t *tape, size_t tape_len,
                                             uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_reconstruct_recovery_shares(bendbsv_session *session,
                                                   const bendbsv_recovery_share *shares,
                                                   size_t count,
                                                   uint8_t key_out[32]);
bendbsv_status bendbsv_session_recover_entropy(bendbsv_session *session,
                                       const char *tag,
                                       const uint8_t *key, size_t key_len,
                                       int width,
                                       uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_recover_mnemonic(bendbsv_session *session,
                                        const char *tag,
                                        const uint8_t *key, size_t key_len,
                                        int width,
                                        char *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_seed_from_recovery_shares(bendbsv_session *session,
                                                 const bendbsv_recovery_share *shares,
                                                 size_t count,
                                                 int width,
                                                 const uint8_t *passphrase,
                                                 size_t passphrase_len,
                                                 uint8_t seed_out[64]);
bendbsv_status bendbsv_session_p2pkh_lock_script(bendbsv_session *session,
                                                 const uint8_t hash160[20],
                                                 uint8_t script_out[25]);
bendbsv_status bendbsv_session_p2pkh_unlock_script(bendbsv_session *session,
                                                   const uint8_t *der_sig, size_t der_len,
                                                   uint8_t sighash_type,
                                                   const uint8_t *pub_sec, size_t pub_len,
                                                   uint8_t *script_out, size_t script_cap,
                                                   size_t *script_len);
bendbsv_status bendbsv_session_p2pkh_address_encode(bendbsv_session *session,
                                                    uint8_t network,
                                                    const uint8_t hash160[20],
                                                    char *address_out,
                                                    size_t address_cap,
                                                    size_t *address_len);
bendbsv_status bendbsv_session_p2pkh_address_decode(bendbsv_session *session,
                                                    const char *address,
                                                    size_t address_len,
                                                    int network,
                                                    uint8_t pubkey_hash_out[20],
                                                    uint8_t locking_script_out[25],
                                                    uint8_t *detected_network_out);
bendbsv_status bendbsv_session_p2pkh_locking_script_to_address(
                                            bendbsv_session *session,
                                            uint8_t network,
                                            const uint8_t *script,
                                            size_t script_len,
                                            char *address_out,
                                            size_t address_cap,
                                            size_t *address_len);
bendbsv_status bendbsv_session_tx_frame_decode_exact(bendbsv_session *session,
                                                     const uint8_t *frame, size_t frame_len,
                                                     uint8_t *out, size_t out_cap,
                                                     size_t *out_len);
bendbsv_status bendbsv_session_tx_frame_decode_stream(bendbsv_session *session,
                                                      const uint8_t *frame, size_t frame_len,
                                                      uint8_t *out, size_t out_cap,
                                                      size_t *out_len);
bendbsv_status bendbsv_session_tx_frame_encode_raw(bendbsv_session *session,
                                                   const uint8_t *raw, size_t raw_len,
                                                   uint8_t *out, size_t out_cap,
                                                   size_t *out_len);
bendbsv_status bendbsv_session_bump_validate(bendbsv_session *session,
                                             const uint8_t *bump, size_t bump_len,
                                             uint64_t *block_height_out,
                                             uint8_t *tree_height_out,
                                             uint8_t root_out[32]);
bendbsv_status bendbsv_session_bump_combine(bendbsv_session *session,
                                            const uint8_t *left, size_t left_len,
                                            const uint8_t *right, size_t right_len,
                                            uint8_t *out, size_t out_cap,
                                            size_t *out_len);
bendbsv_status bendbsv_session_bump_to_json(bendbsv_session *session,
                                            const uint8_t *bump, size_t bump_len,
                                            char *out, size_t out_cap,
                                            size_t *out_len);
bendbsv_status bendbsv_session_bump_from_json(bendbsv_session *session,
                                              const char *json, size_t json_len,
                                              uint8_t *out, size_t out_cap,
                                              size_t *out_len);
bendbsv_status bendbsv_session_bump_trim(bendbsv_session *session,
                                         const uint8_t *bump, size_t bump_len,
                                         uint8_t *out, size_t out_cap,
                                         size_t *out_len);
bendbsv_status bendbsv_session_asm_encode(bendbsv_session *session,
                                          const uint8_t *script, size_t script_len,
                                          char *asm_out, size_t asm_cap,
                                          size_t *asm_len);
bendbsv_status bendbsv_session_asm_decode(bendbsv_session *session, const char *asm_text,
                                          uint8_t *script_out, size_t script_cap,
                                          size_t *script_len);
bendbsv_status bendbsv_session_sighash_digest(bendbsv_session *session,
                                              const uint8_t *raw_tx, size_t raw_len,
                                              uint32_t input_index,
                                              uint64_t source_satoshis,
                                              const uint8_t *subscript,
                                              size_t subscript_len,
                                              uint32_t sighash_scope,
                                              uint8_t digest_out[32]);
bendbsv_status bendbsv_session_build_distribution(bendbsv_session *session, uint8_t mode,
    const bendbsv_build_tx_request *req, bendbsv_build_tx_result *meta,
    uint8_t *out, size_t cap, size_t *olen);

bendbsv_status bendbsv_session_beef_source_outputs(bendbsv_session *session,
    const uint8_t *beef, size_t beef_len, const uint8_t *points, size_t count,
    uint8_t *out, size_t cap, size_t *olen);
bendbsv_status bendbsv_session_build_tx_with_required(bendbsv_session *session,
    const bendbsv_build_tx_request *req, size_t required_count, bendbsv_build_tx_result *meta,
    uint8_t *out, size_t cap, size_t *olen);

bendbsv_status bendbsv_session_build_tx(bendbsv_session *session,
                                        const bendbsv_build_tx_request *req,
                                        bendbsv_build_tx_result *meta_out,
                                        uint8_t *raw_tx_out, size_t raw_tx_cap,
                                        size_t *raw_tx_len);
/* UTF-8 key ID with explicit byte length, including embedded NUL. */
bendbsv_status bendbsv_session_brc43_derive_bytes(bendbsv_session *session,
                                            uint8_t security_level,
                                            const char *protocol_name,
                                            const char *key_id, size_t key_id_len,
                                            uint8_t counterparty_mode,
                                            const uint8_t *counterparty_pub,
                                            size_t counterparty_pub_len,
                                            uint8_t for_self,
                                            uint8_t want_private,
                                            const uint8_t priv[32],
                                            uint8_t *out, size_t out_cap,
                                            size_t *out_len);

bendbsv_status bendbsv_session_brc43_derive(bendbsv_session *session,
                                            uint8_t security_level,
                                            const char *protocol_name,
                                            const char *key_id,
                                            uint8_t counterparty_mode,
                                            const uint8_t *counterparty_pub,
                                            size_t counterparty_pub_len,
                                            uint8_t for_self,
                                            uint8_t want_private,
                                            const uint8_t priv[32],
                                            uint8_t *out, size_t out_cap,
                                            size_t *out_len);
bendbsv_status bendbsv_session_brc3_create_signature(bendbsv_session *session,
                                                     uint8_t security_level,
                                                     const char *protocol_name,
                                                     const char *key_id,
                                                     uint8_t counterparty_mode,
                                                     const uint8_t *counterparty_pub,
                                                     size_t counterparty_pub_len,
                                                     uint8_t is_direct_hash,
                                                     const uint8_t *payload,
                                                     size_t payload_len,
                                                     const uint8_t priv[32],
                                                     uint8_t *sig_out, size_t sig_cap,
                                                     size_t *sig_len);
bendbsv_status bendbsv_session_brc3_verify_signature(bendbsv_session *session,
                                                     uint8_t security_level,
                                                     const char *protocol_name,
                                                     const char *key_id,
                                                     uint8_t counterparty_mode,
                                                     const uint8_t *counterparty_pub,
                                                     size_t counterparty_pub_len,
                                                     uint8_t for_self,
                                                     uint8_t is_direct_hash,
                                                     const uint8_t *payload,
                                                     size_t payload_len,
                                                     const uint8_t *signature,
                                                     size_t signature_len,
                                                     const uint8_t priv[32]);
bendbsv_status bendbsv_session_brc2_encrypt(bendbsv_session *session,
                                            uint8_t security_level,
                                            const char *protocol_name,
                                            const char *key_id,
                                            uint8_t counterparty_mode,
                                            const uint8_t *counterparty_pub,
                                            size_t counterparty_pub_len,
                                            const uint8_t *iv, size_t iv_len,
                                            const uint8_t *plaintext,
                                            size_t plaintext_len,
                                            const uint8_t priv[32],
                                            uint8_t *ct_out, size_t ct_cap,
                                            size_t *ct_len);
bendbsv_status bendbsv_session_brc2_decrypt(bendbsv_session *session,
                                            uint8_t security_level,
                                            const char *protocol_name,
                                            const char *key_id,
                                            uint8_t counterparty_mode,
                                            const uint8_t *counterparty_pub,
                                            size_t counterparty_pub_len,
                                            const uint8_t *ciphertext,
                                            size_t ciphertext_len,
                                            const uint8_t priv[32],
                                            uint8_t *pt_out, size_t pt_cap,
                                            size_t *pt_len);
bendbsv_status bendbsv_session_brc2_create_hmac(bendbsv_session *session,
                                                uint8_t security_level,
                                                const char *protocol_name,
                                                const char *key_id,
                                                uint8_t counterparty_mode,
                                                const uint8_t *counterparty_pub,
                                                size_t counterparty_pub_len,
                                                const uint8_t *data,
                                                size_t data_len,
                                                const uint8_t priv[32],
                                                uint8_t hmac_out[32]);
bendbsv_status bendbsv_session_brc2_verify_hmac(bendbsv_session *session,
                                                uint8_t security_level,
                                                const char *protocol_name,
                                                const char *key_id,
                                                uint8_t counterparty_mode,
                                                const uint8_t *counterparty_pub,
                                                size_t counterparty_pub_len,
                                                const uint8_t *data,
                                                size_t data_len,
                                                const uint8_t *hmac,
                                                size_t hmac_len,
                                                const uint8_t priv[32]);
bendbsv_status bendbsv_session_brc77_sign(bendbsv_session *session,
                                          uint8_t designated,
                                          const uint8_t signer_priv[32],
                                          const uint8_t *verifier_pub,
                                          size_t verifier_pub_len,
                                          const uint8_t key_id[32],
                                          const uint8_t *message, size_t message_len,
                                          uint8_t *env_out, size_t env_cap,
                                          size_t *env_len);
bendbsv_status bendbsv_session_brc77_verify(bendbsv_session *session,
                                            const uint8_t *envelope, size_t env_len,
                                            const uint8_t *message, size_t message_len,
                                            const uint8_t *recipient_priv,
                                            size_t recipient_priv_len,
                                            uint8_t signer_pub_out[33]);
bendbsv_status bendbsv_session_brc78_encrypt(bendbsv_session *session,
                                             const uint8_t sender_priv[32],
                                             const uint8_t recipient_pub[33],
                                             const uint8_t key_id[32],
                                             const uint8_t iv[32],
                                             const uint8_t *plaintext, size_t pt_len,
                                             uint8_t *env_out, size_t env_cap,
                                             size_t *env_len);
bendbsv_status bendbsv_session_brc78_decrypt(bendbsv_session *session,
                                             const uint8_t *envelope, size_t env_len,
                                             const uint8_t recipient_priv[32],
                                             uint8_t sender_pub_out[33],
                                             uint8_t *pt_out, size_t pt_cap,
                                             size_t *pt_len);
bendbsv_status bendbsv_session_tx_input_outpoints(bendbsv_session *session,
    const uint8_t *raw, size_t raw_len, uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_session_wallet_color207(bendbsv_session *session, const bendbsv_color_field *fields,
    size_t count, uint8_t *out, size_t cap, size_t *len);

bendbsv_status bendbsv_session_wallet_nosend(bendbsv_session *session, uint8_t action,
    const bendbsv_nosend_field *fields, size_t count, uint8_t *out, size_t cap, size_t *len);

bendbsv_status bendbsv_session_wallet_observe_mined(bendbsv_session *s,
    const uint8_t *state, size_t state_len, const uint8_t *atomic, size_t atomic_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_session_wallet_reconcile_chain(bendbsv_session *s,
    const uint8_t *state, size_t state_len, uint64_t tip, const bendbsv_canonical_header *headers, size_t header_count,
    uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_session_wallet_balance_breakdown(bendbsv_session *s,
    const uint8_t *state, size_t state_len, const uint8_t *basket, size_t basket_len, uint64_t *confirmed, uint64_t *pending);

bendbsv_status bendbsv_session_wallet_create_action_at_heights(bendbsv_session *session,
    const uint8_t *state, size_t state_len,
    const uint8_t *ref, size_t ref_len, const uint8_t *draft, size_t draft_len,
    const uint8_t *payload, size_t payload_len, const uint8_t *beef, size_t beef_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_session_wallet_internalize_action_at_heights(bendbsv_session *session,
    const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t beef_len, const uint8_t priv[32], const uint8_t *specs, size_t specs_len,
    const bendbsv_sparse_spv_options *options, uint8_t *out, size_t out_cap, size_t *out_len);

bendbsv_status bendbsv_session_wallet_create_action(bendbsv_session *session,
                                                    const uint8_t *state_wst1, size_t state_len,
                                                    const uint8_t *ref, size_t ref_len,
                                                    const uint8_t *draft_tx, size_t draft_tx_len,
                                                    const uint8_t *create_payload, size_t payload_len,
                                                    const uint8_t *input_beef, size_t input_beef_len,
                                                    const bendbsv_spv_options *spv,
                                                    uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_sign_action(bendbsv_session *session,
                                                  const uint8_t *state_wst1, size_t state_len,
                                                  const uint8_t *ref, size_t ref_len,
                                                  const uint8_t *sign_payload, size_t payload_len,
                                                  const bendbsv_spv_options *spv,
                                                  uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_abort_action(bendbsv_session *session,
                                                   const uint8_t *state_wst1, size_t state_len,
                                                   const uint8_t *ref, size_t ref_len,
                                                   uint8_t *next_state_out, size_t out_cap,
                                                   size_t *out_len);
bendbsv_status bendbsv_session_wallet_relinquish_output(bendbsv_session *session,
                                                       const uint8_t *state, size_t state_len,
                                                       const uint8_t *basket, size_t basket_len,
                                                       const uint8_t outpoint[36],
                                                       uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_internalize_action(bendbsv_session *session,
                                                         const uint8_t *state_wst1, size_t state_len,
                                                         const uint8_t *atomic_beef, size_t atomic_len,
                                                         const uint8_t wallet_priv[32],
                                                         const uint8_t *specs_payload, size_t specs_len,
                                                         const bendbsv_spv_options *spv,
                                                         uint8_t *out, size_t out_cap, size_t *out_len);
/* Aggregate BEEF for an authorized listOutputs page. Pass the count and
 * rows from the listOutputs response (skip its first 12 bytes). */
bendbsv_status bendbsv_session_wallet_page_beef(bendbsv_session *session, const uint8_t *page, size_t plen,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len);

/* Pass the exact post-create state. Result is u16 LE reference length, raw reference, then partial Atomic BEEF. */
bendbsv_status bendbsv_session_wallet_signable_transaction(bendbsv_session *session, const uint8_t *state, size_t state_len,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len);

/* Package a transaction with its parents. Verify the result before treating it as a signed payment. */
bendbsv_status bendbsv_session_wallet_action_beef(bendbsv_session *session, const uint8_t *raw_tx, size_t raw_tx_len,
    const uint8_t *beef, size_t blen, const bendbsv_spv_options *options,
    uint8_t *out, size_t cap, size_t *len);

bendbsv_status bendbsv_session_wallet_list_outputs(bendbsv_session *session,
                                                   const uint8_t *query_payload, size_t query_len,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_list_actions(bendbsv_session *session,
                                                   const uint8_t *query_payload, size_t query_len,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_atomic_subject(bendbsv_session *session,
                                                   const uint8_t *atomic_beef, size_t atomic_len,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_discover(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   uint64_t index,
                                                   const uint8_t *outpoint, size_t outpoint_len,
                                                   uint8_t ingestion,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_adopt(bendbsv_session *session,
                                                   const uint8_t *candidate, size_t candidate_len,
                                                   const uint8_t *live, size_t live_len,
                                                   int saved,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_allocate(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_unsee(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   uint64_t index,
                                                   const uint8_t *outpoint, size_t outpoint_len,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_decide(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   const uint8_t *event, size_t event_len,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_finish(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   const uint8_t *event, size_t event_len,
                                                   uint8_t ingestion,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_prune(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   const uint8_t *stale, size_t stale_len,
                                                   const uint8_t *funded, size_t funded_len,
                                                   uint8_t ingestion,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_deep_resurrect(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   uint64_t index,
                                                   int funded,
                                                   uint8_t ingestion,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_recover(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   int force,
                                                   uint64_t counter,
                                                   uint32_t count,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_receive_gap(bendbsv_session *session,
                                                   const uint8_t *state, size_t state_len,
                                                   int force,
                                                   const uint8_t *progress, size_t progress_len,
                                                   uint32_t gap_limit,
                                                   const uint8_t *observations, size_t observations_len,
                                                   uint64_t frontier,
                                                   uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_wire100_request(bendbsv_session *session,
                                                      const uint8_t *frame, size_t frame_len,
                                                      uint8_t *call_code_out,
                                                      char *originator_out, size_t originator_cap,
                                                      size_t *originator_len,
                                                      uint8_t *canonical_out, size_t canonical_cap,
                                                      size_t *canonical_len);
bendbsv_status bendbsv_session_wallet_wire100_response(bendbsv_session *session,
                                                       uint8_t call_code, uint8_t flags,
                                                       const uint8_t *frame, size_t frame_len,
                                                       uint8_t *error_code_out,
                                                       uint8_t *canonical_out, size_t canonical_cap,
                                                       size_t *canonical_len);
bendbsv_status bendbsv_session_brc103(bendbsv_session *session,
                                      uint8_t operation,
                                      const bendbsv_auth_field *fields,
                                      size_t field_count,
                                      uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_brc104(bendbsv_session *session,
                                      uint8_t operation,
                                      const bendbsv_auth_field *fields,
                                      size_t field_count,
                                      uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_brc116(bendbsv_session *session,
                                      uint8_t operation,
                                      const bendbsv_auth_field *fields,
                                      size_t field_count,
                                      uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_brc69_linkage(bendbsv_session *session,
                                             const uint8_t *meta, size_t meta_len,
                                             const bendbsv_auth_field *fields,
                                             size_t field_count,
                                             uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_vault154(bendbsv_session *session,
                                        uint8_t operation,
                                        const bendbsv_auth_field *fields,
                                        size_t field_count,
                                        uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_wallet_data(bendbsv_session *session,
                                           uint8_t operation,
                                           const bendbsv_auth_field *fields,
                                           size_t field_count,
                                           uint8_t *out, size_t out_cap, size_t *out_len);
bendbsv_status bendbsv_session_gasp76(bendbsv_session *session,
                                      uint8_t operation,
                                      const bendbsv_auth_field *fields,
                                      size_t field_count,
                                      uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif
#endif

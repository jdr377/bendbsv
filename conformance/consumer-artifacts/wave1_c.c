#define _POSIX_C_SOURCE 200809L
#include <bendbsv.h>

#include <stdio.h>
#include <string.h>

#define REQ(cond) do { \
    if (!(cond)) { fprintf(stderr, "wave1_c failed at line %d\n", __LINE__); return 1; } \
} while (0)

static void print_hex(const char *label, const uint8_t *buf, size_t len) {
    printf("%s ", label);
    for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)buf[i]);
    putchar('\n');
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char *w = argv[1];
    bendbsv_status st;

    /* 1. Hashes on "abc" */
    const uint8_t abc[3] = {'a', 'b', 'c'};
    uint8_t h[32];
    size_t hlen = 0;
    st = bendbsv_hash(w, BENDBSV_HASH_SHA256, abc, 3, h, sizeof h, &hlen);
    REQ(st == BENDBSV_OK && hlen == 32);
    print_hex("sha256", h, 32);

    st = bendbsv_hash(w, BENDBSV_HASH_HASH256, abc, 3, h, sizeof h, &hlen);
    REQ(st == BENDBSV_OK && hlen == 32);
    print_hex("hash256", h, 32);

    st = bendbsv_hash(w, BENDBSV_HASH_HASH160, abc, 3, h, sizeof h, &hlen);
    REQ(st == BENDBSV_OK && hlen == 20);
    print_hex("hash160", h, 20);

    st = bendbsv_hash(w, BENDBSV_HASH_RIPEMD160, abc, 3, h, sizeof h, &hlen);
    REQ(st == BENDBSV_OK && hlen == 20);
    print_hex("ripemd160", h, 20);

    /* Negative: buffer too small */
    st = bendbsv_hash(w, BENDBSV_HASH_SHA256, abc, 3, h, 8, &hlen);
    REQ(st == BENDBSV_BUFFER_TOO_SMALL && hlen == 32);

    /* 2. Public keys from private keys */
    uint8_t priv1[32] = {0}; priv1[31] = 1;
    uint8_t priv2[32] = {0}; priv2[31] = 2;
    uint8_t zero32[32] = {0};
    uint8_t pub1[33], pub2[33];
    REQ(bendbsv_public_key_from_private(w, priv1, pub1) == BENDBSV_OK);
    REQ(bendbsv_public_key_from_private(w, priv2, pub2) == BENDBSV_OK);
    REQ(bendbsv_public_key_from_private(w, zero32, pub1) == BENDBSV_CRYPTO_INVALID);
    print_hex("pub1", pub1, 33);
    print_hex("pub2", pub2, 33);

    /* 3. RFC 6979 low-S ECDSA sign & verify + negative controls */
    uint8_t msg_digest[32];
    const uint8_t msg[] = "hello bendbsv";
    REQ(bendbsv_hash(w, BENDBSV_HASH_SHA256, msg, sizeof(msg) - 1, msg_digest, 32, &hlen) == BENDBSV_OK);
    uint8_t der_sig[80];
    size_t der_len = 0;
    REQ(bendbsv_ecdsa_sign(w, msg_digest, priv1, 1, der_sig, sizeof der_sig, &der_len) == BENDBSV_OK);
    REQ(der_len >= 8 && der_len <= 72);
    print_hex("ecdsa_der", der_sig, der_len);
    REQ(bendbsv_ecdsa_verify(w, msg_digest, der_sig, der_len, pub1, 33, 1) == BENDBSV_OK);
    REQ(bendbsv_ecdsa_verify(w, msg_digest, der_sig, der_len, pub2, 33, 1) == BENDBSV_CRYPTO_INVALID);
    uint8_t bad_digest[32];
    memcpy(bad_digest, msg_digest, 32);
    bad_digest[0] ^= 0x01;
    REQ(bendbsv_ecdsa_verify(w, bad_digest, der_sig, der_len, pub1, 33, 1) == BENDBSV_CRYPTO_INVALID);

    /* 4. BRC-42 symmetric derivation check */
    const uint8_t inv[] = "2-test-1";
    uint8_t child_priv[32], child_pub_from_alice[33], child_pub_from_bob[33];
    REQ(bendbsv_brc42_derive_private(w, priv2, pub1, 33, inv, sizeof(inv) - 1, child_priv) == BENDBSV_OK);
    REQ(bendbsv_brc42_derive_public(w, priv1, pub2, 33, inv, sizeof(inv) - 1, child_pub_from_alice) == BENDBSV_OK);
    REQ(bendbsv_public_key_from_private(w, child_priv, child_pub_from_bob) == BENDBSV_OK);
    REQ(memcmp(child_pub_from_alice, child_pub_from_bob, 33) == 0);
    print_hex("brc42_priv", child_priv, 32);
    print_hex("brc42_pub", child_pub_from_alice, 33);
    uint8_t bad_pub[33] = {0};
    REQ(bendbsv_brc42_derive_public(w, priv1, bad_pub, 33, inv, sizeof(inv) - 1, child_pub_from_bob) == BENDBSV_CRYPTO_INVALID);

    /* 5. HMAC-SHA256 RFC 4231 Case 1 */
    uint8_t hmac_key[20];
    memset(hmac_key, 0x0b, sizeof hmac_key);
    const uint8_t hi[] = "Hi There";
    uint8_t mac[32];
    REQ(bendbsv_hmac_sha256(w, hmac_key, sizeof hmac_key, hi, sizeof(hi) - 1, mac) == BENDBSV_OK);
    print_hex("hmac_sha256", mac, 32);

    /* 6. AES-256-GCM encrypt/decrypt + tampered tag/aad negative controls */
    uint8_t gcm_key[32], gcm_iv[12], tag[16], ct[64], pt_out[64];
    for (size_t i = 0; i < 32; ++i) gcm_key[i] = (uint8_t)(i + 1);
    for (size_t i = 0; i < 12; ++i) gcm_iv[i] = (uint8_t)(0xa0 + i);
    const uint8_t aad[] = "brc2-hdr";
    const uint8_t pt[] = "bendbsv wallet payload";
    const size_t pt_len = sizeof(pt) - 1;
    REQ(bendbsv_aes_gcm_encrypt(w, gcm_key, 32, gcm_iv, 12, aad, sizeof(aad) - 1, pt, pt_len, tag, ct, sizeof ct) == BENDBSV_OK);
    print_hex("gcm_tag", tag, 16);
    print_hex("gcm_ct", ct, pt_len);
    REQ(bendbsv_aes_gcm_decrypt(w, gcm_key, 32, gcm_iv, 12, aad, sizeof(aad) - 1, tag, ct, pt_len, pt_out, sizeof pt_out) == BENDBSV_OK);
    REQ(memcmp(pt, pt_out, pt_len) == 0);
    uint8_t bad_tag[16];
    memcpy(bad_tag, tag, 16);
    bad_tag[15] ^= 0x80;
    REQ(bendbsv_aes_gcm_decrypt(w, gcm_key, 32, gcm_iv, 12, aad, sizeof(aad) - 1, bad_tag, ct, pt_len, pt_out, sizeof pt_out) == BENDBSV_AUTH_FAILED);

    /* 7. BIP-39 / BRC-75 Mnemonics & BIP-32 / BRC-32 HD Keys */
    uint8_t ent16[16] = {0};
    char mn[256];
    size_t mn_len = 0;
    REQ(bendbsv_mnemonic_from_entropy(w, ent16, sizeof ent16, mn, sizeof mn, &mn_len) == BENDBSV_OK);
    printf("mnemonic %s\n", mn);

    const uint8_t pass[] = "TREZOR";
    uint8_t seed64[64], brc75_key[32];
    REQ(bendbsv_seed_from_mnemonic(w, mn, pass, sizeof(pass) - 1, seed64) == BENDBSV_OK);
    print_hex("bip39_seed", seed64, 64);
    REQ(bendbsv_brc75_key_from_mnemonic(w, mn, NULL, 0, brc75_key) == BENDBSV_OK);
    print_hex("brc75_key", brc75_key, 32);

    char xprv[160], child_xprv[160], child_xpub[160], pub_child[160];
    size_t klen = 0;
    REQ(bendbsv_hd_master(w, seed64, 64, xprv, sizeof xprv, &klen) == BENDBSV_OK);
    printf("hd_master %s\n", xprv);
    REQ(bendbsv_hd_derive_child(w, xprv, 0x80000000u, child_xprv, sizeof child_xprv, &klen) == BENDBSV_OK);
    printf("hd_child_h0 %s\n", child_xprv);
    REQ(bendbsv_hd_neuter(w, child_xprv, child_xpub, sizeof child_xpub, &klen) == BENDBSV_OK);
    printf("hd_neuter %s\n", child_xpub);
    REQ(bendbsv_hd_derive_child(w, child_xpub, 0u, pub_child, sizeof pub_child, &klen) == BENDBSV_OK);
    printf("hd_pub_child0 %s\n", pub_child);
    /* Negative: hardened child from xpub must reject */
    REQ(bendbsv_hd_derive_child(w, child_xpub, 0x80000000u, pub_child, sizeof pub_child, &klen) == BENDBSV_INVALID_FORMAT);

    /* 8. Scripts: P2PKH lock/unlock & BRC-106 ASM roundtrip */
    uint8_t pkh1[20], lock1[25], unlock1[128], dec_script[64];
    char asm_buf[256];
    size_t ulen = 0, alen = 0, dlen = 0;
    REQ(bendbsv_hash(w, BENDBSV_HASH_HASH160, pub1, 33, pkh1, 20, &hlen) == BENDBSV_OK);
    REQ(bendbsv_p2pkh_lock_script(w, pkh1, lock1) == BENDBSV_OK);
    print_hex("p2pkh_lock", lock1, 25);
    REQ(bendbsv_asm_encode(w, lock1, 25, asm_buf, sizeof asm_buf, &alen) == BENDBSV_OK);
    printf("p2pkh_asm %s\n", asm_buf);
    REQ(bendbsv_asm_decode(w, asm_buf, dec_script, sizeof dec_script, &dlen) == BENDBSV_OK);
    REQ(dlen == 25 && memcmp(dec_script, lock1, 25) == 0);
    REQ(bendbsv_asm_decode(w, "OP_BOGUS_OPCODE", dec_script, sizeof dec_script, &dlen) == BENDBSV_INVALID_FORMAT);
    REQ(bendbsv_p2pkh_unlock_script(w, der_sig, der_len, 0x41, pub1, 33, unlock1, sizeof unlock1, &ulen) == BENDBSV_OK);
    print_hex("p2pkh_unlock", unlock1, ulen);

    /* 9. BRC-221 Build Tx + BIP-143 Sighash + Sign + Inspect + Insufficient-funds negative */
    uint8_t funding_txid[32];
    memset(funding_txid, 0x11, 32);
    uint8_t grp[1] = {1};
    uint8_t secret[32];
    memset(secret, 0x42, 32);
    bendbsv_funding_input src = {
        .vout = 0, .satoshis = 10000, .unlocking_size = 107, .sequence = 0xffffffffu,
        .locking_script = lock1, .locking_script_len = 25,
        .group_key = grp, .group_key_len = 1,
    };
    memcpy(src.txid, funding_txid, 32);
    bendbsv_recipient rcp = {.satoshis = 4000, .locking_script = lock1, .locking_script_len = 25};
    bendbsv_build_tx_request breq = {
        .version = 1, .locktime = 0, .sat_per_kb = 1000, .dust_floor = 546,
        .max_attempts = 8, .has_change = 1,
        .change_script = lock1, .change_script_len = 25,
        .secret = secret, .secret_len = 32,
        .sources = &src, .source_count = 1,
        .recipients = &rcp, .recipient_count = 1,
    };
    bendbsv_build_tx_result bres;
    uint8_t raw_tx[1024];
    size_t raw_len = 0;
    REQ(bendbsv_build_tx(w, &breq, &bres, raw_tx, sizeof raw_tx, &raw_len) == BENDBSV_OK);
    REQ(bres.fee > 0 && bres.change > 0 && bres.input_total == bres.output_total + bres.fee);
    printf("build_tx %llu %llu %llu %llu %u\n",
           (unsigned long long)bres.fee, (unsigned long long)bres.change,
           (unsigned long long)bres.input_total, (unsigned long long)bres.output_total,
           (unsigned)bres.signed_size);
    print_hex("build_tx_raw", raw_tx, raw_len);

    uint8_t sh_digest[32];
    REQ(bendbsv_sighash_digest(w, raw_tx, raw_len, 0, 10000, lock1, 25,
                               BENDBSV_SIGHASH_ALL | BENDBSV_SIGHASH_FORKID, sh_digest) == BENDBSV_OK);
    print_hex("sighash", sh_digest, 32);
    bendbsv_result insp;
    REQ(bendbsv_inspect_raw_tx(w, raw_tx, raw_len, &insp) == BENDBSV_OK);
    print_hex("draft_txid", insp.txid, 32);

    /* Negative: insufficient funds */
    rcp.satoshis = 50000;
    REQ(bendbsv_build_tx(w, &breq, &bres, raw_tx, sizeof raw_tx, &raw_len) == BENDBSV_INSUFFICIENT_FUNDS);

    /* 10. Negative SPV check (empty bytes -> INVALID_RECEIPT) */
    uint8_t empty[1] = {0};
    bendbsv_spv_options spvo;
    memset(&spvo, 0, sizeof spvo);
    spvo.mode = BENDBSV_BEEF;
    spvo.script_flags = BENDBSV_FORK_ID | BENDBSV_LOW_S | BENDBSV_NULL_DUMMY;
    spvo.script_work = 1024;
    REQ(bendbsv_verify_spv(w, empty, 1, &spvo, &insp) == BENDBSV_INVALID_RECEIPT);
    printf("spv_invalid %d\n", (int)BENDBSV_INVALID_RECEIPT);

    return 0;
}

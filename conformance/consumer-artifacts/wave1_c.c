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

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *hex, uint8_t *out, size_t out_len) {
    if (strlen(hex) != out_len * 2) return 0;
    for (size_t i = 0; i < out_len; ++i) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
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
    /* Independent affine oracle in generate_engine_fixtures.py, scalars 1 and 2. */
    const uint8_t text[] = {195, 169, 0, 97}, broken[] = {192, 128};
    uint8_t sender[33], recipient[33], oracle[33];
    REQ(parse_hex("03905700940f78447d53c1494c33d4033d85ec173fbd1ed280f3c18e461ac6c83d", oracle, sizeof oracle));
    REQ(bendbsv_brc42_derive_public(w, priv1, pub2, 33, text, sizeof text, sender) == BENDBSV_OK);
    REQ(bendbsv_brc42_derive_private(w, priv2, pub1, 33, text, sizeof text, child_priv) == BENDBSV_OK);
    REQ(bendbsv_public_key_from_private(w, child_priv, recipient) == BENDBSV_OK);
    REQ(!memcmp(oracle, sender, 33) && !memcmp(sender, recipient, 33));
    REQ(bendbsv_brc42_derive_public(w, priv1, pub2, 33, broken, 2, sender) == BENDBSV_BAD_ARGUMENT);
    REQ(bendbsv_brc42_derive_private(w, priv2, pub1, 33, broken, 2, child_priv) == BENDBSV_BAD_ARGUMENT);
    print_hex("brc42_utf8_pub", recipient, 33);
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
    uint8_t imported_seed[64];
    REQ(bendbsv_brc157_seed_from_mnemonic(w, mn, NULL, 0, imported_seed) == BENDBSV_INVALID_FORMAT);
    const char *imported = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    REQ(bendbsv_brc157_seed_from_mnemonic(w, imported, NULL, 0, imported_seed) == BENDBSV_OK);
    print_hex("brc157_seed", imported_seed, 64);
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

    /* 11. BRC-9 Pure PoW Header-Chain Batch Verify & Competing-Fork Reorg */
    bendbsv_chain_tip genesis = { .height = 0 };
    REQ(parse_hex("6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000", genesis.header_id, 32));
    REQ(parse_hex("0000000000000000000000000000000000000000000000000000000100010001", genesis.cumulative_work, 32));
    uint8_t mainnet_1_3[3][80];
    REQ(parse_hex("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299", mainnet_1_3[0], 80));
    REQ(parse_hex("010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd61", mainnet_1_3[1], 80));
    REQ(parse_hex("01000000bddd99ccfda39da1b108ce1a5d70038d0a967bacb68b6b63065f626a0000000044f672226090d85db9a9f2fbfe5f0f9609b387af7be5b7fbb7a1767c831c9e995dbe6649ffff001d05e0ed6d", mainnet_1_3[2], 80));

    bendbsv_header_batch_result hres;
    REQ(bendbsv_header_chain_verify_batch(w, &genesis, mainnet_1_3, 3, &hres) == BENDBSV_OK);
    REQ(hres.tip.height == 3 && hres.added_count == 3);
    printf("hc_batch_h %llu %llu\n", (unsigned long long)hres.tip.height, (unsigned long long)hres.added_count);
    print_hex("hc_batch_id", hres.tip.header_id, 32);
    print_hex("hc_batch_work", hres.tip.cumulative_work, 32);
    print_hex("hc_batch_delta", hres.batch_work, 32);

    /* Negative: empty batch, oversize batch, broken link, bad PoW */
    REQ(bendbsv_header_chain_verify_batch(w, &genesis, mainnet_1_3, 0, &hres) == BENDBSV_BAD_ARGUMENT);
    REQ(bendbsv_header_chain_verify_batch(w, &genesis, mainnet_1_3, BENDBSV_MAX_HEADERS + 1, &hres) == BENDBSV_RESOURCE_LIMIT);
    uint8_t broken_pair[2][80];
    memcpy(broken_pair[0], mainnet_1_3[0], 80);
    memcpy(broken_pair[1], mainnet_1_3[2], 80);
    REQ(bendbsv_header_chain_verify_batch(w, &genesis, broken_pair, 2, &hres) == BENDBSV_INVALID_RECEIPT);
    uint8_t bad_pow_hdr[1][80];
    memcpy(bad_pow_hdr[0], mainnet_1_3[0], 80);
    bad_pow_hdr[0][76] ^= 0x03;
    REQ(bendbsv_header_chain_verify_batch(w, &genesis, bad_pow_hdr, 1, &hres) == BENDBSV_CRYPTO_INVALID);

    /* Competing fork: shorter higher-difficulty candidate wins (Reorg) vs equal-work tie (KeepCurrent) */
    bendbsv_chain_tip fork_anc = { .height = 1000 };
    REQ(parse_hex("870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142", fork_anc.header_id, 32));
    REQ(parse_hex("00000000000000000000000000000000000000000000000000000000000003e8", fork_anc.cumulative_work, 32));
    uint8_t fork_cur[2][80];
    REQ(parse_hex("01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df4214288c496e08947f81e90c57f2156bbc84c6ead360f74e80b672e129c62e55d3aa8fc3e1569ffff7f2001000000", fork_cur[0], 80));
    REQ(parse_hex("0100000032b187f63374d3c54cdd267d0c800c91712d44bc399e29ece1b999ae56a84e7086176d85607210948268314f93d4ec49563fad714c2b918fe3db2a261b433997383f1569ffff7f2000000000", fork_cur[1], 80));
    uint8_t fork_cand_hard[1][80];
    REQ(parse_hex("01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df421427c25c354488dbf29c5c69e6d5981c9a845a0dae9a22888826cc2cff8a456cdf6fe3e1569ffff1f2004000000", fork_cand_hard[0], 80));
    uint8_t fork_cand_tie[1][80];
    REQ(parse_hex("01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142ab9ea35360e9c9d7de69416a6ac54d8cd46f7d336dfce4a8fbd729cb3018b739fd3e1569ffff7f2000000000", fork_cand_tie[0], 80));

    bendbsv_fork_decision fdec;
    REQ(bendbsv_header_chain_compare_fork(w, &fork_anc, fork_cur, 2, fork_cand_hard, 1, &fdec) == BENDBSV_OK);
    REQ(fdec.decision == BENDBSV_FORK_REORG && fdec.common_ancestor_height == 1000 && fdec.detached_count == 2 && fdec.new_tip.height == 1001);
    printf("hc_fork_reorg %llu %llu %llu\n", (unsigned long long)fdec.common_ancestor_height,
           (unsigned long long)fdec.detached_count, (unsigned long long)fdec.new_tip.height);
    print_hex("hc_fork_reorg_id", fdec.new_tip.header_id, 32);
    print_hex("hc_fork_reorg_work", fdec.new_tip.cumulative_work, 32);

    REQ(bendbsv_header_chain_compare_fork(w, &fork_anc, fork_cur, 1, fork_cand_tie, 1, &fdec) == BENDBSV_OK);
    REQ(fdec.decision == BENDBSV_FORK_KEEP_CURRENT && fdec.current_tip.height == 1001 && fdec.candidate_tip.height == 1001);
    print_hex("hc_fork_keep_cur", fdec.current_tip.header_id, 32);
    print_hex("hc_fork_keep_cand", fdec.candidate_tip.header_id, 32);

    /* Fork negative controls: bad PoW candidate and broken candidate link */
    uint8_t fork_bad_pow[1][80];
    REQ(parse_hex("01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df421426d749f0f11c58cd07eb02189156b190f79a2925af60fb808e34787f099c54e50233f1569ffff001d01000000", fork_bad_pow[0], 80));
    REQ(bendbsv_header_chain_compare_fork(w, &fork_anc, fork_cur, 1, fork_bad_pow, 1, &fdec) == BENDBSV_CRYPTO_INVALID);
    uint8_t fork_broken[1][80];
    REQ(parse_hex("01000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaf7442fb4e66b15f15e2cfeb43e656bbb1ed4deef9f79997a83af7b3b43930f6d243f1569ffff7f2000000000", fork_broken[0], 80));
    REQ(bendbsv_header_chain_compare_fork(w, &fork_anc, fork_cur, 1, fork_broken, 1, &fdec) == BENDBSV_INVALID_RECEIPT);

    /* 12. Mainnet-sized payload (>8 KiB succeeds) & strict data cap rejection */
    static uint8_t big16k[16384];
    for (size_t i = 0; i < sizeof big16k; ++i) big16k[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    REQ(bendbsv_hash(w, BENDBSV_HASH_SHA256, big16k, sizeof big16k, h, sizeof h, &hlen) == BENDBSV_OK && hlen == 32);
    print_hex("sha256_16k", h, 32);
    static uint8_t over_data[BENDBSV_MAX_DATA_BYTES + 1];
    REQ(bendbsv_hash(w, BENDBSV_HASH_SHA256, over_data, sizeof over_data, h, sizeof h, &hlen) == BENDBSV_RESOURCE_LIMIT);

    return 0;
}
